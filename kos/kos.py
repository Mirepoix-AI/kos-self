#!/usr/bin/env python3
"""Kavara OS v0.1, inner CLI. Runs inside a role container started by the `kos` launcher.

The role is decided by the mounts, not by this code:
  allocator  /board rw  /judge rw            posts and funds
  worker     /board rw  /judge ro  /work rw  claims, works, submits, reviews, raises doors
  judge      /board rw  /judge rw  /worktrees ro, no network   plans runs, records results, decides
  check      /work rw   /check ro, no network, no /board, no /judge   runs one check (the sandbox)
The board is a Beads workspace (objectives, claims, findings). The judge ledger under
/judge holds the frozen checks, every result, every spend event and the only authoritative status.
Skills are read from one place only: /repo/skills when funding or pinning, /skills in a session.
"""
import argparse
import datetime
import hashlib
import html
import json
import math
import os
import posixpath
import re
import resource
import shutil
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path

BOARD = Path(os.environ.get("KOS_BOARD", "/board"))
JUDGE = Path(os.environ.get("KOS_JUDGE", "/judge"))
WORK = Path(os.environ.get("KOS_WORK", "/work"))
WORKTREES = Path(os.environ.get("KOS_WORKTREES", "/worktrees"))
OUT = Path(os.environ.get("KOS_OUT", "/out"))
REPO = Path(os.environ.get("KOS_REPO", "/repo"))
ROLE = os.environ.get("KOS_ROLE", "worker")
AGENT = os.environ.get("KOS_AGENT", ROLE)
SKILLS = REPO / "skills"
OBSERVED = Path(os.environ.get("KOS_OBSERVED", "/observed"))
# Who may fund: an OpenSSH allowed-signers file (`NAME ssh-ed25519 AAAA...` per line). The launcher mounts
# the host's copy here read-only. No file means nobody can fund.
SIGNERS = Path(os.environ.get("KOS_SIGNERS", "/signers"))
FUND_NAMESPACE = "kos-fund"
DOOR_KINDS = ("access-grant", "credential", "privileged-command", "production-change", "deletion")
SKILL_FILES = ("SKILL.md", "examples/good.md", "examples/bad.md")
# Paths a bet may never change. A submission that touches one is not judged: these files are the
# gates themselves (judge, funding, signing, limits, install, standing rules, the tests that guard
# them), and a bet must not be able to edit what grades it. A person changes them directly.
GATE_PATHS = ("kos/kos", "kos/kos.py", "kos/pool.py", "kos/relay.py", "kos/ledger_copy.py", "kos/federation_broker.py",
             "kos/netguard.py", "kos/limits.json", "kos/audit_funding.py", "kos/context.py", "kos/intake.py",
             "kos/reconcile.py", "kos/install", "kos/image", "skills", "tests/test_kos_", ".github",
             "AGENTS.md", "CLAUDE.md", "GEMINI.md")
GATE_NAMES = ("allowed_signers", "kos-allowed-signers", "skills.lock.json")


def protected_path(path):
    """True if a changed path is one of the gates. Case and ./ tricks do not get around it."""
    parts = [x for x in path.replace("\\", "/").lower().split("/") if x not in ("", ".")]
    if not parts:
        return False
    text = "/".join(parts)
    if parts[-1] in GATE_NAMES:
        return True
    return any(text == p.lower() or text.startswith(p.lower() + "/") or
               (p.endswith("_") and text.startswith(p.lower())) for p in GATE_PATHS)
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]*")
SESSION = re.compile(r"[A-Za-z0-9_-]{1,128}")
# Where a container's own mounts live. An objective's extra mount may not sit on, under or over one.
PROTECTED = ("/judge", "/board", "/work", "/worktrees", "/skills", "/check", "/repo", "/observed", "/out", "/tmp")
NOTE_KINDS = ("finding", "dead-end", "partial")
WORK_NS = "https://kavara.ai/ontology/work#"
SHA = re.compile(r"[0-9a-f]{40,64}")


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_time(value):
    parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("a time needs a timezone: %s" % value)
    return parsed


def die(message, code=1):
    print("kos: " + message, file=sys.stderr)
    sys.exit(code)


def need_role(*roles):
    if ROLE not in roles:
        die("this command needs role %s, not %s" % (" or ".join(roles), ROLE), 4)


def read_json(path, default=None):
    path = Path(path)
    return json.loads(path.read_text()) if path.exists() else default


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp%d" % os.getpid())
    tmp.write_text(json.dumps(value, indent=1, sort_keys=True) + "\n")
    os.replace(tmp, path)


def share_board():
    """Open to the board's group every board file and directory this user owns.

    Beads writes some files with mode 0600. Where several OS users share one board, such a file is
    closed to the others until its owner lifts it; the launcher does that when a step ends, and this
    does it after every board command, so the closed time is one command long, not one step long.
    """
    me = os.getuid()
    try:   # only a board set up for several users (group-writable, setgid): otherwise change nothing
        if os.stat(str(BOARD)).st_mode & 0o2070 != 0o2070:
            return
    except OSError:
        return
    for folder, _folders, files in os.walk(str(BOARD)):
        for name in [""] + files:
            try:
                fd = os.open(os.path.join(folder, name) if name else folder,
                             os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (0 if name else os.O_DIRECTORY))
            except OSError:
                continue
            try:
                found = os.fstat(fd)
                want = 0o060 if stat.S_ISREG(found.st_mode) else 0o2070 if stat.S_ISDIR(found.st_mode) else 0
                if want and found.st_uid == me and found.st_mode & want != want:
                    os.fchmod(fd, stat.S_IMODE(found.st_mode) | want)
            except OSError:
                pass
            finally:
                os.close(fd)


BD_WAITS = (0.5, 1, 2, 4, 8)   # seconds; tests set this to () to fail at once


def bd(*args, check=True):
    """Run Beads against the board. Returns (returncode, parsed JSON or text).

    A command that could not open the database because a file was closed to this user is run again:
    another user's command wrote that file a moment ago and opens it when it ends. Nothing was
    written by the refused command, so running it again repeats nothing.
    """
    env = dict(os.environ, BEADS_ACTOR=AGENT)
    for wait in tuple(BD_WAITS) + (None,):
        done = subprocess.run(["bd", "-C", str(BOARD), *args, "--json"], env=env,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        share_board()
        closed = done.returncode != 0 and "failed to open database" in (done.stderr + done.stdout) \
            and "permission denied" in (done.stderr + done.stdout)
        if not closed or wait is None:
            break
        time.sleep(wait)
    if check and done.returncode != 0:
        die("bd %s failed: %s" % (args[0], (done.stderr or done.stdout).strip()[:400]), 5)
    try:
        return done.returncode, json.loads(done.stdout)
    except ValueError:
        return done.returncode, (done.stdout + done.stderr).strip()


def bead(objective_id):
    _, data = bd("show", objective_id)
    if isinstance(data, list):
        data = data[0]
    return data


def objective_of(issue):
    meta = issue.get("metadata") or {}
    if isinstance(meta, str):
        meta = json.loads(meta)
    return meta.get("kos")


def comment(objective_id, text):
    bd("comments", "add", objective_id, text, check=False)


def number(value, least=0, above=False):
    """A real, finite number no smaller than `least` (larger, with above). NaN and Infinity are not numbers here."""
    return (isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)
            and (value > least if above else value >= least))


def under_repos(path):
    """A relative path below repos/, with no way up. The launcher also resolves it against links."""
    parts = posixpath.normpath(path).split("/") if isinstance(path, str) and path else []
    return len(parts) > 1 and parts[0] == "repos" and ".." not in parts and not path.startswith("/")


def where_problems(where):
    """What in `where` would let a posting reach outside its own repositories. Checked at fund and at every start."""
    problems = []
    repo = where.get("repo")
    if isinstance(repo, str) and repo.strip() and not repo.startswith("https://") and not under_repos(repo):
        problems.append("where.repo must be an https URL or a path under repos/")
    extra = where.get("extra_mounts", [])
    if not isinstance(extra, list) or not all(isinstance(m, dict) for m in extra):
        return problems + ["where.extra_mounts must be a list of {source, target, mode}"]
    for mount in extra:
        target = mount.get("target")
        if not under_repos(mount.get("source")):
            problems.append("where.extra_mounts source must be a path under repos/: %r" % (mount.get("source"),))
        if mount.get("mode", "ro") != "ro":
            problems.append("where.extra_mounts mode must be ro")
        if not isinstance(target, str) or not target.startswith("/") or posixpath.normpath(target) != target \
                or target == "/" or ":" in target or any(
                    target == p or target.startswith(p + "/") or p.startswith(target + "/") for p in PROTECTED):
            problems.append("where.extra_mounts target must be an absolute path clear of %s: %r" % (
                ", ".join(PROTECTED), target))
    return problems


# ---- the posting format: seven fields plus budget and doors ----------------------------------------

def missing_fields(o):
    """Names of the fields that stop an objective from being funded."""
    missing = []

    def text(value):
        return isinstance(value, str) and value.strip()

    if not text(o.get("title")):
        missing.append("title")
    if not text(o.get("who")):
        missing.append("who (who it is for)")
    def part(key):  # a section that is not an object counts as empty, so its fields are reported missing
        return o.get(key) if isinstance(o.get(key), dict) else {}

    what = part("what")
    if not text(what.get("is")):
        missing.append("what.is")
    if not text(what.get("is_not")):
        missing.append("what.is_not")
    where = part("where")
    if not text(where.get("repo")) or not text(where.get("ref")):
        missing.append("where.repo and where.ref (where it runs)")
    else:
        missing += where_problems(where)
    try:
        parse_time(o.get("when"))
    except (AttributeError, TypeError, ValueError):
        missing.append("when (ISO date-time it is due, with a timezone)")
    if not text(o.get("why")):
        missing.append("why")
    how = part("how")
    if not text(how.get("command")):
        missing.append("how.command (the check)")
    if "timeout_s" in how and not number(how["timeout_s"], above=True):
        missing.append("how.timeout_s (a finite number above 0)")
    if "samples_per_arm" in how and (type(how["samples_per_arm"]) is not int or not 1 <= how["samples_per_arm"] <= 8):
        missing.append("how.samples_per_arm (a whole number from 1 to 8)")
    budget = part("budget")
    if not number(budget.get("wall_clock_minutes"), above=True):
        missing.append("budget.wall_clock_minutes (a finite number above 0)")
    if not number(budget.get("usd")):
        missing.append("budget.usd (a finite number, 0 or more)")
    if "max_attempts" in budget and (type(budget["max_attempts"]) is not int or budget["max_attempts"] < 1):
        missing.append("budget.max_attempts (a whole number, 1 or more)")
    skills = o.get("skills")
    if not isinstance(skills, list) or not all(text(s) for s in skills):
        missing.append("skills (a list of skill names; an empty list is allowed)")
    doors = o.get("doors")
    if not isinstance(doors, list) or not all(
            isinstance(d, dict) and d.get("kind") in DOOR_KINDS and text(d.get("change")) and text(d.get("reason"))
            for d in doors):
        missing.append("doors (a list, may be empty, of {kind, change, reason}; kind one of %s)" % ", ".join(DOOR_KINDS))
    return missing


def check_digest(root, command):
    """One hash over the check command and every file under root, the check's directory."""
    digest = hashlib.sha256(command.encode())
    for path in sorted(p for p in root.rglob("*") if p.is_file()):
        digest.update(str(path.relative_to(root)).encode())
        digest.update(hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def skill_digest(root):
    """One hash over every file of a skill."""
    return check_digest(Path(root), "")


def skill_names():
    return sorted(p.parent.name for p in SKILLS.glob("*/SKILL.md"))


def skill_problem(name, lock):
    """Why a skill cannot be loaded, or None. Loadable means: under skills/, pinned, unchanged since."""
    if not isinstance(name, str) or not NAME.fullmatch(name) or not (SKILLS / name / "SKILL.md").is_file():
        return "unknown skill %s (no skills/%s/SKILL.md)" % (name, name)
    if name not in lock:
        return "skill %s is not pinned in skills.lock.json" % name
    if skill_digest(SKILLS / name) != lock[name]:
        return "skill %s does not match skills.lock.json" % name
    return None


def limits():
    merged = dict(read_json(REPO / "kos" / "limits.json") or {})  # defaults for keys an older ledger lacks
    merged.update(read_json(JUDGE / "limits.json") or {})
    for key in ("wipCap", "overrunMargin", "usdCap", "tokenCapUnmetered"):
        if not number(merged.get(key)):
            die("limits.json: %s must be a finite number, 0 or more" % key, 2)
    return merged


def spend_events(objective_id="*"):
    return [read_json(p) for p in sorted((JUDGE / "spend").glob(objective_id + "/*.json"))]


def spent(objective_id="*", agent=None):
    """Recorded spend. Dollars are only ever what an agent CLI reported; nothing is estimated."""
    events = [e for e in spend_events(objective_id) if agent is None or e["agent"] == agent]
    usd = [e["usd"] for e in events if e["usd"] is not None]
    return dict(metered=bool(usd), usd=round(sum(usd), 6) if usd else None, tokens=sum(e["tokens"] for e in events),
                events=len(events), unmetered_events=len(events) - len(usd),
                flagged=len([e for e in events if e.get("repeated_session") or e.get("no_usage")]))


def all_doors():
    return [read_json(p) for p in sorted((BOARD / "doors").glob("*.json"))]


def open_doors(objective_id):
    """Ids of the doors on this objective nobody has approved. While there is one, nothing moves."""
    return [d.get("id") for d in all_doors() if isinstance(d, dict) and d.get("objective") == objective_id
            and not door_approved(d)]


def failures(objective_id, status):
    """Attempts used up: failed checks, checks passed but never settled, and sessions that reported no usage at all."""
    return status["failed_attempts"] + status.get("unsettled", 0) + \
        len([e for e in spend_events(objective_id) if e.get("no_usage")])


def new_door(objective_id, kind, change, reason, raised_by, **more):
    doors = BOARD / "doors"
    doors.mkdir(parents=True, exist_ok=True)
    door = dict(id="door-%03d" % (len(list(doors.glob("*.json"))) + 1), objective=objective_id, doorKind=kind,
                exactChange=change, reason=reason, raised_by=raised_by, at=now(), approvedBy=None)
    door.update(more)
    write_json(doors / (door["id"] + ".json"), door)
    return door["id"]


def funded_ids():
    return sorted(p.stem for p in (JUDGE / "funded").glob("*.json"))


# ---- signed funding ----------------------------------------------------------------------------
# Funding is an act of one named person. `fund-request` prints a statement of exactly what would be
# funded; that person signs it with their own SSH key, on their own machine
# (`ssh-keygen -Y sign -n kos-fund`); `fund` takes the signature. The private key is never on a KOS
# host. Every later step that acts on a funded record verifies the signature again, so a funded
# record written by hand, or changed after signing, buys nothing.

def funding_statement(objective_id, o, check_sha256, margin, skills, standing, by):
    """The exact bytes a funder signs. Everything the funded record freezes is in it or hashed into it."""
    body = json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
    return json.dumps(dict(
        kos="fund/v1", id=objective_id, by=by, title=o.get("title"), budget=o.get("budget"), when=o.get("when"),
        check_command=(o.get("how") or {}).get("command"), check_sha256=check_sha256,
        doors=[dict(kind=d.get("kind"), change=d.get("change")) for d in o.get("doors") or [] if isinstance(d, dict)],
        objective_sha256=hashlib.sha256(body).hexdigest(), overrunMargin=margin, skills=skills,
        standing_rules_sha256=standing), sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def statement_of(funded, by=None):
    """The statement a funded record stands for, rebuilt from the record's own frozen fields."""
    return funding_statement(funded["id"], funded["objective"], funded.get("check_sha256"), funded.get("overrunMargin"),
                             funded.get("skills"), funded.get("standing_rules_sha256"), by or funded.get("funded_by"))


def signature_problem(statement, signature, by, signers=None, namespace=FUND_NAMESPACE, what="funding"):
    """Why `signature` is not `by`'s signature of `statement` under the allowed-signers file; None if it is.

    Returns (problem, key): key is the signing key's fingerprint when the signature verified.
    """
    signers = Path(signers or SIGNERS)
    if not isinstance(by, str) or not NAME.fullmatch(by):
        return "the funder's name %r is not a plain name" % (by,), None
    if not isinstance(signature, str) or "BEGIN SSH SIGNATURE" not in signature:
        return "%s is not signed" % what, None
    if signers.is_symlink() or not signers.is_file():
        return "no allowed-signers file: nobody can fund here", None
    if not shutil.which("ssh-keygen"):
        return "ssh-keygen is not installed here, so no signature can be checked", None
    with tempfile.TemporaryDirectory() as tmp:
        sig = Path(tmp) / "statement.sig"
        sig.write_text(signature)
        try:
            done = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", str(signers), "-I", by, "-n", namespace,
                                   "-s", str(sig)], input=statement.encode(), stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as error:
            return "the signature could not be checked: %s" % error, None
    out = done.stdout.decode(errors="replace")
    if done.returncode != 0:
        return "the signature is not %s's signature of this %s" % (by, what), None
    key = re.search(r"(SHA256:[A-Za-z0-9+/=]+)", out)
    return None, key.group(1) if key else None


def funding_problem(funded, signers=None):
    """Why this funded record does not count as funding; None if it is signed by an allowed funder."""
    if not isinstance(funded, dict) or not isinstance(funded.get("objective"), dict) or "id" not in funded:
        return "the funded record is not readable"
    return signature_problem(statement_of(funded), funded.get("signature"), funded.get("funded_by"), signers)[0]


def flag_funding(objective_id, by, reason):
    """Keep one record of a funding that was refused or found unsigned, for the board. Never raises."""
    try:
        folder = JUDGE / "funding-flags"
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / ("%s.json" % objective_id)
        seen = read_json(path, [])
        if not any(f.get("by") == by and f.get("reason") == reason for f in seen):
            write_json(path, seen + [dict(id=objective_id, by=by, reason=reason, at=now(), seen_by=AGENT)])
            return True
    except (OSError, ValueError, TypeError):
        pass
    return False


# ---- signed acts ------------------------------------------------------------------------------
# Pausing, resuming, closing and approving a door are also acts of one named person, and the board
# and the ledger are files an operator can write. So each takes the same proof as funding: the
# person signs a statement of the act (`act-request` prints it; `ssh-keygen -Y sign -n kos-act`),
# and every reader of a pause, a close or a door approval verifies it. One that is not signed by
# an allowed person is treated as if it had not happened, and is flagged.
ACT_NAMESPACE = "kos-act"
ACT_WINDOW_S = 3600  # an act must be carried out within an hour of the statement that was signed


def act_statement(act, by, requested_at=None, **fields):
    return json.dumps(dict(fields, kos="act/v1", act=act, by=by, requested_at=requested_at or now()),
                      sort_keys=True, indent=1, ensure_ascii=True) + "\n"


def act_problem(statement, signature, act, by, at, signers=None, **expect):
    """Why this is not `by`'s signed `act` on exactly these fields, carried out at `at`; None if it is."""
    what = "the " + act
    problem, _ = signature_problem(statement, signature, by, signers, ACT_NAMESPACE, what) \
        if isinstance(statement, str) else ("%s is not signed" % what, None)
    if problem:
        return problem
    try:
        said = json.loads(statement)
        asked, done = parse_time(said["requested_at"]), parse_time(at)
    except (ValueError, KeyError, TypeError, AttributeError):
        return "%s's signed statement cannot be read" % what
    if said.get("kos") != "act/v1" or said.get("act") != act or said.get("by") != by \
            or any(said.get(k) != v for k, v in expect.items()):
        return "the signed statement is not for %s" % what
    if not 0 <= (done - asked).total_seconds() <= ACT_WINDOW_S:
        return "%s was not carried out within an hour of the statement that was signed" % what
    return None


def read_act(args):
    """(statement, signature) from the files an act was given, or exit."""
    try:
        return Path(args.statement).read_text(), Path(args.signature).read_text()
    except (OSError, ValueError, TypeError):
        die("this act needs --statement FILE (from `kos act-request`) and --signature FILE (the signer's ssh-keygen -Y sign -n %s of it)"
            % ACT_NAMESPACE, 2)


def refuse_act(objective_id, by, problem):
    flag_funding(objective_id, by, "refused: " + problem)
    die("refused, in the name of %s: %s" % (by, problem), 2)


def pause_problem(pause, objective_id, n, signers=None):
    """Why the pause record does not count. `n` is how many pauses of this objective ended before it."""
    if not isinstance(pause, dict):
        return "the pause record is not readable"
    return act_problem(pause.get("statement"), pause.get("signature"), "pause", pause.get("paused_by"), pause.get("at"),
                       signers, id=objective_id, n=n)


def ended_pauses(objective_id):
    """The ended pauses that count: each signed as a pause by its pauser and as a resume by its resumer."""
    good = []
    for n, p in enumerate(read_json(JUDGE / "pauses" / (objective_id + ".json"), [])):
        if isinstance(p, dict) and not pause_problem(p, objective_id, n) and not act_problem(
                p.get("resume_statement"), p.get("resume_signature"), "resume", p.get("resumed_by"), p.get("to"),
                id=objective_id, pause_at=p.get("at")):
            good.append(p)
    return good


def pause_in_force(objective_id):
    """The pause record if it is a signed pause, else None (and the unsigned one is flagged)."""
    pause = read_json(JUDGE / "paused" / (objective_id + ".json"))
    if pause is None:
        return None
    problem = pause_problem(pause, objective_id, len(read_json(JUDGE / "pauses" / (objective_id + ".json"), [])))
    if problem:
        flag_funding(objective_id, pause.get("paused_by") if isinstance(pause, dict) else None, "pause does not count: " + problem)
        return None
    return pause


def door_approved(door, signers=None):
    """True if the door is approved: listed in a signed funding, or approved later with a signature.

    The door file is on the board, which workers can write, so `approvedBy` alone proves nothing."""
    if not isinstance(door, dict) or not door.get("approvedBy"):
        return False
    if door.get("atFunding"):
        funded = read_json(JUDGE / "funded" / (str(door.get("objective")) + ".json")) or {}
        return door.get("id") in [d.get("id") for d in funded.get("doors") or []] and not funding_problem(funded, signers)
    return not act_problem(door.get("statement"), door.get("signature"), "approve-door", door.get("approvedBy"),
                           door.get("approved_at"), signers, id=door.get("id"), objective=door.get("objective"),
                           doorKind=door.get("doorKind"), exactChange=door.get("exactChange"))


def funding_flags():
    return [flag for path in sorted((JUDGE / "funding-flags").glob("*.json")) for flag in read_json(path, [])]


def status_of(objective_id):
    return read_json(JUDGE / "status" / (objective_id + ".json"))


def decided(objective_id):
    status = status_of(objective_id)
    return bool(status and status["status"] in ("won", "killed"))


def paused_ids():
    """The objectives under a pause that counts: one signed by a person allowed to act."""
    return sorted(p.stem for p in (JUDGE / "paused").glob("*.json") if pause_in_force(p.stem))


def running_ids():
    """The funded objectives that count against the work-in-progress cap: not decided, not paused by the
    allocator, and not parked behind an open door. Parked and paused work holds no worker."""
    paused = set(paused_ids())
    return [i for i in funded_ids() if not decided(i) and i not in paused and not open_doors(i)
            and not funding_problem(read_json(JUDGE / "funded" / (i + ".json")))]  # unsigned funding holds no place


def held_seconds(objective_id, since, until):
    """Seconds between `since` and `until` in which the objective could not move: paused by the allocator,
    or parked behind a door nobody had approved yet. Overlapping holds count once.

    Pauses come from the ledger (the pause in force, and the ended ones `resume` records). Door times come
    from the board's door files; a door approved at funding never parked anything and counts for nothing.
    A pause that ended before ended pauses were recorded is not known and
    counts for nothing."""
    spans = [(p.get("from"), p.get("to")) for p in ended_pauses(objective_id)]  # unsigned pauses stop no clock
    pause = pause_in_force(objective_id)
    if pause:
        spans.append((pause.get("at"), None))
    for door in all_doors():
        if isinstance(door, dict) and door.get("objective") == objective_id and not door.get("atFunding"):
            spans.append((door.get("at"), door.get("approved_at") if door_approved(door) else None))
    clipped = []
    for start, end in spans:
        try:
            start, end = max(parse_time(start), since), min(parse_time(end), until) if end else until
        except (AttributeError, TypeError, ValueError):
            continue  # a hold with no readable start stops no clock
        if end > start:
            clipped.append((start, end))
    total, reached = 0.0, since
    for start, end in sorted(clipped):
        if end > reached:
            total += (end - max(start, reached)).total_seconds()
            reached = end
    return total


def held(objective_id):
    """Why the objective cannot move right now, or None. While it is held its clock is stopped and the
    judge decides nothing about it."""
    waiting = open_doors(objective_id)
    if waiting:
        return "parked: door %s open" % ", ".join(waiting)
    return "paused by the allocator" if objective_id in paused_ids() else None


def deadline(funded, at):
    """The objective's deadline as it stood at time `at`: the posting's, later by the time held up to then."""
    stopped = held_seconds(funded["id"], parse_time(funded["funded_at"]), at)
    return parse_time(funded["objective"]["when"]) + datetime.timedelta(seconds=stopped)


def overrun_margin(funded):
    """The margin frozen into the funded record; the ledger's limit only for a record older than that field."""
    if "overrunMargin" in funded:
        return funded["overrunMargin"]
    return limits()["overrunMargin"]


def over_dollar_budget(funded):
    """Why the money has run out, or None. Holding an objective stops its clock, never this."""
    spend = spent(funded["id"])
    if spend["metered"] and spend["usd"] > funded["objective"]["budget"]["usd"] * (1 + overrun_margin(funded)):
        return "dollar budget plus overrun margin exhausted"
    return None


LEAST_USD = 0.05  # with less than this left of its budget the pool starts no further session (pool.py uses this too)
QUIET_SECONDS = 2100  # a session is stopped after 1800 s by default; this much silence means none is still running


def budget_spent_out(funded, status):
    """Why a funded, open objective can never move again because its own dollar budget is spent, or None.

    The pool starts no session once less than LEAST_USD of the objective's own budget is left, yet the
    judge only kills at budget x (1 + overrun margin). An objective between the two was left "funded, open"
    for good. It is lost when all of these hold: less than LEAST_USD is left of the budget; no session has
    reported spend for QUIET_SECONDS, so none is still running; and every submission already has a result,
    so nothing is waiting to be judged. Spend is the metered spend only; unmetered sessions never count."""
    spend = spent(funded["id"])
    if not spend["metered"] or funded["objective"]["budget"]["usd"] - spend["usd"] >= LEAST_USD:
        return None
    if any(sub["n"] not in status["results"] for sub in submissions(funded["id"])):
        return None
    times = [parse_time(e["at"]) for e in spend_events(funded["id"]) if e.get("at")]
    if not times or (datetime.datetime.now(datetime.timezone.utc) - max(times)).total_seconds() < QUIET_SECONDS:
        return None
    return "dollar budget spent: the pool starts no further session and nothing is waiting to be judged"


def out_of_time_or_unreadable(funded):
    """`out_of_time` for the board, which must show every objective: a funded record whose times cannot
    be read is reported as that on its own row, and never stops the board being rebuilt."""
    try:
        return out_of_time(funded)
    except (KeyError, TypeError, ValueError) as problem:
        return "funded record unreadable: %s" % problem


def out_of_time(funded):
    """Why no more work can count for this objective, or None: the deadline, then the budgets.

    Time in which the objective was paused or parked behind an open door does not count: it is taken off
    the wall-clock time used, and the deadline moves later by the same amount."""
    o = funded["objective"]
    current, start = datetime.datetime.now(datetime.timezone.utc), parse_time(funded["funded_at"])
    stopped = held_seconds(funded["id"], start, current)
    if current > deadline(funded, current):
        return "deadline passed"
    allowed = o["budget"]["wall_clock_minutes"] * 60 * (1 + overrun_margin(funded))
    if (current - start).total_seconds() - stopped > allowed:
        return "wall-clock budget plus overrun margin exhausted"
    return over_dollar_budget(funded)


# ---- allocator -----------------------------------------------------------------------

def cmd_post(args):
    need_role("allocator")
    o = json.loads(Path(args.file).read_text())
    title = o.get("title") or "untitled objective"
    create = ["create", title, "--metadata", json.dumps({"kos": o}), "--labels", "kos-objective",
              "--description", (o.get("what") or {}).get("is") or title]
    if o.get("depends_on"):
        create += ["--deps", ",".join(o["depends_on"])]
    _, made = bd(*create)
    objective_id = made["id"] if isinstance(made, dict) else made[0]["id"]
    if args.check_dir:
        shutil.copytree(args.check_dir, JUDGE / "checks" / objective_id)
    else:
        (JUDGE / "checks" / objective_id).mkdir(parents=True, exist_ok=True)
    write_json(JUDGE / "posted" / (objective_id + ".json"), o)  # the allocator's copy; workers cannot edit it
    missing = missing_fields(o)
    comment(objective_id, "posted by %s; %s" % (AGENT, "fundable" if not missing else
                                                 "cannot be funded, missing: " + "; ".join(missing)))
    print(objective_id)


def fundable(objective_id):
    """The posting that would be funded, or exit: what `fund-request` states and `fund` freezes."""
    on_board = objective_of(bead(objective_id))
    if on_board is None:
        die("%s is not an objective" % objective_id)
    o = read_json(JUDGE / "posted" / (objective_id + ".json"))
    if o is None:  # posted before the allocator's copy was kept
        o = on_board
        print("kos: no allocator copy of %s; funding what the board holds" % objective_id, file=sys.stderr)
    elif o != on_board:
        die("the board copy of %s differs from what the allocator posted; not funded" % objective_id, 2)
    missing = missing_fields(o)
    if missing:
        die("cannot fund %s, missing: %s" % (objective_id, "; ".join(missing)), 2)
    lock = read_json(SKILLS / "skills.lock.json", {})
    problems = [p for p in (skill_problem(name, lock) for name in ["standing-rules"] + o["skills"]) if p]
    if problems:
        die("cannot fund %s: %s" % (objective_id, "; ".join(problems)), 2)
    return o, dict(check_sha256=check_digest(JUDGE / "checks" / objective_id, o["how"]["command"]),
                   overrunMargin=limits()["overrunMargin"], skills={name: lock[name] for name in o["skills"]},
                   standing_rules_sha256=lock["standing-rules"])


def cmd_fund_request(args):
    """Print the statement the funder must sign. For a record funded without a signature, the statement
    of what that record froze, so the funder can sign it after the fact or decline to."""
    need_role("allocator")
    existing = read_json(JUDGE / "funded" / (args.id + ".json"))
    if existing:
        if not funding_problem(existing):
            die("%s is already funded and signed by %s" % (args.id, existing.get("funded_by")), 2)
        sys.stdout.write(statement_of(existing, args.by))
        return
    o, frozen = fundable(args.id)
    sys.stdout.write(funding_statement(args.id, o, frozen["check_sha256"], frozen["overrunMargin"], frozen["skills"],
                                       frozen["standing_rules_sha256"], args.by))


def refuse_funding(objective_id, by, reason):
    flag_funding(objective_id, by, "refused: " + reason)
    comment(objective_id, "funding in the name of %s refused: %s" % (by, reason))
    die("funding of %s in the name of %s refused: %s" % (objective_id, by, reason), 2)


def cmd_fund(args):
    need_role("allocator")
    objective_id = args.id
    signature = None
    if args.signature:
        try:
            signature = Path(args.signature).read_text()
        except (OSError, ValueError):
            die("the signature file cannot be read")
    path = JUDGE / "funded" / (objective_id + ".json")
    existing = read_json(path)
    if existing:
        # A record funded without a signature can be signed after the fact: the same frozen record,
        # now in the signer's name. A signed one cannot be changed.
        if not funding_problem(existing):
            die("%s is already funded; a funded check cannot be changed" % objective_id, 2)
        problem, key = signature_problem(statement_of(existing, args.by), signature, args.by)
        if problem:
            refuse_funding(objective_id, args.by, problem)
        was = existing.get("funded_by")
        write_json(path, dict(existing, funded_by=args.by, signature=signature, signing_key=key, signed_at=now(),
                              unsigned_funding_by=was))
        comment(objective_id, "funding signed by %s (key %s); it had been funded unsigned in the name of %s"
                % (args.by, key, was))
        print("signed funding of " + objective_id)
        return
    o, frozen = fundable(objective_id)
    statement = funding_statement(objective_id, o, frozen["check_sha256"], frozen["overrunMargin"], frozen["skills"],
                                  frozen["standing_rules_sha256"], args.by)
    problem, key = signature_problem(statement, signature, args.by)
    if problem:
        refuse_funding(objective_id, args.by, problem)
    lim = limits()
    open_now = running_ids()
    if len(open_now) >= lim["wipCap"]:
        die("work-in-progress cap reached (%d running, cap %d): %s" %
            (len(open_now), lim["wipCap"], ", ".join(open_now)), 2)
    # Funding approves the doors the posting lists, in the same act. The ledger copy is the record.
    doors = [dict(d, id=new_door(objective_id, d["kind"], d["change"], d["reason"], "posting", approvedBy=args.by,
                                 approved_at=now(), atFunding=True)) for d in o["doors"]]
    write_json(path, dict(id=objective_id, objective=o, funded_at=now(), funded_by=args.by, doors=doors,
                          signature=signature, signing_key=key, **frozen))
    bd("update", objective_id, "--add-label", "kos-funded")
    comment(objective_id, "funded by %s (signed, key %s); check frozen; %d skills pinned; %d doors approved at funding"
            % (args.by, key, len(o["skills"]), len(doors)))
    print("funded " + objective_id)


def cmd_act_request(args):
    """Print the statement a person must sign for one act: pause, resume, close or approve-door."""
    need_role("allocator")
    if args.act == "pause":
        fields = dict(id=args.target, n=len(read_json(JUDGE / "pauses" / (args.target + ".json"), [])))
    elif args.act == "resume":
        pause = read_json(JUDGE / "paused" / (args.target + ".json")) or die("%s is not paused" % args.target, 2)
        fields = dict(id=args.target, pause_at=pause.get("at"))
    elif args.act == "close":
        fields = dict(id=args.target, superseded_by=args.superseded_by or die("close needs --superseded-by", 2))
    else:
        door = read_json(BOARD / "doors" / (args.target + ".json")) or die("no such door")
        fields = dict(id=door.get("id"), objective=door.get("objective"), doorKind=door.get("doorKind"),
                      exactChange=door.get("exactChange"))
    sys.stdout.write(act_statement(args.act, args.by, **fields))


def cmd_pause(args):
    """The allocator sets a funded objective aside: it stops counting against the cap and cannot be claimed."""
    need_role("allocator")
    if not (JUDGE / "funded" / (args.id + ".json")).exists() or decided(args.id):
        die("%s is not a funded, undecided objective" % args.id, 2)
    if args.id in paused_ids():  # a second pause would move the start later and put held time back on the clock
        die("%s is already paused" % args.id, 2)
    statement, signature = read_act(args)
    log, path = JUDGE / "pauses" / (args.id + ".json"), JUDGE / "paused" / (args.id + ".json")
    record = dict(id=args.id, paused_by=args.by, at=now(), statement=statement, signature=signature)
    problem = pause_problem(record, args.id, len(read_json(log, [])))
    if problem:
        refuse_act(args.id, args.by, problem)
    left = read_json(path)
    if left:  # a pause record that never counted: keep it out of the way, in the ledger, and say so
        write_json(JUDGE / "funding-flags" / ("%s.unsigned-pause.json" % args.id), left)
    write_json(path, record)
    bd("update", args.id, "--add-label", "kos-paused", check=False)
    comment(args.id, "paused by %s (signed); its clock is stopped and it does not count against the work-in-progress cap"
            % args.by)
    print("paused " + args.id)


def cmd_resume(args):
    need_role("allocator")
    path = JUDGE / "paused" / (args.id + ".json")
    pause = pause_in_force(args.id)
    if not pause:
        if path.exists():  # an unsigned pause was never a pause: clear it, no signature needed, nothing to keep off the clock
            path.unlink()
            bd("update", args.id, "--remove-label", "kos-paused", check=False)
            comment(args.id, "an unsigned pause record was removed; it never counted")
            print("%s was not paused: its pause record was unsigned and has been removed" % args.id)
            return
        die("%s is not paused" % args.id, 2)
    statement, signature = read_act(args)
    ended = now()
    problem = act_problem(statement, signature, "resume", args.by, ended, id=args.id, pause_at=pause.get("at"))
    if problem:
        refuse_act(args.id, args.by, problem)
    lim, now_running = limits(), running_ids()
    if len(now_running) >= lim["wipCap"]:
        die("work-in-progress cap reached (%d running, cap %d): %s" %
            (len(now_running), lim["wipCap"], ", ".join(now_running)), 2)
    # keep the ended pause: its length stays off the objective's clock
    log = JUDGE / "pauses" / (args.id + ".json")
    write_json(log, read_json(log, []) + [dict(pause, to=ended, resumed_by=args.by, resume_statement=statement,
                                               resume_signature=signature, **{"from": pause["at"]})])
    path.unlink()
    bd("update", args.id, "--remove-label", "kos-paused", check=False)
    comment(args.id, "resumed by %s (signed); the pause from %s to %s does not count against its time" %
            (args.by, pause["at"], ended))
    print("resumed " + args.id)


def close_problem(closed, signers=None):
    if not isinstance(closed, dict):
        return "the close record is not readable"
    return act_problem(closed.get("statement"), closed.get("signature"), "close", closed.get("closed_by"), closed.get("at"),
                       signers, id=closed.get("id"), superseded_by=closed.get("superseded_by"))


def cmd_close(args):
    """Close a posting that was never funded, naming what replaces it. A funded objective is decided by
    the judge alone and cannot be closed this way."""
    need_role("allocator")
    if objective_of(bead(args.id)) is None:
        die("%s is not an objective" % args.id)
    if (JUDGE / "funded" / (args.id + ".json")).exists():
        die("%s is funded; only the judge decides a funded objective" % args.id, 2)
    if objective_of(bead(args.superseded_by)) is None:
        die("%s is not an objective" % args.superseded_by)
    statement, signature = read_act(args)
    record = dict(id=args.id, superseded_by=args.superseded_by, closed_by=args.by, at=now(), statement=statement,
                  signature=signature)
    if close_problem(record):
        refuse_act(args.id, args.by, close_problem(record))
    (JUDGE / "closed").mkdir(parents=True, exist_ok=True)
    write_json(JUDGE / "closed" / (args.id + ".json"), record)
    bd("update", args.id, "--add-label", "kos-superseded", "--status", "closed", check=False)
    comment(args.id, "closed by %s (signed) as superseded by %s; never funded" % (args.by, args.superseded_by))
    print("closed %s, superseded by %s" % (args.id, args.superseded_by))


def cmd_approve_door(args):
    need_role("allocator")
    path = BOARD / "doors" / (args.door + ".json")
    door = read_json(path) or die("no such door")
    again = door_approved(door)
    if not again:  # the first approval that counts stands: its time is where the hold on the objective ended
        statement, signature = read_act(args)
        approved = dict(door, approvedBy=args.by, approved_at=now(), statement=statement, signature=signature)
        approved.pop("atFunding", None)  # a door approved here was not approved by a funding
        if not door_approved(approved):
            refuse_act(door.get("objective"), args.by, act_problem(
                statement, signature, "approve-door", args.by, approved["approved_at"], id=door.get("id"),
                objective=door.get("objective"), doorKind=door.get("doorKind"), exactChange=door.get("exactChange"))
                or "the door approval does not verify")
        door = approved
        write_json(path, door)
    # A repeat still goes on to put the board right: the label change below can fail and is tried again.
    objective_id = door["objective"]
    waiting = open_doors(objective_id)
    if waiting:
        comment(objective_id, "door %s approved by %s; still parked behind %s" %
                (args.door, door["approvedBy"], ", ".join(waiting)))
    elif decided(objective_id):  # a decided objective stays closed
        bd("update", objective_id, "--remove-label", "kos-parked", check=False)
        comment(objective_id, "door %s approved by %s" % (args.door, door["approvedBy"]))
    else:
        bd("update", objective_id, "--remove-label", "kos-parked", "--status",
           "in_progress" if bead(objective_id).get("assignee") else "open", check=False)
        comment(objective_id, "door %s approved by %s" % (args.door, door["approvedBy"]))
    print("%s was already approved by %s; board state checked again" % (args.door, door["approvedBy"]) if again
          else "approved " + args.door)


# ---- worker --------------------------------------------------------------------------

def cmd_ready(args):
    rows = []
    parked = {d["objective"] for d in all_doors() if isinstance(d, dict) and not door_approved(d)}
    _, issues = bd("list", "--all", "-n", "0", "--label", "kos-funded")
    for issue in issues if isinstance(issues, list) else []:
        status = (status_of(issue["id"]) or {}).get("status", "open")
        if args.all or (issue.get("status") == "open" and status == "open" and issue["id"] not in parked):
            rows.append(dict(id=issue["id"], title=issue["title"], bead_status=issue.get("status"),
                             judge_status=status, assignee=issue.get("assignee")))
    print(json.dumps(rows, indent=1))


def cmd_show(args):
    issue = bead(args.id)
    _, comments = bd("comments", args.id, check=False)
    print(json.dumps(dict(
        id=args.id, objective=objective_of(issue), bead_status=issue.get("status"),
        assignee=issue.get("assignee"), funded=read_json(JUDGE / "funded" / (args.id + ".json")) is not None,
        judge_status=status_of(args.id), submissions=submissions(args.id), reviews=reviews(args.id),
        notes=[c.get("text") for c in comments] if isinstance(comments, list) else []), indent=1))


def cmd_claim(args):
    if args.at:
        time.sleep(max(0, args.at - time.time()))
    funded = read_json(JUDGE / "funded" / (args.id + ".json")) or \
        die("%s is not funded; unfunded work is not started" % args.id, 2)
    if decided(args.id):
        die("%s is already decided" % args.id, 2)
    if funding_problem(funded):
        die("%s cannot be claimed: %s" % (args.id, funding_problem(funded)), 2)
    if out_of_time(funded):
        die("%s cannot be claimed: %s" % (args.id, out_of_time(funded)), 2)
    if open_doors(args.id) or "kos-parked" in (bead(args.id).get("labels") or []):
        die("%s is parked behind a door" % args.id, 2)
    if args.id in paused_ids():
        die("%s is paused by the allocator" % args.id, 2)
    code, out = bd("update", args.id, "--claim", check=False)
    if code != 0:
        die("claim refused: %s" % str(out)[:200], 3)
    print("claimed %s as %s" % (args.id, AGENT))


def cmd_recover(args):
    """The allocator takes a claim back from a holder whose session is gone. Reversible, so it needs no signature.

    Refused unless the named holder still holds it: a claim that changed hands in the meantime is left alone."""
    need_role("allocator")
    issue = bead(args.id)
    if issue.get("assignee") != args.holder:
        die("%s is held by %s, not %s: left alone" % (args.id, issue.get("assignee") or "nobody", args.holder), 3)
    if decided(args.id):
        die("%s is already decided" % args.id, 2)
    bd("unclaim", args.id, "--force")
    comment(args.id, "[stuck-recovered] claim of %s taken back: %s" % (args.holder, args.reason[:200]))
    print("recovered %s from %s" % (args.id, args.holder))


def cmd_release(args):
    if bead(args.id).get("assignee") != AGENT:
        die("only the holder can release a claim", 3)
    bd("unclaim", args.id)
    comment(args.id, "claim released by %s" % AGENT)
    print("released " + args.id)


def cmd_note(args):
    comment(args.id, "[%s] %s: %s" % (args.kind, AGENT, args.text))
    print("noted")


def git(*args, cwd=WORK):
    return subprocess.run(["git", *args], cwd=cwd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          text=True)


def submissions(objective_id):
    return [read_json(p) for p in sorted((BOARD / "submissions" / objective_id).glob("*.json"))]


def reviews(objective_id):
    return [read_json(p) for p in sorted((BOARD / "reviews" / objective_id).glob("*.json"))]


def cmd_submit(args):
    issue = bead(args.id)
    funded = read_json(JUDGE / "funded" / (args.id + ".json")) or die("not funded", 2)
    won = (status_of(args.id) or {}).get("status") == "won"
    if not won and issue.get("assignee") != AGENT:
        die("only the holder of the claim can submit", 3)
    if (status_of(args.id) or {}).get("status") == "killed":
        die("objective is killed", 2)
    if funding_problem(funded):
        die("%s takes no submissions: %s" % (args.id, funding_problem(funded)), 2)
    if out_of_time(funded):
        die("%s takes no more submissions: %s" % (args.id, out_of_time(funded)), 2)
    if open_doors(args.id):
        die("%s is parked: door %s open; nothing is submitted until it is approved" % (
            args.id, ", ".join(open_doors(args.id))), 2)
    if git("status", "--porcelain").stdout.strip():
        die("worktree has uncommitted changes; commit first", 2)
    sha = git("rev-parse", "HEAD").stdout.strip()
    base = git("merge-base", "HEAD", "origin/" + funded["objective"]["where"]["ref"]).stdout.strip()
    if args.skill:  # the learned skill settlement needs; the judge reads it from the commit
        absent = [f for f in SKILL_FILES if not NAME.fullmatch(args.skill) or
                  git("cat-file", "-e", "HEAD:kos-skill/%s/%s" % (args.skill, f)).returncode != 0]
        if absent:
            die("skill proposal kos-skill/%s lacks committed files: %s" % (args.skill, ", ".join(absent)), 2)
    number = len(submissions(args.id)) + 1
    write_json(BOARD / "submissions" / args.id / ("%03d.json" % number), dict(
        n=number, objective=args.id, agent=AGENT, sha=sha, base=base, at=now(),
        worktree=os.environ.get("KOS_WORKTREE", ""), claimed_at=issue.get("started_at"),
        challenge=won, skill=args.skill))
    comment(args.id, "submission %d by %s at %s; awaiting review" % (number, AGENT, sha[:12]))
    print("submitted %s #%d %s" % (args.id, number, sha))


def cmd_review(args):
    subs = submissions(args.id)
    if not subs:
        die("nothing submitted", 2)
    sub = subs[-1]
    if sub["agent"] == AGENT:
        die("the author cannot review their own change", 3)
    given = args.sha.lower()  # the commit the reviewer looked at: full, or a prefix no other submission shares
    if len(given) < 7 or {s["sha"] for s in subs if s["sha"].startswith(given)} != {sub["sha"]}:
        die("review refused: %s is not the latest submission, #%d at %s; inspect that commit and pass it with --sha"
            % (args.sha, sub["n"], sub["sha"]), 2)
    write_json(BOARD / "reviews" / args.id / ("%03d--%s.json" % (sub["n"], AGENT)), dict(
        objective=args.id, submission=sub["n"], sha=sub["sha"], reviewer=AGENT,
        verdict=args.verdict, notes=args.notes, at=now()))
    comment(args.id, "review of submission %d by %s: %s. %s" % (sub["n"], AGENT, args.verdict, args.notes))
    print("reviewed %s #%d: %s" % (args.id, sub["n"], args.verdict))


def cmd_door(args):
    if decided(args.id):
        die("%s is already decided" % args.id, 2)
    listed = (read_json(JUDGE / "funded" / (args.id + ".json")) or {}).get("doors", [])
    for door in listed:  # listed in the posting: funding already approved it, nothing is parked
        if door["kind"] == args.kind and door["change"] == args.change:
            print(door["id"])
            return
    door_id = new_door(args.id, args.kind, args.change, args.reason, AGENT, surprise=True)  # a surprise door
    bd("update", args.id, "--add-label", "kos-parked", "--status", "blocked", check=False)
    comment(args.id, "parked behind surprise door %s (%s): %s" % (door_id, args.kind, args.change))
    print(door_id)


# ---- sandbox: one check, no ledger, no board ---------------------------------------------

def cmd_check_run(args):
    """Run one check in /work under the existing Bets supervisor: own process group, hard deadline.

    The launcher takes pass or fail from this container's exit status. The CPU figure printed
    here comes from inside the sandbox and is recorded as reported, not as measured.
    """
    need_role("check")
    sys.path.insert(0, str(REPO))
    from bets.runtime import bounded_command  # reused as-is
    log = Path(tempfile.mkdtemp(prefix="kos-check-")) / "log"
    before = resource.getrusage(resource.RUSAGE_CHILDREN)
    try:
        receipt = bounded_command(
            ["sh", "-c", 'cd "$1" && exec sh -c "$2" > "$3" 2>&1', "check", str(WORK), args.command, str(log)],
            {}, args.timeout)
        code = receipt["exit_code"]
    except (OSError, ValueError) as error:
        code = 125
        log.write_text("supervisor: %s\n" % error)
    after = resource.getrusage(resource.RUSAGE_CHILDREN)
    if log.exists():
        sys.stdout.write(log.read_text(errors="replace"))
        sys.stdout.flush()
    print("kos-receipt " + json.dumps(dict(
        cpu_s=round(after.ru_utime + after.ru_stime - before.ru_utime - before.ru_stime, 3))), file=sys.stderr)
    sys.exit(code if 0 <= code < 256 else 124)


# ---- judge ---------------------------------------------------------------------------
# The launcher runs the judge in three steps. Checks and submitted code never run where the
# ledger or the board is writable:
#   plan    (this container: ledger rw) kills what is out of time, verifies the frozen check and
#           prepares /judge/runs/<id>--<n>/ with clean clones, one check copy per step, plan.json
#   checks  (launcher) runs each step in a sandbox container that mounts only that step's clone
#           and check copy, and writes what it observed to observed.json
#   record  (this container: ledger rw) turns the observations into results, decides won or killed

def clean_clone(source, sha, target):
    done = subprocess.run(["git", "clone", "-q", "--no-hardlinks", str(source), str(target)],
                          stderr=subprocess.PIPE, text=True)
    if done.returncode == 0:
        done = subprocess.run(["git", "-C", str(target), "checkout", "-q", "--detach", sha],
                              stderr=subprocess.PIPE, text=True)
    return done.returncode == 0, done.stderr.strip()[:300]


def rank(result):
    """Lower is better. Robust first, then size of change, then check compute, then cost."""
    s = result["scores"]
    cost = s["cost"]
    return (-s["robust"]["passed"], s["efficient"]["lines_changed"], s["efficient"]["files_changed"],
            s["efficient"]["check_cpu_s"], cost["usd"] if cost["metered"] else cost["build_wall_clock_s"] or 0)


def approval(objective_id, sub):
    """The approving review that stands for exactly this submitted commit, or None.

    Reviews are ordered by their timestamp. A request for changes on the same commit that is not
    older than the newest approval blocks it. A review without a usable timestamp never approves.
    """
    def at(review):
        try:
            return parse_time(review.get("at"))
        except (AttributeError, TypeError, ValueError):
            return None

    mine = [r for r in reviews(objective_id) if r.get("submission") == sub["n"] and r.get("sha") == sub["sha"]
            and r.get("reviewer") != sub["agent"]]
    approvals = [r for r in mine if r.get("verdict") == "approve" and at(r)]
    if not approvals:
        return None
    newest = max(approvals, key=at)
    if any(r.get("verdict") != "approve" and (at(r) is None or at(r) >= at(newest)) for r in mine):
        return None
    return newest


def prepare_run(funded, sub, run, reviewer):
    """Fill a run directory for one submission. Returns why it cannot be judged, or None."""
    objective_id, how = funded["id"], funded["objective"]["how"]
    name = str(sub.get("worktree") or "")
    if not SHA.fullmatch(str(sub.get("sha"))) or not SHA.fullmatch(str(sub.get("base"))):
        return "the submission does not name a commit and a base commit"
    if Path(name).name != name or name in ("", ".", "..") or not (WORKTREES / name).is_dir():
        return "the submission does not name a worktree"
    steps = [("first", how["command"], "c1"), ("restart: rerun in the same clone", how["command"], "c1"),
             ("second clean install", how["command"], "c2")]
    notes = []
    if how.get("bad_input_command"):
        steps.append(("bad input", how["bad_input_command"], "c1"))
    else:
        notes.append("bad-input probe not declared by the objective; not scored")
    plan = []
    for index, (step, command, clone) in enumerate(steps):  # every step gets its own copy of the check
        check = "check%d" % index
        shutil.copytree(JUDGE / "checks" / objective_id, run / check)
        if check_digest(run / check, how["command"]) != funded["check_sha256"]:
            return "check changed after funding"
        plan.append(dict(name=step, command=command, clone=clone, check=check, log="%d.log" % index))
    for clone in ("c1", "c2"):
        ok, error = clean_clone(WORKTREES / name, sub["sha"], run / clone)
        if not ok:
            return "clean clone failed: " + error
    skill = sub.get("skill")
    if isinstance(skill, str) and NAME.fullmatch(skill):
        # The proposal is read from the commit itself now, before any check can touch a clone. Only
        # plain files count: a link in the commit is a different object type and is left out.
        for name in SKILL_FILES:
            entry = git("ls-tree", sub["sha"], "kos-skill/%s/%s" % (skill, name), cwd=run / "c1").stdout.split()
            if len(entry) >= 3 and entry[0].startswith("100") and entry[1] == "blob":
                blob = subprocess.run(["git", "-C", str(run / "c1"), "cat-file", "blob", entry[2]],
                                      stdout=subprocess.PIPE).stdout
                (run / "skill" / name).parent.mkdir(parents=True, exist_ok=True)
                (run / "skill" / name).write_bytes(blob[:200000])
    # No bet may change the gates. Renames count as a delete and an add, so both paths are checked.
    names = git("diff", "--name-only", "--no-renames", "-z", sub["base"], sub["sha"], cwd=run / "c1").stdout.split("\0")
    touched = sorted({n for n in names if n and protected_path(n)})
    if touched:
        return "the submission changes protected files (%s%s); a person must make that change, not a bet" % (
            ", ".join(touched[:5]), ", and %d more" % (len(touched) - 5) if len(touched) > 5 else "")
    # measured now, while the clone is still exactly the submitted commit
    stat = git("diff", "--numstat", sub["base"], sub["sha"], cwd=run / "c1").stdout.split("\n")
    rows = [line.split("\t") for line in stat if line.strip()]
    lines = sum(int(r[0]) + int(r[1]) for r in rows if r[0].isdigit() and r[1].isdigit())
    write_json(run / "plan.json", dict(
        objective=objective_id, run=run.name, sub=sub, reviewed_by=reviewer, timeout=how.get("timeout_s", 300),
        steps=plan, notes=notes, lines_changed=lines, files_changed=len(rows)))
    return None


def not_judged(funded, sub, reason):
    """Record a submission the judge could not or would not run. It is not a failed attempt."""
    path = JUDGE / "results" / funded["id"] / ("%03d.json" % sub["n"])
    if (read_json(path) or {}).get("notes") != [reason]:
        comment(funded["id"], "judge: submission %d not judged, %s" % (sub["n"], reason))
    write_json(path, dict(objective=funded["id"], submission=sub["n"], agent=sub["agent"], sha=sub["sha"],
                          observedAt=now(), judge=AGENT, check_sha256=funded["check_sha256"],
                          checkOutcome="insufficient-evidence", notes=[reason]))
    print("%s #%d: not judged, %s" % (funded["id"], sub["n"], reason))


def kill(objective_id, status, reason):
    status.update(status="killed", decided_at=now(), kill_reason=reason)
    bd("close", objective_id, "--reason", "killed: " + reason, "--force", check=False)
    comment(objective_id, "judge: killed, " + reason)
    print("%s: killed, %s" % (objective_id, reason))


def plan_objective(objective_id):
    funded = read_json(JUDGE / "funded" / (objective_id + ".json")) or \
        die("%s is not funded; there is nothing to judge" % objective_id, 2)
    status = status_of(objective_id) or dict(id=objective_id, status="open", failed_attempts=0,
                                             results=[], best=None)
    if status["status"] == "killed":
        return
    unsigned = funding_problem(funded)
    if unsigned:  # not funding at all: nothing is run, nothing is decided, and the board says why
        if flag_funding(objective_id, funded.get("funded_by"), unsigned):
            comment(objective_id, "judge: the funding in the name of %s does not count: %s. Nothing is judged."
                    % (funded.get("funded_by"), unsigned))
        print("%s: funding does not count (%s); nothing is judged" % (objective_id, unsigned))
        return
    late = out_of_time(funded)  # before any check runs: nothing that arrives too late can win
    waiting = open_doors(objective_id)
    if not waiting:
        status.pop("parked_behind", None)
    # A held objective is not killed for time: its clock is stopped. Money already spent is another matter,
    # and is looked at on its own, because out_of_time names a time limit first when both have run out.
    spent_out = over_dollar_budget(funded) or budget_spent_out(funded, status)
    if status["status"] == "open" and (spent_out or (late and not held(objective_id))):
        kill(objective_id, status, late if late and not held(objective_id) else spent_out)
    elif objective_id in paused_ids() and not waiting:  # paused: the same as parked, until it is resumed
        print("%s: paused by the allocator; nothing is judged" % objective_id)
    elif waiting:  # parked: no check runs and nothing is decided until every door is approved
        if status.get("parked_behind") != waiting:
            comment(objective_id, "judge: parked: door %s open; nothing is judged" % ", ".join(waiting))
        status["parked_behind"] = waiting
        print("%s: parked: door %s open" % (objective_id, ", ".join(waiting)))
    else:
        for sub in submissions(objective_id):
            if sub["n"] in status["results"]:
                continue
            review = approval(objective_id, sub)
            if review is None:
                print("%s #%d: waiting for an approving review of %s by a second agent" %
                      (objective_id, sub["n"], str(sub["sha"])[:12]))
            elif late or parse_time(sub["at"]) > deadline(funded, parse_time(sub["at"])):
                not_judged(funded, sub, "too late: " + (late or "submitted after the deadline"))
                status["results"].append(sub["n"])
            else:
                run = JUDGE / "runs" / ("%s--%03d" % (objective_id, sub["n"]))
                run.mkdir(parents=True)
                reason = prepare_run(funded, sub, run, review["reviewer"])
                if reason:  # not the worker's failed attempt; tried again by the next judge run
                    shutil.rmtree(run, ignore_errors=True)
                    not_judged(funded, sub, reason)
    write_json(JUDGE / "status" / (objective_id + ".json"), status)


def write_nofollow(root, parts, name, data):
    """Write one file at root/parts.../name without following any link.

    Every path component is opened with O_NOFOLLOW relative to its parent: a planted symlink makes
    this refuse; it can never redirect the write somewhere else.
    """
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    opened = []
    try:
        opened.append(os.open(str(root), os.O_RDONLY | os.O_DIRECTORY))
        for part in parts:
            try:
                os.mkdir(part, dir_fd=opened[-1])
            except FileExistsError:
                pass
            opened.append(os.open(part, flags, dir_fd=opened[-1]))
        try:
            os.unlink(name, dir_fd=opened[-1])
        except FileNotFoundError:
            pass
        out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=opened[-1])
        with os.fdopen(out, "wb") as handle:
            handle.write(data)
        return True
    except OSError:
        return False
    finally:
        for fd in opened:
            os.close(fd)


def publish(objective_id, name, data):
    """One output file under /board/files/<id>/. Workers can write the board, so no link is followed."""
    return write_nofollow(BOARD, ("files", objective_id), name, data)


def skill_proposal(objective_id, plan):
    """Check the skill proposal the plan step read from the commit and keep it in the ledger.

    Returns (record, None), or (None, why it does not count). Nothing loads a proposed skill: it
    waits under /judge/skills-proposed/ until a person or a reviewed pull request moves it to skills/.
    """
    name, source = plan["sub"].get("skill"), JUDGE / "runs" / plan["run"] / "skill"
    if not isinstance(name, str) or not NAME.fullmatch(name):
        return None, "the submission names no skill; submit with --skill NAME"
    texts = {}
    for item in SKILL_FILES:
        if not (source / item).is_file():
            return None, "kos-skill/%s/%s is not a file in the submitted commit" % (name, item)
        texts[item] = (source / item).read_bytes()
        if len([line for line in texts[item].splitlines() if line.strip()]) < 3:
            return None, "kos-skill/%s/%s has fewer than three lines of text" % (name, item)
    if texts["examples/good.md"].strip() == texts["examples/bad.md"].strip():
        return None, "the good and the bad example are the same"
    for item, data in texts.items():
        parts = ("skills-proposed", objective_id, name) + Path(item).parts[:-1]
        if not write_nofollow(JUDGE, parts, Path(item).name, data):
            return None, "the ledger path for the proposal is not a plain directory"
    return dict(name=name, path="skills-proposed/%s/%s" % (objective_id, name),
                sha256={item: hashlib.sha256(data).hexdigest() for item, data in texts.items()}), None


PATCH_MAX = 5 * 1024 * 1024


def commit_patch(clone, base, sha):
    """The change a submission makes, as a mailbox patch (`git am` applies it), and a note when it cannot be made.

    Made by the judge from its own clone of the commit. It lands in the judge's evidence, which the ledger copy archives
    off the host, so a person can take a won change from there; nothing a worker can write is published.
    """
    made = subprocess.run(["git", "format-patch", "--stdout", "--no-renames", "--binary", "%s..%s" % (base, sha)],
                          cwd=clone, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if made.returncode != 0 or not made.stdout:
        return None, "no patch: git could not make one from %s to %s" % (base[:12], sha[:12])
    if len(made.stdout) > PATCH_MAX:
        return None, "no patch: it is over %d bytes" % PATCH_MAX
    return made.stdout, None


def result_of(funded, plan, seen):
    """One result, from what the launcher observed of the sandbox runs."""
    objective_id, sub, run = funded["id"], plan["sub"], JUDGE / "runs" / plan["run"]
    first, notes = seen["first"], list(plan["notes"])
    works = first["exit_code"] == 0
    log_file = OBSERVED / plan["run"] / "0.log"  # the sandbox's standard output, kept by the launcher
    log = log_file.read_text(errors="replace") if log_file.exists() else ""
    probes = {}
    if works:
        for step in plan["steps"][1:]:
            probes[step["name"]] = bool(seen.get(step["name"]) and seen[step["name"]]["exit_code"] == 0)
    mine = spent(objective_id, sub["agent"])  # spend events in the ledger, not anything the board says
    metered = mine["metered"]
    build_wall = None
    if sub.get("claimed_at"):
        build_wall = round((parse_time(sub["at"]) - parse_time(sub["claimed_at"])).total_seconds())
    if not metered:
        notes.append("spend not metered: no spend event with dollars is recorded for the author; wall-clock recorded instead")
    cpu, cpu_source = first.get("cpu_s_reported_by_sandbox"), "reported by the sandbox, not measured by the judge"
    if not isinstance(cpu, (int, float)) or not 0 <= cpu < 1e9:
        cpu, cpu_source = first["wall_s"], "not reported by the sandbox; wall time used"
    if works:  # publish the objective's declared output files to the board
        clone = (run / "c1").resolve()
        for name in funded["objective"]["how"].get("publish", []):
            source = (clone / name).resolve()
            if clone in source.parents and source.is_file():  # never follow a link out of the clone
                if not publish(objective_id, Path(name).name, source.read_bytes()):
                    notes.append("not published, the board path is not a plain directory: %s" % Path(name).name)
    evidence = JUDGE / "evidence" / objective_id / ("%03d.log" % sub["n"])
    evidence.parent.mkdir(parents=True, exist_ok=True)
    evidence.write_text(log)
    patch_file = None
    if works:
        patch, why = commit_patch((run / "c1").resolve(), sub["base"], sub["sha"])
        if patch is None:
            notes.append(why)
        else:
            patch_file = evidence.with_suffix(".patch")
            patch_file.write_bytes(patch)
    return dict(
        objective=objective_id, submission=sub["n"], agent=sub["agent"], sha=sub["sha"], observedAt=now(),
        judge=AGENT, check_sha256=funded["check_sha256"], reviewed_by=plan["reviewed_by"],
        checkOutcome="pass" if works else "fail", exit_code=first["exit_code"],
        checkEvidence="sha256:" + hashlib.sha256(log.encode()).hexdigest(),
        evidence_file=str(evidence.relative_to(JUDGE)), log_tail=log[-1500:], notes=notes,
        patch_file=str(patch_file.relative_to(JUDGE)) if patch_file else None,
        scores=dict(
            works=works,
            robust=dict(passed=sum(probes.values()), total=len(probes), probes=probes),
            efficient=dict(lines_changed=plan["lines_changed"], files_changed=plan["files_changed"],
                           check_wall_s=first["wall_s"], check_cpu_s=cpu, check_cpu_source=cpu_source),
            cost=dict(metered=metered, usd=mine["usd"], tokens=mine["tokens"],
                      source="spend events recorded from the agent CLI's usage output" if metered else "none",
                      objective_usd=spent(objective_id)["usd"], build_wall_clock_s=build_wall)))


def record_objective(objective_id):
    funded = read_json(JUDGE / "funded" / (objective_id + ".json"))
    status = status_of(objective_id)
    if not funded or not status or status["status"] == "killed" or open_doors(objective_id) \
            or funding_problem(funded):
        return  # a door opened since the plan: what was run is dropped and run again once it is approved
    for plan_file in sorted((JUDGE / "runs").glob("*/plan.json")):
        plan = read_json(plan_file)
        seen = read_json(OBSERVED / plan["run"] / "observed.json")
        number = plan["sub"]["n"]
        if plan["objective"] != objective_id or not seen or "first" not in seen or number in status["results"]:
            continue
        if seen["first"].get("sandbox_did_not_start"):
            not_judged(funded, plan["sub"], "the check sandbox did not start (container exit %s)" % seen["first"]["exit_code"])
            continue
        result = result_of(funded, plan, seen)
        outcome = shown = result["checkOutcome"]
        settled = outcome == "pass"
        if settled and "skills" in funded:  # funded under v0.1: settlement needs a learned skill
            result["skill_proposal"], why = skill_proposal(objective_id, plan)
            if why:
                settled, shown = False, "pass, not settled: no skill"
                result["notes"].append("%s (%s)" % (shown, why))
        if outcome == "pass":
            result["settled"] = settled
        write_json(JUDGE / "results" / objective_id / ("%03d.json" % number), result)
        status["results"].append(number)
        if outcome == "pass" and not settled:
            status["unsettled"] = status.get("unsettled", 0) + 1  # open, but each one spends an attempt, so it cannot loop
        elif outcome == "pass":
            best = status["best"] and read_json(JUDGE / "results" / objective_id / ("%03d.json" % status["best"]))
            if best is None or rank(result) < rank(best):
                status["best"] = number
            if status["status"] != "won":
                status.update(status="won", decided_at=now())
                bd("close", objective_id, "--reason", "won: judge result %d" % number, "--force", check=False)
        else:
            status["failed_attempts"] += 1
            if status["status"] != "won":
                bd("unclaim", objective_id, "--force", check=False)
        comment(objective_id, "judge: submission %d %s (exit %s)" % (number, shown, result["exit_code"]))
        print("%s #%d: %s" % (objective_id, number, shown))
    used = failures(objective_id, status)
    if status["status"] == "open" and used >= funded["objective"]["budget"].get("max_attempts", 2):
        kill(objective_id, status, "check failed %d times, the attempt budget" % used
             if used == status["failed_attempts"] else
             "%d failed or unsettled checks and sessions that reported no usage, the attempt budget" % used)
    write_json(JUDGE / "status" / (objective_id + ".json"), status)


def cmd_judge(args):
    need_role("judge")
    if args.phase == "plan":
        shutil.rmtree(JUDGE / "runs", ignore_errors=True)  # anything left by an interrupted judge
    errors = 0
    for objective_id in ([args.id] if args.id else funded_ids()):
        try:  # one objective's error never stops the others
            (plan_objective if args.phase == "plan" else record_objective)(objective_id)
        except Exception as error:
            errors += 1
            line = "%s judge %s: %s: %s" % (now(), args.phase, type(error).__name__, error)
            path = JUDGE / "evidence" / objective_id / "judge-errors.log"
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a") as log:
                log.write(line + "\n")
            print("kos: %s: %s" % (objective_id, line), file=sys.stderr)
    if args.phase == "record":
        shutil.rmtree(JUDGE / "runs", ignore_errors=True)
    sys.exit(6 if errors else 0)


def cmd_spend_record(args):
    """Append one spend event. Only a judge-role step can: workers mount the ledger read-only."""
    need_role("judge")
    if not read_json(JUDGE / "funded" / (args.id + ".json")):
        die("%s is not funded; there is nothing to meter" % args.id, 2)
    event = json.loads(args.event)
    usd, usage, session = event.get("total_cost_usd"), event.get("usage"), event.get("session_id")
    if not number(usd) or usd >= 1e9:
        usd = None  # not metered; never estimated, and never recorded as zero dollars
    session = session if isinstance(session, str) and SESSION.fullmatch(session) else None
    usage = usage if isinstance(usage, dict) else {}
    tokens = sum(v for k, v in usage.items() if k.endswith("_tokens") and type(v) is int and v > 0)
    # A session id seen before is recorded again and flagged, dollars included: a replayed id can
    # never make spend disappear. A session that reports nothing is recorded as that.
    repeated = bool(session) and any(e.get("session_id") == session for e in spend_events(args.id))
    no_usage = usd is None and tokens == 0
    folder = JUDGE / "spend" / args.id
    folder.mkdir(parents=True, exist_ok=True)
    count = len(list(folder.glob("*.json"))) + 1
    while True:  # events are only ever added: an existing file is never opened for writing
        try:
            out = os.open(str(folder / ("%04d.json" % count)), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
            break
        except FileExistsError:
            count += 1
    with os.fdopen(out, "w") as handle:
        json.dump(dict(n=count, objective=args.id, agent=args.agent, at=now(), usd=usd, tokens=tokens, usage=usage,
                       session_id=session, repeated_session=repeated, no_usage=no_usage,
                       source="agent CLI usage output, self-reported"), handle, indent=1, sort_keys=True)
    print("recorded spend %s #%d by %s: %s, %d tokens%s%s" % (
        args.id, count, args.agent, "not metered" if usd is None else "$%.4f" % usd, tokens,
        "; FLAGGED: session id seen before" if repeated else "",
        "; no usage reported: counts as a failed attempt" if no_usage else ""))


def cmd_skills(args):
    lock_file = SKILLS / "skills.lock.json"
    if args.action == "lock":  # the reviewed-and-pinned step
        need_role("allocator")
        write_json(lock_file, {name: skill_digest(SKILLS / name) for name in skill_names()})
        print("pinned %d skills: %s" % (len(skill_names()), ", ".join(skill_names())))
        return
    lock = read_json(lock_file, {})
    problems = [p for p in (skill_problem(name, lock) for name in sorted(set(skill_names()) | set(lock))) if p]
    for problem in problems:
        print(problem)
    print("%d skills pinned and unchanged" % len(lock) if not problems else "skills do not match the lock")
    sys.exit(1 if problems else 0)


def door_rows():
    """Every door. A door approved at funding is taken from the ledger, which workers cannot edit."""
    rows = []
    for door in all_doors():
        objective_id = door["objective"]
        funded = read_json(JUDGE / "funded" / (objective_id + ".json")) or {}
        listed = [d for d in funded.get("doors", []) if d["id"] == door["id"]]
        if listed:
            door = dict(door, doorKind=listed[0]["kind"], exactChange=listed[0]["change"], reason=listed[0]["reason"])
        state = "approved-at-funding" if listed else "approved" if door_approved(door) else "open"
        title = (funded.get("objective") or read_json(JUDGE / "posted" / (objective_id + ".json")) or {}).get("title")
        rows.append(dict(
            id=door["id"], kind=door["doorKind"], state=state, change=door["exactChange"],
            reason=door.get("reason") or "", objective=objective_id, title=title,
            parked=objective_id if state == "open" and not decided(objective_id) else None,
            raised_by=door.get("raised_by"), at=door.get("at"),
            approved_by=funded.get("funded_by") if listed else door.get("approvedBy") if door_approved(door) else None,
            # a name on the door file with no signature behind it: shown, and counted as not approved
            unsigned_approval_by=None if listed or door_approved(door) else door.get("approvedBy")))
    return rows


def cmd_doors(args):
    rows = door_rows()
    if args.json:
        print(json.dumps(rows, indent=1))
        return
    print("%-9s %-18s %-20s %-12s %s" % ("door", "kind", "state", "parked", "exact change | reason"))
    for row in rows:
        print("%-9s %-18s %-20s %-12s %s | %s" % (row["id"], row["kind"], row["state"], row["parked"] or "-",
                                                  row["change"], row["reason"] or "-"))
    if not rows:
        print("no doors")


# ---- the human window ----------------------------------------------------------------

def board_state():
    _, issues = bd("list", "--all", "-n", "0", "--label", "kos-objective")
    doors = all_doors()
    rows = []
    for issue in sorted(issues if isinstance(issues, list) else [], key=lambda i: i.get("created_at", "")):
        objective_id = issue["id"]
        full = bead(objective_id)
        o = objective_of(full) or {}
        funded = read_json(JUDGE / "funded" / (objective_id + ".json"))
        unsigned = funding_problem(funded) if funded else None
        status = status_of(objective_id)
        best = status and status.get("best") and read_json(
            JUDGE / "results" / objective_id / ("%03d.json" % status["best"]))
        results = [read_json(p) for p in sorted((JUDGE / "results" / objective_id).glob("*.json"))]
        waiting = [d for d in doors if isinstance(d, dict) and d.get("objective") == objective_id and not door_approved(d)]
        if status and status["status"] in ("won", "killed"):
            state = status["status"]
        elif waiting:
            state = "parked"
        elif not funded:
            state = "posted, unfunded" if not missing_fields(o) else "draft, cannot be funded"
        elif unsigned:  # a funded record nobody allowed to fund has signed: no work on it counts
            state = "funding refused"
        elif full.get("assignee"):
            state = "claimed"
        else:
            state = "funded, open"
        _, comments = bd("comments", objective_id, check=False)
        seconds = None
        if funded:
            try:
                end = parse_time(status["decided_at"]) if status and status.get("decided_at") else \
                    datetime.datetime.now(datetime.timezone.utc)
                seconds = round((end - parse_time(funded["funded_at"])).total_seconds()) if funded.get("funded_at") else None
            except (TypeError, ValueError):
                seconds = None  # a time in the record cannot be read; out_of_time on this row says so
        spend = spent(objective_id)
        rows.append(dict(
            id=objective_id, title=full.get("title"), state=state, objective=o, claimed_at=full.get("started_at"),
            missing=[] if funded else missing_fields(o), holder=full.get("assignee") or None,
            funded_at=funded and funded.get("funded_at"), funded_by=funded and funded.get("funded_by"),
            # the signature the judge verified, so anyone with the funder's public key can verify it again
            funding=funded and dict(signed=not unsigned, problem=unsigned, key=funded.get("signing_key"),
                                    signature=funded.get("signature"), statement=statement_of(funded) if isinstance(funded.get("objective"), dict) else None,
                                    signed_at=funded.get("signed_at"),
                                    unsigned_funding_by=funded.get("unsigned_funding_by")),
            decided_at=status and status.get("decided_at"), kill_reason=status and status.get("kill_reason"),
            failed_attempts=failures(objective_id, status) if status else 0, best=best, results=results,
            # why no more work can count (deadline or a budget, held time taken off), and whether it is paused
            out_of_time=out_of_time_or_unreadable(funded) if funded and state not in ("won", "killed") else None,
            overrun_margin=overrun_margin(funded) if funded else None,  # the margin the judge applies to it
            paused=objective_id in paused_ids(),
            seconds_since_funding=seconds,
            spend=dict(metered=spend["metered"], metered_usd=spend["usd"], tokens=spend["tokens"],
                       events=spend["events"], unmetered_events=spend["unmetered_events"],
                       flagged_events=spend["flagged"], budget_usd=(o.get("budget") or {}).get("usd"),
                       budget_wall_clock_minutes=(o.get("budget") or {}).get("wall_clock_minutes")),
            doors_waiting=waiting,
            notes=[c.get("text") for c in comments] if isinstance(comments, list) else [],
            files=sorted(str(p.relative_to(BOARD)) for p in (BOARD / "files" / objective_id).glob("*"))))
    total = spent()
    unsigned_closes = [dict(id=p.stem, closed_by=(read_json(p) or {}).get("closed_by") if isinstance(read_json(p), dict) else None,
                            problem=close_problem(read_json(p)))
                       for p in sorted((JUDGE / "closed").glob("*.json")) if close_problem(read_json(p))]
    return dict(generated_at=now(), limits=limits(), objectives=rows, doors=door_rows(), funding_flags=funding_flags(),
                unsigned_closes=unsigned_closes,
                totals=dict(metered=total["metered"], metered_usd=total["usd"], tokens=total["tokens"],
                            events=total["events"], unmetered_events=total["unmetered_events"]))


def jsonld(state):
    def iri(kind, key):
        return "urn:kos:%s:%s" % (kind, key)

    graph = [{"@id": iri("limits", "operating"), "@type": "work:OperatingLimits",
              "work:wipCap": state["limits"]["wipCap"], "work:overrunMargin": state["limits"]["overrunMargin"],
              "kos:usdCap": state["limits"].get("usdCap"), "kos:tokenCapUnmetered": state["limits"].get("tokenCapUnmetered"),
              "kos:spentUsd": state["totals"]["metered_usd"], "kos:spentTokens": state["totals"]["tokens"],
              "schema:description": state["limits"].get("status", "")}]
    for row in state["objectives"]:
        o = row["objective"]
        how = o.get("how") or {}
        graph.append({"@id": iri("objective", row["id"]), "@type": "work:Objective", "schema:name": row["title"],
                      "work:deadline": o.get("when"), "work:provedBy": {"@id": iri("check", row["id"])},
                      "schema:audience": o.get("who"), "schema:description": (o.get("what") or {}).get("is"),
                      "schema:disambiguatingDescription": (o.get("what") or {}).get("is_not"),
                      "schema:abstract": o.get("why"), "kos:state": row["state"]})
        graph.append({"@id": iri("check", row["id"]), "@type": "work:Check", "work:command": how.get("command"),
                      "work:runsIn": (o.get("where") or {}).get("environment")})
        if row["funded_at"]:
            bet_status = row["state"] if row["state"] in ("won", "killed") else "open"
            graph.append({"@id": iri("bet", row["id"]), "@type": "work:Bet",
                          "work:forObjective": {"@id": iri("objective", row["id"])},
                          "work:budgetUsd": row["spend"]["budget_usd"], "work:spentUsd": row["spend"]["metered_usd"],
                          "work:betStatus": bet_status, "work:accountable": row["holder"],
                          "kos:metered": row["spend"]["metered"],
                          "work:killRule": "attempt budget, wall-clock or dollar budget plus overrun margin, or deadline",
                          "kos:fundedAt": row["funded_at"], "kos:secondsSinceFunding": row["seconds_since_funding"]})
        for result in row["results"]:
            graph.append({"@id": iri("result", "%s-%03d" % (row["id"], result["submission"])),
                          "@type": "work:CheckResult", "work:checks": {"@id": iri("check", row["id"])},
                          "work:checkOutcome": result["checkOutcome"], "work:checkEvidence": result.get("checkEvidence"),
                          "gov:observedAt": result["observedAt"], "kos:scores": result.get("scores"),
                          "kos:best": bool(row["best"] and row["best"]["submission"] == result["submission"])})
    for door in state["doors"]:
        graph.append({"@id": iri("door", door["id"]), "@type": "work:Door", "work:doorKind": door["kind"],
                      "work:exactChange": door["change"], "work:approvedBy": door["approved_by"],
                      "kos:doorState": door["state"], "schema:description": door["reason"],
                      "kos:forObjective": {"@id": iri("objective", door["objective"])},
                      "kos:parks": door["parked"] and {"@id": iri("objective", door["parked"])}})
    return {"@context": {"work": WORK_NS, "gov": "https://kavara.ai/ontology/governance#",
                         "schema": "https://schema.org/", "kos": "urn:kos:vocab:"},
            "kos:generatedAt": state["generated_at"], "@graph": graph}


def render(state):
    e = lambda value: html.escape("" if value is None else str(value))  # noqa: E731

    def scores(result):
        if not result or not result.get("scores"):
            return "<td>-</td><td>-</td><td>-</td><td>-</td>"
        s = result["scores"]
        cost = ("$%.4f" % s["cost"]["usd"]) if s["cost"]["metered"] else \
            "not metered; %s s wall-clock" % s["cost"]["build_wall_clock_s"]
        return "<td>%s</td><td>%d/%d</td><td>%d lines, %d files; check %.1f s cpu</td><td>%s</td>" % (
            "pass" if s["works"] else "fail", s["robust"]["passed"], s["robust"]["total"],
            s["efficient"]["lines_changed"], s["efficient"]["files_changed"], s["efficient"]["check_cpu_s"], e(cost))

    rows, details = [], []
    for row in state["objectives"]:
        shown = row["best"] or (row["results"][-1] if row["results"] else None)
        spend = row["spend"]
        spent_text = "$%.4f" % spend["metered_usd"] if spend["metered"] else "not metered"
        minutes = "-" if row["seconds_since_funding"] is None else "%.1f min" % (row["seconds_since_funding"] / 60)
        rows.append(
            "<tr class='%s'><td><a href='#%s'>%s</a></td><td>%s</td><td><b>%s</b></td><td>%s</td>%s"
            "<td>%s of $%s</td><td>%s of %s</td><td>%d</td></tr>" % (
                e(row["state"].split(",")[0]), e(row["id"]), e(row["id"]), e(row["title"]), e(row["state"]),
                e(row["holder"] or "-"), scores(shown), e(spent_text), e(spend["budget_usd"]), e(minutes),
                e(spend["budget_wall_clock_minutes"]) + " min" if spend["budget_wall_clock_minutes"] else "-",
                len(row["doors_waiting"])))
        o = row["objective"]
        fields = [("Who it is for", o.get("who")), ("What it is", (o.get("what") or {}).get("is")),
                  ("What it is not", (o.get("what") or {}).get("is_not")),
                  ("Where it runs", json.dumps(o.get("where"))), ("When it is due", o.get("when")),
                  ("Why it matters", o.get("why")), ("How it is judged", (o.get("how") or {}).get("command")),
                  ("Skills", ", ".join(o.get("skills") or []) or "none"),
                  ("Budget", json.dumps(o.get("budget")))]
        extra = ""
        if row["missing"]:
            extra += "<p class='warn'>Cannot be funded. Missing: %s</p>" % e("; ".join(row["missing"]))
        if row["kill_reason"]:
            extra += "<p class='warn'>Killed: %s</p>" % e(row["kill_reason"])
        for result in row["results"]:
            extra += "<p>Result %d by %s, reviewed by %s: <b>%s</b>. %s</p>" % (
                result["submission"], e(result["agent"]), e(result.get("reviewed_by")),
                e("pass, not settled: no skill" if result.get("settled") is False else result["checkOutcome"]),
                e(" ".join(result.get("notes") or [])))
        if row["files"]:
            extra += "<p>Files: %s</p>" % ", ".join("<code>%s</code>" % e(f) for f in row["files"])
        details.append("<section id='%s'><h3>%s: %s</h3><dl>%s</dl>%s<details><summary>%d notes</summary><ul>%s</ul>"
                       "</details></section>" % (
                           e(row["id"]), e(row["id"]), e(row["title"]),
                           "".join("<dt>%s</dt><dd>%s</dd>" % (e(k), e(v)) for k, v in fields), extra,
                           len(row["notes"]), "".join("<li>%s</li>" % e(n) for n in row["notes"])))
    doors = "".join(
        "<tr><td>%s</td><td>%s</td><td>%s</td><td><code>%s</code></td><td>%s</td><td>%s</td></tr>" % (
            e(d["id"]), e(d["kind"]), e(d["state"]), e(d["change"]), e(d["reason"] or "-"),
            e(d["parked"] or "nothing; for %s" % d["objective"])) for d in state["doors"]) \
        or "<tr><td colspan='6'>none</td></tr>"
    lim, total = state["limits"], state["totals"]
    total_text = "%s across all objectives, %d tokens in %d spend events (%d without dollars)" % (
        "$%.4f" % total["metered_usd"] if total["metered"] else "no metered dollars", total["tokens"],
        total["events"], total["unmetered_events"])
    data = json.dumps(jsonld(state), indent=1).replace("<", "\\u003c")
    return """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Kavara OS board</title><style>
body{font:15px/1.45 system-ui,sans-serif;margin:1.5rem;color:#1a1a1a;background:#fafafa}
table{border-collapse:collapse;width:100%%;margin:1rem 0;background:#fff}
th,td{border:1px solid #d8d8d8;padding:.4rem .55rem;text-align:left;vertical-align:top}
th{background:#f0f0f0}tr.won td:nth-child(3){color:#0a6b2d}tr.killed td:nth-child(3){color:#a11616}
tr.parked td:nth-child(3){color:#8a5a00}section{background:#fff;border:1px solid #d8d8d8;padding:.6rem 1rem;margin:1rem 0}
dt{font-weight:600;margin-top:.4rem}dd{margin:0 0 0 1rem}.warn{color:#a11616}.wrap{overflow-x:auto}
code{word-break:break-word}small{color:#555}
</style></head><body><h1>Kavara OS board</h1>
<p><small>Generated %s. Limits: work-in-progress cap %s, overrun margin %s, dollar cap $%s, token cap while
unmetered %s (%s). Only the judge sets won or killed.</small></p>
<p>Spend: %s.</p>
<h2>Objectives</h2><div class="wrap"><table><tr><th>Id</th><th>Objective</th><th>Status</th><th>Holder</th><th>Works</th>
<th>Robust</th><th>Efficient</th><th>Cost to build</th><th>Spend</th><th>Time since funding</th><th>Doors waiting</th></tr>%s</table></div>
<h2>Doors</h2><div class="wrap"><table><tr><th>Door</th><th>Kind</th><th>State</th><th>Exact change</th><th>Reason</th><th>Parked behind it</th></tr>%s</table></div>
<h2>Detail</h2>%s
<script type="application/ld+json">%s</script></body></html>
""" % (e(state["generated_at"]), e(lim["wipCap"]), e(lim["overrunMargin"]), e(lim.get("usdCap")),
       e(lim.get("tokenCapUnmetered")), e(lim.get("status", "")), e(total_text),
       "".join(rows) or "<tr><td colspan='11'>no objectives</td></tr>", doors, "".join(details), data)


def cmd_board(args):
    state = board_state()
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "board.html").write_text(render(state))
    write_json(OUT / "board.json", state)
    print("board rebuilt: %d objectives" % len(state["objectives"]))


def cmd_init(args):
    need_role("allocator")
    if not (BOARD / ".beads").exists():
        subprocess.run(["git", "init", "-q", str(BOARD)], check=True)
        done = subprocess.run(["bd", "init", "--quiet", "--non-interactive", "--prefix", "obj"], cwd=BOARD,
                              stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        if done.returncode != 0:
            die("bd init failed: " + done.stdout[-400:])
    for name in ("posted", "funded", "checks", "results", "status", "evidence", "spend", "skills-proposed",
                 "funding-flags"):
        (JUDGE / name).mkdir(parents=True, exist_ok=True)
    if not (JUDGE / "limits.json").exists():
        shutil.copy(REPO / "kos" / "limits.json", JUDGE / "limits.json")
    print("initialised")


def main():
    parser = argparse.ArgumentParser(prog="kos")
    sub = parser.add_subparsers(dest="command", required=True)

    def add(name, function, *arguments):
        p = sub.add_parser(name)
        for flags, options in arguments:
            p.add_argument(*flags, **options)
        p.set_defaults(function=function)

    ident = (("id",), {})
    add("init", cmd_init)
    add("post", cmd_post, (("file",), {}), (("--check-dir",), {}))
    add("fund-request", cmd_fund_request, ident, (("--by",), dict(required=True)))
    add("fund", cmd_fund, ident, (("--by",), dict(required=True)), (("--signature",), {}))
    signed = ((("--by",), dict(required=True)), (("--statement",), {}), (("--signature",), {}))
    add("act-request", cmd_act_request, (("act",), dict(choices=("pause", "resume", "close", "approve-door"))),
        (("target",), {}), (("--by",), dict(required=True)), (("--superseded-by",), {}))
    add("approve-door", cmd_approve_door, (("door",), {}), *signed)
    add("pause", cmd_pause, ident, *signed)
    add("resume", cmd_resume, ident, *signed)
    add("close", cmd_close, ident, (("--superseded-by",), dict(required=True)), *signed)
    add("ready", cmd_ready, (("--all",), dict(action="store_true")))
    add("show", cmd_show, ident)
    add("claim", cmd_claim, ident, (("--at",), dict(type=float)))
    add("release", cmd_release, ident)
    add("recover", cmd_recover, ident, (("--holder",), dict(required=True)), (("--reason",), dict(default="no live session")))
    add("note", cmd_note, ident, (("text",), {}), (("--kind",), dict(choices=NOTE_KINDS, default="finding")))
    add("submit", cmd_submit, ident, (("--skill",), {}))
    add("review", cmd_review, ident, (("--sha",), dict(required=True)),
        (("--verdict",), dict(choices=("approve", "request-changes"), required=True)), (("--notes",), dict(default="")))
    add("door", cmd_door, ident, (("--kind",), dict(choices=DOOR_KINDS, required=True)),
        (("--change",), dict(required=True)), (("--reason",), dict(default="")))
    add("doors", cmd_doors, (("--json",), dict(action="store_true")))
    add("skills", cmd_skills, (("action",), dict(choices=("lock", "verify"))))
    add("spend-record", cmd_spend_record, ident, (("--agent",), dict(required=True)),
        (("--event",), dict(required=True)))
    add("judge", cmd_judge, (("id",), dict(nargs="?")),
        (("--phase",), dict(choices=("plan", "record"), required=True)))
    add("check-run", cmd_check_run, (("command",), {}), (("--timeout",), dict(type=float, required=True)))
    add("board", cmd_board)
    args = parser.parse_args()
    args.function(args)


if __name__ == "__main__":
    main()
