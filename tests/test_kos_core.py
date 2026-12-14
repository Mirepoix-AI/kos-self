"""Rules of kos.py that need no container: the posting format, skill pins, spend, and safe writes."""
import argparse
import contextlib
import datetime
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "kos"))
import kos as core  # noqa: E402  kos/kos.py
sys.path.insert(0, str(Path(__file__).resolve().parent))
from funding_keys import Funder  # noqa: E402

POSTING = {
    "title": "t", "who": "w", "what": {"is": "a", "is_not": "b"}, "where": {"repo": "repos/r", "ref": "main"},
    "when": "2030-01-01T00:00:00Z", "why": "y", "how": {"command": "true"}, "skills": [],
    "budget": {"usd": 1, "wall_clock_minutes": 30}, "doors": []}
THREE = b"one\ntwo\nthree\n"


class CoreTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ("JUDGE", "SKILLS", "BOARD"):
            (self.root / name).mkdir()
            patcher = mock.patch.object(core, name, self.root / name)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.funder = Funder(self.root / "keys")  # the one person allowed to fund in these tests
        patcher = mock.patch.object(core, "SIGNERS", self.funder.signers)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_skills_and_doors_are_required_fields(self):
        self.assertEqual(core.missing_fields(POSTING), [])
        for field in ("skills", "doors"):
            missing = core.missing_fields({k: v for k, v in POSTING.items() if k != field})
            self.assertEqual(len(missing), 1)
            self.assertTrue(missing[0].startswith(field))
        door = {"kind": "privileged-command", "change": "run identities.sh as root", "reason": "it adds users"}
        self.assertEqual(core.missing_fields(dict(POSTING, skills=["write-a-check"], doors=[door])), [])
        for bad in ([dict(door, kind="favour")], [dict(door, reason="")], [{"kind": "deletion"}], ["a string"], "none"):
            self.assertTrue(core.missing_fields(dict(POSTING, doors=bad)), bad)
        self.assertTrue(core.missing_fields(dict(POSTING, skills=[1])))
        self.assertTrue(core.missing_fields(dict(POSTING, when="2030-01-01T00:00:00")))  # still needs a timezone

    def test_runs_per_arm_is_checked_when_a_posting_names_it(self):
        how = dict(POSTING["how"])
        for good in (1, 3, 8):
            self.assertEqual(core.missing_fields(dict(POSTING, how=dict(how, samples_per_arm=good))), [], good)
        for bad in (0, 9, -1, 2.5, "3", True, None):
            missing = core.missing_fields(dict(POSTING, how=dict(how, samples_per_arm=bad)))
            self.assertEqual(len(missing), 1, bad)
            self.assertTrue(missing[0].startswith("how.samples_per_arm"))

    def test_a_skill_loads_only_when_pinned_and_unchanged(self):
        skill = self.root / "SKILLS" / "demo"
        (skill / "examples").mkdir(parents=True)
        (skill / "SKILL.md").write_text("demo\n")
        (skill / "examples" / "good.md").write_text("good\n")
        self.assertIn("not pinned", core.skill_problem("demo", {}))
        lock = {"demo": core.skill_digest(skill)}
        self.assertIsNone(core.skill_problem("demo", lock))
        (skill / "examples" / "good.md").write_text("better\n")
        self.assertIn("does not match", core.skill_problem("demo", lock))
        for name in ("absent", "../demo", "", None, "demo/../demo"):
            self.assertIn("unknown skill", core.skill_problem(name, lock))

    def test_spend_is_summed_from_events_and_never_estimated(self):
        folder = self.root / "JUDGE" / "spend" / "obj-1"
        folder.mkdir(parents=True)
        self.assertEqual(core.spent("obj-1"), dict(metered=False, usd=None, tokens=0, events=0, unmetered_events=0, flagged=0))
        (folder / "0001.json").write_text(json.dumps(dict(agent="a", usd=None, tokens=500)))
        self.assertEqual(core.spent("obj-1")["metered"], False)
        self.assertIsNone(core.spent("obj-1")["usd"])
        (folder / "0002.json").write_text(json.dumps(dict(agent="a", usd=0.4, tokens=100)))
        (folder / "0003.json").write_text(json.dumps(dict(agent="b", usd=0.3, tokens=50)))
        self.assertEqual(core.spent("obj-1"), dict(metered=True, usd=0.7, tokens=650, events=3, unmetered_events=1, flagged=0))
        self.assertEqual(core.spent("obj-1", "b")["usd"], 0.3)
        self.assertEqual(core.spent()["usd"], 0.7)

    def test_the_dollar_budget_plus_margin_ends_an_objective(self):
        funded = dict(id="obj-1", funded_at=core.now(), overrunMargin=0.2, objective=dict(
            when="2999-01-01T00:00:00Z", budget=dict(usd=1, wall_clock_minutes=60)))
        folder = self.root / "JUDGE" / "spend" / "obj-1"
        folder.mkdir(parents=True)
        (folder / "0001.json").write_text(json.dumps(dict(agent="a", usd=1.2, tokens=0)))
        self.assertIsNone(core.out_of_time(funded))  # exactly at the margin is still inside it
        (folder / "0002.json").write_text(json.dumps(dict(agent="a", usd=0.01, tokens=0)))
        self.assertEqual(core.out_of_time(funded), "dollar budget plus overrun margin exhausted")

    def test_a_funded_record_without_a_margin_takes_the_ledgers_and_one_with_it_never_reads_the_limits(self):
        old = dict(id="obj-1", funded_at=core.now(), objective=dict(
            when="2999-01-01T00:00:00Z", budget=dict(usd=1, wall_clock_minutes=60)))
        folder = self.root / "JUDGE" / "spend" / "obj-1"
        folder.mkdir(parents=True)
        (folder / "0001.json").write_text(json.dumps(dict(agent="a", usd=1.3, tokens=0)))
        with mock.patch.object(core, "limits", return_value=dict(overrunMargin=0.5)) as lim:
            self.assertIsNone(core.out_of_time(old))  # 1.3 is inside the ledger's 0.5
            self.assertTrue(lim.called)
            lim.reset_mock()
            self.assertEqual(core.out_of_time(dict(old, overrunMargin=0.2)), "dollar budget plus overrun margin exhausted")
            lim.assert_not_called()  # the record's own margin stands; the ledger's limits are not read

    def test_a_write_never_follows_a_link(self):
        ledger, outside = self.root / "JUDGE", self.root / "outside"
        outside.mkdir()
        self.assertTrue(core.write_nofollow(ledger, ("a", "b"), "f", b"x"))
        self.assertEqual((ledger / "a" / "b" / "f").read_bytes(), b"x")
        os.symlink(outside, ledger / "linked")
        self.assertFalse(core.write_nofollow(ledger, ("linked",), "f", b"x"))
        self.assertEqual(list(outside.iterdir()), [])
        (outside / "target").write_text("keep")
        os.unlink(ledger / "a" / "b" / "f")
        os.symlink(outside / "target", ledger / "a" / "b" / "f")
        self.assertTrue(core.write_nofollow(ledger, ("a", "b"), "f", b"new"))  # the link is replaced, not followed
        self.assertEqual((outside / "target").read_text(), "keep")
        self.assertFalse((ledger / "a" / "b" / "f").is_symlink())

    def proposal(self, files):
        source = self.root / "JUDGE" / "runs" / "obj-1--001" / "skill"
        for name, data in files.items():
            (source / name).parent.mkdir(parents=True, exist_ok=True)
            (source / name).write_bytes(data)
        return core.skill_proposal("obj-1", dict(run="obj-1--001", sub=dict(skill="demo")))

    def test_a_skill_proposal_must_be_three_real_files(self):
        good = {"SKILL.md": THREE, "examples/good.md": THREE, "examples/bad.md": b"no\nnot\nthis\n"}
        self.assertIn("names no skill", core.skill_proposal("obj-1", dict(run="x", sub=dict(skill=None)))[1])
        self.assertIn("names no skill", core.skill_proposal("obj-1", dict(run="x", sub=dict(skill="../up")))[1])
        self.assertIn("not a file", self.proposal({"SKILL.md": THREE})[1])
        self.assertIn("fewer than three lines", self.proposal(dict(good, **{"examples/bad.md": b"short\n\n\n"}))[1])
        self.assertIn("are the same", self.proposal(dict(good, **{"examples/bad.md": THREE + b"\n"}))[1])
        self.assertFalse((self.root / "JUDGE" / "skills-proposed").exists())
        record, why = self.proposal(good)
        self.assertIsNone(why)
        self.assertEqual(record["path"], "skills-proposed/obj-1/demo")
        kept = self.root / "JUDGE" / "skills-proposed" / "obj-1" / "demo"
        self.assertEqual((kept / "examples" / "bad.md").read_bytes(), good["examples/bad.md"])
        self.assertEqual(sorted(record["sha256"]), ["SKILL.md", "examples/bad.md", "examples/good.md"])
        self.assertEqual(list((self.root / "SKILLS").iterdir()), [])  # proposed, never loaded

    def test_numbers_must_be_finite(self):
        nan, inf = float("nan"), float("inf")
        for bad in (nan, inf, -inf, -1, True, "1", None):
            self.assertTrue(core.missing_fields(dict(POSTING, budget=dict(usd=bad, wall_clock_minutes=30))), bad)
        for bad in (nan, inf, 0, -5, True):
            self.assertTrue(core.missing_fields(dict(POSTING, budget=dict(usd=1, wall_clock_minutes=bad))), bad)
        for bad in (nan, inf, 0, 1.5, True):
            self.assertTrue(core.missing_fields(dict(POSTING, budget=dict(usd=1, wall_clock_minutes=30, max_attempts=bad))), bad)
        self.assertTrue(core.missing_fields(dict(POSTING, how=dict(command="true", timeout_s=inf))))
        self.assertEqual(core.missing_fields(json.loads(json.dumps(dict(POSTING, budget=dict(
            usd=0, wall_clock_minutes=0.5, max_attempts=3))))), [])
        self.assertTrue(core.missing_fields(json.loads('{"budget": {"usd": NaN, "wall_clock_minutes": Infinity}}')))
        (self.root / "JUDGE" / "limits.json").write_text('{"wipCap": 3, "overrunMargin": Infinity, "usdCap": 1, "tokenCapUnmetered": 1}')
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            core.limits()

    def test_a_posting_cannot_reach_outside_its_repositories(self):
        def where(**more):
            return core.missing_fields(dict(POSTING, where=dict(POSTING["where"], **more)))
        self.assertEqual(where(extra_mounts=[{"source": "repos/data", "target": "/data"}]), [])
        self.assertEqual(where(extra_mounts=[{"source": "repos/a/b", "target": "/mnt/x", "mode": "ro"}]), [])
        self.assertEqual(where(repo="https://example.invalid/x.git"), [])
        for repo in ("/etc", "..", "repos/../judge", "judge", "repos", "file:///etc", "http://example.invalid/x", "ssh://h/x"):
            self.assertTrue(where(repo=repo), repo)
        for source in ("/", "judge", "repos/../judge", "repos", "", None, "../x", "/repos/x"):
            self.assertTrue(where(extra_mounts=[{"source": source, "target": "/data"}]), source)
        self.assertTrue(where(extra_mounts=[{"source": "repos/data", "target": "/data", "mode": "rw"}]))
        for target in ("/judge", "/judge/checks", "/board", "/work", "/work/x", "/skills", "/check", "/repo/kos", "/",
                       "data", "/data/../judge", "/tmp", "/data:rw", None):
            self.assertTrue(where(extra_mounts=[{"source": "repos/data", "target": target}]), target)
        self.assertTrue(where(extra_mounts="repos/data"))
        for section in ("what", "where", "how", "budget"):  # a section that is not an object is missing, not a crash
            self.assertTrue(core.missing_fields(dict(POSTING, **{section: "text"})), section)

    def record(self, event, agent="a"):
        out = io.StringIO()
        with mock.patch.object(core, "ROLE", "judge"), contextlib.redirect_stdout(out):
            core.cmd_spend_record(argparse.Namespace(id="obj-1", agent=agent, event=json.dumps(event)))
        return out.getvalue()

    def test_a_replayed_session_or_a_silent_one_cannot_hide_spend(self):
        (self.root / "JUDGE" / "funded").mkdir()
        (self.root / "JUDGE" / "funded" / "obj-1.json").write_text('{"id": "obj-1"}')
        self.record({"total_cost_usd": 0.4, "session_id": "s1"})
        self.assertIn("FLAGGED", self.record({"total_cost_usd": 0.01, "session_id": "s1"}))  # replayed, cheaper
        events = core.spend_events("obj-1")
        self.assertEqual([e["usd"] for e in events], [0.4, 0.01])  # both stand; the first is not lowered
        self.assertEqual([e["repeated_session"] for e in events], [False, True])
        self.assertIn("no usage reported", self.record({}))
        self.record({"total_cost_usd": float("nan"), "usage": {"input_tokens": 0}, "session_id": "../../x"})
        events = core.spend_events("obj-1")
        self.assertEqual([(e["usd"], e["no_usage"], e["session_id"]) for e in events[2:]], [(None, True, None)] * 2)
        spend = core.spent("obj-1")
        self.assertEqual((spend["usd"], spend["flagged"], spend["unmetered_events"]), (0.41, 3, 2))
        self.assertEqual(core.failures("obj-1", dict(failed_attempts=1)), 3)  # each silent session is an attempt
        self.assertEqual(core.failures("obj-1", dict(failed_attempts=1, unsettled=2)), 5)  # so is a pass never settled

    def test_a_won_change_is_made_into_a_patch_that_applies_elsewhere(self):
        def git(*args, cwd):
            return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@t", *args], cwd=cwd, check=True,
                                  stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True).stdout.strip()
        src, dst = self.root / "src", self.root / "dst"
        src.mkdir()
        git("init", "-q", cwd=src)
        (src / "a.txt").write_text("one\n")
        git("add", "-A", cwd=src)
        git("commit", "-qm", "base", cwd=src)
        base = git("rev-parse", "HEAD", cwd=src)
        git("clone", "-q", str(src), str(dst), cwd=self.root)
        (src / "b.txt").write_text("two\n")
        git("add", "-A", cwd=src)
        git("commit", "-qm", "add b", cwd=src)
        sha = git("rev-parse", "HEAD", cwd=src)
        patch, why = core.commit_patch(src, base, sha)
        self.assertIsNone(why)
        (self.root / "x.patch").write_bytes(patch)
        git("am", str(self.root / "x.patch"), cwd=dst)  # a person applies it with git am
        self.assertEqual((dst / "b.txt").read_text(), "two\n")
        none, why = core.commit_patch(src, "0" * 40, sha)
        self.assertIsNone(none)
        self.assertIn("no patch", why)

    def test_an_open_door_is_found_whatever_else_is_in_the_folder(self):
        doors = self.root / "BOARD" / "doors"
        doors.mkdir()
        door = dict(id="door-001", objective="obj-1", approvedBy=None)
        (doors / "door-001.json").write_text(json.dumps(dict(door, approvedBy="someone")))
        self.assertEqual(core.open_doors("obj-1"), ["door-001"])  # a name on the door file is not an approval
        (doors / "door-001.json").write_text(json.dumps(self.funder.approved(core, door, core.now())))
        self.assertEqual(core.open_doors("obj-1"), [])
        (doors / "door-002.json").write_text(json.dumps(dict(id="door-002", objective="obj-1", approvedBy=None)))
        (doors / "door-003.json").write_text(json.dumps(["not", "a", "door"]))
        self.assertEqual(core.open_doors("obj-1"), ["door-002"])
        self.assertEqual(core.open_doors("obj-2"), [])

    def test_only_running_objectives_count_against_the_cap(self):
        judge, doors = self.root / "JUDGE", self.root / "BOARD" / "doors"
        for name in ("funded", "status", "paused"):
            (judge / name).mkdir()
        doors.mkdir()
        for ident in ("obj-run", "obj-won", "obj-parked", "obj-paused", "obj-approved"):
            (judge / "funded" / (ident + ".json")).write_text(json.dumps(
                self.funder.signed(core, dict(id=ident, objective=POSTING))))
        (judge / "funded" / "obj-unsigned.json").write_text(json.dumps(dict(id="obj-unsigned", objective=POSTING, funded_by="JE")))
        (judge / "status" / "obj-won.json").write_text(json.dumps(dict(status="won")))
        (judge / "paused" / "obj-paused.json").write_text(json.dumps(self.funder.pause(core, "obj-paused", core.now())))
        (doors / "door-001.json").write_text(json.dumps(dict(id="door-001", objective="obj-parked", approvedBy=None)))
        (doors / "door-002.json").write_text(json.dumps(self.funder.approved(
            core, dict(id="door-002", objective="obj-approved"), core.now())))
        # decided, parked and paused do not count; nor does a funded record nobody allowed to fund has signed
        self.assertEqual(core.running_ids(), ["obj-approved", "obj-run"])
        self.assertEqual(core.paused_ids(), ["obj-paused"])
        # a pause or a door approval with only a name on it changes nothing
        (judge / "paused" / "obj-run.json").write_text(json.dumps(dict(id="obj-run", paused_by="JE", at=core.now())))
        (doors / "door-003.json").write_text(json.dumps(dict(id="door-003", objective="obj-won", approvedBy="JE")))
        (doors / "door-002.json").write_text(json.dumps(dict(id="door-002", objective="obj-approved", approvedBy="JE")))
        self.assertEqual(core.paused_ids(), ["obj-paused"])
        self.assertEqual(core.running_ids(), ["obj-run"])  # still running; obj-approved is parked again
        self.assertIn("pause does not count", " ".join(f["reason"] for f in core.funding_flags()))


class HeldTimeTest(unittest.TestCase):
    """A paused or parked objective's clock is stopped, and the judge decides nothing about it."""
    setUp = CoreTest.setUp

    def fund(self, funded_ago_s, deadline_in_s, minutes=60):
        at = lambda seconds: (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(
            seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%SZ")
        self.at = at
        funded = self.funder.signed(core, dict(id="obj-1", funded_at=at(-funded_ago_s), overrunMargin=0.2, objective=dict(
            POSTING, when=at(deadline_in_s), budget={"usd": 1, "wall_clock_minutes": minutes})))
        core.write_json(self.root / "JUDGE" / "funded" / "obj-1.json", funded)
        return funded

    def pause(self, ago_s):
        core.write_json(self.root / "JUDGE" / "paused" / "obj-1.json", self.funder.pause(core, "obj-1", self.at(-ago_s)))

    def door(self, ago_s, approved_ago_s=None):
        door = dict(id="door-001", objective="obj-1", at=self.at(-ago_s), approvedBy=None, approved_at=None)
        core.write_json(self.root / "BOARD" / "doors" / "door-001.json",
                        door if approved_ago_s is None else self.funder.approved(core, door, self.at(-approved_ago_s)))

    def plan(self):
        out = io.StringIO()
        with mock.patch.object(core, "bd", return_value=(0, "")), mock.patch.object(core, "submissions", return_value=[]), \
                contextlib.redirect_stdout(out):
            core.plan_objective("obj-1")
        return (core.status_of("obj-1") or {}).get("status"), out.getvalue()

    def test_time_runs_out_when_nothing_holds_the_objective(self):
        self.assertEqual(core.out_of_time(self.fund(7200, -600)), "deadline passed")
        self.assertEqual(self.plan()[0], "killed")
        self.assertEqual(core.out_of_time(self.fund(7200, 3600)), "wall-clock budget plus overrun margin exhausted")

    def test_a_paused_objective_is_not_killed_and_its_clock_is_stopped(self):
        funded = self.fund(7200, -600)  # deadline ten minutes ago, budget of 72 minutes used up
        self.pause(6000)                # but paused after twenty minutes of work
        self.assertIsNone(core.out_of_time(funded))
        status, said = self.plan()
        self.assertEqual(status, "open")
        self.assertIn("paused by the allocator; nothing is judged", said)

    def test_a_parked_objective_is_not_killed_and_its_clock_is_stopped(self):
        funded = self.fund(7200, -600)
        self.door(6000)
        self.assertIsNone(core.out_of_time(funded))
        status, said = self.plan()
        self.assertEqual(status, "open")
        self.assertIn("parked: door door-001 open", said)

    def test_an_objective_out_of_time_before_it_was_held_is_spared_only_while_held(self):
        funded = self.fund(7200, -3600)  # deadline an hour ago
        self.pause(60)                   # paused a minute ago: it was already late
        self.assertEqual(core.out_of_time(funded), "deadline passed")
        self.assertEqual(self.plan()[0], "open")
        (self.root / "JUDGE" / "paused" / "obj-1.json").unlink()
        self.assertEqual(self.plan()[0], "killed")

    def test_resume_keeps_the_pause_off_the_clock(self):
        funded = self.fund(7200, -600)
        self.pause(6000)
        statement, signature = self.funder.files(*self.funder.act(core, "resume", core.now(), id="obj-1", pause_at=self.at(-6000)))
        args = argparse.Namespace(id="obj-1", by="JE", statement=statement, signature=signature)
        unsigned = argparse.Namespace(id="obj-1", by="JE", statement=None, signature=None)
        with mock.patch.object(core, "ROLE", "allocator"), mock.patch.object(core, "bd", return_value=(0, "")), \
                mock.patch.object(core, "limits", return_value={"wipCap": 6}), contextlib.redirect_stdout(io.StringIO()):
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                core.cmd_resume(unsigned)  # a resume in JE's name with no signature leaves it paused
            self.assertEqual(core.paused_ids(), ["obj-1"])
            core.cmd_resume(args)
        self.assertFalse((self.root / "JUDGE" / "paused" / "obj-1.json").exists())
        (ended,) = core.read_json(self.root / "JUDGE" / "pauses" / "obj-1.json")
        self.assertEqual((ended["paused_by"], ended["resumed_by"]), ("JE", "JE"))
        self.assertIsNone(core.out_of_time(funded))  # 100 of 120 minutes were paused
        self.assertEqual(self.plan()[0], "open")

    def test_a_held_objective_past_its_dollar_budget_is_still_killed(self):
        self.fund(600, 3600)
        self.pause(300)
        over = dict(metered=True, usd=5.0, tokens=0, events=1, unmetered_events=0, flagged=0)
        with mock.patch.object(core, "spent", return_value=over):
            status, _ = self.plan()
        self.assertEqual(status, "killed")
        self.assertEqual(core.status_of("obj-1")["kill_reason"], "dollar budget plus overrun margin exhausted")

    def test_a_held_objective_past_both_its_time_and_its_dollar_budget_is_killed_for_the_money(self):
        funded = self.fund(7200, -3600)  # deadline an hour ago
        self.pause(60)                   # held, and already late: time alone would spare it while held
        over = dict(metered=True, usd=5.0, tokens=0, events=1, unmetered_events=0, flagged=0)
        with mock.patch.object(core, "spent", return_value=over):
            self.assertEqual(core.out_of_time(funded), "deadline passed")
            status, _ = self.plan()
        self.assertEqual(status, "killed")
        self.assertEqual(core.status_of("obj-1")["kill_reason"], "dollar budget plus overrun margin exhausted")

    def spend_left(self, usd, last_ago_s, subs=()):
        """plan() with $usd spent of the $1 budget, the last session reported last_ago_s ago."""
        spend = dict(metered=True, usd=usd, tokens=0, events=1, unmetered_events=0, flagged=0)
        events = [dict(at=self.at(-last_ago_s), usd=usd)]
        out = io.StringIO()
        with mock.patch.object(core, "bd", return_value=(0, "")), mock.patch.object(core, "spent", return_value=spend), \
                mock.patch.object(core, "spend_events", return_value=events), \
                mock.patch.object(core, "submissions", return_value=list(subs)), mock.patch.object(core, "approval", return_value=None), contextlib.redirect_stdout(out):
            core.plan_objective("obj-1")
        return (core.status_of("obj-1") or {}).get("status")

    def test_an_objective_the_pool_can_no_longer_start_a_session_on_is_lost_once_quiet(self):
        self.fund(600, 3600)  # $1 budget; the margin would let it run to $1.20, the pool stops at $0.95
        self.assertEqual(self.spend_left(0.97, core.QUIET_SECONDS + 60), "killed")
        self.assertIn("dollar budget spent", core.status_of("obj-1")["kill_reason"])

    def test_it_is_not_lost_while_a_session_may_still_be_running(self):
        self.fund(600, 3600)
        self.assertEqual(self.spend_left(0.97, 60), "open")

    def test_it_is_not_lost_while_the_pool_could_still_start_a_session(self):
        self.fund(600, 3600)
        self.assertEqual(self.spend_left(0.90, core.QUIET_SECONDS + 60), "open")

    def test_it_is_not_lost_while_a_submission_waits_to_be_judged(self):
        self.fund(600, 3600)
        self.assertEqual(self.spend_left(0.97, core.QUIET_SECONDS + 60, subs=[dict(n=1, sha="a" * 40, at=self.at(-100))]), "open")

    def test_approving_a_door_again_keeps_the_first_approval_and_funding_doors_hold_nothing(self):
        funded = self.fund(7200, 3600, minutes=60)
        start, now = core.parse_time(funded["funded_at"]), datetime.datetime.now(datetime.timezone.utc)
        self.door(6000, approved_ago_s=5400)
        path = self.root / "BOARD" / "doors" / "door-001.json"
        before = core.read_json(path)
        with mock.patch.object(core, "ROLE", "allocator"), mock.patch.object(core, "bd", return_value=(0, {})) as bd, \
                contextlib.redirect_stdout(io.StringIO()) as said:
            core.cmd_approve_door(argparse.Namespace(door="door-001", by="someone else", statement=None, signature=None))
        self.assertIn("already approved by JE", said.getvalue())
        self.assertEqual(core.read_json(path), before)
        unparked = [c.args for c in bd.call_args_list if "kos-parked" in c.args]
        self.assertTrue(unparked, "a repeat approval still takes the parked label off the board")
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 600, delta=2)
        core.write_json(path, dict(before, atFunding=True, approved_at=self.at(0)))  # however its times read
        self.assertEqual(core.held_seconds("obj-1", start, now), 0)

    def test_pausing_a_paused_objective_is_refused_and_keeps_its_start(self):
        funded = self.fund(7200, -600)
        self.pause(6000)
        before = core.read_json(self.root / "JUDGE" / "paused" / "obj-1.json")
        with mock.patch.object(core, "ROLE", "allocator"), mock.patch.object(core, "bd", return_value=(0, "")), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as refused:
            core.cmd_pause(argparse.Namespace(id="obj-1", by="JE", statement=None, signature=None))
        self.assertEqual(refused.exception.code, 2)
        self.assertEqual(core.read_json(self.root / "JUDGE" / "paused" / "obj-1.json"), before)
        self.assertIsNone(core.out_of_time(funded))

    def test_an_approved_door_counts_only_while_it_was_open_and_overlaps_count_once(self):
        funded = self.fund(7200, 3600, minutes=60)
        start, now = core.parse_time(funded["funded_at"]), datetime.datetime.now(datetime.timezone.utc)
        self.door(6000, approved_ago_s=5400)  # open for ten minutes
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 600, delta=2)
        self.assertEqual(core.out_of_time(funded), "wall-clock budget plus overrun margin exhausted")
        core.write_json(self.root / "JUDGE" / "pauses" / "obj-1.json", [{"from": self.at(-5700), "to": self.at(-5100)}])
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 600, delta=2)  # an unsigned ended pause stops no clock
        core.write_json(self.root / "JUDGE" / "pauses" / "obj-1.json",
                        [self.funder.ended_pause(core, "obj-1", self.at(-5700), self.at(-5100))])
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 900, delta=2)  # 6000..5100, not 600 + 600
        core.write_json(self.root / "JUDGE" / "pauses" / "obj-1.json", [{"from": "not a time", "to": None}, {"to": self.at(0)}])
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 600, delta=2)  # unreadable holds stop nothing
        self.door(99999)  # a door dated before funding counts from funding, not before
        self.assertAlmostEqual(core.held_seconds("obj-1", start, now), 7200, delta=2)


class GatesTest(unittest.TestCase):
    """A bet may not change the files that grade, fund, sign or limit it."""

    def test_the_gates_are_protected_however_the_path_is_spelled(self):
        for path in ("kos/kos.py", "KOS/./Kos.py", "kos/install/gcp/startup.sh", "skills/standing-rules/SKILL.md",
                     "skills/skills.lock.json", "tests/test_kos_relay.py", "ops/allowed_signers", "AGENTS.md",
                     ".github/workflows/x.yml", "kos\\kos.py", "kos/limits.json"):
            self.assertTrue(core.protected_path(path), path)

    def test_ordinary_work_is_not_protected(self):
        for path in ("bets/x/check.py", "kos/README.md", "kos/kos2.py", "docs/kos/pool.py", "src/lib.rs", "tests/test_other.py"):
            self.assertFalse(core.protected_path(path), path)

    def test_a_submission_that_touches_a_gate_is_held_not_judged(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            work = tmp / "wt"
            git = lambda *a, cwd=work: subprocess.run(["git", *a], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()
            work.mkdir()
            git("init", "-q")
            git("config", "user.email", "t@t")
            git("config", "user.name", "t")
            (work / "kos").mkdir()
            (work / "kos" / "kos.py").write_text("a\n")
            (work / "ok.txt").write_text("a\n")
            git("add", "-A")
            git("commit", "-qm", "base")
            base = git("rev-parse", "HEAD")
            (work / "ok.txt").write_text("b\n")
            git("commit", "-qam", "fine")
            fine = git("rev-parse", "HEAD")
            git("mv", "kos/kos.py", "elsewhere.py")  # a rename out of a gate is still a change to it
            git("commit", "-qm", "gate")
            gate = git("rev-parse", "HEAD")
            check = tmp / "judge" / "checks" / "obj-1"
            check.mkdir(parents=True)
            (check / "check.py").write_text("print(1)\n")
            digest = core.check_digest(check, "true")
            funded = dict(id="obj-1", check_sha256=digest, objective=dict(how=dict(command="true")))
            names = []
            for sha in (fine, gate):
                run = tmp / ("run-" + sha[:6])
                run.mkdir()
                (run / "skill").mkdir()
                sub = dict(n=1, sha=sha, base=base, worktree="wt", agent="a")
                with mock.patch.object(core, "JUDGE", tmp / "judge"), mock.patch.object(core, "WORKTREES", tmp), \
                        mock.patch.object(core, "WORK", tmp):
                    names.append(core.prepare_run(funded, sub, run, "b"))
            self.assertIsNone(names[0])
            self.assertIn("protected files", names[1])
            self.assertIn("kos/kos.py", names[1])


if __name__ == "__main__":
    unittest.main()
