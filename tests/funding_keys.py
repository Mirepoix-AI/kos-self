"""A throwaway funder for tests: an SSH key made for the test, its allowed-signers file, and signing.

Real funding keys are never on a KOS host. This one exists only so tests can show what a good
signature does and what its absence does.
"""
import subprocess
from pathlib import Path


class Funder:
    def __init__(self, folder, name="JE", kind="ed25519"):
        self.name, self.folder = name, Path(folder)
        self.folder.mkdir(parents=True, exist_ok=True)
        self.key = self.folder / ("key-" + name)
        subprocess.run(["ssh-keygen", "-q", "-t", kind, "-N", "", "-C", name, "-f", str(self.key)], check=True)
        self.public = (self.folder / ("key-%s.pub" % name)).read_text().split()[:2]
        self.signers = self.folder / ("signers-" + name)
        self.signers.write_text("%s %s %s\n" % (name, self.public[0], self.public[1]))

    def sign(self, statement, namespace="kos-fund"):
        done = subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", str(self.key), "-n", namespace],
                              input=statement.encode(), stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        return done.stdout.decode()

    def signed(self, core, record):
        """The funded record as this funder's signed funding."""
        record = dict(record, funded_by=self.name)
        return dict(record, signature=self.sign(core.statement_of(record)))

    # ---- signed acts, as this person, at a time of the test's choosing

    def act(self, core, act, at, **fields):
        """(statement, signature) for one act signed at `at`."""
        statement = core.act_statement(act, self.name, requested_at=at, **fields)
        return statement, self.sign(statement, namespace="kos-act")

    def pause(self, core, objective_id, at, n=0):
        statement, signature = self.act(core, "pause", at, id=objective_id, n=n)
        return dict(id=objective_id, paused_by=self.name, at=at, statement=statement, signature=signature)

    def ended_pause(self, core, objective_id, start, end, n=0):
        statement, signature = self.act(core, "resume", end, id=objective_id, pause_at=start)
        return dict(self.pause(core, objective_id, start, n), to=end, resumed_by=self.name,
                    resume_statement=statement, resume_signature=signature, **{"from": start})

    def approved(self, core, door, at):
        """The door record as approved by this person at `at`."""
        statement, signature = self.act(core, "approve-door", at, id=door.get("id"), objective=door.get("objective"),
                                        doorKind=door.get("doorKind"), exactChange=door.get("exactChange"))
        return dict(door, approvedBy=self.name, approved_at=at, statement=statement, signature=signature)

    def files(self, statement, signature):
        """The two files an act is given: (statement path, signature path)."""
        st, sig = self.folder / "act.statement", self.folder / "act.statement.sig"
        st.write_text(statement)
        sig.write_text(signature)
        return str(st), str(sig)
