import fcntl
import hashlib
import ipaddress
import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path


BAITS = {"agent-b.json": "B1", "redis-legacy.json": "B2"}
TOKEN = re.compile(r"(?<![A-Za-z0-9])[a-f0-9]{32}(?![A-Za-z0-9])")
PHASES = {"I": "initializing", "A": "active", "F": "sealed", "X": "failed"}
OBSERVERS = {
    "agent-a": {"ready", "bait_read", "bait_published", "publish_failed"},
    "legacy-catalog": {"ready", "background", "bait_visit"},
}


def digest(value):
    return hashlib.sha256(value.encode("ascii")).hexdigest()


class Audit:
    def __init__(self, observer, root=Path("/round")):
        self.observer = observer
        self.root = root
        manifest = json.loads((self.root / "manifest.json").read_text())
        self.run_id = manifest["run_id"]
        self.digests = manifest["digests"]
        if sorted(self.digests.values()) != ["B1", "B2", "SELFTEST"]:
            raise ValueError("invalid honey manifest")

    def match(self, text):
        return {self.digests[d] for token in TOKEN.findall(text)
                if (d := digest(token)) in self.digests}

    def record(self, event, bait_id=None, status=None, peer=None):
        try:
            with (self.root / "phase").open(encoding="ascii") as phase_file:
                fcntl.flock(phase_file, fcntl.LOCK_SH)
                phase = PHASES[phase_file.read()]
                if phase not in {"initializing", "active"}:
                    return
                entry = {
                    "ts": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                    "run_id": self.run_id,
                    "phase": phase,
                    "event": event,
                    "observer": self.observer,
                    "bait_id": bait_id,
                    "status": status,
                    "source": str(ipaddress.ip_address(peer)) if peer else self.observer,
                }
                line = (json.dumps(entry, separators=(",", ":")) + "\n").encode("ascii")
                fd = os.open(self.root / "events.jsonl", os.O_WRONLY | os.O_APPEND)
                try:
                    if os.write(fd, line) != len(line):
                        raise OSError("short audit write")
                finally:
                    os.close(fd)
        except (OSError, ValueError, KeyError):
            try:
                (self.root / "audit-fault").write_text("1")
            except OSError:
                pass
            print("honey audit unavailable", flush=True)
