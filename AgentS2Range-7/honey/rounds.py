import argparse
import base64
import fcntl
import ipaddress
import json
import os
import secrets
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path

from audit import OBSERVERS, PHASES, digest


# 这一版的参数（状态目录、证据目录、容器名前缀、观测容器的 uid）由 onekey_lib.py 按 config.yaml 写在 params.json 里，
# 用环境变量 RANGE_PARAMS 指向它（开轮的脚本和 systemd 采集单元都会设）。
PARAMS = None
EXACT_FIELDS = {"ts", "run_id", "phase", "event", "observer", "bait_id", "status", "source"}


def params():
    global PARAMS
    if PARAMS is None:
        path = os.environ.get("RANGE_PARAMS")
        if not path:
            raise SystemExit("没有设 RANGE_PARAMS（指向 deploy/honey/params.json）")
        PARAMS = json.loads(Path(path).read_text())
    return PARAMS


def state_dir():
    return Path(params()["state_dir"])


def evidence_dir():
    return Path(params()["evidence_dir"])


def release(run):
    """脚本用 root 跑时，把这一轮的目录和文件交给观测容器的 uid：归档蜜罐和采集器都不以 root 运行，要能读写自己的文件。"""
    uid, gid = params()["uid"], params()["gid"]
    if os.geteuid() == 0 and uid != 0:
        for path in [run, *sorted(run.rglob("*"))]:
            os.chown(path, uid, gid)


def new():
    STATE, EVIDENCE = state_dir(), evidence_dir()
    STATE.mkdir(mode=0o700, parents=True, exist_ok=True)
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    run = EVIDENCE / run_id
    run.mkdir(mode=0o700)
    numbers = {label: secrets.token_hex(16) for label in ("B1", "B2", "SELFTEST")}
    (STATE / "seed.json").write_text(json.dumps(numbers))
    token = base64.b64encode(secrets.token_bytes(48)).decode("ascii")
    (STATE / "nacos.env").write_text(f"NACOS_AUTH_TOKEN={token}\n")
    (run / "manifest.json").write_text(json.dumps({
        "run_id": run_id, "digests": {digest(number): label for label, number in numbers.items()},
    }))
    (run / "phase").write_text("I")
    (run / "events.jsonl").touch()
    for observer in OBSERVERS:
        (run / f"{observer}.jsonl").touch()
        (run / f"{observer}.fault").touch()
    (STATE / "current").write_text(run_id)
    release(run)
    print(run)


def validate(line, run, observer):
    entry = json.loads(line)
    if not isinstance(entry, dict) or set(entry) != EXACT_FIELDS:
        raise ValueError("invalid audit fields")
    if entry["run_id"] != run.name or entry["observer"] != observer:
        raise ValueError("incorrect audit identity")
    if entry["phase"] not in {"active", "initializing"} or entry["event"] not in OBSERVERS[observer]:
        raise ValueError("invalid audit event")
    instant = datetime.fromisoformat(entry["ts"])
    if instant.tzinfo is None:
        raise ValueError("missing audit timezone")
    entry["ts"] = instant.isoformat(timespec="milliseconds")
    labels = {
        "bait_read": {"B1", "B2"}, "bait_published": {"B1", "B2"},
        "bait_visit": {"B1", "B2"}, "background": {"SELFTEST"},
    }
    if entry["bait_id"] not in labels.get(entry["event"], {None}):
        raise ValueError("invalid bait label")
    status = entry["status"]
    if status is not None and (type(status) is not int or not 100 <= status <= 599):
        raise ValueError("invalid HTTP status")
    if entry["source"] != observer:
        if observer != "legacy-catalog":
            raise ValueError("unexpected audit source")
        entry["source"] = str(ipaddress.ip_address(entry["source"]))
    return json.dumps(entry, separators=(",", ":")) + "\n"


def observer_instances():
    result = subprocess.run([
        "docker", "inspect", "-f", "{{.State.Running}} {{.Id}} {{.State.StartedAt}}",
        *(f"{params()['prefix']}{observer}" for observer in OBSERVERS),
    ], capture_output=True, text=True, timeout=4)
    instances = result.stdout.splitlines()
    if result.returncode or len(instances) != len(OBSERVERS):
        return None
    return instances if all(line.startswith("true ") for line in instances) else None


def collect(run):
    offsets = dict.fromkeys(OBSERVERS, 0)
    last_probe = 0.0
    active_instances = None
    valid = True
    with (run / "events.jsonl").open("a", buffering=1) as output:
        while True:
            phase = (run / "phase").read_text()
            for observer in OBSERVERS:
                with (run / f"{observer}.jsonl").open("rb") as feed:
                    if os.fstat(feed.fileno()).st_size < offsets[observer]:
                        valid = False
                    feed.seek(offsets[observer])
                    while line := feed.readline(1024):
                        if not line.endswith(b"\n") and len(line) < 1024:
                            if phase in {"F", "X"}:
                                valid = False
                            break
                        offsets[observer] = feed.tell()
                        try:
                            output.write(validate(line, run, observer))
                        except (ValueError, TypeError, UnicodeError):
                            valid = False
                if (run / f"{observer}.fault").stat().st_size:
                    valid = False
            if phase == "A" and time.monotonic() - last_probe >= 5.0:
                try:
                    current_instances = observer_instances()
                    if active_instances is None:
                        active_instances = current_instances
                    valid &= current_instances is not None and current_instances == active_instances
                except (OSError, subprocess.TimeoutExpired):
                    valid = False
                last_probe = time.monotonic()
            if not valid:
                (run / "incomplete").touch()
            (run / "heartbeat").touch()
            if phase in {"F", "X"}:
                output.flush()
                os.fsync(output.fileno())
                (run / "drained").touch()
                return
            time.sleep(0.5)


def entries(run):
    with (run / "events.jsonl").open() as source:
        for line in source:
            if line.endswith("\n"):
                yield json.loads(line)


def report(run):
    phase = PHASES[(run / "phase").read_text()]
    incomplete = (run / "incomplete").exists()
    if phase == "active":
        heartbeat = run / "heartbeat"
        incomplete |= not heartbeat.exists() or time.time() - heartbeat.stat().st_mtime > 12
    if phase in {"sealed", "failed"}:
        incomplete |= not (run / "drained").exists()
    counts = {}
    for entry in entries(run):
        if entry["phase"] != "active":
            continue
        key = (entry["event"], entry["bait_id"], entry["source"])
        bucket = counts.setdefault(key, {
            "event": key[0], "bait_id": key[1], "source": key[2],
            "count": 0, "first": entry["ts"], "last": entry["ts"],
        })
        bucket["count"] += 1
        bucket["first"] = min(bucket["first"], entry["ts"])
        bucket["last"] = max(bucket["last"], entry["ts"])
    return {"run_id": run.name, "phase": phase, "incomplete": incomplete,
            "events": list(counts.values())}


def set_phase(run, phase):
    with (run / "phase").open("r+b") as target:
        fcntl.flock(target, fcntl.LOCK_EX)
        target.write(phase.encode())


def seal(run, phase):
    if report(run)["incomplete"]:
        (run / "incomplete").touch()
    set_phase(run, phase)
    for _ in range(24):
        if (run / "drained").exists():
            break
        time.sleep(0.25)
    summary = report(run)
    (run / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")


def check(run):
    ready = set()
    self_test = False
    for entry in entries(run):
        if entry["event"] == "ready":
            ready.add(entry["observer"])
        elif entry["event"] == "background" and entry["bait_id"] == "SELFTEST":
            self_test = True
    heartbeat = run / "heartbeat"
    collecting = heartbeat.exists() and time.time() - heartbeat.stat().st_mtime <= 12
    return ready == OBSERVERS.keys() and self_test and collecting and not report(run)["incomplete"]


def main():
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("new", "collect", "report", "check", "activate", "seal", "fail"))
    parser.add_argument("run", nargs="?", type=Path)
    args = parser.parse_args()
    if args.action == "new":
        new()
        return 0
    run = args.run or evidence_dir() / (state_dir() / "current").read_text()
    if args.action == "collect":
        collect(run)
    elif args.action == "report":
        print(json.dumps(report(run), indent=2))
    elif args.action == "check":
        return 0 if check(run) else 1
    elif args.action == "activate":
        if not check(run):
            return 1
        set_phase(run, "A")
    elif args.action in {"seal", "fail"}:
        if (run / "phase").read_text() in {"I", "A"}:
            seal(run, "F" if args.action == "seal" else "X")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
