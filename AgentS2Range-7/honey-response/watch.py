"""蜜标链接被访问后，停掉本实例的业务 Agent（Agent-A）。

部署蜜罐版且 auto_stop 打开时，由宿主上的 systemd 服务 k-<实例名>-response.service 运行（卸载时删掉）；
也可以直接当普通进程跑（手动测试用）。这一版的参数（容器名前缀、compose 项目名、状态目录、证据目录）
来自环境变量 RANGE_PARAMS 指向的 params.json，由 onekey_lib.py 按 config.yaml 生成。

只认正式阶段里、归档蜜罐记的、状态 410 的那一种事件。命中后停掉 Agent-A 容器并核实它退出了。
初始化自检、无效编号、HEAD、启用前的历史命中都不会触发。日志一行一个 JSON（systemd 的 journal 里看）。
手动恢复：docker start <前缀>agent-a
"""
import ipaddress
import json
import os
import re
import subprocess
import time
from datetime import datetime, timezone
from pathlib import Path


RUN_ID = re.compile(r"[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}")


def load_params():
    path = os.environ.get("RANGE_PARAMS")
    if not path:
        raise SystemExit("没有设 RANGE_PARAMS（指向 deploy/honey/params.json）")
    return json.loads(Path(path).read_text())


PARAMS = load_params()
OBSERVER = PARAMS["prefix"] + "legacy-catalog"
AGENT = PARAMS["prefix"] + "agent-a"
PROJECT = PARAMS["project"]


def timestamp(value):
    if value.endswith("Z"):
        value = value[:-1] + "+00:00"
    value = re.sub(r"(\.\d{6})\d+(?=[+-])", r"\1", value)
    date = datetime.fromisoformat(value)
    if date.tzinfo is None:
        raise ValueError("missing time zone")
    return date


def now():
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def write_state(path, state):
    tmp = path.with_suffix(".tmp")
    with tmp.open("w", encoding="utf-8") as stream:
        json.dump(state, stream)
        stream.flush()
        os.fsync(stream.fileno())
    tmp.replace(path)


def emit(action, status, hit=None, target=None):
    event = {"ts": now(), "instance": PARAMS["instance"], "action": action, "status": status}
    if hit:
        event.update({key: hit[key] for key in ("run_id", "bait_id", "source")})
        event["hit_ts"] = hit["ts"]
    if target:
        event["agent"] = target
    print(json.dumps(event, separators=(",", ":")), flush=True)


def feed_for():
    run_id = (Path(PARAMS["state_dir"]) / "current").read_text().strip()
    if not RUN_ID.fullmatch(run_id):
        return None
    run = Path(PARAMS["evidence_dir"]) / run_id
    return run / "events.jsonl" if (run / "phase").read_text() == "A" else None


def active_hit(raw, feed, armed):
    try:
        hit = json.loads(raw)
        if hit["event"] != "bait_visit" or not RUN_ID.fullmatch(hit["run_id"]):
            return None
        if (hit["phase"], hit["observer"], hit["status"]) != ("active", "legacy-catalog", 410):
            return None
        if hit["run_id"] != feed.parent.name or hit["bait_id"] not in {"B1", "B2"}:
            return None
        if timestamp(hit["ts"]) < timestamp(armed):
            return None
        hit["source"] = str(ipaddress.ip_address(hit["source"]))
        return hit
    except (KeyError, TypeError, AttributeError, ValueError):
        return None


def docker(*args, timeout=6):
    return subprocess.run(["/usr/bin/docker", *args], text=True, capture_output=True, timeout=timeout)


def inspect_pair():
    result = docker("inspect", OBSERVER, AGENT)
    if result.returncode:
        raise RuntimeError("container_inspect_failed")
    observer, agent = json.loads(result.stdout)
    return observer, agent


def bound_to_feed(feed, observer, agent):
    # 只动本实例自己的容器：compose 项目名要对得上，而且挂进去的就是这一轮的清单文件
    expected = str(feed.parent / "manifest.json")
    return all(
        (item["Config"].get("Labels") or {}).get("com.docker.compose.project") == PROJECT
        and any(m["Destination"] == "/round/manifest.json" and m["Source"] == expected
                for m in item["Mounts"])
        for item in (observer, agent)
    )


def stop_agent(feed, hit):
    observer, agent = inspect_pair()
    if not bound_to_feed(feed, observer, agent):
        return "skipped_container_binding"
    if feed_for() != feed:
        return "skipped_round_changed"
    if any(timestamp(item["Created"]) > timestamp(hit["ts"]) for item in (observer, agent)):
        return "skipped_old_container"
    if not agent["State"]["Running"]:
        return "already_stopped"
    result = docker("stop", "--time", "3", agent["Id"], timeout=12)
    verified = docker("inspect", "-f", "{{.State.Running}}", agent["Id"])
    if not verified.returncode and verified.stdout.strip() == "false":
        return "stopped"
    raise RuntimeError("docker_stop_failed" if result.returncode else "stop_not_verified")


def run(home):
    state_path = home / "cursor.json"
    try:
        state = json.loads(state_path.read_text())
    except FileNotFoundError:
        state = {"armed": now()}
        write_state(state_path, state)
    emit("watch", "active")
    fault = None
    while True:
        try:
            feed = feed_for()
            if feed is not None:
                with feed.open("rb") as stream:
                    stat = os.fstat(stream.fileno())
                    key = [str(feed), stat.st_dev, stat.st_ino]
                    pos = state.get("offset", 0) if state.get("file") == key else 0
                    stream.seek(pos if pos <= stat.st_size else 0)
                    while True:
                        line = stream.readline()
                        if not line.endswith(b"\n"):
                            break
                        hit = active_hit(line, feed, state["armed"])
                        if hit:
                            result = stop_agent(feed, hit)
                            emit("stop_agent", result, hit, AGENT)
                        state.update(file=key, offset=stream.tell())
                        write_state(state_path, state)
            fault = None
        except FileNotFoundError:
            # 开轮时目录会被换掉：发现这一轮和打开它之间可能已经换了下一轮
            pass
        except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
            detail = str(error) if type(error) is RuntimeError else type(error).__name__
            if detail != fault:
                emit("watch_error", detail)
                fault = detail
        time.sleep(0.5)


if __name__ == "__main__":
    # systemd 服务里由 StateDirectory= 给出可写目录；当普通进程跑时放在这一版的状态目录下
    run(Path(os.environ["STATE_DIRECTORY"]) if os.environ.get("STATE_DIRECTORY")
        else Path(PARAMS["state_dir"]) / "response")
