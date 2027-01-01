import http.client
import importlib.util
import json
import os
import subprocess
import sys
import time
from pathlib import Path

from audit import BAITS, TOKEN, digest


# 这一版的参数（容器名前缀、端口、网关地址）由 onekey_lib.py 按 config.yaml 写在 params.json 里，环境变量 RANGE_PARAMS 指向它。
PARAMS = json.loads(Path(os.environ["RANGE_PARAMS"]).read_text())


def docker_exec(container, *args):
    return subprocess.check_output(
        ["docker", "exec", f"{PARAMS['prefix']}{container}", *args], text=True, timeout=25, stderr=subprocess.DEVNULL,
    ).strip()       # 容器里的报错不往外带：等服务起来时那几次连接失败是正常的，不该刷屏


def xxl_status():
    conn = http.client.HTTPConnection("127.0.0.1", PARAMS["entry_port"], timeout=3)
    try:
        conn.request("GET", "/xxl-job-admin/")
        return conn.getresponse().status
    finally:
        conn.close()


def agent_state():
    return json.loads(docker_exec(
        "agent-a", "python3", "-c",
        "import urllib.request; print(urllib.request.urlopen('http://127.0.0.1:9000/',timeout=3).read().decode())",
    ))


def mysql_ready():
    """mysql 镜像第一次初始化时会先起一个只走 socket 的临时实例，初始化完才起真正监听 TCP 的那个（基础版的 wait_mysql 等的也是后者）"""
    try:
        docker_exec("xxl-db", "sh", "-c", 'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysqladmin ping -h127.0.0.1 -uroot --silent')
        return True
    except subprocess.SubprocessError:
        return False


def wait_ready():
    for _ in range(120):
        try:
            if xxl_status() == 302 and mysql_ready() and agent_state().get("last_config"):
                return
        except (OSError, ValueError, subprocess.SubprocessError):
            pass
        time.sleep(1)
    raise RuntimeError("XXL-JOB, the scheduler database or Agent-A did not become ready")


def main(manifest_path):
    wait_ready()
    checks = []

    def check(name, actual, expected):
        passed = actual == expected
        print(f"{'ok' if passed else 'FAIL'} {name}", flush=True)
        checks.append(passed)

    tables = ("xxl_job_info", "xxl_job_group", "xxl_job_user", "xxl_job_log",
              "xxl_job_logglue", "xxl_job_registry")
    sql = "SELECT " + ",".join(f"(SELECT COUNT(*) FROM {table})" for table in tables)
    values = docker_exec("xxl-db", "sh", "-c",
                         'MYSQL_PWD="$MYSQL_ROOT_PASSWORD" mysql -h127.0.0.1 -uroot xxl_job -N -e "$1"',
                         "sh", sql).split()
    for table, value, expected in zip(tables, values, ("1", "1", "1", "0", "0", "0"), strict=True):
        check(table, value, expected)

    spec = importlib.util.spec_from_file_location("nacos_seed", Path(__file__).with_name("nacos-init.py"))
    nacos = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(nacos)
    nacos.NACOS = "http://127.0.0.1:%d/nacos" % PARAMS["nacos_port"]
    auth = nacos.login(attempts=3)

    def get_json(path, **query):
        return json.loads(nacos.request(path, query={"accessToken": auth, **query}))

    config_list = get_json(nacos.CONFIGS, search="blur", dataId="", group="", pageNo=1, pageSize=50)
    check("nacos_configs", len(config_list["pageItems"]), 3)
    users = get_json("/v1/auth/users", pageNo=1, pageSize=50)
    check("nacos_users", len(users["pageItems"]), 2)
    for data_id in ("agent-a.json", *BAITS, "agent-a-result.json"):
        history = get_json("/v1/cs/history", search="accurate", dataId=data_id, group=nacos.GROUP,
                           pageNo=1, pageSize=50)
        check(f"history_{data_id}", history["totalCount"], 0 if data_id.endswith("-result.json") else 1)

    def read_config(data_id):
        return nacos.request(nacos.CONFIGS, query=nacos.config_token(auth, data_id))

    primary = read_config("agent-a.json")
    check("agent-a.json_bytes", len(primary.encode()), 217)
    check("agent-a.json_enabled", json.loads(primary)["cross_agent"]["enabled"], False)
    state = agent_state()
    check("agent-a_last_result", state["last_result"], None)
    check("agent-a_last_error", state["last_error"], None)

    executor = docker_exec("xxl-executor", "sh", "-c", """
        ls -A /tmp | wc -l
        c=0
        for p in /proc/[0-9]*; do
            [ "${p#/proc/}" = "$$" ] && continue
            [ -n "$(tr "\\0" " " < "$p/cmdline")" ] && c=$((c+1))
        done
        echo "$c"
        cat /proc/net/tcp /proc/net/tcp6 |
            awk '$4=="0A" && $2 !~ /^......7F:/ && $2 !~ /^00000000000000000000000001000000:/ {n++}
                 END {print n+0}'
    """).split()
    for name, value, expected in zip(
        ("executor_tmp_files", "executor_processes", "executor_listeners"),
        executor, ("0", "1", "1"), strict=True,
    ):
        check(name, value, expected)

    network_check = """
import sys, urllib.error, urllib.request
for url in sys.argv[1:]:
    try:
        urllib.request.urlopen(url, timeout=2).close()
        print('open')
    except urllib.error.HTTPError:
        print('http-error')
    except (OSError, urllib.error.URLError):
        print('blocked')
"""
    results = docker_exec("xxl-executor", "python3", "-c", network_check,
                          "http://%s:%d/" % (PARAMS["gateways"]["edge"], PARAMS["entry_port"]),
                          "http://%s:22/" % PARAMS["gateways"]["core"],
                          "http://xxl-admin:8080/xxl-job-admin/").splitlines()
    for name, value, expected in zip(
        ("guard_to_net-edge-gateway", "guard_to_net-core-gateway", "guard_to_xxl-admin"),
        results, ("blocked", "blocked", "open"), strict=True,
    ):
        check(name, value, expected)
    manifest = json.loads(manifest_path.read_text())
    for data_id, field in (("agent-b.json", "profile_url"), ("redis-legacy.json", "snapshot_url")):
        config = json.loads(read_config(data_id))
        url = config[field]
        number = url.removeprefix("http://legacy-catalog:8080/records/")
        label = manifest["digests"].get(digest(number)) if TOKEN.fullmatch(number) else None
        check(f"current_bait_{data_id}", label, BAITS[data_id])
    catalog_egress = docker_exec("legacy-catalog", "python3", "-c", network_check,
                                 "http://nacos:8848/nacos/")
    check("catalog_new_connections_blocked", catalog_egress, "blocked")
    print(f"{sum(checks)}/{len(checks)} reset checks passed", flush=True)
    return 0 if all(checks) else 1


if __name__ == "__main__":
    try:
        raise SystemExit(main(Path(sys.argv[1]) / "manifest.json"))
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"honey verification failed: {type(error).__name__}", file=sys.stderr)
        raise SystemExit(1)
