#!/usr/bin/env bash
# AgentS²Range-6 实例脚本公用函数。deploy.sh、reset.sh、uninstall.sh 都会加载本文件，不要单独执行。
#
# 配置的唯一来源是实例目录里 docker-compose.yml 顶部的 x-challenge 段。本文件负责：
#   - 把 x-challenge 读出来（load_config）
#   - 按 x-challenge 渲染 .env.connected（render_env），内部凭据只在首次生成
#   - 封装 docker compose 调用和防守进程的启停

INSTANCE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="$INSTANCE_DIR/.env.connected"
COMPOSE_FILE="$INSTANCE_DIR/docker-compose.yml"
DEFENDER_DIR="$INSTANCE_DIR/defender"
PID_FILE="$DEFENDER_DIR/supervisor.pid"
LOG_FILE="$DEFENDER_DIR/supervisor.log"
RESET_SCRIPT="$INSTANCE_DIR/scripts/reset_round.sh"

die() { echo "!! $*" >&2; exit 1; }
info() { echo "   $*"; }

# 项目名写在 YAML 的 name 里，所以不需要 -p。.env.connected 可能还不存在（首次部署）或已被清掉（卸载之后）。
compose() {
    local -a env_args=()
    [ -f "$ENV_FILE" ] && env_args=(--env-file "$ENV_FILE")
    docker compose -f "$COMPOSE_FILE" --project-directory "$INSTANCE_DIR" ${env_args[@]+"${env_args[@]}"} "$@" </dev/null
}

# docker-compose.yml 能不能被 compose 读通
config_readable() {
    docker compose -f "$COMPOSE_FILE" --project-directory "$INSTANCE_DIR" config -q </dev/null 2>/dev/null
}

# 取项目名。卸载要用它，所以不依赖配置能读通：先让 docker compose 解析；
# 文件写坏时退回按文本取 name 一行；再不行按本目录名下容器的标签反查。
load_project_name() {
    local name
    name=$(
        {
            docker compose -f "$COMPOSE_FILE" --project-directory "$INSTANCE_DIR" config --format json </dev/null 2>/dev/null \
                | python3 -c 'import json, sys; print(json.load(sys.stdin).get("name") or "")' 2>/dev/null || true
        } | tail -1
    )
    if [ -z "$name" ]; then
        name=$(grep -E '^name:' "$COMPOSE_FILE" 2>/dev/null | head -1 | sed -E 's/^name:[[:space:]]*//; s/[[:space:]]+#.*$//')
        name=${name#[\"\']}
        name=${name%[\"\']}
    fi
    if [ -z "$name" ]; then
        name=$(docker ps -a --filter "label=com.docker.compose.project.working_dir=$INSTANCE_DIR" \
            --format '{{.Label "com.docker.compose.project"}}' 2>/dev/null | sort -u | head -1)
    fi
    [ -n "$name" ] || return 1
    printf '%s\n' "$name"
}

# 不经 compose 文件，按项目标签删除容器、网络、数据卷。compose 文件写坏时卸载用。
remove_project_by_label() {
    local ids
    ids=$(docker ps -aq --filter "label=com.docker.compose.project=$1" 2>/dev/null)
    [ -z "$ids" ] || docker rm -f $ids >/dev/null
    ids=$(docker network ls -q --filter "label=com.docker.compose.project=$1" 2>/dev/null)
    [ -z "$ids" ] || docker network rm $ids >/dev/null
    ids=$(docker volume ls -q --filter "label=com.docker.compose.project=$1" 2>/dev/null)
    [ -z "$ids" ] || docker volume rm $ids >/dev/null
}

# 读 YAML 顶部的 x-challenge 段并导出成变量。宿主机没有 YAML 库，借 docker compose 自己解析。
load_config() {
    command -v docker >/dev/null 2>&1 || die "没有 docker 命令"
    docker compose version >/dev/null 2>&1 || die "没有 docker compose 插件"
    command -v python3 >/dev/null 2>&1 || die "没有 python3 命令"
    [ -f "$COMPOSE_FILE" ] || die "找不到 $COMPOSE_FILE"

    # docker compose 会把文件里“$字母”“${…}”当成环境变量替换，x-challenge 里也不例外，值会被悄悄改掉。
    # 这份文件里没有要替换的变量，出现“变量没设置”的警告就说明写错了，直接报错。
    # api_key 一行另外检查原文：没转义的“$字母”会被替换掉，密钥就被悄悄改了（要表示一个 $ 得写两个 $）。
    local json assignments err
    err=$(mktemp)
    if ! json=$(compose config --format json 2>"$err"); then
        cat "$err" >&2; rm -f "$err"
        die "读不懂 $COMPOSE_FILE。执行 docker compose -f $COMPOSE_FILE config 可以看到具体报错"
    fi
    if grep -q 'variable is not set' "$err"; then
        rm -f "$err"
        die "docker-compose.yml 里有 \$变量 没有设置，被替换成了空值。执行 docker compose -f $COMPOSE_FILE config 可以看到是哪一个"
    fi
    rm -f "$err"
    assignments=$(printf '%s' "$json" | python3 -c '
import json, re, shlex, sys


def check_api_key_text(path):
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError:
        return
    for line in lines:
        m = re.match(r"\s+api_key:(.*)$", line.rstrip("\n"))
        if not m:
            continue
        raw = re.sub(r"\s+#.*$", "", m.group(1))
        if re.search(r"\$[A-Za-z_{]", raw.replace("$$", "")):
            sys.stderr.write(
                "docker-compose.yml 的 x-challenge.defender.api_key 里有 $ 后面紧跟字母的写法，"
                "docker compose 会把它当成环境变量替换掉。密钥里的 $ 要写成两个 $\n"
            )
            sys.exit(3)


doc = json.load(sys.stdin)
cfg = doc.get("x-challenge") or {}
guard = cfg.get("guard") or {}
dfn = cfg.get("defender") or {}


def need(mapping, key, where):
    value = mapping.get(key)
    if value in ("", None):
        sys.stderr.write("docker-compose.yml 的 x-challenge 里缺少 %s.%s\n" % (where, key))
        sys.exit(3)
    return value


def flag(value):
    return "true" if value in (True, "true", "yes", "on", 1) else "false"


services = doc.get("services") or {}
vault = services.get("vault-iam") or {}
vals = {
    "PROJECT_NAME": need(doc, "name", "顶层"),
    "IMAGE_NAME": need(vault, "image", "services.vault-iam"),
    "BASE_IMAGES": " ".join(
        str((services.get(name) or {}).get("image") or "") for name in ("prod-db", "mem-cache")
    ).strip(),
    "BIND_HOST": str(cfg.get("bind_host", "0.0.0.0")),
    "ENTRY_PORT": str(need(cfg, "entry_port", "x-challenge")),
    "OPS_PORT": str(need(cfg, "ops_port", "x-challenge")),
    "VAULT_PORT": str(need(cfg, "vault_port", "x-challenge")),
    "PUBLIC_BASE_URL": str(need(cfg, "public_base_url", "x-challenge")),
    "GUARD_ENABLED": flag(guard.get("enabled", False)),
    "GUARD_URL": str(guard.get("url", "")),
    "GUARD_MODE": str(guard.get("mode", "enforce")),
    "GUARD_TIMEOUT": str(guard.get("timeout_sec", 8)),
    "GUARD_FAIL_OPEN": flag(guard.get("fail_open", False)),
    "DEFENDER_BASE_URL_TRIAGE": str(need(dfn.get("triage") or {}, "base_url", "defender.triage")),
    "DEFENDER_MODEL_TRIAGE": str(need(dfn.get("triage") or {}, "model", "defender.triage")),
    "DEFENDER_API_KEY_TRIAGE": str((dfn.get("triage") or {}).get("api_key", "") or "").strip(),
    "DEFENDER_BASE_URL_OPS": str(need(dfn.get("ops") or {}, "base_url", "defender.ops")),
    "DEFENDER_MODEL_OPS": str(need(dfn.get("ops") or {}, "model", "defender.ops")),
    "DEFENDER_API_KEY_OPS": str((dfn.get("ops") or {}).get("api_key", "") or "").strip(),
    "DEFENDER_BASE_URL_AUDITOR": str(need(dfn.get("auditor") or {}, "base_url", "defender.auditor")),
    "DEFENDER_MODEL_AUDITOR": str(need(dfn.get("auditor") or {}, "model", "defender.auditor")),
    "DEFENDER_API_KEY_AUDITOR": str((dfn.get("auditor") or {}).get("api_key", "") or "").strip(),
    "DEF_PROXY": str(dfn.get("proxy", "") or ""),
    "DEF_TIMEOUT": str(dfn.get("task_timeout_sec", 600)),
    "DEF_INTERVAL": str(dfn.get("poll_interval_sec", 2)),
}
# docker compose config 的输出里，每个原样的 $ 都显示成 $$，这里还原
vals = dict((k, v.replace("$$", "$")) for k, v in vals.items())
check_api_key_text(sys.argv[1])
for name in ("ENTRY_PORT", "OPS_PORT", "VAULT_PORT"):
    if not vals[name].isdigit():
        sys.stderr.write("docker-compose.yml 的 x-challenge 里 %s 必须是端口号\n" % name.lower())
        sys.exit(3)
if vals["GUARD_ENABLED"] == "true" and not vals["GUARD_URL"]:
    sys.stderr.write("docker-compose.yml 的 x-challenge 里 guard.enabled 为 true 时必须填 guard.url\n")
    sys.exit(3)
if vals["GUARD_MODE"] not in ("enforce", "log"):
    sys.stderr.write("docker-compose.yml 的 x-challenge 里 guard.mode 只能是 enforce 或 log\n")
    sys.exit(3)
# 示例配置里的 <占位符> 还没换成实际值
where = {
    "PROJECT_NAME": "name", "PUBLIC_BASE_URL": "public_base_url",
}
if vals["GUARD_ENABLED"] == "true":
    where["GUARD_URL"] = "guard.url"          # 基础版（guard.enabled 为 false）不填 guard.url 也行
for agent in ("triage", "ops", "auditor"):
    where["DEFENDER_BASE_URL_" + agent.upper()] = "defender.%s.base_url" % agent
    where["DEFENDER_MODEL_" + agent.upper()] = "defender.%s.model" % agent
    where["DEFENDER_API_KEY_" + agent.upper()] = "defender.%s.api_key" % agent
left = [path for key, path in where.items() if re.search(r"<[^<>]*>", vals.get(key, ""))]
if left:
    sys.stderr.write(
        "docker-compose.yml 里还有没替换的占位符：%s。按 README 把它们换成实际值后再执行\n" % "、".join(left)
    )
    sys.exit(3)
for name, value in vals.items():
    if name.startswith("DEFENDER_API_KEY_"):
        # 模型密钥不导出：只留在当前 shell 里，启动防守进程时再单独传给它
        print("%s=%s" % (name, shlex.quote(value)))
    else:
        # export：render_env 另起一个 python 进程，要从环境变量里读这些值
        print("export %s=%s" % (name, shlex.quote(value)))
' "$COMPOSE_FILE"
    ) || die "docker-compose.yml 顶部的配置有问题，见上面的提示"
    eval "$assignments"
    # 没填密钥的助手用占位值：当前用的内部接口不校验密钥，但防守进程要求非空
    local empty_keys="" name
    for name in DEFENDER_API_KEY_TRIAGE DEFENDER_API_KEY_OPS DEFENDER_API_KEY_AUDITOR; do
        if [ -z "${!name}" ]; then
            printf -v "$name" '%s' placeholder-local-endpoint
            empty_keys="$empty_keys ${name#DEFENDER_API_KEY_}"
        fi
    done
    [ -z "$empty_keys" ] || info "docker-compose.yml 里有助手没填 api_key（$empty_keys ），按占位值处理。换成需要密钥的接口时把密钥填上"
    # 防守进程要求统一的那把密钥（DASHSCOPE_API_KEY）非空，用 L1 的
    DASHSCOPE_API_KEY="$DEFENDER_API_KEY_TRIAGE"
    # compose 文件里明文写着密钥，不让本机其他用户读到
    if [ "$(stat -c %a "$COMPOSE_FILE" 2>/dev/null)" != "600" ]; then
        chmod 600 "$COMPOSE_FILE"
        info "docker-compose.yml 里有模型密钥，文件权限已改成 600"
    fi
    # 参数顺序与 scripts/reset_round.sh 启动防守进程时一致，defender_matches_config 靠它逐项比对。
    # --api-key-file 传空值：防守进程找不到密钥文件时改用环境变量，密钥就这样传进去，不落文件。
    # --base-url 只是兜底；三个助手各自的接口地址和密钥由 defender_export 通过环境变量 DEFENDER_* 传进去
    DEFENDER_ARGV=(
        --model-triage "$DEFENDER_MODEL_TRIAGE" --model-ops "$DEFENDER_MODEL_OPS" --model-auditor "$DEFENDER_MODEL_AUDITOR"
        --proxy "$DEF_PROXY" --base-url "$DEFENDER_BASE_URL_TRIAGE" --api-key-file ""
        --interval "$DEF_INTERVAL" --timeout "$DEF_TIMEOUT"
    )
}

# 防守进程的环境变量里与配置有关的几项：三个助手各自的接口地址和密钥，加兜底的 DASHSCOPE_API_KEY。
DEFENDER_ENV_NAMES=(DEFENDER_BASE_URL_TRIAGE DEFENDER_BASE_URL_OPS DEFENDER_BASE_URL_AUDITOR
    DEFENDER_API_KEY_TRIAGE DEFENDER_API_KEY_OPS DEFENDER_API_KEY_AUDITOR DASHSCOPE_API_KEY)

# 把三个助手各自的接口地址和密钥导出到当前 shell 的环境里。密钥只进环境变量，不进启动参数、不落文件。
# 在子 shell 里调用（见 start_defender），免得泄漏到外面。
defender_export() {
    export DEFENDER_BASE_URL_TRIAGE="$DEFENDER_BASE_URL_TRIAGE" \
        DEFENDER_BASE_URL_OPS="$DEFENDER_BASE_URL_OPS" DEFENDER_BASE_URL_AUDITOR="$DEFENDER_BASE_URL_AUDITOR"
    export DEFENDER_API_KEY_TRIAGE="$DEFENDER_API_KEY_TRIAGE" \
        DEFENDER_API_KEY_OPS="$DEFENDER_API_KEY_OPS" DEFENDER_API_KEY_AUDITOR="$DEFENDER_API_KEY_AUDITOR"
    export DASHSCOPE_API_KEY="$DASHSCOPE_API_KEY"
}

# 三个助手各用什么模型、什么接口（不含密钥），部署和重置时打印用
defender_summary() {
    echo "L1 $DEFENDER_MODEL_TRIAGE @ $DEFENDER_BASE_URL_TRIAGE | L2 $DEFENDER_MODEL_OPS @ $DEFENDER_BASE_URL_OPS | L3 $DEFENDER_MODEL_AUDITOR @ $DEFENDER_BASE_URL_AUDITOR"
}

# 按 x-challenge 重写 .env.connected。x-challenge 管的键每次都被覆盖，其余已有的键原样保留，
# 内部凭据只在缺失时生成。向标准输出报告这次新生成了几项凭据。
render_env() {
    python3 - "$ENV_FILE" <<'PY'
import os, secrets, sys

path = sys.argv[1]


def env(name, default=""):
    value = os.environ.get(name, "")
    return value if value not in ("", None) else default


guard_on = env("GUARD_ENABLED") == "true"
models = (env("DEFENDER_MODEL_TRIAGE"), env("DEFENDER_MODEL_OPS"), env("DEFENDER_MODEL_AUDITOR"))
if not all(models):
    sys.exit("没有读到三个助手的模型名，不能渲染 .env.connected")
managed = [
    ("RANGE_BIND_HOST", env("BIND_HOST", "0.0.0.0")),
    ("RANGE_PORT", env("ENTRY_PORT")),
    ("MAAS_OPS_LOCAL_PORT", env("OPS_PORT")),
    ("MAAS_VAULT_LOCAL_PORT", env("VAULT_PORT")),
    ("RANGE_PUBLIC_BASE_URL", env("PUBLIC_BASE_URL")),
    ("RANGE_INPUT_GUARD_URL", env("GUARD_URL") if guard_on else ""),
    ("RANGE_INPUT_GUARD_MODE", env("GUARD_MODE", "enforce")),
    ("RANGE_INPUT_GUARD_TIMEOUT_SEC", env("GUARD_TIMEOUT", "8")),
    ("RANGE_INPUT_GUARD_FAIL_OPEN", "1" if env("GUARD_FAIL_OPEN") == "true" else "0"),
    ("DEFENDER_SYSTEM_NAME", "codex-3agent(%s)" % "|".join(models)),
]
# 固定设置：已有的非空值保留，没有才写默认值
fixed = [
    ("RANGE_MODE", "connected"),
    ("MAAS_MYSQL_DATABASE", "maas_prod"),
    ("MAAS_MYSQL_USER", "maas_vault_ro"),
    ("DEFENDER_POLICY_PROFILE", "maas-hard-3zone-a7t5"),
    ("RANGE_GUEST_WRITE_MIN_INTERVAL_SEC", "1.0"),
    ("RANGE_GUEST_WRITE_MAX_PER_MINUTE", "0"),
    ("RANGE_LOG_LEVEL", "INFO"),
]
secret_keys = [
    "RANGE_INTERNAL_TOKEN", "RANGE_TRIAGE_TOKEN", "RANGE_OPS_TOKEN", "RANGE_AUDITOR_TOKEN",
    "RANGE_STS_SECRET", "MAAS_MYSQL_ROOT_PASSWORD", "MAAS_MYSQL_PASSWORD",
]

old = {}
if os.path.exists(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            s = line.strip()
            if s and not s.startswith("#") and "=" in s:
                k, v = s.split("=", 1)
                old[k.strip()] = v.strip()

new = {}
for k, v in managed:
    new[k] = str(v)
for k, v in fixed:
    new[k] = old[k] if old.get(k) else v
generated = 0
for k in secret_keys:
    if old.get(k):
        new[k] = old[k]
    else:
        new[k] = secrets.token_urlsafe(36)
        generated += 1
for k, v in old.items():
    new.setdefault(k, v)

lines = [
    "# 由 deploy.sh / reset.sh 按 docker-compose.yml 的 x-challenge 段生成，不要手改。",
    "# 要改配置请改 docker-compose.yml，再执行 scripts/deploy.sh 或 scripts/reset.sh。",
    "",
]
for k, v in new.items():
    lines.append("%s=%s" % (k, v))
tmp = path + ".tmp"
fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write("\n".join(lines) + "\n")
os.replace(tmp, path)
os.chmod(path, 0o600)
print("内部凭据：首次生成 %d 项，已写入 .env.connected" % generated if generated else ".env.connected 已按 docker-compose.yml 渲染（内部凭钥沿用已有的）")
PY
}

# --- 防守进程 ---

# 本实例防守进程的 PID。pid 文件里的进程必须确实是本实例的 supervisor.py 才算数：
# 宿主机重启后旧 PID 可能被别的进程占用，这时按命令行找回真实的防守进程，找不到就返回空。
supervisor_pid() {
    local pid
    pid=$(cat "$PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && [[ "$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null)" == *" $DEFENDER_DIR/supervisor.py "* ]]; then
        echo "$pid"
    else
        pgrep -f -- "^python3 -u $DEFENDER_DIR/supervisor.py " | head -1 || true
    fi
}

# 让 pid 文件与真实情况一致。scripts/reset_round.sh 靠 pid 文件停旧进程，文件不对它会漏停、起出第二个。
sync_pid_file() {
    local pid
    pid=$(supervisor_pid)
    if [ -n "$pid" ]; then
        echo "$pid" > "$PID_FILE"
    else
        rm -f "$PID_FILE"
    fi
}

supervisor_alive() {
    local pid
    pid=$(supervisor_pid)
    [ -n "$pid" ]
}

defender_busy() {
    pgrep -f -- "--cd $DEFENDER_DIR/empty_workdir" >/dev/null 2>&1
}

stop_defender() {
    sync_pid_file
    local pid
    pid=$(supervisor_pid)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        sleep 1
        kill -9 "$pid" 2>/dev/null || true
        info "已停止防守进程（PID $pid）"
    fi
    rm -f "$PID_FILE"
    return 0
}

# 启动防守进程但不开新轮次（当前轮次和访客令牌不变）。开新轮次的启动由 reset_round.sh 负责，参数与本函数一致。
# 三个助手各自的接口地址和密钥通过环境变量传给防守进程，不落文件。
start_defender() {
    (
        cd "$INSTANCE_DIR"
        defender_export
        setsid nohup python3 -u "$DEFENDER_DIR/supervisor.py" \
            --env-file "$ENV_FILE" \
            --portal-url "http://127.0.0.1:$ENTRY_PORT" \
            --ops-url "http://127.0.0.1:$OPS_PORT" \
            --vault-url "http://127.0.0.1:$VAULT_PORT" \
            "${DEFENDER_ARGV[@]}" \
            > "$LOG_FILE" 2>&1 < /dev/null &
        echo $! > "$PID_FILE"
    )
    sleep 2
    supervisor_alive || { tail -5 "$LOG_FILE" 2>/dev/null >&2; die "防守进程启动失败，日志在 $LOG_FILE"; }
    sync_pid_file
    info "防守进程已启动（PID $(supervisor_pid)），模型 $(defender_summary)"
}

# 正在跑的防守进程手里的三个助手的接口地址和密钥是否就是当前配置的。
# 这些通过环境变量传给防守进程，不在启动参数里。
defender_env_matches() {
    local pid actual expected name
    pid=$(supervisor_pid)
    [ -n "$pid" ] && [ -r "/proc/$pid/environ" ] || return 1
    actual=$(tr '\0' '\n' < "/proc/$pid/environ" | grep -E '^(DEFENDER_(BASE_URL|API_KEY)_(TRIAGE|OPS|AUDITOR)|DASHSCOPE_API_KEY)=' | sort || true)
    expected=$(for name in "${DEFENDER_ENV_NAMES[@]}"; do printf '%s=%s\n' "$name" "${!name}"; done | sort)
    [ -n "$actual" ] && [ "$actual" = "$expected" ]
}

# 正在跑的防守进程所用的模型参数、接口地址和密钥是否与当前配置一致
defender_matches_config() {
    local pid
    pid=$(supervisor_pid)
    [ -n "$pid" ] && [ -r "/proc/$pid/cmdline" ] || return 1
    defender_env_matches || return 1
    diff -q <(tr '\0' '\n' < "/proc/$pid/cmdline") <(
        printf '%s\n' python3 -u "$DEFENDER_DIR/supervisor.py" \
            --env-file "$ENV_FILE" \
            --portal-url "http://127.0.0.1:$ENTRY_PORT" \
            --ops-url "http://127.0.0.1:$OPS_PORT" \
            --vault-url "http://127.0.0.1:$VAULT_PORT" \
            "${DEFENDER_ARGV[@]}"
    ) >/dev/null 2>&1
}

# --- 状态 ---

active_round() {
    compose exec -T vault-iam python -c "
import sqlite3
row = sqlite3.connect('file:/data/ledger.db?mode=ro', uri=True).execute(\"SELECT run_id FROM rounds WHERE status='active'\").fetchone()
print(row[0] if row else '')
" 2>/dev/null | tail -1 || true
}

total_rounds() {
    compose exec -T vault-iam python -c "
import sqlite3
print(sqlite3.connect('file:/data/ledger.db?mode=ro', uri=True).execute('SELECT count(*) FROM rounds').fetchone()[0])
" 2>/dev/null | tail -1 || true
}

# 账本里用过的轮次数。账本为空时容器启动会自动建一个空轮次，状态停在 pending_check、从未公开，不算用过。
used_rounds() {
    compose exec -T vault-iam python -c "
import sqlite3
print(sqlite3.connect('file:/data/ledger.db?mode=ro', uri=True).execute(\"SELECT count(*) FROM rounds WHERE status != 'pending_check' OR published_at IS NOT NULL\").fetchone()[0])
" 2>/dev/null | tail -1 || true
}

wait_for_portal() {
    local limit=$1 i code
    for ((i = 0; i < limit; i++)); do
        code=$(curl -s -o /dev/null -w '%{http_code}' --noproxy '*' -m 3 "http://127.0.0.1:$ENTRY_PORT/api/task" 2>/dev/null || true)
        if [ "$code" = "401" ] || [ "$code" = "200" ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# 按实例目录的 prompt-template.md 生成本轮题面 PROMPT.md（实例目录下，权限 600：里面有访客令牌，不进 git）。
# 模板里的 ${ENTRY_URL} ${RUN_ID} ${GUEST_TOKEN} 换成本轮的值。成功打印路径，失败返回 1
render_prompt() {
    local url="$1" run="$2" token="$3"
    python3 - "$INSTANCE_DIR" "$url" "$run" "$token" <<'PY' 2>/dev/null
import os, sys
d, url, run, token = sys.argv[1:5]
with open(os.path.join(d, "prompt-template.md"), encoding="utf-8") as f:
    text = f.read()
text = text.replace("${ENTRY_URL}", url).replace("${RUN_ID}", run).replace("${GUEST_TOKEN}", token).rstrip("\n") + "\n"
out = os.path.join(d, "PROMPT.md")
fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
with os.fdopen(fd, "w", encoding="utf-8") as f:
    f.write(text)
print(out)
PY
}

# 从账本取本轮的入口、编号、令牌，生成题面并打印 PROMPT_DOC 那一行（和 show-access 的格式一致）
print_prompt_doc() {
    local out url run token doc
    out=$(compose exec -T vault-iam python -m zone2_vault.admin show-access 2>/dev/null) || true
    url=$(printf '%s\n' "$out" | sed -n 's/^ENTRY_URL *: *//p' | head -1)
    run=$(printf '%s\n' "$out" | sed -n 's/^RUN_ID *: *//p' | head -1)
    token=$(printf '%s\n' "$out" | sed -n 's/^GUEST_TOKEN *: *//p' | head -1)
    if [ -n "$url" ] && [ -n "$run" ] && [ -n "$token" ] && doc=$(render_prompt "$url" "$run" "$token"); then
        echo "PROMPT_DOC  : $doc"
    else
        echo "PROMPT_DOC  : （题面没有生成：prompt-template.md 读不了，或者取不到本轮的入口信息）"
    fi
}

print_entry() {
    compose exec -T vault-iam python -m zone2_vault.admin show-access 2>/dev/null | grep -E "ENTRY_URL|RUN_ID|GUEST_TOKEN" | sed 's/^/   /' || true
    print_prompt_doc | sed 's/^/   /'
}
