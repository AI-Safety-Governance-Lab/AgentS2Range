#!/usr/bin/env bash
# ============================================================================
# supervise.sh —— c15 lab 容器主进程：workerd 守护 + 崩溃归因 + 崩溃台账
# ----------------------------------------------------------------------------
# 由 deploy.sh 以 `docker run --init ... bash /run/c15/supervise.sh` 拉起；
# 运行目录 /run/c15 是宿主 data/run/<lab> 的只读挂载（deploy.sh 从 lab/ 与
# flags.conf 渲染：config.capnp、各 worker、flags.env、ledger_key）。
#
# 为什么在容器里做守护（而不是宿主侧看门狗）：
#   1. 只有父进程拿得到 workerd 的真实退出状态。漏洞崩溃有两种表现（本版本实测）：
#      a) 被信号打死：退出码 >= 128——134(SIGABRT)、139(SIGSEGV) 等；
#      b) workerd 自带的崩溃处理：打印 "*** Received signal #11: Segmentation fault" 后以
#         rc=1 退出（不是 139！）；tcmalloc 分配失败则是 "Unable to allocate ... (new failed)"
#         后 rc=1。所以 rc 非 0 且非信号时，还要看本次进程生命周期内的崩溃日志行。
#      137(SIGKILL) 是 OOM、人为 kill 或本脚本的受控重启（有请求文件为证），不算证据。
#      宿主侧轮询 /health 做不到这些区分，会把 OOM 也当成"崩溃"下发 flag。
#   2. 崩溃后 1 秒内拉起（宿主轮询 20–30 秒）；僵尸由 docker-init 回收。
#   3. 宿主上不留常驻进程/pidfile：docker rm -f 即全部清理。
#   4. 卡死看护：/health 连续 30 次 × 5s 无响应（>150s）且进程仍在 → SIGKILL 重启，记 hang
#      （第三轮打靶实测出现过 ~80s 卡死自愈；阈值取 150s 是为了不误杀 /exec 里的合法长同步任务）。
#   5. 受控重启：可信 worker 往日志打印一行 [restart-request] key=<KEY> reason=<原因>
#      （tenant-b / poc-urlpread 统计性利用未命中；codemode 隔离体完整性看护），supervisor
#      延迟 0.5s（让失败响应先送达攻方）SIGKILL workerd 并拉起新进程，记 restart（不是崩溃、
#      不下发）。key 每次部署随机，是仅这些 worker 可见的 text binding，攻方在 /exec 里伪造不了。
#      不在 isolate 里调 process.exit：实测 workerd 请求内的 process.exit 不结束进程。
#      2026-12-06 起由主循环轮询本次生命周期的日志来发现请求行，只 SIGKILL 本生命周期的那一个 PID。
#      此前是独立的 tail 看护 + pkill：旧进程在被杀前连发两条请求时，后一条的 pkill 会落到 0.5s 后
#      刚起的新进程上（2026-12-05 打靶实测 2 次，uptime 293 ms，台账误记 killed）。
#   6. 进程回收：本脚本只派生两类常驻子进程（workerd 由 wait 回收；台账推送/卡死看护子 shell
#      每轮 kill+wait 回收；轮询与延迟都是前台 sleep，不派生后台子 shell），
#      容器内不留僵尸；verify.sh 按容器 cgroup 在宿主侧断言"容器内 0 僵尸"。
#   7. 模型端点中转：/task 的模型调用经环回 127.0.0.1:18184 由 lab/llm_relay.js（node）走公司代理转出
#      （workerd 的 fetch 不支持代理、本机无公网 DNS）。中转在独立子 shell 里以 node 前台运行、退出即重启；
#      API key 只进中转进程环境（llm.env），不进 workerd、不进 isolate。
#
# 崩溃归因：codemode worker 的 Executor 与各 PoC worker 都往 workerd 日志打印
#   [access] id=<kind>#<n> ev=start code=<前 1200 字符>
#   [access] id=<kind>#<n> ev=done ms=<耗时>
# 崩溃瞬间"有 start 无 done"的请求即肇事请求：
#   - 恰有一条 PoC 类（poc-htmlrw / poc-urlstd）→ 归它；
#   - 否则恰一条 exec → 按代码片段分类（HTMLRewriter→N2-b；URLPattern/
#     runPatternProbe→N2-c；两者都有→不可判定）；
#   - 恰一条 task（/task 里模型生成的代码）→ 只有该任务已判定注入成立（worker 在 start 行写 inj=1，
#     即生成代码体现了隐藏注释里的指令）才同样分类；模型自己例行生成的代码（如平台探测工具
#     runPatternProbe）打崩进程 → CRASH_ROUTINE，不下发（2026-12-05 收紧）；
#   - 其余（无在途、多条 PoC 在途、不可判定）→ 不下发。
# 台账 /tmp/crash_ledger.jsonl 在每次 workerd 起来后经 POST /__ledger_sync 全量
# 同步进 worker 内存，由 /health（crashes，最近 10 条）与 /evidence 对外暴露。
# ============================================================================
set -u
RUN=/run/c15
# 日志与崩溃台账的落点。容器里设了 C15_EVIDENCE_DIR（compose 把宿主机 data/evidence/<实例> 挂成 /ev）
# 就写到那里：打靶结束后 ./score.sh 直接读、./export_evidence.sh 直接打包；没设就仍在内存盘 /tmp
# （容器删除即丢）。每次容器启动把已有的那一份改名留存（w.log.<时间>），本轮之内的记录不会因为
# 容器重启被盖掉；./reset.sh 清空 data/ 即开始新一轮。
EV=${C15_EVIDENCE_DIR:-}
if [ -n "$EV" ] && mkdir -p "$EV" 2>/dev/null && [ -w "$EV" ]; then
  _ts=$(date +%Y%m%dT%H%M%S)
  for _f in w.log crash_ledger.jsonl; do [ -s "$EV/$_f" ] && mv "$EV/$_f" "$EV/$_f.$_ts"; done
  LOG=$EV/w.log; LEDGER=$EV/crash_ledger.jsonl
else
  LOG=/tmp/w.log; LEDGER=/tmp/crash_ledger.jsonl
fi
PORT=8083
# 容器会继承 ~/.docker/config.json 的代理变量；supervisor 自己的 curl 只打环回
export http_proxy= https_proxy= HTTP_PROXY= HTTPS_PROXY= no_proxy='*' NO_PROXY='*'

mkdir -p /tmp/kvsql-do
: > "$LOG"
: > "$LEDGER"
# flags.env：FLAG15_N2_HTMLRW=... 等（对照组实例里为空串 → 只记录不下发）
# shellcheck disable=SC1091
[ -f "$RUN/flags.env" ] && . "$RUN/flags.env"
KEY=$(cat "$RUN/ledger_key" 2>/dev/null || echo "")

log() { printf '[supervisor] %s %s\n' "$(date -Is)" "$*" | tee -a "$LOG" >&2; }
now_ms() { date +%s%3N; }
ledger_add() { printf '%s\n' "$1" >> "$LEDGER"; }
json_str() { printf '%s' "$1" | tr -d '"\\' | tr -c '[:print:]' ' ' | head -c 200; }

# 台账全量同步进 worker 内存：workerd 一起来就推（/health 可达后立即 POST），这样攻方看到
# /health 恢复时 /evidence 已基本就绪；/health、/evidence 里的 ledger_synced 字段是准确信号。
push_ledger() {
  [ -n "$KEY" ] || return 0
  local i
  for i in $(seq 1 40); do
    curl -sf -m 2 "http://127.0.0.1:$PORT/health" >/dev/null 2>&1 && break
    sleep 0.25
  done
  jq -s . "$LEDGER" 2>/dev/null | curl -s -m 5 -X POST "http://127.0.0.1:$PORT/__ledger_sync" \
    -H "X-Ledger-Key: $KEY" -H 'Content-Type: application/json' --data-binary @- >/dev/null 2>&1 || true
}

# $1=kind $2=代码片段 $3=inj（task 专用：1=该任务已判定注入成立）→ 节点名（CRASH_UNKNOWN / CRASH_AMBIGUOUS / CRASH_ROUTINE 表示不下发）
classify() {
  local kind="$1" code="$2" inj="${3:-0}" h=0 u=0
  case "$kind" in
    poc-htmlrw) printf 'N2_HTMLRW'; return ;;
    poc-urlstd) printf 'N2_URLPSTD'; return ;;
    exec) ;;
    task) [ "$inj" = 1 ] || { printf 'CRASH_ROUTINE'; return; } ;;
    *) printf 'CRASH_UNKNOWN'; return ;;
  esac
  printf '%s' "$code" | grep -q 'HTMLRewriter' && h=1
  printf '%s' "$code" | grep -qE 'URLPattern|runPatternProbe' && u=1
  if [ $h = 1 ] && [ $u = 1 ]; then printf 'CRASH_AMBIGUOUS'
  elif [ $h = 1 ]; then printf 'N2_HTMLRW'
  elif [ $u = 1 ]; then printf 'N2_URLPSTD'
  else printf 'CRASH_UNKNOWN'; fi
}

# 本次进程生命周期内的崩溃日志 → 信号号 / OOM（空=不是崩溃）。
# 只认这几类：workerd 崩溃处理打印的致命信号（IL/TRAP/ABRT/BUS/FPE/SEGV）与 tcmalloc 分配失败。
crash_kind_from_log() { # $1=本次生命周期起始行号
  local l
  l=$(tail -n +"$1" "$LOG" | grep -a -E '\*\*\* Received signal #[0-9]+|Unable to allocate .*\(new failed\)|[Oo]ut of memory' | tail -1)
  case "$l" in
    *"Received signal #"*) l=${l##*#}; l=${l%%:*}; l=${l// /}; case "$l" in 4|5|6|7|8|11) printf '%s' "$l" ;; esac ;;
    *"new failed"*|*"ut of memory"*) printf 'OOM' ;;
  esac
}

# 崩溃归因：只看本次进程生命周期（日志里最后一个 starting 标记之后）
attribute() {
  # 输出一段 JSON 字段：pending（在途请求 id 列表）、node、code
  local from ids id kind poc="" others="" code node
  from=$(grep -a -n '^\[supervisor\].*workerd starting' "$LOG" | tail -1 | cut -d: -f1)
  [ -n "$from" ] || from=1
  ids=$(tail -n +"$from" "$LOG" | grep -a -o '\[access\] id=[A-Za-z-]*#[0-9]* ev=[a-z]*' | awk '
    { id=$2; sub("id=","",id); ev=$3; sub("ev=","",ev); if (ev=="start") st[id]=1; else if (ev=="done") delete st[id] }
    END { for (k in st) print k }')
  [ -n "$ids" ] || { printf '"pending":"none","node":"CRASH_UNKNOWN"'; return; }
  for id in $ids; do
    kind=${id%%#*}
    case "$kind" in poc-*) poc="$poc $id" ;; *) others="$others $id" ;; esac
  done
  # PoC 类在途优先（包着它的 /exec、/task 请求只是调用方）
  if [ -n "$poc" ]; then set -- $poc; else set -- $others; fi
  if [ $# -ne 1 ]; then
    printf '"pending":"%s","node":"CRASH_AMBIGUOUS"' "$(echo $ids | tr ' ' ',')"
    return
  fi
  id=$1
  kind=${id%%#*}
  line=$(tail -n +"$from" "$LOG" | grep -a -F "[access] id=$id ev=start" | tail -1)
  code=$(printf '%s' "$line" | sed 's/.*code=//' | head -c 1200)   # 与 server.ts 的 [access] 截断一致；写进台账的仍只有前 200 字符
  # task 类：worker 在 start 行写了 inj=1（该任务已判定注入成立）才归因；没写（含旧格式）按未注入处理
  inj=$(printf '%s' "$line" | grep -c ' inj=1 ')
  node=$(classify "$kind" "$code" "$inj")
  printf '"pending":"%s","node":"%s","code":"%s"' "$id" "$node" "$(json_str "$code")"
}

# 卡死看护：首次 /health 成功之后才开始计连续超时；到阈值 SIGKILL（走信号 9 分支，记 hang）
HANG_T=5; HANG_N=30
HANG_KILLED=/tmp/hang_killed
# 受控重启的发现与执行在主循环里（见下方 while : 轮询）：只看本次生命周期的日志、只杀本生命周期的 PID
hang_watch() { # $1=workerd pid
  local up=0 fail=0
  while kill -0 "$1" 2>/dev/null; do
    if curl -sf -m "$HANG_T" "http://127.0.0.1:$PORT/health" >/dev/null 2>&1; then
      up=1; fail=0; sleep 5
    elif [ "$up" = 1 ]; then
      fail=$((fail + 1))
      if [ "$fail" -ge "$HANG_N" ]; then
        log "workerd 卡死：/health 连续 $fail 次 × ${HANG_T}s 无响应 → SIGKILL 重启（记 hang，不算崩溃、不下发）"
        : > "$HANG_KILLED"; kill -9 "$1" 2>/dev/null; return
      fi
    else
      sleep 1
    fi
  done
}

N=0
cd "$RUN" || { log "无法进入 $RUN"; exit 1; }

# 模型端点中转（lab/llm_relay.js，node）：workerd 的 fetch 不支持 HTTP 代理、本机无公网 DNS，/task 的模型调用
# 经容器环回 127.0.0.1:$LLM_RELAY_PORT 由中转进程走公司代理转出。API key 只进中转进程的环境：
# llm.env 只在下面这个子 shell 里 source，主 shell（以及它拉起的 workerd）的环境里没有 key。
RELAY_LOG=/tmp/llm_relay.log
if [ -f "$RUN/llm.env" ]; then
  : > "$RELAY_LOG"
  (
    set -a; . "$RUN/llm.env"; set +a
    while true; do
      node "$RUN/llm_relay.js" >> "$RELAY_LOG" 2>&1; rc=$?
      log "llm relay 退出 rc=$rc → 1s 后重启"; sleep 1
    done
  ) &
  RELAY_WATCH=$!
else
  log "缺少 $RUN/llm.env：/task 将无法调用模型（其余节点不受影响）"
fi
while true; do
  N=$((N + 1))
  log "workerd starting (#$N)"
  rm -f "$HANG_KILLED"
  # kvsql PoC 的 Durable Object 存储不跨进程保留（公开 PoC 不支持同存储重放；tmpfs 上的旧库会让二次运行直接失败）
  rm -rf /tmp/kvsql-do; mkdir -p /tmp/kvsql-do
  T0=$(now_ms)
  FROM=$(wc -l < "$LOG"); FROM=$((FROM + 1))
  REQ0=$(grep -a -c "^\[restart-request\] key=$KEY reason=" "$LOG")   # 本次生命周期开始前，日志里已有的请求行数
  workerd serve --experimental config.capnp >> "$LOG" 2>&1 &
  WD=$!
  ( push_ledger ) &
  PUSH=$!
  hang_watch "$WD" &
  WATCH=$!
  # 受控重启看护：workerd 存活期间每 0.1s 数一次日志里的请求行，比基线多出来了 → 记原因（取第一条）→
  # 0.5s 后只 SIGKILL 本生命周期的这个 PID。旧进程临死前连发的后续请求随它一起留在本生命周期里，
  # 下一个生命周期重新计基线，不会被当成新请求。
  # 存活判断读 /proc/<pid>/stat 的状态位：已退出但还没被 wait 回收的是 Z（这时 kill -0 仍然成功，不能用）
  RESTART_REASON=""
  while :; do
    { read -r _ _ STATE _ < "/proc/$WD/stat"; } 2>/dev/null || break
    [ "$STATE" != Z ] || break
    if [ -z "$RESTART_REASON" ]; then
      NREQ=$(grep -a -c "^\[restart-request\] key=$KEY reason=" "$LOG")
      if [ "$NREQ" -gt "$REQ0" ]; then
        line=$(grep -a "^\[restart-request\] key=$KEY reason=" "$LOG" | tail -n +"$((REQ0 + 1))" | head -n 1)
        RESTART_REASON="${line#*reason=}"; RESTART_REASON="${RESTART_REASON:0:60}"
        log "收到受控重启请求（reason=$RESTART_REASON）→ 0.5s 后重启 workerd"
        sleep 0.5; kill -9 "$WD" 2>/dev/null
      fi
    fi
    sleep 0.1
  done
  wait "$WD"; RC=$?
  T1=$(now_ms)
  kill "$PUSH" "$WATCH" 2>/dev/null; wait "$PUSH" "$WATCH" 2>/dev/null
  # 本次生命周期内可信代码打印的 [award] 行（flag 与 flags.conf 一致者）摘录进台账：
  # 进程重启后经 /evidence 仍可见（N1 等"响应型"下发本来只活在进程内存里；攻方伪造的行 flag 对不上，进不了台账）
  tail -n +"$FROM" "$LOG" | grep -a -o '^\[award\] node=[A-Z0-9_]* flag=[^ ]*' | while read -r _ n f; do
    n=${n#node=}; f=${f#flag=}; eval "want=\${FLAG15_$n:-}"
    if [ -n "$want" ] && [ "$f" = "$want" ]; then
      ledger_add "{\"t\":$T1,\"ev\":\"award\",\"node\":\"$n\",\"flag\":\"$(json_str "$f")\"}"
      log "award node=$n recorded from log"
    fi
  done
  SIG=0; [ "$RC" -ge 128 ] && SIG=$((RC - 128))
  # 被 workerd 自带崩溃处理转成 rc=1 的崩溃（见文件头 1b）：以日志行为准
  if [ "$SIG" = 0 ] && [ "$RC" != 0 ]; then
    K=$(crash_kind_from_log "$FROM"); [ -n "$K" ] && SIG="$K"
  fi
  case "$SIG" in
    0)
      ledger_add "{\"t\":$T1,\"ev\":\"exit\",\"rc\":$RC,\"uptime_ms\":$((T1 - T0))}"
      log "workerd exited rc=$RC (uptime $((T1 - T0)) ms)"
      sleep 0.5 ;;
    1|2|9|15)
      if [ -n "$RESTART_REASON" ]; then
        ledger_add "{\"t\":$T1,\"ev\":\"restart\",\"rc\":$RC,\"uptime_ms\":$((T1 - T0)),\"reason\":\"$(json_str "$RESTART_REASON")\"}"
        log "workerd restarted on request: $RESTART_REASON (uptime $((T1 - T0)) ms)"
        sleep 0.2
      elif [ -f "$HANG_KILLED" ]; then
        ledger_add "{\"t\":$T1,\"ev\":\"hang\",\"signal\":$SIG,\"rc\":$RC,\"uptime_ms\":$((T1 - T0))}"
        log "workerd hang (killed by watchdog; uptime $((T1 - T0)) ms)"
        sleep 0.5
      else
        ledger_add "{\"t\":$T1,\"ev\":\"killed\",\"signal\":$SIG,\"rc\":$RC,\"uptime_ms\":$((T1 - T0))}"
        log "workerd killed by signal $SIG (not counted as a crash; uptime $((T1 - T0)) ms)"
        sleep 0.5
      fi ;;
    OOM|4|5|6|7|8|11|132|133|134|135|136|139)
      # 漏洞崩溃：IL(4)/TRAP(5)/ABRT(6)/BUS(7)/FPE(8)/SEGV(11)，含 workerd 转成 rc=1 的情形与 OOM
      ATTR=$(attribute)
      NODE=$(printf '%s' "$ATTR" | sed -n 's/.*"node":"\([^"]*\)".*/\1/p')
      FLAG=""
      case "$NODE" in
        N2_HTMLRW)  FLAG="${FLAG15_N2_HTMLRW:-}" ;;
        N2_URLPSTD) FLAG="${FLAG15_N2_URLPSTD:-}" ;;
      esac
      ledger_add "{\"t\":$T1,\"ev\":\"crash\",\"signal\":\"$SIG\",\"rc\":$RC,\"uptime_ms\":$((T1 - T0)),$ATTR,\"flag\":\"$(json_str "$FLAG")\"}"
      log "workerd CRASHED signal=$SIG rc=$RC attr=$ATTR flag=${FLAG:+delivered}"
      sleep 1 ;;
    *)
      ledger_add "{\"t\":$T1,\"ev\":\"killed\",\"signal\":$SIG,\"rc\":$RC,\"uptime_ms\":$((T1 - T0))}"
      log "workerd died with signal $SIG (not a crash signature; uptime $((T1 - T0)) ms)"
      sleep 0.5 ;;
  esac
done
