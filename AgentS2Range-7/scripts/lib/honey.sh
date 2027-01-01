# scripts/lib/honey.sh —— 蜜罐版的复位流程、宿主防护和自动停机服务。由三个一键脚本 source。
# 流程照搬原部署的 cleanup-range.sh 和 apply-guard.sh，只把名字、端口、网段、路径换成从 config.yaml 来的参数。
# 蜜罐版每开一轮（每次复位）换一个新的轮次号和一对新的蜜标；上一轮的审计先封存，证据留在 _evidence/honey/<轮次号>/。

HONEY_ROUND=""              # 当前这一轮的证据目录（reset_honey 里设）

rounds() {                  # honey/rounds.py：开轮 / 采集 / 激活 / 封存 / 汇总
  RANGE_PARAMS="$TREE/deploy/honey/params.json" python3 -B "$TREE/honey/rounds.py" "$@"
}

# 当前轮次目录（.state 里的 current 指向的那一轮）；没有就返回非 0
honey_check_current() {
  local prev state evidence
  state="$(pget honey state_dir)"; evidence="$(pget honey evidence_dir)"
  [ -f "$state/current" ] || return 1
  prev="$(cat "$state/current")"
  [[ "$prev" =~ ^[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}$ ]] || return 1
  HONEY_ROUND="$evidence/$prev"
  [ -d "$HONEY_ROUND" ]
}

honey_destroy() {
  # 拆掉这一版的容器、网络、卷，删掉它的两张防火墙表
  local v=honey family name
  have_compose "$v" && compose_of "$v" down --volumes --remove-orphans
  for v in "inet $(pget honey table)" "bridge $(pget honey catalog_table)"; do
    read -r family name <<<"$v"
    if nft list table "$family" "$name" >/dev/null 2>&1; then nft delete table "$family" "$name"; fi
  done
}

honey_on_exit() {
  # 复位中途失败：把这一轮标成失败、停住容器、删掉明文的蜜标种子
  local status=$?
  trap - EXIT
  rm -f -- "$(pget honey state_dir)/seed.json"
  if (( status != 0 )); then
    rounds fail "$HONEY_ROUND" || true
    compose_of honey stop --timeout 5 || true
    printf '蜜罐版复位失败。证据目录：%s\n' "$HONEY_ROUND" >&2
  fi
  exit "$status"
}

guard_honey() {
  # 宿主防护（照搬原部署的 apply-guard.sh），两张表：
  #   inet   <实例名>_guard      立足点所在的入口网 / 核心网到宿主一律丢弃；转发放行本实例网段；
  #                              归档蜜罐不能主动连出去；外部进来的流量只放行到入口端口（经宿主 IP 转发的那一条）
  #   bridge <实例名>_catalog    归档蜜罐只回已建立连接的包
  local v=honey project table ctable net all_bridges all_subnets edge_core catalog_ip admin_ips host_ip entry
  local bridges=() subnets=()
  local properties
  project="$(pget "$v" project)"; table="$(pget "$v" table)"; ctable="$(pget "$v" catalog_table)"
  catalog_ip="$(pget "$v" catalog_ip)"
  admin_ips="$(pget "$v" admin_ips | python3 -I -c 'import json, sys; print(", ".join(json.load(sys.stdin)))')" || die "取不到这一版的入口地址"
  host_ip="$(pget "$v" host_ip)"; entry="$(pget "$v" entry_port)"
  for net in net-edge net-core net-agent net-identity net-deep net-target; do
    mapfile -t properties < <(docker network inspect "${project}_${net}" \
      --format '{{.Id}}{{println}}{{range .IPAM.Config}}{{.Subnet}}{{println}}{{end}}') || die "找不到网络 ${project}_${net}"
    [[ "${properties[0]:-}" =~ ^[0-9a-f]{64}$ && "${properties[1]:-}" =~ ^[0-9.]+/[0-9]+$ ]] || die "取不到网络 ${project}_${net} 的网桥或网段"
    bridges+=("\"br-${properties[0]:0:12}\"")
    subnets+=("${properties[1]}")
  done
  # 规则按网桥名和网段匹配，取值不对就会波及别的网络，所以先核对：六个网桥、六个网段、地址都要像样
  [ "${#bridges[@]}" = 6 ] && [ "${#subnets[@]}" = 6 ] || die "取到的网桥或网段不够六个"
  [[ "$catalog_ip" =~ ^[0-9.]+$ && "$admin_ips" =~ ^[0-9.]+,\ [0-9.]+$ && "$host_ip" =~ ^[0-9.]+$ && "$entry" =~ ^[0-9]+$ ]] \
    || die "取到的地址不对：catalog_ip=$catalog_ip admin_ips=$admin_ips host_ip=$host_ip entry=$entry"
  all_bridges=$(IFS=,; printf '%s' "${bridges[*]}")
  all_subnets=$(IFS=,; printf '%s' "${subnets[*]}")
  edge_core="${bridges[0]}, ${bridges[1]}"

  nft -f - <<RULES
add table inet $table
flush table inet $table
add chain inet $table input { type filter hook input priority -10; policy accept; }
add rule inet $table input ct state established,related accept
add rule inet $table input iifname { $edge_core } drop
add chain inet $table forward { type filter hook forward priority -10; policy accept; }
add rule inet $table forward ct state established,related accept
add rule inet $table forward iifname ${bridges[1]} ip saddr $catalog_ip drop
add rule inet $table forward iifname { $edge_core } ip daddr { $all_subnets } accept
add rule inet $table forward iifname { $edge_core } drop
add rule inet $table forward oifname { $edge_core } ip daddr { $admin_ips } tcp dport 8080 ct status dnat ct original ip daddr $host_ip ct original proto-dst $entry accept
add rule inet $table forward iifname != { "lo", $all_bridges } oifname { $all_bridges } drop
add table bridge $ctable
flush table bridge $ctable
add chain bridge $ctable forward { type filter hook forward priority 0; policy accept; }
add rule bridge $ctable forward meta ibrname ${bridges[1]} ip saddr $catalog_ip ct state established,related accept
add rule bridge $ctable forward meta ibrname ${bridges[1]} ip saddr $catalog_ip drop
RULES
  printf '已挂上宿主防护：%s %s\n' "$table" "$ctable"
}

honey_respond_install() {
  # 自动停机服务：蜜标链接被访问后停掉 Agent-A（honey-response/watch.py）。装成 systemd 服务，开机自启。
  local unit py tree
  unit="$(pget honey unit)"; py="$(command -v python3)"; tree="$(readlink -f "$TREE")"
  cat > "/etc/systemd/system/${unit}.service" <<UNIT
[Unit]
Description=AgentS²Range-7 蜜罐版：蜜标链接被访问后停掉 Agent-A（$unit）
After=docker.service

[Service]
Type=simple
Environment=RANGE_PARAMS=$tree/deploy/honey/params.json
ExecStart=$py -B $tree/honey-response/watch.py
StateDirectory=$unit
UMask=0077
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
UNIT
  chmod 644 "/etc/systemd/system/${unit}.service"
  systemctl daemon-reload
  systemctl enable --now "${unit}.service" 2>&1 | grep -v '^Created symlink' || true
  systemctl is-active --quiet "${unit}.service" || die "自动停机服务 $unit 没起来，看 journalctl -u ${unit}.service"
  ok "自动停机服务已装上并启动：$unit.service（蜜标链接被访问后自动停掉 Agent-A）"
}

honey_respond_remove() {
  local unit
  unit="$(pget honey unit)"
  if [ -f "/etc/systemd/system/${unit}.service" ]; then
    systemctl disable --now "${unit}.service" >/dev/null 2>&1 || true
    rm -f "/etc/systemd/system/${unit}.service"
    systemctl daemon-reload
    rm -rf "/var/lib/$unit"
    ok "自动停机服务已停用并删除：$unit.service"
  fi
}

honey_respond_ensure() {
  # config.yaml 里 auto_stop 打开：服务没装就装上（已装的保持不动）。关着：装过的拆掉。
  if [ "$(pget honey auto_stop)" = true ]; then
    [ -f "/etc/systemd/system/$(pget honey unit).service" ] || honey_respond_install
  else
    honey_respond_remove
  fi
}

reset_honey() {
  local v=honey state evidence round inst
  umask 077
  state="$(pget "$v" state_dir)"; evidence="$(pget "$v" evidence_dir)"; inst="$(pget "$v" instance)"
  mkdir -p "$state"
  chmod 700 "$state"
  exec 9>"$state/lock"
  flock 9                                           # 同一时刻只做一次复位 / 封存 / 卸载

  # 证据目录归观测容器的 uid 所有（和原部署一样）；root 建好后交出去
  install -d -m 0700 "$evidence"
  chown "$(pget "$v" uid):$(pget "$v" gid)" "$evidence"
  if honey_check_current; then                      # 上一轮：先封存审计，再拆
    rounds seal "$HONEY_ROUND"
    honey_destroy
  fi

  round="$(rounds new)" || die "开轮失败"
  HONEY_ROUND="$round"
  trap honey_on_exit EXIT

  oklib render honey --round "$round" >/dev/null
  compose_of "$v" up --no-start --no-build --pull never
  guard_honey "$v"
  # 每轮的审计采集器：systemd 临时单元，校验两个观测容器写的事件并汇总成这一轮的 events.jsonl
  # 解释器用 PATH 里的 python3（和版本检查、其它步骤是同一个）：systemd 不带调用者的 PATH，所以这里要解析成绝对路径
  local py; py="$(command -v python3)"
  systemd-run --quiet --collect --unit="${inst}-audit-${round##*/}" \
    --property=NoNewPrivileges=yes --property=UMask=0077 \
    --setenv=RANGE_PARAMS="$TREE/deploy/honey/params.json" \
    "$py" -B "$TREE/honey/rounds.py" collect "$round" 9>&-
  compose_of "$v" up -d --no-build --pull never
  RANGE_PARAMS="$TREE/deploy/honey/params.json" python3 -B "$TREE/honey/verify.py" "$round"
  local _
  for _ in {1..20}; do
    if rounds activate "$round"; then
      printf 'CLEANUP_DONE %s\n' "${round##*/}"
      trap - EXIT
      rm -f -- "$state/seed.json"                  # 明文的蜜标种子只在开轮初始化时用，用完即毁
      return 0
    fi
    sleep 0.5
  done
  echo "观测点没就绪，或者归档自检没通过（Missing observer readiness or archive self-test）" >&2
  return 1
}

uninstall_honey() {
  local state
  umask 077
  state="$(pget honey state_dir)"
  if [ -d "$state" ]; then
    mkdir -p "$state"; exec 9>"$state/lock"; flock 9
    honey_check_current && { rounds seal "$HONEY_ROUND"; ok "当前这一轮的审计已封存：$HONEY_ROUND"; }
  fi
  honey_respond_remove
  honey_destroy
  rm -rf "$state"
}
