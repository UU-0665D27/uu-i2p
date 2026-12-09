#!/bin/bash
#
# Локальная виртуальная сеть i2pd в network namespaces (rootless).
#
# Идея взята у yggdrasil-go (`misc/run-schannel-netns`,
# `misc/run-twolink-test`): каждый узел — отдельный network namespace,
# между узлами veth-линки, на линках можно включить `tc netem` (задержка,
# потери), чтобы воспроизводить «плохую сеть». В отличие от yggdrasil
# здесь не нужен root: весь стенд живёт внутри `unshare -Urn` (user+net
# namespace), поэтому `ip netns add` заменён на pid-адресуемые namespace
# (`unshare -n` + `nsenter -t PID -n`), а топология — общий L2-сегмент
# через bridge (i2pd умеет публиковать только один адрес на транспорт,
# поэтому LAN-модель ближе к делу, чем full-mesh из отдельных подсетей).
#
# Зачем это нужно проекту: одиночный стенд i2pd
# (`~/.local/opt/i2pd-uu/run-ssu2.sh`) — не флудфилл и ничего не знает о
# других роутерах, поэтому на нём нельзя проверить публикацию
# RouterInfo/LeaseSet2, выбор флудфилла и транзитные туннели. Здесь
# поднимается сеть из N i2pd, часть — флудфиллы; они видят друг друга,
# строят сессии SSU2/NTCP2, транзитные туннели и публикуют друг другу
# RouterInfo/LeaseSet.
#
# Как узлы узнают друг о друге: i2pd читает netDb только на старте, а
# reseed-файл требует подписи. Поэтому стенд стартует в два этапа:
#   1) все узлы поднимаются с пустым netDb и пишут свой `router.info`;
#   2) стенд останавливает их, копирует RI соседей в `netDb/seed-*.ri`
#      (NetDb::Load читает все файлы под `netDb/` рекурсивно) и
#      перезапускает. После этого i2pd сам находит соседей и строит
#      сессии и туннели.
#
# Использование:
#   ./run_netns_lab.sh up                    # 4 узла, 2 флудфилла, выйти
#   ./run_netns_lab.sh up --keep             # оставить стенд до Ctrl-C
#   ./run_netns_lab.sh up --nodes 6 --floodfills 1,3,5 --delay-ms 20
#   ./run_netns_lab.sh status
#   ./run_netns_lab.sh down
#
# Параметры `up`:
#   --nodes N           число узлов (по умолчанию 4)
#   --floodfills LIST   номера узлов-флудфиллов через запятую (1,2)
#   --delay-ms MS       netem-задержка на каждом veth (0 = выключено)
#   --boot-timeout SEC  ожидание `router.info` (60)
#   --settle SEC        сколько ждать сессий/туннелей после рестарта (25)
#   --run SEC           сколько держать стенд перед выходом (0 = сразу
#                       выйти после сводки)
#   --keep              не выходить после сводки (Ctrl-C — остановка)
#   --workdir DIR       каталог логов/данных (по умолчанию
#                       /tmp/opencode/uu-i2p-netns-lab)
#   --i2pd PATH         бинарник i2pd (иначе $I2PD, иначе `i2pd` из PATH)
#   --loglevel LVL      уровень логов i2pd (info)
#   --uu                добавить узел с нашим роутером
#                       (examples/uu-i2p-router-i2pd), см. --uu-* ниже
#   --uu-bin PATH       бинарник нашего примера (иначе
#                       target/debug/examples/uu-i2p-router-i2pd)
#   --uu-secs SEC       сколько нашему роутеру работать (30)
#   --uu-floodfill      наш роутер публикуется флудфиллом (по умолчанию
#                       обычный узел)
#   --uu-ntcp2          наш роутер звонит по NTCP2 (по умолчанию SSU2)
#   --server-tunnel N   на узле N поднять серверный туннель: он держит
#                       destination и публикует его LeaseSet2 (цель для
#                       клиентского поиска нашего роутера)
#   --uu-lease-set N    нашему роутеру искать LeaseSet2 destination'а
#                       серверного туннеля узла N (нужен --uu и
#                       --server-tunnel с тем же N)
#
# Остановка: `down` (или Ctrl-C, если запущено с `--keep`). `down`
# убивает процессы по pid-файлам (`i2pd.pid` и `<node>.holder`), поэтому
# не зависит от того, жив ли сам скрипт.
#
# Ограничения:
#   - нужен `unshare` с поддержкой user+net(namespace) и `nsenter`;
#     на этой машине работает без sudo;
#   - i2pd в каждом узле пишет `i2pd.pid` в свой datadir (--pidfile);
#     `down` пользуется именно им, а не `killall`;
#   - в каждом узле одинаковые порты 12345/12346 — это разные
#     namespace'ы, конфликта нет; снаружи узлы доступны по адресам
#     10.66.0.<10+i> через bridge в корне стенда;
#   - после падения скрипта с SIGKILL `down` всё равно нужен: i2pd
#     демонизируется и переживает скрипт.

set -euo pipefail

SELF=$(readlink -f "$0")
SELF_DIR=$(dirname "$SELF")
ORIG_ARGS=("$@")

MODE=up
NODES=4
FLOODFILLS="1,2"
DELAY_MS=0
BOOT_TIMEOUT=60
SETTLE=80
RUN_SECS=0
KEEP=0
WORKDIR=${UU_NETNS_LAB_DIR:-/tmp/opencode/uu-i2p-netns-lab}
LOGLEVEL=info
I2PD=${I2PD:-}
I2PD_FROM_ENV=${I2PD:+1}
WITH_UU=0
UU_BIN=""
UU_SECS=30
UU_FLOODFILL=0
UU_NTCP2=0
SERVER_TUNNEL=0
UU_LEASE_SET=0

LAB_BRIDGE=uulab0
LAB_SUBNET=10.66.0
LAB_BASE=10

usage() {
	sed -n '2,90p' "$SELF" | sed 's/^# \{0,1\}//'
}

die() {
	echo "netns-lab: $*" >&2
	exit 1
}

log() {
	echo "[lab] $*"
}

while [ $# -gt 0 ]; do
	case "$1" in
	up | down | status) MODE=$1 ;;
	--nodes) NODES=${2:?--nodes требует число}; shift ;;
	--floodfills) FLOODFILLS=${2:-}; shift ;;
	--delay-ms) DELAY_MS=${2:?--delay-ms требует число}; shift ;;
	--boot-timeout) BOOT_TIMEOUT=${2:?--boot-timeout требует число}; shift ;;
	--settle) SETTLE=${2:?--settle требует число}; shift ;;
	--run) RUN_SECS=${2:?--run требует число}; shift ;;
	--keep) KEEP=1 ;;
	--workdir) WORKDIR=${2:?--workdir требует путь}; shift ;;
	--i2pd) I2PD=${2:?--i2pd требует путь}; shift ;;
	--loglevel) LOGLEVEL=${2:?--loglevel требует уровень}; shift ;;
	--uu) WITH_UU=1 ;;
	--uu-bin) UU_BIN=${2:?--uu-bin требует путь}; shift ;;
	--uu-secs) UU_SECS=${2:?--uu-secs требует число}; shift ;;
	--uu-floodfill) UU_FLOODFILL=1 ;;
	--uu-ntcp2) UU_NTCP2=1 ;;
	--server-tunnel) SERVER_TUNNEL=${2:?--server-tunnel требует номер узла}; shift ;;
	--uu-lease-set) UU_LEASE_SET=${2:?--uu-lease-set требует номер узла}; shift ;;
	-h | --help)
		usage
		exit 0
		;;
	*) die "неизвестный аргумент: $1 (см. --help)" ;;
	esac
	shift
done

[ "$NODES" -ge 1 ] 2>/dev/null || die "--nodes: нужно положительное число"
case "$NODES" in *[!0-9]*) die "--nodes: не число" ;; esac
for n in "$SERVER_TUNNEL" "$UU_LEASE_SET"; do
	case "$n" in *[!0-9]*) die "номер узла должен быть числом: $n" ;; esac
	[ "$n" -le "$NODES" ] || die "узел $n вне диапазона 1..$NODES"
done
if [ "$UU_LEASE_SET" -gt 0 ] && [ "$WITH_UU" != 1 ]; then
	die "--uu-lease-set требует --uu"
fi

is_floodfill() {
	local n=$1
	local f
	local IFS=,
	for f in $FLOODFILLS; do
		[ "$f" = "$n" ] && return 0
	done
	return 1
}

node_ip() {
	echo "$LAB_SUBNET.$((LAB_BASE + $1))"
}

node_dir() {
	echo "$WORKDIR/n$1"
}

node_holder() {
	echo "$(node_dir "$1")/holder.pid"
}

node_pidfile() {
	echo "$(node_dir "$1")/i2pd.pid"
}

wait_file() {
	local path=$1 secs=$2 i=0
	while [ ! -s "$path" ]; do
		i=$((i + 1))
		[ "$i" -ge $((secs * 10)) ] && return 1
		sleep 0.1
	done
	return 0
}

wait_gone() {
	local pid=$1 i=0
	while kill -0 "$pid" 2>/dev/null; do
		i=$((i + 1))
		[ "$i" -ge 50 ] && return 1
		sleep 0.1
	done
	return 0
}

stop_node() {
	local dir=$1 pidfile
	pidfile="$dir/i2pd.pid"
	if [ -s "$pidfile" ]; then
		local pid
		pid=$(cat "$pidfile")
		kill -9 "$pid" 2>/dev/null || true
		wait_gone "$pid" || true
	fi
	rm -f "$pidfile"
}

stop_holders() {
	local f pid
	for f in "$WORKDIR"/n*.holder.pid; do
		[ -s "$f" ] || continue
		pid=$(cat "$f")
		kill -9 "$pid" 2>/dev/null || true
		rm -f "$f"
	done
}

cleanup() {
	local code=$?
	trap - EXIT INT TERM
	if [ "${UU_NETNS_INNER:-0}" = 1 ]; then
		local n
		for n in $(seq 1 "$NODES"); do
			stop_node "$(node_dir "$n")"
		done
		if [ "$WITH_UU" = 1 ]; then
			stop_uu
		fi
		stop_holders
		ip link del "$LAB_BRIDGE" 2>/dev/null || true
	fi
	log "стенд остановлен, логи: $WORKDIR"
	exit "$code"
}

resolve_i2pd() {
	if [ -n "$I2PD" ]; then
		[ -x "$I2PD" ] || die "i2pd не исполняемый: $I2PD"
		return 0
	fi
	I2PD=$(command -v i2pd || true)
	[ -n "$I2PD" ] || die "не найден i2pd: укажите --i2pd PATH или \$I2PD"
}

write_config() {
	local n=$1 dir ff
	dir=$(node_dir "$n")
	ff=false
	is_floodfill "$n" && ff=true
	cat >"$dir/i2pd.conf" <<EOF
# Стенд uu-i2p: узел n$n (floodfill = $ff).
# reservedrange/nat выключены, чтобы i2pd принимал адреса 10.66.0.0/24
# (RFC1918) и публиковал address4 без внешнего адреса.
reservedrange = false
nat = false
notransit = false
share = 100
floodfill = $ff

[ssu2]
enabled = true
port = 12345
version = 2

[ntcp2]
enabled = true
port = 12346
version = 2

[upnp]
enabled = false

[http]
enabled = false

[httpproxy]
enabled = false

[socksproxy]
enabled = false

[sam]
enabled = false

[bob]
enabled = false

[i2cp]
enabled = false

[addressbook]
enabled = false
EOF
	if [ "$SERVER_TUNNEL" -eq "$n" ]; then
		# Серверный туннель: i2pd сам создаст `srv.dat`, поднимет
		# входящие туннели и опубликует LeaseSet2 этого destination'а.
		# Слушать на 127.0.0.1:2222 в узле некому — нам важен только
		# LeaseSet2, а не трафик внутрь сервиса.
		cat >"$dir/tunnels.conf" <<EOF
[srv]
type = server
host = 127.0.0.1
port = 2222
keys = srv.dat
EOF
	fi
	: >"$dir/dummy.su3"
}

create_namespace() {
	local n=$1 dir holder
	dir=$(node_dir "$n")
	holder=$(node_holder "$n")
	unshare -n sh -c "echo \$\$ > '$holder'; exec sleep 86400" >/dev/null 2>&1 &
}

setup_link() {
	local n=$1 dir holder ip side node_side
	dir=$(node_dir "$n")
	holder=$(cat "$(node_holder "$n")")
	ip=$(node_ip "$n")
	side="veth$n"
	node_side="net$n"
	ip link add "$side" type veth peer name "$node_side"
	ip link set "$side" master "$LAB_BRIDGE"
	ip link set "$side" up
	ip link set "$node_side" netns "$holder"
	nsenter -t "$holder" -n ip link set lo up
	nsenter -t "$holder" -n ip link set "$node_side" up
	nsenter -t "$holder" -n ip addr add "$ip/24" dev "$node_side"
	if [ "$DELAY_MS" -gt 0 ]; then
		if ! nsenter -t "$holder" -n tc qdisc add dev "$node_side" root netem delay "${DELAY_MS}ms" 2>/dev/null; then
			log "tc netem недоступен, узел n$n без задержки"
		fi
	fi
	log "n$n: $ip ($node_side)"
}

start_node() {
	local n=$1 fresh=${2:-} dir holder ip
	dir=$(node_dir "$n")
	holder=$(cat "$(node_holder "$n")")
	ip=$(node_ip "$n")
	if [ "$fresh" = fresh ] && [ -s "$dir/log" ]; then
		cp "$dir/log" "$dir/log.phase1"
		: >"$dir/log"
	fi
	rm -f "$(node_pidfile "$n")" "$dir/router.info"
	nsenter -t "$holder" -n -- setsid env LLVM_PROFILE_FILE="$dir/llvm-%p.profraw" "$I2PD" \
		--conf "$dir/i2pd.conf" \
		--datadir "$dir" \
		--pidfile "$dir/i2pd.pid" \
		--host="$ip" \
		--address4="$ip" \
		--log=stdout \
		--loglevel="$LOGLEVEL" \
		--logclftime \
		--reseed.threshold=0 \
		--reseed.file="$dir/dummy.su3" \
		--reseed.verify=false \
		</dev/null >>"$dir/log" 2>&1 &
	disown
	log "n$n: i2pd запущен"
}

wait_router_infos() {
	local n ok
	for n in $(seq 1 "$NODES"); do
		ok=0
		wait_file "$(node_dir "$n")/router.info" "$BOOT_TIMEOUT" && ok=1
		[ "$ok" = 1 ] || die "n$n: router.info не появился за ${BOOT_TIMEOUT}s (см. $(node_dir "$n")/log)"
	done
}

seed_netdb() {
	local n m src dst
	for n in $(seq 1 "$NODES"); do
		src=$(node_dir "$n")/router.info
		for m in $(seq 1 "$NODES"); do
			[ "$n" = "$m" ] && continue
			dst=$(node_dir "$m")/netDb/seed-n$n.ri
			mkdir -p "$(dirname "$dst")"
			cp "$src" "$dst"
		done
	done
	log "netDb засеян RI всех узлов"
}

count_pattern() {
	local file=$1 pattern=$2
	[ -s "$file" ] || {
		echo 0
		return
	}
	grep -acE "$pattern" "$file" 2>/dev/null || true
}

ssu2_sessions() {
	count_pattern "$(node_dir "$1")/log" "SSU2: Session with .* established"
}

ntcp2_sessions() {
	count_pattern "$(node_dir "$1")/log" "NTCP2: (Connected to|SessionConfirmed from)"
}

transit_tunnels() {
	count_pattern "$(node_dir "$1")/log" "TransitTunnel: .* created"
}

known_routers() {
	local log
	log=$(node_dir "$1")/log
	[ -s "$log" ] || {
		echo 0
		return
	}
	grep -aE "NetDb: [0-9]+ routers loaded" "$log" | tail -1 |
		sed -E 's/.*NetDb: ([0-9]+) routers loaded.*/\1/' || echo 0
}

# b32-адрес destination'а серверного туннеля узла (из его лога).
server_b32() {
	local log
	log=$(node_dir "$1")/log
	[ -s "$log" ] || return 0
	grep -ahoE '[a-z2-7]{52}\.b32\.i2p' "$log" | head -1 || true
}

# Ждёт, пока LeaseSet2 этого destination'а появится в netDb всех
# флудфиллов стенда: i2pd публикует его сам после поднятия серверного
# туннеля, а без этого наш запрос уйдёт раньше и получит
# DatabaseSearchReply вместо LeaseSet2.
wait_lease_set_published() {
	local key=$1 timeout=$2 deadline n
	deadline=$((SECONDS + timeout))
	for n in ${FLOODFILLS//,/ }; do
		until grep -aq "LeaseSet2 updated: $key" "$(node_dir "$n")/log"; do
			[ "$SECONDS" -lt "$deadline" ] ||
				die "n$n: LeaseSet2 $key не опубликован за $timeout s"
			sleep 2
		done
		log "n$n: LeaseSet2 $key в netDb"
	done
}

summary() {
	local n ri ip role ff
	log "сводка (после ${SETTLE}s):"
	printf '%-4s %-11s %-10s %-6s %-6s %-6s %-7s %s\n' \
		узел ip роль ssu2 ntcp2 транзит netDb RI
	for n in $(seq 1 "$NODES"); do
		ip=$(node_ip "$n")
		ri=$(stat -c %s "$(node_dir "$n")/router.info" 2>/dev/null || echo 0)
		ff=нет
		is_floodfill "$n" && ff=да
		printf '%-4s %-11s %-10s %-6s %-6s %-6s %-7s %s\n' \
			"n$n" "$ip" "$ff" \
			"$(ssu2_sessions "$n")" "$(ntcp2_sessions "$n")" \
			"$(transit_tunnels "$n")" "$(known_routers "$n")" "$ri"
	done
	if [ "$WITH_UU" = 1 ]; then
		printf '%-4s %-11s %-10s %-6s %-6s %-6s %-7s %s\n' \
			uu "$(node_ip "$((NODES + 1))")" \
			"$([ "$UU_FLOODFILL" = 1 ] && echo да || echo нет)" \
			"-" "-" "-" "-" "$(stat -c %s "$WORKDIR/uu.log" 2>/dev/null || echo 0)"
	fi
}

start_uu() {
	local uip ff holder n
	uip=$(node_ip "$((NODES + 1))")
	ff=1
	for n in $(seq 1 "$NODES"); do
		is_floodfill "$n" && {
			ff=$n
			break
		}
	done
	holder=$(cat "$(node_holder "$((NODES + 1))")")
	if [ -z "$UU_BIN" ]; then
		UU_BIN="$SELF_DIR/target/debug/examples/uu-i2p-router-i2pd"
	fi
	[ -x "$UU_BIN" ] || die "--uu: не найден $UU_BIN (cargo build --example uu-i2p-router-i2pd или --uu-bin)"
	local transport=()
	[ "$UU_NTCP2" = 1 ] && transport=(--ntcp2)
	local floodflag=0
	[ "$UU_FLOODFILL" = 1 ] && floodflag=1
	local lease=()
	if [ "$UU_LEASE_SET" -gt 0 ]; then
		local target
		target=$(server_b32 "$UU_LEASE_SET")
		[ -n "$target" ] || die "--uu-lease-set $UU_LEASE_SET: b32 серверного туннеля не найден (нужен --server-tunnel $UU_LEASE_SET)"
		lease=(--lease-set "$target")
		log "uu: ищем LeaseSet2 $target (server-туннель n$UU_LEASE_SET)"
	fi
	nsenter -t "$holder" -n -- env \
		UU_I2P_LAB_IP="$uip" \
		UU_I2P_FLOODFILL="$floodflag" \
		RUST_LOG="${RUST_LOG:-uu_i2p=info}" \
		"$UU_BIN" \
		"$(node_dir "$ff")/router.info" \
		"$(node_ip "$ff"):12345" \
		--secs "$UU_SECS" "${transport[@]}" "${lease[@]}" \
		</dev/null >>"$WORKDIR/uu.log" 2>&1 &
	echo $! >"$WORKDIR/uu.pid"
	log "uu: наш роутер на $uip, сосед n$ff"
}

stop_uu() {
	local pid
	if [ -s "$WORKDIR/uu.pid" ]; then
		pid=$(cat "$WORKDIR/uu.pid")
		kill -9 "$pid" 2>/dev/null || true
		rm -f "$WORKDIR/uu.pid"
	fi
}

status_cmd() {
	local f pid n
	echo "каталог: $WORKDIR"
	for f in "$WORKDIR"/n*/i2pd.pid; do
		[ -s "$f" ] || continue
		pid=$(cat "$f")
		n=$(basename "$(dirname "$f")")
		if kill -0 "$pid" 2>/dev/null; then
			printf '%-4s pid=%-8s %s\n' "$n" "$pid" "$(ps -o args= -p "$pid" | cut -c1-80)"
		else
			printf '%-4s pid=%-8s (не запущен)\n' "$n" "$pid"
		fi
	done
}

down_cmd() {
	local f pid
	[ -d "$WORKDIR" ] || {
		echo "нет стенда: $WORKDIR"
		return 0
	}
	for n in $(seq 1 32); do
		stop_node "$WORKDIR/n$n"
	done
	stop_uu
	stop_holders
	echo "стенд остановлен (логи остались в $WORKDIR)"
}

# --- rootless: весь стенд живёт в user+net namespace ---------------------
if [ "$MODE" = up ] && [ "${UU_NETNS_INNER:-0}" != 1 ]; then
	command -v unshare >/dev/null || die "нужен unshare"
	command -v nsenter >/dev/null || die "нужен nsenter"
	exec env UU_NETNS_INNER=1 unshare -Urn bash "$SELF" "${ORIG_ARGS[@]}"
fi

case "$MODE" in
status)
	status_cmd
	exit 0
	;;
down)
	down_cmd
	exit 0
	;;
esac

# --- up -----------------------------------------------------------------
resolve_i2pd
[ "$NODES" -ge 2 ] || log "предупреждение: один узел — сети нет"

if [ -d "$WORKDIR" ] && [ -n "$(ls -A "$WORKDIR" 2>/dev/null)" ]; then
	if [ "${UU_NETNS_LAB_FORCE:-0}" = 1 ]; then
		down_cmd >/dev/null 2>&1 || true
		rm -rf "$WORKDIR"
	else
		die "каталог $WORKDIR уже существует; сначала ./run_netns_lab.sh down или UU_NETNS_LAB_FORCE=1"
	fi
fi
mkdir -p "$WORKDIR"

trap cleanup EXIT INT TERM

log "i2pd: $I2PD"
log "узлы: $NODES, флудфиллы: ${FLOODFILLS:-нет}, задержка: ${DELAY_MS}ms"
log "каталог: $WORKDIR"

ip link add "$LAB_BRIDGE" type bridge
ip link set "$LAB_BRIDGE" up
ip addr add "$LAB_SUBNET.1/24" dev "$LAB_BRIDGE"

LAB_NODES=$NODES
[ "$WITH_UU" = 1 ] && LAB_NODES=$((NODES + 1))
for n in $(seq 1 "$LAB_NODES"); do
	mkdir -p "$(node_dir "$n")/netDb"
	if [ "$n" -le "$NODES" ]; then
		write_config "$n"
	fi
	create_namespace "$n"
done
# Ждём, пока namespace'ы поднимутся, чтобы `ip link set ... netns PID`
# не гонялся с exec'ом `sleep`.
for n in $(seq 1 "$LAB_NODES"); do
	wait_file "$(node_holder "$n")" 10 || die "n$n: namespace не поднялся"
done
for n in $(seq 1 "$LAB_NODES"); do
	setup_link "$n"
done

log "этап 1: первичный запуск (netDb пуст)"
for n in $(seq 1 "$NODES"); do
	start_node "$n"
done
wait_router_infos
for n in $(seq 1 "$NODES"); do
	stop_node "$(node_dir "$n")"
done

seed_netdb

log "этап 2: перезапуск с RI соседей"
for n in $(seq 1 "$NODES"); do
	start_node "$n"
done
wait_router_infos

if [ "$SERVER_TUNNEL" -gt 0 ]; then
	target=$(server_b32 "$SERVER_TUNNEL")
	log "server-туннель n$SERVER_TUNNEL: $target"
	if [ "$UU_LEASE_SET" -gt 0 ]; then
		wait_lease_set_published "${target%%.*}" "$BOOT_TIMEOUT"
	fi
fi

if [ "$WITH_UU" = 1 ]; then
	sleep 2
	start_uu
fi

log "ждём сессии/туннели ${SETTLE}s"
sleep "$SETTLE"
summary

if [ "$KEEP" = 1 ]; then
	log "стенд работает; Ctrl-C — остановить"
	while :; do
		sleep 3600
	done
fi
if [ "$RUN_SECS" -gt 0 ]; then
	log "держим стенд ${RUN_SECS}s"
	sleep "$RUN_SECS"
	summary
fi
