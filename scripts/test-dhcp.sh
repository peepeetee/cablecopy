#!/bin/bash
# Tests `cablecopy web --dhcp` between simulated computers: network
# namespaces joined by a virtual cable. Linux, as root; needs iproute2,
# dnsmasq, udhcpc and curl. Usage: scripts/test-dhcp.sh path/to/cablecopy
set -u
BIN=$(realpath "${1:?path to cablecopy}")
T=$(mktemp -d)
P=ccd$$
# udhcpc calls this with what it was given.
cat >"$T/udhcpc" <<'SH'
#!/bin/sh
case "$1" in
deconfig) ip -4 addr flush dev "$interface" ;;
bound | renew)
    ip addr replace "$ip/$mask" dev "$interface"
    echo "ip=$ip mask=$mask router=${router:-none} dns=${dns:-none} lease=$lease" ;;
esac
SH
chmod +x "$T/udhcpc"

pc() { # name: a computer
    ip netns add "$P-$1"
    ip -n "$P-$1" link set lo up
    # As most Linux systems have it.
    ip netns exec "$P-$1" sh -c 'echo 2 | tee /proc/sys/net/ipv4/conf/*/rp_filter' >/dev/null
    mkdir -p "$T/$1/run"
}
on() { # name command...: run something on it, with its own /run and home
    local n=$1 d="$T/$1"
    shift
    ip netns exec "$P-$n" env HOME="$d" CABLECOPY_CONFIG_DIR="$d/cfg" \
        sh -c 'mount --bind "$1" /run; shift; exec "$@"' sh "$d/run" "$@"
}
cable() { # a b: join two computers; the port is called cable0 on both
    ip link add cable0 netns "$P-$1" type veth peer name cable0 netns "$P-$2"
    ip -n "$P-$1" link set cable0 up
    ip -n "$P-$2" link set cable0 up
}
share() { # name [options]: start sharing
    local n=$1
    shift
    mkdir -p "$T/$n/files"
    echo hello >"$T/$n/files/a.txt"
    on "$n" "$BIN" web "$T/$n/files" --no-upload "${@:---dhcp}" --dhcp-port cable0 \
        </dev/null >"$T/$n/log" 2>&1 &
}
ask() { # name: the system's DHCP client
    on "$1" udhcpc -f -i cable0 -s "$T/udhcpc" -t 30 -T 1 </dev/null >"$T/$1/udhcpc.log" 2>&1 &
}
router() { # name: a real DHCP server
    ip -n "$P-$1" addr add 10.9.0.1/24 dev cable0
    on "$1" dnsmasq -k -C /dev/null -p 0 -i cable0 --dhcp-range=10.9.0.50,10.9.0.60 \
        --dhcp-leasefile="$T/$1/leases" --dhcp-authoritative -x "$T/$1/dnsmasq.pid" \
        >"$T/$1/dnsmasq.log" 2>&1 &
}
addrs() { ip -n "$P-$1" -4 -o addr show dev cable0 | awk '{print $4}' | xargs; }
until_ok() { # seconds command...
    local end=$((SECONDS + $1))
    shift
    until "$@" >/dev/null 2>&1; do
        [ $SECONDS -ge $end ] && return 1
        sleep 0.2
    done
}
said() { until_ok "$3" grep -q "$2" "$T/$1/log"; }
has() { [[ " $(addrs "$1") " == *" $2 "* ]]; }
hasnt() { ! has "$1" "$2"; }
clean() { [ -z "$(addrs "$1")" ]; }
fail() { echo "  not ok: $*"; exit 1; }
pids() { # name subcommand: cablecopy processes there
    local p
    for p in $(ip netns pids "$P-$1"); do
        tr '\0' ' ' <"/proc/$p/cmdline" | grep -q "^$BIN $2 " && echo "$p"
    done 2>/dev/null
}
gone() { [ -z "$(pids "$1" "$2")" ]; }

t_plain() {
    pc a1; pc b1; cable a1 b1; share a1; ask b1
    said a1 'the other computer is connected as 192.168.67.2' 15 || fail "no lease"
    until_ok 3 grep -q 'ip=192.168.67.2 mask=30 router=none dns=none lease=120' "$T/b1/udhcpc.log" || fail "lease: $(cat "$T/b1/udhcpc.log")"
    grep -q '^      http://192.168.67.1$' "$T/a1/log" || fail "address not shown"
    until_ok 5 on b1 curl -fsS --max-time 2 http://192.168.67.1/ || fail "page"
    [ "$(on b1 curl -s http://192.168.67.1/f/files/a.txt)" = hello ] || fail "file"
    # The other computer sees the cable for what it is, too.
    on b1 "$BIN" interfaces | grep -q '^DC cable0' || fail "not DC on the client"
    on a1 "$BIN" interfaces | grep -q '^DC cable0' || fail "not DC on the host"
    # Closing the window.
    kill -HUP $(pids a1 web)
    until_ok 4 clean a1 || fail "address left after closing: $(addrs a1)"
    until_ok 4 gone a1 dhcp-helper || fail "helper left"
}
t_crash() {
    pc a2; pc b2; cable a2 b2; share a2; ask b2
    said a2 'is connected as' 15 || fail "no lease"
    kill -9 $(pids a2 web)
    until_ok 4 clean a2 || fail "address left after a crash: $(addrs a2)"
    # The helper itself killed: the next run cleans up.
    share a2; said a2 'this computer is 192.168.67.1' 15 || fail "second start"
    kill -9 $(pids a2 dhcp-helper)
    said a2 'stopped unexpectedly' 5 || fail "not told"
    has a2 192.168.67.1/30 || fail "expected a leftover"
    kill -9 $(pids a2 web)
    share a2 --dhcp=192.168.9.1
    said a2 'this computer is 192.168.9.1' 15 || fail "third start"
    hasnt a2 192.168.67.1/30 || fail "leftover not removed"
    # Two at once on one computer.
    on a2 "$BIN" web "$T/a2/files" --dhcp --dhcp-port cable0 >"$T/a2/log2" 2>&1
    grep -q 'already running' "$T/a2/log2" || fail "second instance: $(cat "$T/a2/log2")"
    has a2 192.168.9.1/30 || fail "the second instance broke the first"
}
t_router_there() {
    pc a3; pc b3; cable a3 b3; router b3; sleep 1; share a3
    said a3 'a DHCP server (10.9.0.1) is already there' 10 || fail "$(cat "$T/a3/log")"
    clean a3 || fail "address left: $(addrs a3)"
    grep -q 'http://192.168.67.1' "$T/a3/log" && fail "address shown"; true
}
t_router_later() {
    pc a4; pc b4; cable a4 b4; share a4
    said a4 'this computer is 192.168.67.1' 10 || fail "start"
    router b4
    said a4 'a DHCP server (10.9.0.1) is already there' 14 || fail "not noticed"
    until_ok 3 clean a4 || fail "address left: $(addrs a4)"
}
t_clash() {
    pc a5; pc b5; cable a5 b5
    ip -n $P-a5 link add home0 type veth peer name home1; ip -n $P-a5 link set home1 up; ip -n $P-a5 link set home0 up
    ip -n $P-a5 addr add 192.168.67.20/24 dev home0
    share a5; ask b5
    said a5 'this computer is 172.16.67.1 .*(192.168.67.1 clashes' 10 || fail "$(cat "$T/a5/log")"
    said a5 'connected as 172.16.67.2' 10 || fail "no lease"
    until_ok 5 on b5 curl -fsS --max-time 2 http://172.16.67.1/ || fail "page"
    kill $(pids a5 web); until_ok 4 clean a5 || fail "address left"
    ip -n $P-a5 route add 172.16.0.0/12 dev home0
    ip -n $P-a5 route add 10.0.0.0/8 dev home0 table 52
    share a5
    said a5 'all clash with networks' 10 || fail "$(cat "$T/a5/log")"
    clean a5 || fail "address set anyway"
    kill $(pids a5 web); sleep 1
    share a5 --dhcp=192.168.67.1
    said a5 'choose another address' 10 || fail "own address: $(cat "$T/a5/log")"
}
t_both() {
    pc a6; pc b6; cable a6 b6; share a6; share b6; ask a6; ask b6
    both() { grep -qs 'this computer is 192.168.67.1' "$T/$1/log" && grep -qs 'gave this one 192.168.67.2' "$T/$2/log"; }
    one() { both a6 b6 || both b6 a6; }
    until_ok 25 one || fail "a: $(cat "$T/a6/log") b: $(cat "$T/b6/log")"
    # Each can open the other's page, without a key.
    until_ok 8 on a6 curl -fsS --max-time 2 "http://192.168.67.$(has a6 192.168.67.1/30 && echo 2 || echo 1)/" || fail "page b"
    until_ok 8 on b6 curl -fsS --max-time 2 "http://192.168.67.$(has b6 192.168.67.1/30 && echo 2 || echo 1)/" || fail "page a"
}
t_switch() {
    pc a7; pc b7; pc c7; pc s7
    ip -n $P-s7 link add br0 type bridge; ip -n $P-s7 link set br0 up
    for n in a7 b7 c7; do
        ip link add cable0 netns $P-$n type veth peer name $n netns $P-s7
        ip -n $P-$n link set cable0 up; ip -n $P-s7 link set $n master br0 up
    done
    share a7; ask b7
    said a7 'is connected as' 15 || fail "no lease"
    ask c7
    said a7 'more than one device' 5 || fail "second device not noticed"
    until_ok 3 clean a7 || fail "address left"
    grep -q 'ip=' "$T/c7/udhcpc.log" && fail "the second device got an address"; true
}
t_unplug() {
    pc a8; pc b8; cable a8 b8; share a8
    said a8 'this computer is' 10 || fail "start"
    ip -n $P-b8 link set cable0 down
    until_ok 6 clean a8 || fail "address left with the cable out"
    said a8 'no cable is plugged' 6 || fail "not told"
    ip -n $P-b8 link set cable0 up; ask b8
    said a8 'is connected as' 15 || fail "no lease after plugging in again"
}

[ $# -gt 1 ] && tests="${*:2}" || tests="plain crash router_there router_later clash both switch unplug"
bad=0
for t in $tests; do (t_$t && echo "ok $t" || { echo "FAILED $t"; exit 1; }) >"$T/$t.out" 2>&1 & pids="${pids:-} $!"; done
for p in $pids; do wait "$p" || bad=1; done
for t in $tests; do grep -v ' Killed \| Hangup \| Terminated ' "$T/$t.out"; done
for n in $(ip netns list | awk -v p="$P-" 'index($1, p) == 1 {print $1}'); do
    ip netns pids "$n" | xargs -r kill -9 2>/dev/null
    ip netns del "$n"
done
[ $bad = 0 ] && rm -rf "$T" || echo "logs: $T"
exit $bad
