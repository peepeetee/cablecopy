#!/bin/bash
# Tests cablecopy between simulated computers: network namespaces joined by
# virtual cables, one or two at a time, with and without --dhcp. Linux, as
# root; needs iproute2, dnsmasq, udhcpc, avahi-daemon and curl.
# Usage: scripts/test-cables.sh path/to/cablecopy [test...]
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
    ip netns exec "$P-$n" env HOME="$d" CABLECOPY_CONFIG_DIR="$d/cfg" unshare -u \
        sh -c 'mount --bind "$1" /run; hostname "$2"; shift 2; exec "$@"' sh "$d/run" "$n" "$@"
}
cable() { # a b [port on a]: join two computers; ports are called cable0
    ip link add "${3:-cable0}" netns "$P-$1" type veth peer name cable0 netns "$P-$2"
    ip -n "$P-$1" link set "${3:-cable0}" up
    ip -n "$P-$2" link set cable0 up
}
self() { ip -n "$P-$1" addr add "$2/16" dev "${3:-cable0}"; } # name address [port]: as without DHCP
share() { # name [options]: start sharing
    local n=$1
    shift
    mkdir -p "$T/$n/files"
    echo hello >"$T/$n/files/a.txt"
    : >"$T/$n/log" # now, not when the background job starts
    on "$n" "$BIN" web "$T/$n/files" --no-upload "${@:---dhcp}" ${port---dhcp-port cable0} \
        </dev/null >"$T/$n/log" 2>&1 &
}
ask() { # name: the system's DHCP client
    on "$1" udhcpc -f -i cable0 -x "hostname:$1" -s "$T/udhcpc" -t 30 -T 1 </dev/null >"$T/$1/udhcpc.log" 2>&1 &
}
router() { # name: a real DHCP server
    ip -n "$P-$1" addr add 10.9.0.1/24 dev cable0
    on "$1" dnsmasq -k -C /dev/null -p 0 -i cable0 --dhcp-range=10.9.0.50,10.9.0.60 \
        --dhcp-leasefile="$T/$1/leases" --dhcp-authoritative -x "$T/$1/dnsmasq.pid" \
        >"$T/$1/dnsmasq.log" 2>&1 &
}
addrs() { ip -n "$P-$1" -4 -o addr show dev "${2:-cable0}" | awk '{print $4}' | xargs; }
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
    said a1 '^      http://192.168.67.1$' 5 || fail "address not shown"
    grep -q 'On the other computer (Ethernet: b1), open' "$T/a1/log" || fail "name not shown"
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
    said a5 'this computer is 172.16.67.1 .*(the range of 192.168.67.1 is in use' 10 || fail "$(cat "$T/a5/log")"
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

# A computer with two cables, whose addresses do not say which one they are on.
two() { # hub left right
    pc $1; pc $2; pc $3; cable $1 $2 cable1; cable $1 $3 cable2
    self $1 169.254.1.1 cable1; self $1 169.254.2.1 cable2
    self $2 169.254.10.10; self $3 169.254.20.20
}
no6() { local n; for n; do ip netns exec "$P-$n" sh -c '[ ! -d /proc/sys/net/ipv6 ] || echo 1 >/proc/sys/net/ipv6/conf/all/disable_ipv6'; done; }
receive() { on "$1" "$BIN" serve --open --dir "$T/$1/in" </dev/null >"$T/$1/serve.log" 2>&1 & }
two_transfers() { # hub left right
    local h=$1 l=$2 r=$3
    receive $l; receive $r
    port= share $h --port 46704
    until_ok 8 on $l curl -fsS --max-time 2 http://169.254.1.1/ || fail "page on the first cable"
    until_ok 8 on $r curl -fsS --max-time 2 http://169.254.2.1/ || fail "page on the second cable"
    on $h curl -s --max-time 2 -o /dev/null http://169.254.2.1/ || fail "own page"
    on $h "$BIN" peers --wait 2.5 >"$T/$h/peers"
    grep -q "^$l .* via cable1 " "$T/$h/peers" && grep -q "^$r .* via cable2 " "$T/$h/peers" || fail "peers: $(cat "$T/$h/peers")"
    # Typed addresses, on either cable.
    echo left >"$T/$h/l.txt"; echo right >"$T/$h/r.txt"
    on $h "$BIN" send "$T/$h/l.txt" --to 169.254.10.10 >"$T/$h/send" 2>&1 || fail "send left: $(cat "$T/$h/send")"
    on $h "$BIN" send "$T/$h/r.txt" --to 169.254.20.20 >"$T/$h/send" 2>&1 || fail "send right: $(cat "$T/$h/send")"
    [ "$(cat "$T/$l/in/l.txt")" = left ] && [ "$(cat "$T/$r/in/r.txt")" = right ] || fail "files"
    # Both at once.
    head -c 200M /dev/zero >"$T/$h/big"
    on $h "$BIN" send "$T/$h/big" --to 169.254.10.10 >/dev/null 2>&1 & local s=$!
    on $h "$BIN" send "$T/$h/big" --to 169.254.20.20 >"$T/$h/send" 2>&1 || fail "at once: $(cat "$T/$h/send")"
    wait $s || fail "at once, left"
    cmp "$T/$h/big" "$T/$l/in/big" && cmp "$T/$h/big" "$T/$r/in/big" || fail "at once: files differ"
    # Not said which one: a script is told, a person is asked.
    on $h "$BIN" send "$T/$h/l.txt" </dev/null >"$T/$h/send" 2>&1 && fail "sent to one of two"
    grep -q $l "$T/$h/send" && grep -q $r "$T/$h/send" || fail "choice: $(cat "$T/$h/send")"
    (sleep 5; echo 2; sleep 3) | on $h script -qec "'$BIN' send '$T/$h/l.txt'" /dev/null >"$T/$h/send" 2>&1
    [ "$(cat "$T/$r/in/l.txt" 2>/dev/null)" = left ] || fail "asked: $(cat "$T/$h/send")"
}
t_two() { two h1 l1 r1; two_transfers h1 l1 r1; }
t_two_ipv4() { two h2 l2 r2; no6 h2 l2 r2; two_transfers h2 l2 r2; }
t_two_names() {
    two h3 l3 r3
    # The left one answers mDNS; the right one has no name to give.
    printf '[server]\nenable-dbus=no\n[rlimits]\n' >"$T/avahi.conf"
    on l3 avahi-daemon -f "$T/avahi.conf" --no-drop-root --no-rlimits --no-chroot >"$T/l3/avahi.log" 2>&1 &
    sleep 3
    # Any traffic shows an address.
    on l3 curl -s --max-time 2 http://169.254.1.1:9/
    on r3 curl -s --max-time 2 http://169.254.2.1:9/
    port= share h3 --port 46704
    said h3 '^    Ethernet (cable1): l3$' 8 || fail "$(cat "$T/h3/log")"
    said h3 '^    Ethernet (cable2): 169.254.20.20$' 1 || fail "$(cat "$T/h3/log")"
    on h3 "$BIN" interfaces | grep -q 'connected: l3 (169.254.10.10' || fail "interfaces: $(on h3 "$BIN" interfaces)"
}
t_port() {
    pc a9; pc b9; cable a9 b9; self a9 169.254.9.1; self b9 169.254.9.2
    port= share a9 --with-key
    said a9 '^      http://169.254.9.1$' 8 || fail "first: $(cat "$T/a9/log")"
    echo second >"$T/a9/second.txt"
    web() { on a9 "$BIN" web "$T/a9/second.txt" --no-upload "$@" </dev/null; }
    # A second one takes the next port, and says so.
    web >"$T/a9/log2" 2>&1 &
    until_ok 8 grep -q '^      http://169.254.9.1:46705$' "$T/a9/log2" || fail "second: $(cat "$T/a9/log2")"
    until_ok 5 sh -c "ip netns exec $P-b9 curl -fsS --max-time 2 http://169.254.9.1:46705/ | grep -q second.txt" || fail "second page"
    # A chosen port is not replaced.
    web --port 46704 >"$T/a9/log3" 2>&1 && fail "shared on a port in use"
    grep -q 'port 46704 is in use on 169.254.9.1' "$T/a9/log3" || fail "chosen: $(cat "$T/a9/log3")"
    web --port 50123 >"$T/a9/log4" 2>&1 &
    until_ok 8 on b9 curl -fsS --max-time 2 http://169.254.9.1:50123/ || fail "chosen: $(cat "$T/a9/log4")"
    until_ok 5 grep -q '^      http://169.254.9.1:50123$' "$T/a9/log4" || fail "chosen: $(cat "$T/a9/log4")"
}
t_app() {
    # "Easy addresses" in the app.
    pc a10; pc b10; cable a10 b10; self a10 169.254.10.1; self b10 169.254.10.2
    app() { on a10 "$BIN" app --no-browser --port 47000 --dir "$T/a10/files" --dhcp-port cable0 </dev/null >"$T/a10/app" 2>&1 & }
    api() { # [settings]: change what is shared, or show it
        local t; t=$(sed -n 's/.*#t=//p' "$T/a10/app")
        on a10 curl -fsS --max-time 5 -H "X-Token: $t" ${1:+-d "$1"} "http://127.0.0.1:47000/api/$([ $# = 0 ] && echo state || echo share)"
    }
    shows() { api | grep -qF "$1"; }
    page() { until_ok 8 on b10 curl -fsS --max-time 2 "http://$1/"; }
    mkdir -p "$T/a10/files"; app
    until_ok 8 shows '"easy":false' || fail "app: $(cat "$T/a10/app")"
    api '{"on":true}' >/dev/null; page 169.254.10.1 || fail "usual address"
    [ "$(addrs a10)" = 169.254.10.1/16 ] || fail "not off at first: $(addrs a10)"
    api '{"easy":true}' >/dev/null; ask b10
    until_ok 15 shows '"url":"http://192.168.67.1"' || fail "easy address: $(api)"
    shows '"url":"http://169.254' && fail "two addresses for a cable: $(api)"
    until_ok 5 shows '"phase":"on"' || fail "phase: $(api)"
    page 192.168.67.1 || fail "page"
    until_ok 5 shows '"label":"Ethernet: b10"' || fail "name: $(api)"
    # Windows takes the other address away meanwhile, and gives it back.
    ip -n $P-a10 addr del 169.254.10.1/16 dev cable0
    api '{"easy":false}' >/dev/null
    until_ok 4 clean a10 || fail "address left: $(addrs a10)"
    until_ok 6 shows '"links":[]' || fail "an address that is gone: $(api)"
    self a10 169.254.10.1
    until_ok 8 shows '"url":"http://169.254.10.1"' || fail "usual address again: $(api)"
    # b10 has given up its lease or will; it keeps its own address here.
    until_ok 3 ip -n $P-b10 addr replace 169.254.10.2/16 dev cable0
    page 169.254.10.1 || fail "usual page again"
    # Off and on at once, then a crash and a new start: remembered.
    api '{"easy":true}' >/dev/null; until_ok 15 has a10 192.168.67.1/30 || fail "on again: $(api)"
    api '{"on":false}' >/dev/null; api '{"on":true}' >/dev/null
    until_ok 15 shows '"url":"http://192.168.67.1"' || fail "started again: $(api)"
    kill -9 $(pids a10 app); until_ok 4 hasnt a10 192.168.67.1/30 || fail "address left after a crash"
    app; until_ok 8 shows '"easy":true' || fail "not remembered: $(api)"
    [ "$(addrs a10)" = 169.254.10.1/16 ] || fail "set up before sharing: $(addrs a10)"
}
t_two_dhcp() {
    pc h4; pc l4; pc r4; cable h4 l4 cable1; cable h4 r4 cable2
    port='--dhcp-port cable1 --dhcp-port cable2' share h4; ask l4; ask r4
    said h4 'connected as 192.168.67.2 on "cable1" (l4)' 15 || fail "left: $(cat "$T/h4/log")"
    said h4 'connected as 172.16.67.2 on "cable2" (r4)' 15 || fail "right: $(cat "$T/h4/log")"
    until_ok 8 on l4 curl -fsS --max-time 2 http://192.168.67.1/ || fail "page left"
    until_ok 8 on r4 curl -fsS --max-time 2 http://172.16.67.1/ || fail "page right"
    said h4 '^    Ethernet (cable2): r4$' 5 || fail "$(cat "$T/h4/log")"
    # One cable out: the other one is not disturbed.
    ip -n $P-l4 link set cable0 down
    until_ok 6 [ -z "$(addrs h4 cable1)" ] || true
    sleep 3; [ -z "$(addrs h4 cable1)" ] || fail "address left on the unplugged cable"
    [ "$(addrs h4 cable2)" = 172.16.67.1/30 ] || fail "the other cable: $(addrs h4 cable2)"
    ip -n $P-l4 link set cable0 up
    until_ok 12 sh -c "ip -n $P-h4 addr show dev cable1 | grep -q 192.168.67.1/30" || fail "not the same address again"
    kill -9 $(pids h4 web)
    sleep 4; [ -z "$(addrs h4 cable1)$(addrs h4 cable2)" ] || fail "addresses left"
}
t_two_hosts_first() {
    # Both others give out addresses already, the same ones. The one with
    # two cables takes over.
    pc h5; pc l5; pc r5; cable h5 l5 cable1; cable h5 r5 cable2
    share l5; share r5
    said l5 'this computer is 192.168.67.1' 10 && said r5 'this computer is 192.168.67.1' 10 || fail start
    port='--dhcp-port cable1 --dhcp-port cable2' share h5; ask l5; ask r5
    said h5 'this computer is 192.168.67.1 on "cable1"' 15 || fail "$(cat "$T/h5/log")"
    said h5 'this computer is 172.16.67.1 on "cable2"' 15 || fail "$(cat "$T/h5/log")"
    said l5 'gave this one 192.168.67.2' 30 || fail "left: $(cat "$T/l5/log")"
    said r5 'gave this one 172.16.67.2' 30 || fail "right: $(cat "$T/r5/log")"
}

[ $# -gt 1 ] && tests="${*:2}" || tests="plain crash router_there router_later clash both switch unplug two two_ipv4 two_names port app two_dhcp two_hosts_first"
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
