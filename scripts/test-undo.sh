#!/bin/bash
# Tests `cablecopy setup` and `--undo` on a stand-in for the cable's port.
# Linux, as root; needs iproute2. Usage: scripts/test-undo.sh path/to/cablecopy
set -eu
BIN=$(realpath "${1:?path to cablecopy}")
if ip link show thunderbolt0 >/dev/null 2>&1; then
    echo "this computer has a thunderbolt0; not touching it" >&2
    exit 1
fi
T=$(mktemp -d)
trap 'ip link del thunderbolt0; rm -rf "$T"' EXIT
# The driver is not needed for a stand-in; note what is asked of it.
printf '#!/bin/sh\necho "$@" >>%s/modprobe.log\n' "$T" >"$T/modprobe"
chmod +x "$T/modprobe"
export PATH=$T:$PATH
mtu() { cat /sys/class/net/thunderbolt0/mtu; }
up() { ip link show thunderbolt0 | grep -q '[<,]UP[,>]' && echo up || echo down; }
is() { test "$(mtu) $(up)" = "$1" || { echo "not ok: $2: $(mtu) $(up), not $1"; exit 1; }; echo "ok: $2"; }

ip link add thunderbolt0 type veth peer name cc-other-end
ip link set thunderbolt0 mtu 4000
"$BIN" setup
is '9000 up' 'setup'
"$BIN" setup --mtu 8000
is '8000 up' 'another MTU'
"$BIN" setup --undo
is '4000 down' 'undo'
"$BIN" setup --undo
is '4000 down' 'undo again'
"$BIN" setup
ip link set thunderbolt0 mtu 2000
"$BIN" setup --undo
is '2000 down' 'changed after setup'
cat "$T/modprobe.log" 2>/dev/null || true
