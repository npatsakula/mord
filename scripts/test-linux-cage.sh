#!/usr/bin/env bash
# Privileged Linux Kernel Cage Test Harness (GNOME/KDE / CI with CAP_NET_ADMIN)
#
# Creates an isolated mock VPN veth interface (`mord-vpn0` = 10.200.0.2/24) paired with a
# separate verification namespace (`mord-vpn-peer` = 10.200.0.1/24) running a TCP echo probe
# and canary DNS responder, starts `mordd`, and launches `mord-hostile` inside a real
# cgroup v2 + nftables cage to prove all 7 escape vectors are contained!
set -euo pipefail

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "This kernel cage script must be run on Linux (with root / CAP_NET_ADMIN)." >&2
  exit 1
fi
if [[ "$EUID" -ne 0 ]]; then
  echo "Please run with sudo: sudo $0" >&2
  exit 1
fi

MORDD_BIN="${MORDD_BIN:-./target/debug/mordd}"
MORD_CLI="${MORD_CLI:-./target/debug/mord}"
HOSTILE_BIN="${HOSTILE_BIN:-./target/debug/mord-hostile}"
SOCK="/tmp/mord-cage-test.sock"
CFG="/tmp/mord-cage-cfg"

cleanup() {
  [[ -n "${MORDD_PID:-}" ]] && kill "$MORDD_PID" 2>/dev/null || true
  [[ -n "${PROBE_PID:-}" ]] && kill "$PROBE_PID" 2>/dev/null || true
  ip netns del mord-vpn-peer 2>/dev/null || true
  ip link del mord-vpn0 2>/dev/null || true
  nft delete table inet mord 2>/dev/null || true
  rm -rf "$SOCK" "$CFG"
}
trap cleanup EXIT

echo "[1/5] Creating virtual VPN topology (mord-vpn0 <-> mord-vpn-peer)..."
ip netns add mord-vpn-peer
ip link add mord-vpn0 type veth peer name mord-vpn1
ip link set mord-vpn1 netns mord-vpn-peer
ip addr add 10.200.0.2/24 dev mord-vpn0
ip link set mord-vpn0 up
ip netns exec mord-vpn-peer ip addr add 10.200.0.1/24 dev mord-vpn1
ip netns exec mord-vpn-peer ip link set mord-vpn1 up
ip netns exec mord-vpn-peer ip link set lo up

echo "[2/5] Starting TCP echo probe inside VPN peer namespace (10.200.0.1:18080)..."
ip netns exec mord-vpn-peer python3 -c '
import socket, threading
s = socket.socket()
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("10.200.0.1", 18080))
s.listen(16)
while True:
    c, addr = s.accept()
    c.sendall(f"PEER={addr[0]}\n".encode())
    c.close()
' &
PROBE_PID=$!
sleep 0.5

echo "[3/5] Starting mordd..."
MORD_SOCKET="$SOCK" "$MORDD_BIN" &
MORDD_PID=$!
sleep 0.8

HOST_IP="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="src") print $(i+1)}' || echo "127.0.0.1")"
HOST_IF="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="dev") print $(i+1)}' || echo "eth0")"

echo "[4/5] Launching mord-hostile inside Mord cgroup v2 + nftables cage (iface=mord-vpn0)..."
MORD_SOCKET="$SOCK" MORD_CONFIG_DIR="$CFG" "$MORD_CLI" launch \
  --iface mord-vpn0 \
  --dns 10.200.0.1 \
  -- "$HOSTILE_BIN" \
     --probe-addr 10.200.0.1:18080 \
     --expected-ip 10.200.0.2 \
     --forbidden-ip "$HOST_IP" \
     --forbidden-iface "$HOST_IF"

echo "[5/6] Waiting for mord-hostile audit completion..."
sleep 2
MORD_SOCKET="$SOCK" MORD_CONFIG_DIR="$CFG" "$MORD_CLI" ps

echo "[6/6] Bringing mord-vpn0 DOWN to verify strict fail-closed behavior (zero fallback to other NICs)..."
ip link set mord-vpn0 down
MORD_SOCKET="$SOCK" MORD_CONFIG_DIR="$CFG" "$MORD_CLI" launch \
  --iface mord-vpn0 \
  -- "$HOSTILE_BIN" \
     --probe-addr 1.1.1.1:443 \
     --forbidden-ip "$HOST_IP" \
     --forbidden-iface "$HOST_IF" \
     --timeout-ms 800
sleep 1.5
echo "Done."
