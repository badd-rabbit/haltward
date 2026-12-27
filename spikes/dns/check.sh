#!/bin/bash
# DNS takeover and crash recovery on macOS. Changes real DNS settings for under a minute.
# Run by hand: sudo bash spikes/dns/check.sh
# Original settings are saved first and restored on every exit. If this script itself is
# force-killed, a separate watchdog restores them after 60 seconds.
set -uo pipefail
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 2; }
IFACE=$(route -n get default 2>/dev/null | awk '/interface:/{print $2}')
SERVICE=$(networksetup -listnetworkserviceorder | grep -B1 "Device: $IFACE)" | head -1 | sed 's/^([0-9*]*) //')
[ -n "$SERVICE" ] || { echo "No active network service (a VPN may be on). Nothing changed."; exit 2; }
UPSTREAM=$(scutil --dns | awk '/nameserver\[0\]/{print $3; exit}')
SAVED=()
while IFS= read -r line; do SAVED+=("$line"); done < <(networksetup -getdnsservers "$SERVICE" | grep -E '^[0-9a-fA-F:.]+$')
[ ${#SAVED[@]} -gt 0 ] || SAVED=(empty)
echo "Service: $SERVICE | upstream: $UPSTREAM | saved: ${SAVED[*]}"
restore() { networksetup -setdnsservers "$SERVICE" "${SAVED[@]}"; dscacheutil -flushcache; }
(trap '' INT HUP; sleep 60; restore) & WATCHDOG=$!
finish() { restore; kill "$WATCHDOG" "${FWD:-}" 2>/dev/null; echo "Restored: $(networksetup -getdnsservers "$SERVICE" | tr '\n' ' ')"; }
trap finish EXIT; trap 'exit 1' INT TERM HUP
/usr/bin/python3 -I - "$UPSTREAM" <<'P' &
import socket, sys
up = (sys.argv[1], 53); family = socket.AF_INET6 if ":" in up[0] else socket.AF_INET
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", 53))
while True:
    q, who = s.recvfrom(4096)
    if b"\x07example\x03org" in q.lower():
        s.sendto(q[:2] + b"\x81\x83" + q[4:6] + b"\0" * 6 + q[12:], who); continue  # name does not exist
    u = socket.socket(family, socket.SOCK_DGRAM); u.settimeout(3)
    try: u.sendto(q, up); s.sendto(u.recv(4096), who)
    except OSError: pass
    finally: u.close()
P
FWD=$!; sleep 1; kill -0 "$FWD" || { echo "Port 53 is already in use."; exit 1; }
networksetup -setdnsservers "$SERVICE" 127.0.0.1; dscacheutil -flushcache; sleep 1
look() { dscacheutil -q host -a name "$1" | grep -q address && echo yes || echo no; }
echo "1. normal site resolves (want yes): $(look example.com)"
echo "2. blocked site resolves (want no): $(look example.org)"
kill -9 "$FWD"; T=$(date +%s); while kill -0 "$FWD" 2>/dev/null; do sleep 0.1; done
restore; sleep 1
echo "3. after a forced crash and restore (want yes): $(look example.com), $(($(date +%s) - T))s"
