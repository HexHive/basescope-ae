#!/usr/bin/env bash
# Injected attach on an ALREADY-WARM testbed, with a clean warm-up attach first.
#
# Each of these seeds hands the UE a 5G-GUTI with a foreign AMF ID (aaffff).  The UE keeps
# it across a reflash, so the NEXT authentication fails, qcore retries with a new KSI, and
# the crafted SecurityModeCommand's ngKSI stops matching -- which is what turned three
# consecutive runs into 1/3 and 1/4 deliveries.  A no-injection attach first gives the UE a
# valid GUTI back, so each injected run starts from the same state.
set -u
# FLASH_SCRIPT=<path>  reflash-to-stock script, required (these vectors kill the CP).
#                      A bare rreboot is NOT enough: it leaves the CP unloaded.
TAG="${1:?tag}"; shift
T=/tmp/basescope; OUT="$T/vec_$TAG"; mkdir -p "$OUT"
say(){ echo "[$(date -u +%H:%M:%S)] $*"; }

# Recover a dead baseband first.  These vectors kill the CP by design, so the NEXT run
# starts against a silent modem and the warm-up cannot register -- the run then aborts
# safely but uselessly (round 4 burned two attempts that way).  Reflash only when AT is
# actually gone: it costs ~2 min and a surviving warm state is worth keeping.
if ! timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -q READY; then
    say "=== baseband silent -- reflashing stock ==="
    if [ -x "${FLASH_SCRIPT:-}" ]; then
        bash "$FLASH_SCRIPT" 2>&1 | tail -2 | sed 's/^/    /'
    else
        echo "    set FLASH_SCRIPT=<path to your reflash script> -- a bare rreboot leaves the"
        echo "    CP UNLOADED, which looks exactly like a crash (AT silent, empty slog)."
        exit 4
    fi
    for i in $(seq 1 10); do
        timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -q READY && break
        sleep 10
    done
    say "    recovered: $(timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE READY || echo '<still silent>')"
fi

say "=== slog capture ==="
pkill -f "parse_log[s].py" 2>/dev/null
timeout 30 adb shell 'sh -c ": > /var/volatile/slog.log"' >/dev/null 2>&1
: > "$OUT/slog.txt"; cd /mnt/overwrite-module/c-based || exit 1
setsid bash -c "adb shell tail -F /var/volatile/slog.log | python3 -u parse_logs.py - > '$OUT/slog.txt' 2>&1" & disown
sleep 5

say "=== warm-up: clean attach, no injection ==="
cd /mnt/testbed || exit 1
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=0' >/dev/null 2>&1
./stop-gnb.sh >/dev/null 2>&1; ./stop-core.sh >/dev/null 2>&1
for i in $(seq 1 20); do pgrep -x qcore >/dev/null || break; sleep 2; done
env -u QCORE_NAS_INJECT -u QCORE_NAS_INJECT_HEXES -u QCORE_NAS_KSI ./start-core.sh >/dev/null 2>&1; sleep 8
./start-gnb.sh >/dev/null 2>&1; sleep 8
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=1' >/dev/null 2>&1
for i in $(seq 1 8); do sleep 10; R=$(timeout 15 python3 /mnt/ralph/at.py 'AT+C5GREG?' 2>/dev/null | grep -o '0,[0-9]*'); [ "$R" = "0,1" ] && break; done
say "    warm-up C5GREG=${R:-none}"
[ "${R:-}" = "0,1" ] || { say "!!! warm-up did not register -- ABORT (would be a false negative)"; exit 3; }

say "=== armed attach ==="
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=0' >/dev/null 2>&1
./stop-gnb.sh >/dev/null 2>&1; ./stop-core.sh >/dev/null 2>&1
for i in $(seq 1 20); do pgrep -x qcore >/dev/null || break; sleep 2; done
for kv in "$@"; do export "$kv"; done
./start-core.sh >/dev/null 2>&1; sleep 8; ./start-gnb.sh >/dev/null 2>&1; sleep 8
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=1' >/dev/null 2>&1
for i in $(seq 1 8); do
  sleep 15
  A=$(timeout 15 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE 'READY|ERROR: [0-9]+')
  say "    t=$((i*15))s AT=${A:-<SILENT -- CP asserted>}"
  [ -z "$A" ] && break
done
sleep 25
echo "--- slots served ---"; grep -a 'NAS INJECTION SEQ' /mnt/testbed/logs/qcore.log | tail -1
echo "--- asserts ---"; grep -aoE "ASSERT[_A-Z]*: File: [^ ]+ Line: [0-9]+" "$OUT/slog.txt" | sort | uniq -c
grep -aiE "PS CP assert|Data Abort Exception|exp=" "$OUT/slog.txt" | head -5
say "DUT: CPIN=$(timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE 'READY|ERROR: [0-9]+' || echo '<silent>')"
