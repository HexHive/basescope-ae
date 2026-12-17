#!/usr/bin/env bash
#
# repro.sh -- drive ONE QUECTEL finding over the air and capture the baseband assert.
#
#   ./repro.sh ../02_nas_nullcpy_osa_mem_cpy.env
#
# Assumes: gNB built with the matching patch (build_patched_srsran.sh), qcore built with
# 04's patch if you are running finding 04, bladeRF connected, DUT on adb.
set -u
ENVF="${1:?usage: repro.sh <finding.env>}"
TAG="$(basename "$ENVF" .env)"
OUT="${OUT:-/tmp/quectel-repro-$TAG}"
TESTBED="${TESTBED:-/mnt/testbed}"
mkdir -p "$OUT"
say(){ echo "[$(date -u +%H:%M:%S)] $*"; }

# .env files are plain KEY=VALUE; comments start with '#'
set -a; . "$ENVF"; set +a
say "finding: $TAG"

# ---- 1. known baseband state ---------------------------------------------------------
# A BARE rreboot is NOT enough: the CP only runs once the image has been loaded, so a
# plain reboot leaves AT silent and slog empty -- which looks exactly like a crash.
say "cold reboot + reflash stock"
adb shell '/sbin/rreboot.sysvinit' >/dev/null 2>&1
for i in $(seq 1 25); do sleep 6; [ "$(adb devices | grep -c 'device$')" -ge 1 ] && break; done
sleep 25
if [ -x "${FLASH_SCRIPT:-}" ]; then bash "$FLASH_SCRIPT"; fi
AT=""
for i in $(seq 1 8); do
    AT=$(timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE 'READY|ERROR: [0-9]+')
    [ -n "$AT" ] && break; sleep 10
done
say "AT=${AT:-<silent>}"
[ -n "$AT" ] || { say "baseband not up -- ABORTING rather than reporting a false negative"; exit 3; }

# ---- 2. capture ----------------------------------------------------------------------
pkill -f "parse_log[s].py" 2>/dev/null
adb shell 'sh -c ": > /var/volatile/slog.log"' >/dev/null 2>&1
: > "$OUT/slog.txt"
setsid bash -c "adb shell tail -F /var/volatile/slog.log | python3 -u /mnt/overwrite-module/c-based/parse_logs.py - > '$OUT/slog.txt' 2>&1" &
sleep 5

# ---- 3. arm ---------------------------------------------------------------------------
cd "$TESTBED" || exit 1
if [ -n "${QCORE_NAS_INJECT:-}" ]; then
    say "arming QCORE (finding 04 class -- a gNB cannot deliver it)"
    ./stop-core.sh >/dev/null 2>&1; ./start-core.sh >/dev/null 2>&1; sleep 8
    ./stop-gnb.sh  >/dev/null 2>&1; ./start-gnb.sh  >/dev/null 2>&1
else
    say "arming gNB injection"
    ./stop-gnb.sh >/dev/null 2>&1; ./start-gnb.sh >/dev/null 2>&1
fi
sleep 8

# ---- 4. drive the attach --------------------------------------------------------------
say "CFUN cycle"
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=0' >/dev/null 2>&1
timeout 30 python3 /mnt/ralph/at.py 'AT+CFUN=1' >/dev/null 2>&1
for i in $(seq 1 8); do
    sleep 15
    A=$(timeout 15 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE 'READY|ERROR: [0-9]+')
    say "  t=$((i*15))s AT=${A:-<SILENT -- CP asserted>}"
    [ -z "$A" ] && break
done

# ---- 5. evidence -----------------------------------------------------------------------
# HARNESS TRAP: on a dead CP do NOT pull immediately.  The first campaign run crashed the
# modem identically but pulled mid-crash, before the assert reached slog -- 0 asserts, and
# a re-pull returned a BYTE-IDENTICAL file because the CP had stopped logging.  Wait ~25s.
say "settling 25s before reading the assert"
sleep 25
echo "--- asserts ---"                                   | tee -a "$OUT/verdict.txt"
grep -aoE "ASSERT[_A-Z]*: File: [^ ]+ Line: [0-9]+" "$OUT/slog.txt" | sort | uniq -c | tee -a "$OUT/verdict.txt"
echo "--- assert bodies / aborts ---"                    | tee -a "$OUT/verdict.txt"
# NB: never grep a bare line number -- '1104' matches timestamps like 'Time: 17391104'.
grep -aiE "PS CP assert|Data Abort Exception|Modem Assert|exp=" "$OUT/slog.txt" | head -20 | tee -a "$OUT/verdict.txt"
say "DUT: $(timeout 25 python3 /mnt/ralph/at.py 'AT+CPIN?' 2>/dev/null | grep -oE 'READY|ERROR: [0-9]+' || echo '<silent>')"
say "artifacts in $OUT"
