#!/bin/bash
# Replay the curated crash POCs against the UE and CHECK the result.  Runs
# INSIDE a *-fuzz image, which bakes UE_BIN / UE_ARGS / UE_TRACE_CFG.  Normally invoked
# by ae/experiments/e3_vulns.py, which does the docker run.
#
#   /r.sh                every POC, one result line each
#   /r.sh 5_pdu          only POCs whose filename contains "5_pdu"
#   VERBOSE=1 /r.sh 5    also show the driver trace and the UE's own log
#   SYMBOLIZE=1 ...      resolve ASan frames to file:line (slow; off by default, which is
#                        why a plain run prints "SUMMARY: SEGV (ueransim-fuzz+0x623939)")
#
# EXIT STATUS is the point: 0 only if every POC did what its name says.  A POC named
# *no_crash* MUST exit 0 -- we fixed that bug ourselves, so a crash there is a surprise
# worth failing on.  Every other POC MUST NOT exit 0.  Anything else is a FAIL.
set -u
FILTER="${1-}"

# ON/OFF flags -- "", 0, false, no, off are all OFF.  Same rule as ue_drive._flag and
# run_ue_fuzz's is_on; a bare -n test makes VERBOSE=0 mean verbose.
is_on() {
    case "$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')" in
        ""|0|false|no|off) return 1;;
        *)                 return 0;;
    esac
}

# The images bake symbolize=0 so a fuzzing campaign does not pay the symbolizer per exec.
# For triage, flip it: llvm-symbolizer and the debug info are both in the image.
if is_on "${SYMBOLIZE:-}"; then
    case "${ASAN_OPTIONS:-}" in
        *symbolize=0*) export ASAN_OPTIONS="${ASAN_OPTIONS/symbolize=0/symbolize=1}";;
        "")            export ASAN_OPTIONS="symbolize=1";;
        *)             export ASAN_OPTIONS="$ASAN_OPTIONS:symbolize=1";;
    esac
fi

export RALPH_UE_BOOT_SEQ=""            # drive the whole sequence per exec, nothing pre-driven
export RALPH_UE_CFG="$UE_TRACE_CFG"
export RALPH_EMBED_PEERS=1 RALPH_PEERS_DIR=/impl/basescope-peers PYTHONHASHSEED=0
export PYTHONPATH=/impl/mutator:/impl/basescope-controller:/impl/basescope-peers
is_on "${VERBOSE:-}" && export RALPH_BS_DEBUG=1

# Two kinds of POC live here (the .txt files are prose notes, not POCs):
#   .bsfz  sequence AND payloads.  Fed on stdin; the driver takes the sequence from the
#          seed itself, so nothing else is needed.
#   .json  sequence only -- the finding IS the message order, there is nothing to inject.
#          Driven with RALPH_BS_TRACE and an EMPTY stdin, which is what makes the driver
#          fall back to that file for its sequence.
fired=0; expected_clean=0; failed=0
for f in /data/*.bsfz /data/*.json; do
    [ "$(basename "$f")" = paper_ids.json ] && continue   # the PoC -> paper-ID join, not a PoC
  [ -e "$f" ] || continue
  [ -n "$FILTER" ] && case "$f" in *"$FILTER"*) ;; *) continue;; esac
  case "$f" in
    *.json) SEED=/dev/null; WORD="$f"; name=$(basename "$f" .json);;
    *)      SEED="$f";      WORD="";   name=$(basename "$f" .bsfz);;
  esac

  # Optional per-POC env sidecar, for findings that need a specific NETWORK-side
  # configuration -- see RALPH_BS_CTX_SET in ue_drive.py.  The seed is message CONTENT;
  # it cannot encode "the AMF was configured to select NIA0", so that ships beside it.
  # Subshell so one POC's env cannot leak into the next.
  is_on "${VERBOSE:-}" && echo "=== $name ==="
  (
    env_file="${f%.*}.env"; [ -f "$env_file" ] && . "$env_file"
    export RALPH_BS_TRACE="$WORD"
    # Never pipe into tee here: the pipeline's status would be tee's, not the UE's, and
    # the exit code IS the verdict.  Capture, then show.
    "$UE_BIN" ${UE_ARGS-} < "$SEED" >/tmp/o 2>&1
  ); rc=$?
  is_on "${VERBOSE:-}" && cat /tmp/o
  [ -d /out ] && cp /tmp/o "/out/$name.log"

  # The verdict is the EXIT CODE, and "a finding fired" must be an ALLOWLIST, never
  # merely "non-zero".  126/127 (not executable / not found) and the driver's own 90/92
  # are non-zero too, and treating those as a hit means a broken image reports a perfect
  # score -- which is exactly what a silently-failed OAI build did once.
  fire=0
  case $rc in
    134) verdict="ABORT/ASan";       fire=1;;
    139) verdict="SEGV";             fire=1;;
    1)   verdict="ASan-report";      fire=1;;   # ASan reported without aborting
    0)   verdict="clean";;
    90)  verdict="NOINPUT(driver)";;            # driver could not read a sequence
    92)  verdict="ERROR(driver)";;              # driver could not build/drive a message
    126) verdict="NOT-EXECUTABLE";;
    127) verdict="BINARY-MISSING";;
    *)   verdict="rc=$rc";;
  esac
  asan=$(grep -oE 'AddressSanitizer: [a-z-]+' /tmp/o | head -1)

  case "$name" in
    *no_crash*) if [ $rc -eq 0 ]; then expected_clean=$((expected_clean+1)); status="ok  "
                else                   failed=$((failed+1));                 status="FAIL"; fi;;
    *)          if [ $fire -eq 1 ]; then fired=$((fired+1));                 status="ok  "
                else                    failed=$((failed+1));               status="FAIL"; fi;;
  esac
  printf '%s %-17s %-31s %s\n' "$status" "$verdict" "$asan" "$name"
done

printf -- '-- %d fired, %d expected-clean, %d FAILED\n' "$fired" "$expected_clean" "$failed"
[ "$failed" -eq 0 ]
