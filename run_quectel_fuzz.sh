#!/bin/bash
# AFL content-fuzz campaign for QUECTEL -- the QEMU-rehosted UNISOC baseband.  Run INSIDE
# the quectel-fuzz image:
#   docker run --rm -e DURATION=<s> -e SEEDS=/seeds basescope-qemu bash /impl/run_quectel_fuzz.sh
#
# This is the rehost's twin of run_ue_fuzz.sh: SAME env interface (OUT/DURATION/SEEDS/
# MUTATOR/...), SAME BSFZ corpus, SAME mutator -- so the Makefile drives all four targets
# through one set of rules and an arm means the same thing everywhere.  What differs is
# only what sits behind the forkserver:
#
#   FOSS UEs   afl-fuzz -> the UE binary itself, AFL-instrumented at compile time, seed
#              on stdin, fork after boot-to-camp.
#   QUECTEL    afl-fuzz -> harness2/run_case.sh -> qemu-system-arm running the real
#              firmware, instrumented by a TCG plugin (nothing is recompiled), seed as a
#              FILE (@@), fork armed by the case's init() when it reaches its milestone.
#
# The three settings that silently corrupt results if wrong are documented in
# harness2/tools/campaign.sh; they are repeated here rather than sourced because this
# script must keep working if that one is refactored.
set -eu

# ON/OFF env flags -- "", 0, false, no, off are OFF.  `[ -n "$X" ]` would treat X=0 as SET.
# Mirrors run_ue_fuzz.is_on, ue_drive._flag and the Makefile's $(call flag,...).
is_on() {
    case "$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')" in
        ""|0|false|no|off) return 1;;
        *)                 return 0;;
    esac
}

REPO=${REPO:-/rehost}
MUT=${MUT:-/impl/mutator}
OUT=${OUT:-/tmp/quectel_fuzz}
CASE=${CASE:-basescope_drive}
DURATION=${DURATION:-0}
MUTATOR=${MUTATOR:-lib}
CPUS=${CPUS:-}

# Expand "0-3,8,10" -> "0 1 2 3 8 10".  Expanded here rather than handed to taskset whole
# because the COUNT decides single vs parallel, and each instance needs one core to pin to.
expand_cpus() {
    local spec="$1" out="" part lo hi i
    [ -z "$spec" ] && { echo ""; return; }
    local IFS=,
    for part in $spec; do
        case "$part" in
            *-*) lo="${part%%-*}"; hi="${part##*-}"
                 for ((i=lo; i<=hi; i++)); do out="$out $i"; done ;;
            *)   out="$out $part" ;;
        esac
    done
    echo "${out# }"
}
CPU_LIST=($(expand_cpus "$CPUS"))
NINST="${#CPU_LIST[@]}"

# HYPERTHREAD SIBLINGS.  Two instances on one PHYSICAL core run at roughly 70% of a lone
# instance's rate each -- but that is ~1.4x the TOTAL throughput of leaving the sibling
# idle, and stability is unaffected either way.  So this warns rather than refuses: taking
# the siblings is right if you want raw execs, wrong if you care how fast any single
# instance converges.  Deliberate is fine; accidental is not, and on a big box a range like
# 5-55 crosses the sibling boundary without saying so.
if [ "$NINST" -gt 1 ]; then
    sib=""
    for a in "${CPU_LIST[@]}"; do
        sl="/sys/devices/system/cpu/cpu$a/topology/thread_siblings_list"
        [ -r "$sl" ] || continue
        for b in "${CPU_LIST[@]}"; do
            [ "$a" -lt "$b" ] 2>/dev/null || continue
            grep -qE "(^|,)$b(,|$)" "$sl" && sib="$sib $a/$b"
        done
    done
    if [ -n "$sib" ]; then
        n=$(printf '%s\n' $sib | wc -l)
        echo "NOTE: $n hyperthread sibling pair(s) in this core list, e.g.$(printf '%s' "$sib" | cut -c1-40)"
        echo "  each pair shares ONE physical core: ~1.4x total execs, ~30% slower each."
    fi
fi

[ "$NINST" -eq 0 ] && NINST=1
if [ "$NINST" -gt "$(nproc)" ]; then
    echo "run_quectel_fuzz: $NINST instances requested but this container sees only" \
         "$(nproc) cores.  Each instance is a full emulator; oversubscribing them costs" \
         "determinism headroom, not just speed." >&2
    exit 1
fi

mkdir -p "$OUT"

echo "=== [1/2] seed corpus ==="
# Seeds are a PRE-GENERATED artifact, exactly as for the UEs:
#   learner --(json words)--> trace_seeds_serial.py --(.bsfz)--> afl-fuzz
# Unlike run_ue_fuzz.sh there is no WORDS-> seeds path here: seed generation runs in the
# tooling image (`make seeds-quectel`), and duplicating it in the fuzz image would give
# two generators to keep in step for no gain.
: "${SEEDS:?set SEEDS=<dir of .bsfz> (generate with: make seeds-quectel ...)}"
rm -rf "$OUT/seeds"; mkdir -p "$OUT/seeds"
# Checked, not left to `cp` -- an empty (or wrongly-mounted) corpus dir otherwise dies as
# "cp: cannot stat '/seeds/*.bsfz'", which reads like a broken image rather than a missing
# corpus.  A docker -v of a non-existent host path silently creates an EMPTY directory, so
# this is the common way to get here.
ls "$SEEDS"/*.bsfz >/dev/null 2>&1 || {
    echo "run_quectel_fuzz: no .bsfz files in $SEEDS" >&2
    echo "  generate a corpus first:  make seeds-quectel LEARNING_BASE=/evaluation LEARNING_TIME=<ts>" >&2
    exit 1
}
cp "$SEEDS"/*.bsfz "$OUT/seeds/"
echo "corpus: $(ls "$OUT/seeds" | wc -l) seeds from $SEEDS"

echo "=== [2/2] afl-fuzz (BSFZ structure-aware mutator, on-demand forkserver) ==="
# --- the mutator.  The SAME /impl/mutator the UEs use, over the SAME BSFZ corpus.
#   lib       (default) structure-aware: parses the BSFZ, mutates ONE layer of one message
#             (nas_sm > nas_mm > rrc); the driver re-nests and re-ciphers against the live
#             context (basescope_drive.dl_context_fill).
# AFL_CUSTOM_MUTATOR_ONLY=1 disables havoc/splice so the queue can only ever hold BSFZ the
# mutator itself produced.
export AFL_PYTHON_MODULE="$MUTATOR" AFL_CUSTOM_MUTATOR_ONLY=1 AFL_DISABLE_TRIM=1
# The mutator WRITES BSFZ, so it needs the writer's codec -- peers/
# basescope_content.py, baked next to lib.py.  harness2/cases/basescope_content.py is the
# rehost's READER of the same format and is deliberately not interchangeable: its pack()
# takes (messages, context, target) where the writer's takes (messages, context, mode), so
# the mutator's pack(seq.messages, seq.context, seq.mode) would file the mode as a target.
# The guest is unaffected by this PYTHONPATH -- executor.py does sys.path.insert(0, cases/)
# so a case always imports its own copy.
export PYTHONPATH="$MUT"
export PYTHONHASHSEED=0

# --- coverage.  Taken by QEMU from the guest via a TCG plugin, so the firmware is
# untouched.  lo/hi bound it to the 55 MB firmware image and mapsize MUST equal
# AFL_MAP_SIZE below: afl_edge.c says so itself, and a mismatch does not error -- it just
# makes the numbers meaningless (a 64 KB reader over a 1 MB map counts a sixteenth).
export AFL_MAP_SIZE=1048576
export RALPH_QEMU_PLUGIN="${RALPH_QEMU_PLUGIN:-$REPO/build/contrib/plugins/libafl_edge.so,lo=0x8f800000,hi=0x93000000,mapsize=1048576}"

# --- BLACK BOX (the baseline / grammar arms).  AFL gets NO feedback; the real coverage is
# still measured, out of band, so the arm can be plotted against the coverage-guided ones.
#
# Same env names, same artifact, same analyzer as the three FOSS UEs -- what differs is
# only WHERE the hook lives.  On a UE it is in the target's own forkserver
# (ue_forkserver.cpp bb_finish/bb_blind).  Here the coverage is produced by a TCG plugin
# outside the guest, so the hook went into the forkserver that IS inside qemu-system-arm:
# hw/arm/fork_server.c attaches AFL's shm itself (__AFL_SHM_ID), and at the end of EVERY
# exec -- the harness2 verdict exit, the end-PC exit, the icount budget, the wall-clock
# alarm, atexit, and a fatal-signal handler for crit_hooks' SIGABRT -- it folds the map
# into private MAP_SHARED virgin bits, emits one empty file per improving exec into
# $BLACK_BOX_AFL_QUEUE_DIR, and wipes AFL's map down to byte[0]=1.
#
# It REFUSES (exit 1, killing the campaign) if it cannot do that -- a black-box arm that
# quietly still has feedback is the one failure mode that produces a plausible number.
if is_on "${BLACKBOX:-}"; then
    export ENABLE_BLACK_BOX=1
    export BLACK_BOX_AFL_OUT="${BLACK_BOX_AFL_OUT:-$OUT/black_box_cov}"
    export BLACK_BOX_AFL_QUEUE_DIR="${BLACK_BOX_AFL_QUEUE_DIR:-$BLACK_BOX_AFL_OUT/queue}"
    mkdir -p "$BLACK_BOX_AFL_QUEUE_DIR"
    echo "coverage feedback: OFF (black box) -- out-of-band coverage -> $BLACK_BOX_AFL_QUEUE_DIR"
    # PARALLEL + BLACKBOX share ONE sink.  The id: counter is per-QEMU-process, so two
    # instances that improve at the same moment can collide on a filename and one entry is
    # lost.  Harmless for the evaluation (a sweep cell is one instance per container) but
    # worth saying out loud for a hand-driven CPUS= run.
    if [ "$NINST" -gt 1 ]; then
        echo "  NOTE: $NINST instances share this queue; id: is per-instance, so entries can collide"
    fi
fi

# The target is a shell wrapper around QEMU, not an instrumented ELF.
export AFL_SKIP_BIN_CHECK=1
# The forkserver only handshakes once init() has driven the modem to its milestone -- a
# cold boot, ~90 s here.  AFL's default startup timeout is far shorter and would report a
# broken target.
export AFL_FORKSRV_INIT_TMOUT="${AFL_FORKSRV_INIT_TMOUT:-900000}"
export AFL_NO_AFFINITY=1          # pinning is the container's job (--cpuset-cpus)
# STARTUP CALIBRATION, cut from 7 cycles to 3 (CAL_CYCLES -> CAL_CYCLES_FAST).
#
# Calibration is the campaign's first wall, and it is paid REDUNDANTLY: every instance
# calibrates the same corpus, so 125 seeds x 7 cycles = 875 execs before any instance
# fuzzes anything, times N instances all doing identical work.  At the measured 9-14
# s/exec that is ~2.2 h on a 51-instance box before test case #1; at 3 cycles, ~40 min.
#
# Those cycles exist to spot UNSTABLE inputs -- ones whose coverage map varies run to run.
# This target has none: every campaign measured here reports stability 100.00% with
# var_byte_count 0, on both 28- and 51-instance runs, because the drive is deterministic
# under -icount.  Seven samples of a constant tell you what three do.
#
# NOT AFL_NO_STARTUP_CALIBRATION, which skips calibration altogether -- that is
# INCOMPATIBLE with this harness.  It leaves afl-fuzz with no bitmap and no exec timing
# ("Bitmap range: 0 to 0 bits", "Exec timing: 0 to 0 us"), and the first
# afl_fsrv_run_target() then dies with EBADF at execs_done=0, taking out 25-26 of 28
# instances.  afl-fuzz reports that as "Unable to request new process from fork server
# (OOM?)" -- which it is NOT: measured with 188 GB free and no kernel oom-kill.  The
# old/on-demand forkserver this target uses needs the calibration it would be told to skip.
export AFL_FAST_CAL="${AFL_FAST_CAL:-1}"
export AFL_NO_UI=1                # campaigns are detached; the UI would just spam the log
export AFL_SKIP_CPUFREQ=1
# run_case.sh sets `ulimit -c 0`, so no core is ever written and the host's core_pattern
# handler is never invoked -- the hazard this check warns about (a crash delayed into a
# hang) cannot happen.  The flag only gets us past the startup check.
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
# --- THE CRASH ORACLE.  Without this the campaign cannot find a memory-safety bug at all.
# crit_hooks.c breakpoints the firmware's assert/abort sinks (ASSERT_FAILURE, SYS_FATAL,
# the data/prefetch-abort vectors, ...) and is OPT-IN: it does nothing unless
# RALPH_CRIT_HOOKS names a table.  harness2/run_case.sh exports only RALPH_CRIT_BASELINE,
# which is inert on its own -- so a campaign that just runs run_case.sh reports
# `saved_crashes: 0` no matter what the firmware does.  That zero is not a result.
#
# ACTION=abort, not exit: afl-fuzz only scores a SIGNAL as a crash unless
# AFL_CRASH_EXITCODE is set, and it is set nowhere in this tree.  `exit` encodes a crash as
# exit 86, which afl-fuzz would silently count as a pass -- the failure mode this whole
# block exists to avoid.  (The container/CLI paths use `exit` on purpose; they read the
# code themselves.  See tooling/run-instance.sh's verdict table.)
#
# Cost is zero while unhit -- the check is at TB lookup, not per instruction -- so it does
# not perturb icount and the 100%-stability property survives.
# RALPH_CRIT_HOOKS= (empty) opts back out.
export RALPH_CRIT_HOOKS="${RALPH_CRIT_HOOKS-$REPO/peers/5gharness/unisoc_crit_hooks.yaml}"
export RALPH_CRIT_HOOKS_ACTION="${RALPH_CRIT_HOOKS_ACTION:-abort}"
# The sites a KNOWN-GOOD boot legitimately trips, so an armed run reports only genuinely
# new asserts.  run_case.sh defaults this too; set here so the pairing is visible at once.
export RALPH_CRIT_BASELINE="${RALPH_CRIT_BASELINE:-$REPO/peers/5gharness/crit_baseline.txt}"
if [ -n "${RALPH_CRIT_HOOKS:-}" ]; then
    echo "crash oracle: ON ($RALPH_CRIT_HOOKS_ACTION) -- $(basename "$RALPH_CRIT_HOOKS")"
else
    echo "crash oracle: OFF -- saved_crashes will be 0 regardless of what the firmware does"
fi

# NB deliberately NO AFL_CRASH_EXITCODE.  With the oracle on abort a finding arrives as
# SIGABRT, which afl-fuzz scores natively; the executor's non-crash exits (88..93, e.g.
# 92 = the case itself raised) must NOT be saved as findings or a broken case reads as
# thousands of crashes.

# Per-exec cap.  400 s is harness2/tools/campaign.sh's own default: an exec is a fork off
# the milestone plus the case's replay, not a boot, but a fuzzed input can legitimately
# make the guest do much more work before its icount budget stops it.
TOPT="-t ${AFL_TIMEOUT:-400000}"
VOPT=""; [ "$DURATION" -gt 0 ] && VOPT="-V $DURATION"

# cwd MUST be the repo: firmware.bin and the traceid tables are loaded cwd-relative.
cd "$REPO"

# ---------------------------------------------------------------------------------------
# PARALLEL: -M main + -S sec1..secN, one core each, queues synced BY afl-fuzz.
#
# This is not the same thing as launching N containers, and the difference decides what the
# run is good for.  N independent campaigns each keep their own queue, so a path one finds
# is invisible to the others -- eap_campaign.sh records three such campaigns rediscovering
# the same ~1500-entry corpus separately.  That independence is REQUIRED for the evaluation
# (each run is a sample; sharing would destroy the variance being measured) and is exactly
# wrong for bug hunting, where a find should propagate.  Hence: sweeps use `make run-eval`,
# bug hunts use CPUS= here.
#
# Three things MUST be per-instance or the parallelism is a costly illusion:
#   RALPH_RUNDIR      every instance boots its own QEMU and writes traces and crash.txt
#                     there.  Shared, they interleave and no crash can be attributed.
#   AFL_PYTHON_SEED   shared, every instance's mutator draws the SAME sequence -- N copies
#                     of one campaign wearing a parallel hat.
#   the -M/-S name    afl-fuzz's own instance identity under $OUT/afl.
# The seed corpus is shared deliberately: it is read-only input.
# ---------------------------------------------------------------------------------------
if [ "$NINST" -gt 1 ]; then
    echo "case=$CASE mutator=$MUTATOR duration=${DURATION}s PARALLEL x$NINST cores=${CPU_LIST[*]}"
    pids=()
    for idx in "${!CPU_LIST[@]}"; do
        c="${CPU_LIST[$idx]}"
        if [ "$idx" -eq 0 ]; then name="main"; role=(-M main)
        else                       name="sec$idx"; role=(-S "sec$idx"); fi
        mkdir -p "$OUT/run.$name"
        ( export AFL_PYTHON_SEED="${AFL_PYTHON_SEED:-1000}$idx"
          exec taskset -c "$c" afl-fuzz "${role[@]}" \
               -i "$OUT/seeds" -o "$OUT/afl" $TOPT $VOPT \
               -- bash "$REPO/harness2/run_case.sh" "$CASE" "$OUT/run.$name" @@ \
               > "$OUT/afl.$name.log" 2>&1 ) &
        pids+=($!)
        echo "  $name -> cpu $c  rundir=$OUT/run.$name  log=$OUT/afl.$name.log"
        sleep 1              # stagger: N cold boots hitting the disk at once
    done
    trap 'kill "${pids[@]}" 2>/dev/null' INT TERM
    for p in "${pids[@]}"; do wait "$p" 2>/dev/null; done
    echo "all $NINST instances exited"
    exit 0
fi

mkdir -p "$OUT/run"
echo "case=$CASE mutator=$MUTATOR duration=${DURATION}s out=$OUT"
exec afl-fuzz -i "$OUT/seeds" -o "$OUT/afl" $TOPT $VOPT \
    -- bash "$REPO/harness2/run_case.sh" "$CASE" "$OUT/run" @@
