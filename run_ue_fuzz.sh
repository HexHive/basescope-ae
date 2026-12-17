#!/bin/bash
# Generic AFL content-fuzz campaign for an embed UE (ueransim/srsue/oai).  Run INSIDE
# a *-fuzz image, which bakes the UE-specific env below:
#   docker run --rm -e DURATION=<s> <ue>-fuzz:latest bash /impl/run_ue_fuzz.sh
#
# PRE-CAMP fork (before SIB1 acquisition): RALPH_UE_BOOT_SEQ empty, so the forkserver
# parent stops right after init and each exec drives its seed's WHOLE sequence -- SIB1,
# Setup, Auth.. -- making the camp itself part of the fuzzed surface.  Each BSFZ seed
# specifies both its sequence and the cleartext payload of every step, and the mutator
# rewrites either; the live UE stack re-frames/secures what we inject.  Coverage =
# allowlisted protocol code (Python/embed excluded).
set -eu

: "${UE_BIN:?set UE_BIN}"; : "${UE_PEERS:?set UE_PEERS}"; : "${UE_TRACE_CFG:?set UE_TRACE_CFG}"
UE_ARGS="${UE_ARGS-}"  # may be empty (a UE may read its config from env, no argv)

# ON/OFF env flags.  `[ -n "$X" ]` would treat X=0 as SET and turn the feature on.  One rule
# everywhere: "", 0, false, no, off are OFF.  Mirrors ue_drive._flag and the Makefile's
# $(call flag,...).
is_on() {
    case "$(printf '%s' "${1:-}" | tr 'A-Z' 'a-z')" in
        ""|0|false|no|off) return 1;;
        *)                 return 0;;
    esac
}
CTRL=${CTRL:-/impl/basescope-controller}
MUT=${MUT:-/impl/mutator}
SEEDGEN=${SEEDGEN:-/impl/seed-generator}
DEFAULT_WORD=${DEFAULT_WORD:-/impl/default_word.json}
OUT=${OUT:-/tmp/ue_fuzz}
DURATION=${DURATION:-0}
[ -n "${UE_LDPATH:-}" ] && export LD_LIBRARY_PATH="${UE_LDPATH}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"

# FALLBACK ONLY.  The sequence normally comes from the seed on stdin (ue_drive._seed_word);
# this is what an exec drives if it is handed no seed at all.
export RALPH_BS_TRACE="$DEFAULT_WORD"
export RALPH_UE_BOOT_SEQ=""            # pre-camp fork
export RALPH_UE_CFG="$UE_TRACE_CFG"
export RALPH_EMBED_PEERS=1
export RALPH_PEERS_DIR="$UE_PEERS"
export RALPH_RUNDIR="$OUT/rundir"
export PYTHONHASHSEED=0
export PYTHONPATH="$MUT:$CTRL:$UE_PEERS"
# Mode-2 snapshot nodes: one parked process per distinct seed PREFIX, so an exec forks off
# it and injects only the mutated target instead of replaying the whole word.  Per-AFL-
# instance, because a node inherits THIS afl-fuzz's coverage shm and must never be shared.
export RALPH_FUZZ_NODES="$OUT/nodes"
rm -rf "$RALPH_FUZZ_NODES"; mkdir -p "$RALPH_FUZZ_NODES"

mkdir -p "$OUT"

echo "=== [1/2] seed corpus ==="
# Seeds are a PRE-GENERATED artifact derived from the learner's words, not a by-product of
# booting the UE:   learner --(json words)--> trace_seeds_serial.py --(.bsfz)--> afl-fuzz
#   MUTATOR=lib|baseline  which mutator arm to run (see below); default lib
#   BLACKBOX=1   run WITHOUT coverage feedback (the baseline/grammar eval arms): AFL's map
#                is wiped after every exec, coverage is recorded out of band under
#                $OUT/black_box_cov/queue for the analyzer
#   SEEDS=<dir>  use an already-generated corpus (.bsfz) as-is
#   WORDS=<dir>  generate from JSON words now -- OFFLINE: build_pack_rec is a pure function
#                of a fresh NRContext, so no UE and no radio are involved
# SEED_MODE=full (default) every message replayed and any one mutable; =last prefix +
# last-message target (pairs with the deep/snapshot fork).
rm -rf "$OUT/seeds"; mkdir -p "$OUT/seeds"
if [ -n "${SEEDS:-}" ]; then
    # Take EVERY file, not just *.bsfz.  The serialiser has emitted both extensions over
    # time -- the learned corpora are s_edge_cov_*.bin, the newer ones *.bsfz -- and both
    # are the same Avro BSFZ container; the suffix is naming, not format.  Globbing .bsfz
    # meant 5 of the 6 learned corpora copied NOTHING: `cp: cannot stat '/seeds/*.bsfz'`,
    # the container died at once, and with `docker run --rm -d` it erased itself, so the
    # arm simply never appeared and eval-all looked like it had run.  That is both
    # basescope arms for SRS and OAI, i.e. the paper's headline configurations.
    find "$SEEDS" -maxdepth 1 -type f -exec cp {} "$OUT/seeds/" \;
    echo "using pre-generated corpus from $SEEDS"
else
    WORDS=${WORDS:-/impl/seed_words}
    rm -rf "$OUT/all"; mkdir -p "$OUT/all"
    if [ ! -d "$WORDS" ] || [ -z "$(ls -A "$WORDS"/*.json "$WORDS"/*.txt 2>/dev/null)" ]; then
        # No word set shipped: generate seeds from the single default word.
        mkdir -p "$OUT/words" && cp "$DEFAULT_WORD" "$OUT/words/" && WORDS="$OUT/words"
    fi
    ( cd "$SEEDGEN" && python3 trace_seeds_serial.py --mode "${SEED_MODE:-full}" \
          --cfg "$UE_TRACE_CFG" --target "${UE_TARGET:-srsue}" \
          --in_dir "$WORDS" --out_dir "$OUT/all" )
    cp "$OUT/all"/*.bsfz "$OUT/seeds/"
fi
echo "corpus: $(ls "$OUT/seeds" | wc -l) seeds"
# An empty corpus is a configuration error, not a run.  afl-fuzz would abort later with a
# message about the input dir that reads like an AFL problem, and under `docker run --rm -d`
# the container vanishes with it -- which is exactly how the .bsfz glob above went unnoticed.
# Fail HERE, naming the directory that is actually at fault.
if [ -z "$(ls -A "$OUT/seeds" 2>/dev/null)" ]; then
    echo "run_ue_fuzz: EMPTY corpus -- nothing was copied from ${SEEDS:-$OUT/all}." >&2
    echo "             Check that the directory exists and holds .bsfz/.bin seed files." >&2
    exit 1
fi

# Replay one seed through the UE WITHOUT afl-fuzz: proves the corpus actually injects.
# The seed IS the driver's wire format, so this is a plain stdin feed -- no conversion.
FIRST=$(ls "$OUT/seeds"/* 2>/dev/null | tail -1 || true)
if [ -n "$FIRST" ]; then
    echo "=== standalone BSFZ injection check ($(basename "$FIRST")) ==="
    "$UE_BIN" $UE_ARGS <"$FIRST" >/dev/null 2>&1 && echo "standalone OK" || echo "standalone rc=$?"
fi

echo "=== [2/2] afl-fuzz (BSFZ structure-aware mutator, deferred forkserver) ==="
# The canonical mutator lives OUTSIDE the UE (lib.py in $MUT).  AFL_CUSTOM_MUTATOR_ONLY=1
# disables havoc/splice, so lib.fuzz() only ever sees BSFZ it produced itself (and parse()
# degrades gracefully regardless, so a mangled blob cannot abort the campaign).
# MUTATOR (default lib): the grammar-aware mutator.  It parses the BSFZ, mutates ONE layer
# of one message (nas_sm > nas_mm > rrc), and the driver re-nests + re-ciphers it against
# the live context.
export AFL_PYTHON_MODULE=${MUTATOR:-lib} AFL_CUSTOM_MUTATOR_ONLY=1 AFL_DISABLE_TRIM=1
# NB: no AFL_POST_PROCESS_KEEP_ORIGINAL and no post_process.  ONE format end to end -- the
# corpus, the mutator's input/output and the driver's input are all BSFZ, so the queue
# cannot drift out of the format the mutator can parse (which is what the Avro corpus +
# BSFZ target split used to do, silently, until afl-fuzz aborted on a saved entry).
export AFL_SKIP_CPUFREQ=1 AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
# BLACK-BOX arms.  The driver wipes AFL's map after each exec (keeping bytes 0..3 so
# afl-fuzz does not decide the target is uninstrumented) and folds the real counts into its
# own virgin bits, so the arm has no feedback but still has NUMBERS to plot.  Coverage is
# never guiding here, so AFL will sit on the seed corpus and never grow its queue -- that
# is the arm working, not a broken campaign.
if is_on "${BLACKBOX:-}"; then
    export ENABLE_BLACK_BOX=1
    export BLACK_BOX_AFL_OUT="${BLACK_BOX_AFL_OUT:-$OUT/black_box_cov}"
    mkdir -p "$BLACK_BOX_AFL_OUT/queue"
    echo "coverage feedback: OFF (black box) -- out-of-band coverage -> $BLACK_BOX_AFL_OUT/queue"
else
    echo "coverage feedback: on"
fi
# UE_DEFER (optional): the UE arms a DEFERRED forkserver after boot-to-camp.
is_on "${UE_DEFER:-}" && export AFL_DEFER_FORKSRV=1
# heavy stacks (OAI --emulate-l1) exceed AFL's 1s default per-exec timeout; UE_AFL_TIMEOUT
# (ms) is baked per stage.  +suffix would auto-scale, but a fixed cap keeps calibration sane.
TOPT="-t ${UE_AFL_TIMEOUT:-1000}"
VOPT=""; [ "$DURATION" -gt 0 ] && VOPT="-V $DURATION"
# UE_ASAN=1 (baked by the *-fuzz stages): the target is ASan-instrumented, so heap bugs are
# found DURING the campaign.  ASan reserves a huge virtual address space -> the child must run
# without a memory cap (-m none), and AFL_USE_ASAN tells afl-fuzz to expect an ASan target.
MOPT=""
if is_on "${UE_ASAN:-}"; then
  export AFL_USE_ASAN=1
  MOPT="-m none"
fi
exec afl-fuzz -i "$OUT/seeds" -o "$OUT/afl" $TOPT $VOPT $MOPT -- "$UE_BIN" $UE_ARGS
