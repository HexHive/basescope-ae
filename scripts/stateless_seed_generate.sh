#! /usr/bin/bash
# Stateless corpus: the single-message seeds of the Stateless+NoCov and Stateless arms.
#
# ONE shared corpus, like RANDOM_SERIAL -- not one per target.  Both arms read it, and the
# three FOSS UEs read the same one.  The paper's ladder changes a single variable per rung,
# and between baseline and grammar that variable is the mutator (byte havoc vs
# grammar-aware); giving them different seeds -- which the Makefile used to do, pointing
# grammar at the coverage arm's RANDOM_SERIAL -- changes two things and measures neither.
#
# Sharing across TARGETS is safe here and checked, not assumed.  Serialisation does take
# --target (it loads 96_trace_replayer_configs/<TARGET>.yaml), but this corpus is all
# DOWNLINK minimum messages and the only per-target fields in those configs -- supi,
# imeisv, opc -- are UE-side uplink credentials that never appear in one.  So all targets
# produce identical bytes.  Rather than trust that forever, the script serialises for every
# target and DIFFS them: if a symbol whose minimum message reads the config ever enters the
# alphabet, this fails with instructions instead of silently handing two of three UEs a
# corpus built for the third.
#
#   ${LEARNING_BASE}/2_generated_seeds/STATELESS          traces (json)
#   ${LEARNING_BASE}/2_generated_seeds/STATELESS_SERIAL   .bsfz -- what AFL reads
set -euo pipefail

N=""
L=""
SEED=""
LEARNING_BASE=""
# Target whose config is used for the shipped corpus.  Only decides which yaml is read;
# the equivalence check below proves the choice does not affect the bytes.
REF_TARGET="UERANSIM"
CHECK_TARGETS="UERANSIM SRS OAI"

while [[ $# -gt 0 ]]; do
    case $1 in
	--learning-base)
	    LEARNING_BASE="$2"
	    if [[ -z "$LEARNING_BASE" ]]; then
		LEARNING_BASE=/data/
	    fi
	    shift 2
	    ;;
	--n)   N="$2";    shift 2 ;;
	--l)   L="$2";    shift 2 ;;
	--seed) SEED="$2"; shift 2 ;;
	--ref-target)
	    REF_TARGET=$(printf '%s' "$2" | tr '[:lower:]' '[:upper:]')
	    shift 2
	    ;;
	--check-targets)
	    # "" disables the cross-target equivalence check (not recommended)
	    CHECK_TARGETS=$(printf '%s' "$2" | tr '[:lower:]' '[:upper:]')
	    shift 2
	    ;;
        *)
            echo "Unknown option $1" >&2
            exit 1
            ;;
    esac
done

[[ -z "$LEARNING_BASE" ]] && LEARNING_BASE=/evaluation
[[ -z "$N" ]] && N=5
[[ -z "$L" ]] && L=1

TRACE_DIR="${LEARNING_BASE}/2_generated_seeds/STATELESS"
SERIAL_DIR="${LEARNING_BASE}/2_generated_seeds/STATELESS_SERIAL"

# Clean both, unlike random_seed_generate.sh: a shrunk -n leaves the old high-numbered
# files behind, so the corpus AFL sees becomes the union of every generation ever run.
rm -rf "$TRACE_DIR" "$SERIAL_DIR"
mkdir -p "$TRACE_DIR" "$SERIAL_DIR"

python3 /impl/1_seed_generator/src/stateless_seeds.py \
    -n "${N}" \
    --alphabet_file /evaluation/2_generated_seeds/alphabet.txt \
    --output_dir "${TRACE_DIR}" \
    --max-length "${L}" \
    --initial "" \
    ${SEED:+--seed "${SEED}"}

# trace_seeds_serial.py imports basescope_content, which lives in peers (COPYed
# to /impl/basescope-peers).  Nothing else puts it on sys.path.
export PYTHONPATH="/impl/basescope-peers:${PYTHONPATH:-}"

python3 /impl/1_seed_generator/src/trace_seeds_serial.py \
    --in_dir "${TRACE_DIR}" \
    --out_dir "${SERIAL_DIR}" \
    --mode last \
    --target "${REF_TARGET}" > /dev/null

# --- cross-target equivalence: the claim that makes ONE shared dir correct ---
for t in $CHECK_TARGETS; do
    [[ "$t" == "$REF_TARGET" ]] && continue
    tmp=$(mktemp -d)
    python3 /impl/1_seed_generator/src/trace_seeds_serial.py \
        --in_dir "${TRACE_DIR}" --out_dir "$tmp" --mode last --target "$t" > /dev/null
    if ! diff -r -q "${SERIAL_DIR}" "$tmp" > /dev/null 2>&1; then
        echo "" >&2
        echo "ERROR: the stateless corpus is NOT target-independent any more." >&2
        echo "  Serialising for $t differs from $REF_TARGET, so ONE shared" >&2
        echo "  STATELESS_SERIAL would hand the other UEs a corpus built for the wrong" >&2
        echo "  target -- a silent, plausible-looking wrong answer." >&2
        echo "" >&2
        echo "  Cause: some symbol's minimum message now reads a per-target field from" >&2
        echo "  96_trace_replayer_configs/<TARGET>.yaml (supi/imeisv/opc)." >&2
        echo "  Fix: go back to per-target dirs -- generate into <TARGET>/stateless_SERIAL" >&2
        echo "  and point _seed_dir_default's baseline/grammar branch at \$2/stateless_SERIAL." >&2
        rm -rf "$tmp"
        exit 1
    fi
    rm -rf "$tmp"
    echo "  cross-target check: $t identical to $REF_TARGET"
done

echo "stateless corpus (shared by baseline + grammar, all targets): $(ls -1 "${SERIAL_DIR}" | wc -l) seeds -> ${SERIAL_DIR}"
