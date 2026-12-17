#! /usr/bin/bash

while [[ $# -gt 0 ]]; do
    case $1 in
    --target)
        TARGET="$2"
        TARGET=$(printf '%s' "$TARGET" | tr '[:lower:]' '[:upper:]')
        shift 2
        ;;
    --learning-time)
        LEARNING_TIME="$2"
        if [[ -z "$LEARNING_TIME" ]]; then
            echo "Error: --learning-time cannot be empty"
            exit 1
        fi
        shift 2
        ;;
    --learning-base)
        LEARNING_BASE="$2"
        if [[ -z "$LEARNING_BASE" ]]; then
            LEARNING_BASE=/data/
        fi
        shift 2
        ;;
    --n)
	# Amt. of edge cov seeds
        NLEN="$2"
        if [[ -z "$NLEN" ]]; then
            NLEN=10
        fi
        shift 2
        ;;
    --l)
	# Max. length of one edge cov seed
        LLEN="$2"
        if [[ -z "$LLEN" ]]; then
            LLEN=10
        fi
        shift 2
        ;;
    --c)
	# Max Cycle len
        CLEN="$2"
        if [[ -z "$CLEN" ]]; then
            CLEN=2
        fi
        shift 2
        ;;
    --seed-mode)
        # BSFZ seed mode, passed through to trace_seeds_serial.py:
        #   full -> MODE_FULL         the whole word is replayed, any message mutable
        #   last -> MODE_PREFIX_TARGET immutable prefix + last message as the only target
        SEED_MODE="$2"
        if [[ -z "$SEED_MODE" ]]; then
            SEED_MODE=full
        fi
        shift 2
        ;;
    *)
        echo "Unknown option $1"
        exit 1
        ;;
    esac
done

# Test for required arguments
if [[ -z "$TARGET" ]]; then
    echo "Error: --target is required"
    exit 1
fi

if [[ -z "$LEARNING_TIME" ]]; then
    echo "Error: --learning-time is required"
    exit 1
fi

SEED_MODE="${SEED_MODE:-full}"
if [[ "$SEED_MODE" != "full" && "$SEED_MODE" != "last" ]]; then
    echo "Error: --seed-mode must be 'full' or 'last' (got '$SEED_MODE')"
    exit 1
fi

# trace_seeds_serial.py imports basescope_content, which lives in peers
# (COPYed to /impl/basescope-peers by the embedbase stage).  Nothing puts that on
# sys.path -- the script's own sys.path.append resolves to
# .../1_seed_generator/src/src, which does not exist -- so the import fails without
# this.  Host runs can point PYTHONPATH at peers instead; the trailing
# ${PYTHONPATH} keeps any caller-supplied path.
export PYTHONPATH="/impl/basescope-peers:${PYTHONPATH:-}"

# The learner has written this file under both spellings (model_latest.dot and
# model-latest.dot); accept either rather than failing on a hyphen.  Resolve it
# HERE so a missing model is a clear error naming both candidates, instead of a
# networkx FileNotFoundError traceback from inside trace_seeds.py.
MODEL_DIR="${LEARNING_BASE}/1_active_learning_results/${TARGET}/${LEARNING_TIME}"
MODEL=""
for _cand in model_latest.dot model-latest.dot model-final.dot; do
    if [[ -f "${MODEL_DIR}/${_cand}" ]]; then MODEL="${MODEL_DIR}/${_cand}"; break; fi
done
if [[ -z "$MODEL" ]]; then
    echo "Error: no learned model at ${MODEL_DIR}/{model_latest,model-latest,model-final}.dot"
    echo "       (TARGET is upper-cased from --target; LEARNING_TIME is the subdir)"
    ls -la "${MODEL_DIR}" 2>/dev/null || echo "       ${MODEL_DIR} does not exist"
    exit 1
fi
echo "using model: ${MODEL}  [seed-mode ${SEED_MODE}]"

# Without this, a failure in trace_seeds.py (e.g. an unparseable .dot) still let the
# serialiser run, write "0 seed(s)" and exit 0 -- an empty corpus reported as success.
set -e

python3 /impl/1_seed_generator/src/trace_seeds.py \
    --input "${MODEL}" \
    --output ${LEARNING_BASE}/2_generated_seeds/${TARGET}/${LEARNING_TIME} \
    --edge-cov-seeds ${NLEN} \
    --max-seed-len ${LLEN} \
    --max-cycles ${CLEN} \
    --debug

python3 /impl/1_seed_generator/src/trace_seeds_serial.py \
    --in_dir ${LEARNING_BASE}/2_generated_seeds/${TARGET}/${LEARNING_TIME} \
    --out_dir ${LEARNING_BASE}/2_generated_seeds/${TARGET}/${LEARNING_TIME}_SERIAL \
    --target ${TARGET} \
    --mode ${SEED_MODE}
