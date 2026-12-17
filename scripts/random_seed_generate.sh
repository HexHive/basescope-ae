#! /usr/bin/bash

while [[ $# -gt 0 ]]; do
    case $1 in
	--learning-base)
	    LEARNING_BASE="$2"
            if [[ -z "$LEARNING_BASE" ]]; then
		LEARNING_BASE=/data/
            fi
            shift 2
	    ;;
	--n)
	    # "$2", not "$3": this read the argument AFTER the value, so `--n 5 --l 5`
	    # set N="--l" and L="" and argparse died with "expected one argument".  It went
	    # unnoticed because the Makefile never passed --n/--l at all, so this branch was
	    # dead code and the script always used its own N=10/L=5 defaults.
	    N="$2"
            shift 2
	    ;;
	--l)
	    L="$2"
            shift 2
	    ;;
        *)
            echo "Unknown option $1"
            exit 1
            ;;
    esac
done

if [[ -z "$N" ]]; then
	N=10
fi

if [[ -z "$L" ]]; then
L=5
fi

python3 /impl/1_seed_generator/src/random_seeds.py \
    -n ${N} \
    --alphabet_file /evaluation/2_generated_seeds/alphabet.txt \
    --output_dir ${LEARNING_BASE}/2_generated_seeds/RANDOM/ \
    --max-length ${L}

# Fix target to UERANSIM for testing without state
# trace_seeds_serial.py imports basescope_content, which lives in peers (COPYed
# to /impl/basescope-peers).  Nothing else puts it on sys.path -- the script's own
# sys.path.append resolves to .../src/src, which does not exist -- so without this the
# import fails.  Same line seed_generate.sh needs, for the same reason.
export PYTHONPATH="/impl/basescope-peers:${PYTHONPATH:-}"

python3 /impl/1_seed_generator/src/trace_seeds_serial.py \
    --in_dir ${LEARNING_BASE}/2_generated_seeds/RANDOM \
    --out_dir ${LEARNING_BASE}/2_generated_seeds/RANDOM_SERIAL \
    --target UERANSIM
