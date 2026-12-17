"""Stateless seed traces -- the corpus for the BASELINE and GRAMMAR ablation arms.

Both arms are "stateless" in the paper's sense: the corpus carries NO information from a
learned model.  That is the ONLY thing that separates them from the `coverage` arm (random
*sequences*) and the two basescope arms (learned sequences).  Baseline and Grammar differ
from each other in the MUTATOR alone -- baseline byte-havocs the RRC layer with no
structure awareness, grammar re-encodes through the message grammar -- so they must share
one corpus or the comparison changes two variables at once and measures neither.

Each trace is a single message drawn at random from the alphabet (scripts/
stateless_seed_generate.sh: -n 5 -l 1 --initial ""); trace_seeds_serial.py prepends the
boot sequence every corpus carries.

The RNG is seeded fixed by default so a corpus is reproducible across arms and machines --
the arms MUST get byte-identical seeds for the ablation to be fair.  Override with --seed
only when you deliberately want an independent corpus (e.g. a second eval repetition).
"""
import argparse
import json
import os
import random
import sys

# Same constant random_seeds.py uses, for the same reason: a corpus you can regenerate.
FIXED_SEED = 0x1337

# The UE's actual entry point.  Kept as a name rather than an index because the alphabet
# file is regenerated (gen_alpha_txt.py) and positions move.
INITIAL_SYMBOL = "RRC-MIBSIB1"


def main():
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument('-n', '--n', type=int, default=10, help='Amount of seeds to generate')
    p.add_argument('-a', '--alphabet_file', type=str, required=True,
                   help='Path to alphabet file (txt, one symbol per line)')
    p.add_argument('-o', '--output_dir', type=str, required=True,
                   help='Output directory for generated traces')
    p.add_argument('-l', '--max-length', default=4, type=int,
                   help='Max trace length INCLUDING the leading %s' % INITIAL_SYMBOL)
    p.add_argument('--seed', type=lambda s: int(s, 0), default=FIXED_SEED,
                   help='RNG seed (default 0x1337) -- change only for an independent corpus')
    p.add_argument('--initial', default=INITIAL_SYMBOL,
                   help='Symbol every trace starts with; "" for none')
    args = p.parse_args()

    if not os.path.exists(args.alphabet_file):
        print("Error: Alphabet file '%s' not found" % args.alphabet_file)
        sys.exit(1)

    with open(args.alphabet_file) as f:
        alphabet = [ln.strip() for ln in f if ln.strip()]
    if not alphabet:
        print("Error: The alphabet is empty")
        sys.exit(1)

    # A typo in --initial would otherwise surface much later, as a ValueError from
    # build_minimum_message deep inside serialisation, with no hint that the corpus is
    # the thing at fault.
    if args.initial and args.initial not in alphabet:
        print("Error: initial symbol '%s' is not in %s" % (args.initial, args.alphabet_file))
        sys.exit(1)

    if args.max_length < 1:
        print("Error: --max-length must be >= 1")
        sys.exit(1)

    os.makedirs(args.output_dir, exist_ok=True)

    random.seed(args.seed)
    print("Using seed: 0x%x (%d)" % (args.seed, args.seed))
    print("Alphabet: %d symbols from '%s'" % (len(alphabet), args.alphabet_file))
    print("Generating %d stateless traces -> '%s'" % (args.n, args.output_dir))

    lead = [args.initial] if args.initial else []

    # DEDUPE.  With a fixed lead there is exactly ONE trace of length 1, so a uniform draw
    # over 1..max_length spends a quarter of the corpus re-emitting the bare MIB/SIB1 trace.
    # AFL discards the duplicates at calibration, which silently shrinks the corpus below
    # the -n the arms were supposed to share -- and "the initial seed corpus size is kept
    # consistent across configurations" is exactly the claim this corpus exists to support.
    seen = set()
    traces = []
    # Bounded so an over-tight (alphabet, max_length) asks for more distinct traces than
    # exist and says so, instead of spinning forever.
    attempts = 0
    while len(traces) < args.n and attempts < args.n * 200:
        attempts += 1
        # Length counts the lead symbol, so --max-length 1 gives exactly the bare
        # MIB/SIB1 trace -- the "one message from the initial state" case.
        total = random.randint(len(lead) or 1, args.max_length)
        trace = lead + [random.choice(alphabet) for _ in range(max(0, total - len(lead)))]
        key = tuple(trace)
        if key in seen:
            continue
        seen.add(key)
        traces.append(trace)

    if len(traces) < args.n:
        print("Error: only %d distinct traces exist for this alphabet at --max-length %d "
              "(asked for %d)" % (len(traces), args.max_length, args.n))
        sys.exit(1)

    for i, trace in enumerate(traces):
        with open(os.path.join(args.output_dir, "s_stateless_%04d.txt" % i), 'w') as f:
            json.dump(trace, f)

    print("Successfully generated %d distinct stateless seeds" % len(traces))


if __name__ == "__main__":
    main()
