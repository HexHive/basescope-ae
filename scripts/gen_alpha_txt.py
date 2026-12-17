#!/usr/bin/env python3
"""Generate a learner ALPHABET file (alpha_*.txt) from alphabet.json.

WHY THIS EXISTS.  There are two alphabets and they describe the same thing:

  alphabet.json    what the SEED GENERATOR can build
  alpha_*.txt      what the LEARNER may send (the ALPHABET= knob)

They were maintained by hand and drifted.  Measured on 2026-08-14: alphabet.json had
been extended to 15 MM + 10 SM bases while alpha_full.txt still carried 11 MM + 3 SM,
so "full" was missing ELEVEN symbols -- both PDU-session release symbols, both
modification symbols, all five Authentication symbols, and ServiceAccept/Reject.

That drift is silent and expensive: the pipeline is learn -> model -> seeds -> fuzz, so
a symbol absent from the learner's alphabet can never appear in the model, therefore
never in a generated corpus, therefore never in a campaign.  The evaluation looks clean
and under-covers 5GSM entirely.  Generating the .txt removes the failure mode.

USAGE
    python3 scripts/gen_alpha_txt.py full   > learner/config/alpha_full.txt
    python3 scripts/gen_alpha_txt.py --check full     # exit 1 if the file is stale

The preset names come from alphabet.json's own sec_header_presets, so `mid` and `min`
stay whatever that file says they are -- this script does not invent reductions.
"""
import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
CONFIG = os.path.join(os.path.dirname(HERE), "learner", "config")


def build(alpha, preset):
    """-> the list of symbol strings, in the file's established order.

    Order is RRC, MM, SMC, SM, timers -- matching the hand-written file it replaces, so
    a regeneration is a pure ADDITION for anything that already existed and a diff stays
    readable.  Order is not semantically meaningful to the learner, but a stable one
    keeps `git diff` useful.
    """
    p = alpha["sec_header_presets"][preset]
    out = []
    out += list(alpha["rrc_symbols"])
    for base in alpha["nas_mm_bases"]:
        for d in p["nas_mm"]:
            out.append("%s%d" % (base, d))
    for d in p["smc"]:
        out.append("%s%d" % (alpha["smc_base"], d))
    for base in alpha["nas_sm_bases"]:
        for d in p["nas_sm"]:
            # `{h}` is the DLNASTransport security-header digit; the 5GSM message name
            # itself carries no digit (see the file this replaces).
            out.append(base.replace("{h}", str(d)))
    out += list(alpha["timers"])
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("preset")
    ap.add_argument("--check", action="store_true",
                    help="compare against the on-disk file; exit 1 if it differs")
    a = ap.parse_args()

    with open(os.path.join(CONFIG, "alphabet.json")) as fh:
        alpha = json.load(fh)
    if a.preset not in alpha["sec_header_presets"]:
        sys.exit("unknown preset %r (have %s)"
                 % (a.preset, ", ".join(sorted(alpha["sec_header_presets"]))))
    syms = build(alpha, a.preset)

    if a.check:
        path = os.path.join(CONFIG, "alpha_%s.txt" % a.preset)
        have = [l.strip() for l in open(path) if l.strip()]
        if have == syms:
            print("alpha_%s.txt is up to date (%d symbols)" % (a.preset, len(syms)))
            return 0
        missing = [s for s in syms if s not in have]
        extra = [s for s in have if s not in syms]
        print("alpha_%s.txt is STALE: %d on disk, %d from alphabet.json"
              % (a.preset, len(have), len(syms)), file=sys.stderr)
        if missing:
            print("  missing %d: %s" % (len(missing), " ".join(missing[:8])), file=sys.stderr)
        if extra:
            print("  extra   %d: %s" % (len(extra), " ".join(extra[:8])), file=sys.stderr)
        return 1

    print("\n".join(syms))
    return 0


if __name__ == "__main__":
    sys.exit(main())
