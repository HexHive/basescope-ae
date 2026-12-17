#!/usr/bin/env python3
"""Expand a qemu_learner alphabet preset (config/alphabet.json) into a flat symbol list.

  expand_alphabet.py --preset <name> [--timers] [--config PATH] [--out FILE]

Preset names come from alphabet.json's sec_header_presets -- run with --help to see the
ones currently defined.

Writes one symbol per line (the driver tokens the learner draws from).  The Java Setup
reads this file, so no JSON parser is needed on the Java side.
"""
import argparse
import json
import os
import sys

DEFAULT_CONFIG = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "..", "config", "alphabet.json")


def preset_names(config=DEFAULT_CONFIG):
    """The presets alphabet.json actually defines.

    Read rather than hardcoded: a literal ["full","mid","min"] silently rejects any
    preset added to the config.  `basescope` was added there and argparse would have
    refused it while --alphabet-file accepted the generated file -- the same preset
    working or not depending on which entry point you came through.
    """
    try:
        with open(config) as fh:
            return sorted(json.load(fh)["sec_header_presets"])
    except Exception:
        return ["full", "mid", "min"]     # config unreadable: keep the old behaviour


def expand(cfg, preset, timers):
    sec = cfg["sec_header_presets"][preset]
    syms = list(cfg["rrc_symbols"])

    # NAS-MM: base + each allowed sec-header digit the base actually defines
    for base, digits in cfg["nas_mm_bases"].items():
        for d in digits:
            if d in sec["nas_mm"]:
                syms.append("%s%d" % (base, d))

    # SMC: its own (wider) digit set
    for d in cfg["smc_digits"]:
        if d in sec["smc"]:
            syms.append("%s%d" % (cfg["smc_base"], d))

    # NAS-SM: the {h} placeholder is the sec-header digit of the outer DLNASTransport
    for base, digits in cfg["nas_sm_bases"].items():
        for d in digits:
            if d in sec["nas_sm"]:
                syms.append(base.replace("{h}", str(d)))

    if timers:
        syms.extend(cfg["timers"])

    # de-dup preserving order
    seen, out = set(), []
    for s in syms:
        if s not in seen:
            seen.add(s)
            out.append(s)
    return out


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    ap = argparse.ArgumentParser()
    ap.add_argument("--preset", required=True, choices=preset_names())
    ap.add_argument("--timers", action="store_true")
    ap.add_argument("--config", default=os.path.join(here, "..", "config", "alphabet.json"))
    ap.add_argument("--out", default="-")
    args = ap.parse_args()

    with open(args.config) as fh:
        cfg = json.load(fh)
    syms = expand(cfg, args.preset, args.timers)

    text = "\n".join(syms) + "\n"
    if args.out == "-":
        sys.stdout.write(text)
    else:
        with open(args.out, "w") as fh:
            fh.write(text)
    sys.stderr.write("[alphabet] preset=%s timers=%s -> %d symbols\n"
                     % (args.preset, args.timers, len(syms)))


if __name__ == "__main__":
    main()
