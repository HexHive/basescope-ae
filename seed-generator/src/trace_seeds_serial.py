# Takes a [a,b,c,d] seed and creates a serial seed that can be replayed
# using the trace player

from os import path
import json
import os
import struct
from typing import List
import sys

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SRC_PATH = os.path.join(BASE_DIR, "src")
if SRC_PATH not in sys.path:
    sys.path.append(SRC_PATH)

from basescope_content import (MODE_FULL, MODE_PREFIX_TARGET,
                               pack as bsfz_pack, parse as bsfz_parse)

# For actual seed filling
from NR.RRC.generator import *
from NR.NAS.SM.generator import *
from NR.NAS.MM.generator import *

# Context that is used
from ueplay.trace_lib import create_nr_context
import argparse

def inspect_seed(seed_bin: str):

    # Read the seed file
    with open(seed_bin, 'rb') as file:
        seed = file.read()

    # Print the seed -- BSFZ decodes itself, no schema object needed
    seq = bsfz_parse(seed)
    print("mode=%s context=%s" % (seq.mode, seq.context))
    for i, m in enumerate(seq.messages):
        print("  [%d] %r" % (i, m))
    

def _is_wait(sym: str) -> bool:
    return sym.startswith("WAIT-")


def write_schema(trace: List[str], out_path: path, target: str,
                 mode: int = MODE_FULL, cfg: str = None):
    # For each message, build the dummy input that has exactly the minimum
    # message, to start with.

    # Use a default UE context to build the first message,
    # it is just about having *something* in the message that
    # is somewhat valid, not *the* correct message.
    if not cfg:
        cfg = "/data/96_trace_replayer_configs/" + target.upper() + ".yaml"
    ctx = create_nr_context(cfg)


    # Use SEED_SCHEMA
    serial_seed = {}

    # Handle the exception: RRC-MIBSIB1 is two messages
    # RRC-MIB, RRC-SIB1
    i = 0
    while i < len(trace):
        if trace[i] == "RRC-MIBSIB1":
            trace.pop(i) # Remove the original
            trace.insert(i, "RRC-MIB")
            trace.insert(i+1, "RRC-SIB1")
        else:
            i += 1
    
    # We know that we build [RRC[MM[SM]]], so we can build deterministically
    # Parse the string (TYPE-PROT-TYPE-PROT-TYPE-PROT)
    msgs = []
    for tmsg in trace:
        # WAIT-Ns advances the driver's virtual clock and injects NOTHING, so there is no
        # message to build.  Keep an INERT placeholder anyway: msgs[] must stay index-aligned
        # with the word, because the driver picks the override by word index.  The mutator
        # skips these (nothing to mutate in a clock warp).
        if _is_wait(tmsg):
            msgs.append({
                "msg_name": tmsg,
                "rrc": {"rrc_ch": 3, "bytes": b""},
                "nas_mm": b"",
                "nas_sm": b"",
                "trunc": 0,
            })
            continue

        # Split and get a message type
        ch,rrc,mm,sm = build_minimum_message(tmsg, ctx)

        # Now populate the array according to seed schema
        msg = {
            "msg_name": tmsg,
            "rrc": {
                "rrc_ch": ch,
                "bytes": rrc
            },
            "nas_mm": mm,
            "nas_sm": sm,
            "trunc": 0 # no trunc by default
        }
        msgs.append(msg)
        i += 2

    # MODE_PREFIX_TARGET: the mutator simply takes msgs[-1] as its only target, so guarantee
    # here that the last entry IS mutable -- drop trailing WAIT-Ns placeholders and
    # AuthenticationReject (deliberately never mutated).
    if mode == MODE_PREFIX_TARGET:
        def _bad_target(m):
            n = m["msg_name"] or ""
            return (_is_wait(n) or "AuthenticationReject" in n
                    or not (m["rrc"]["bytes"] or m["nas_mm"] or m["nas_sm"]))
        while msgs and _bad_target(msgs[-1]):
            msgs.pop()
        if not msgs:
            raise ValueError("no valid target message left for --mode last")

    # Finally, context bits.
    # The bool array is length 5 and just True
    serial_seed["msgs"] = msgs
    serial_seed["context"] = [True] * 5
    # Seed mode (BSFZ v3): 1 = whole sequence replayed, any message mutable;
    #                      2 = immutable prefix + the last message as the only target.
    serial_seed["mode"] = mode

    # Write the seed.  BSFZ is BOTH the AFL corpus format and the driver's wire format,
    # so there is no Avro twin to keep in sync: this file is exactly what gets injected.
    with open(out_path, 'wb') as file:
        file.write(bsfz_pack(serial_seed["msgs"], serial_seed["context"], serial_seed["mode"]))


def build_minimum_message(trace_msg_str: str, ctx: NRContext) -> bytes:
    # Builds the minimum message for a given message description

    # The trace is a list of strings, where each string is a message type
    # The message types are RRC, MM, and SM
    # The order is RRC, MM, SM

    # If a message type is not present, then the corresponding byte string is empty
    # The return value is a byte string that contains the serialized seed

    rrc_msg = b""
    mm_msg = b""
    sm_msg = b""

    trace_msg = trace_msg_str.split('-')

    if len(trace_msg) > 6 or len(trace_msg) < 2 or len(trace_msg) % 2:
        raise ValueError(f"Trace length is invalid: {len(trace_msg)}")

    # Iterate through the trace and build the messages
    i = 0
    while i < len(trace_msg):
        prot = trace_msg[i]
        msg = trace_msg[i+1]
        if prot == "RRC":
            rrc_msg, _, rrc_ch = gen_rrc(ctx, msg, b"") # Discard structure
        elif prot == "MM":
            mm_msg, _ = gen_nas_mm(ctx, msg, b"") # Discard structure
        elif prot == "SM":
            sm_msg = gen_nas_sm(ctx, msg)
        else:
            raise ValueError(f"Unknown message type: {prot}")
        
        # Goto next message
        i += 2

    # print(rrc_ch, rrc_msg, mm_msg, sm_msg)

    # Build the msg fields together
    return rrc_ch, rrc_msg, mm_msg, sm_msg

# The UE must be CAMPED before any DL message means anything.  The learner camps its SUL
# before applying a word, so every learned sequence is defined relative to a camped UE --
# but a fuzz exec replays the seed from a cold boot, where an uncamped UE rejects each
# message in turn.  Every seed then covers the same dead path: measured on UERANSIM, the
# whole basescope corpus produced 243 edges and stopped, and the no-memory corpus produced
# *exactly* 243 too -- two different corpora agreeing to the edge, which is the signature of
# neither of them executing.  Grafting MIB+SIB1 on took the same corpus to 2458.
#
# So prepend the camp sequence by default.  It is idempotent: a trace that already starts
# with MIB/SIB1 (the stateless corpus does) is left alone, and RRC-MIBSIB1 is expanded to
# RRC-MIB + RRC-SIB1 by write_schema below.
#
# The sequence must be the learner's WHOLE boot sequence, not just the camp symbol.
# run_campaign.py:37 boots its SUL with ["RRC-MIBSIB1", "RRC-Setup"] -- camp, then into
# RRC_CONNECTED -- and only then applies a word.  So every learned trace is defined
# relative to a CONNECTED UE, not merely a camped one.  Prepending RRC-MIBSIB1 alone
# reproduces half of that: the UE camps but never reaches RRC_CONNECTED, so a learned word
# whose first symbol assumes a connection is answered from the wrong state and the replay
# silently diverges from what was learned.  Keep this list equal to run_campaign.py's
# BOOT_SEQ; if that changes, change this.
#
# These messages are executed by the target like any other, so their edges COUNT toward the
# arm's coverage.  They are seed content, not harness setup, and are not excluded anywhere.
CAMP_SEQ = ["RRC-MIBSIB1", "RRC-Setup"]
CAMP_SYMBOL = CAMP_SEQ[0]
CAMP_ALREADY = ("RRC-MIBSIB1", "RRC-MIB")


def add_camp_prefix(trace):
    """Prepend the learner's boot sequence, idempotently, to WHATEVER is missing.

    Three cases, and the middle one is why this is not a one-liner: the stateless corpus
    already begins with RRC-MIBSIB1 but has never had RRC-Setup, so a plain
    "starts with a camp symbol -> leave alone" check silently leaves it camped-but-not-
    connected while every other corpus reaches RRC_CONNECTED.  That is a difference
    between arms that nothing would report.
    """
    trace = list(trace)
    if not trace:
        return list(CAMP_SEQ)
    if trace[0] not in CAMP_ALREADY:
        return list(CAMP_SEQ) + trace
    # camped already -- make sure the connect step is there too
    if len(trace) < 2 or trace[1] != CAMP_SEQ[1]:
        return [trace[0], CAMP_SEQ[1]] + trace[1:]
    return trace


def write_serial_seeds(in_dir: str, out_dir: str, target: str,
                       mode: int = MODE_FULL, cfg: str = None,
                       camp: bool = True):
    # Convert strings to path objects
    in_dir = path.abspath(in_dir)
    out_dir = path.abspath(out_dir)

    # Get the path and check that it's there
    if not path.exists(in_dir):
        raise FileNotFoundError(f"Input directory {in_dir} does not exist")

    # Create the output path, if it does not exist,
    # and remove existing stuff
    if not path.exists(out_dir):
        os.makedirs(out_dir)
    else:
        for filename in os.listdir(out_dir):
            file_path = path.join(out_dir, filename)
            os.remove(file_path)

            if path.isfile(file_path) or path.islink(file_path):
                os.unlink(file_path)
            elif path.isdir(file_path):
                os.rmdir(file_path)

    # Now process all the seeds.  The learner writes its words as JSON; accept either
    # extension so a word set can be dropped in as-is.
    n = 0
    for filename in sorted(os.listdir(in_dir)):
        if not (filename.endswith(".txt") or filename.endswith(".json")):
            continue
        file_path = path.join(in_dir, filename)
        with open(file_path, 'r') as file:
            try:
                trace = json.load(file)
            except json.decoder.JSONDecodeError:
                print(f"Error decoding JSON from file: {file_path}")
                continue
        if camp:
            trace = add_camp_prefix(trace)
        output_filename = path.splitext(filename)[0] + ".bsfz"
        try:
            write_schema(trace, path.join(out_dir, output_filename), target,
                         mode=mode, cfg=cfg)
        except Exception as e:
            print(f"Skipping {filename}: {e}")
            continue
        print(f"seed {output_filename:<32} {len(trace)} symbol(s)")
        n += 1
    print(f"wrote {n} seed(s) to {out_dir} [mode={'last' if mode == MODE_PREFIX_TARGET else 'full'}]")
    return n

def main():
    parser = argparse.ArgumentParser(description='Convert trace seeds to serial seeds.')
    parser.add_argument('--in_dir', type=str, help='Input directory containing trace seed files.')
    parser.add_argument('--out_dir', type=str, help='Output directory to write serial seed files.')
    parser.add_argument('--target', type=str, help='Target name')
    parser.add_argument('--cfg', type=str, default=None,
                        help='UE trace config; default /data/96_trace_replayer_configs/<TARGET>.yaml')
    parser.add_argument('--mode', choices=['full', 'last'], default='full',
                        help='full: whole sequence replayed, any message mutable (default). '
                             'last: immutable prefix + the last message as the only target '
                             '(pairs with a deep/snapshot fork point).')
    parser.add_argument('--debug', action='store_true', help="Show the parsed seeds (sanity check)")
    parser.add_argument('--no-camp', action='store_true',
                        help="do NOT prepend %s -- only for a corpus that deliberately "
                             "starts from an uncamped UE" % CAMP_SYMBOL)

    args = parser.parse_args()

    write_serial_seeds(args.in_dir, args.out_dir, args.target,
                       mode=MODE_FULL if args.mode == 'full' else MODE_PREFIX_TARGET,
                       cfg=args.cfg, camp=not args.no_camp)

    if args.debug:
        # For each seed in the out_dir, show the parsed seed.
        for filename in sorted(os.listdir(args.out_dir)):
            if filename.endswith(".bsfz"):
                inspect_seed(path.join(args.out_dir, filename))
        

if __name__ == "__main__":
    main()
