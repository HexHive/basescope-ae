#!/usr/bin/env python3
"""decode_12_bsfz.py -- print what is inside every finding-12 .bsfz.

    ./decode_12_bsfz.py [dir]        default: 12_bsfz/

The .bsfz files are the ACTUAL emulator inputs (harness2 case `basescope_drive`); the
`.env` files in the parent directory carry the same content as `QCORE_NAS_INJECT_HEXES`
for the over-the-air path.  This script is what turns one into the other: for each seed it
prints the inner NAS plaintext of every message, and for the RegistrationAccept it splits
IE 0x7A into (supplied P, declared L) so the predicted outcome is readable at a glance.

Needs basescope_content.py (shipped next to this script; it is harness2's BSFZ reader).
"""
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import basescope_content as C                                     # noqa: E402

LADDER = [(12, 16), (36, 40), (64, 68), (112, 116)]


def predict(P):
    N = 3 + P
    for n_max, payload in LADDER:
        if N <= n_max:
            return payload, payload - 7
    return None, None


def describe_7a(val):
    """(P supplied, L declared, verdict) for a single-entry 0x7A value, else None."""
    if len(val) < 4:
        return None
    num_len = val[1]
    off = 2 + num_len
    if off >= len(val):
        return None
    L = val[off]
    P = len(val) - off - 1
    payload, avail = predict(P)
    if not (0 < L < 0x82):
        v = "no copy (L outside 0<L<0x82)"
    elif avail is None:
        v = "unknown pool"
    elif L > avail:
        v = "ASSERT 1035 (%d past block)" % (L - avail)
    else:
        v = "survives, leaks %d B" % max(0, L - P)
    return P, L, v


def split_7a(inner):
    """Find IE 0x7A in a RegistrationAccept plaintext and return its value."""
    if inner[:3] != b"\x7e\x00\x42":
        return None
    off = 4 + inner[3]
    TLVE = {0x77, 0x7a, 0x70, 0x71, 0x74, 0x76, 0x79, 0x7b}
    while off < len(inner):
        iei = inner[off]
        if iei in TLVE:
            ln = struct.unpack_from(">H", inner, off + 1)[0]
            if iei == 0x7a:
                return inner[off + 3:off + 3 + ln]
            off += 3 + ln
        else:
            off += 2 + inner[off + 1]
    return None


def main():
    root = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "12_bsfz")
    for dirpath, _dirs, files in os.walk(root):
        for fn in sorted(files):
            if not fn.endswith(".bsfz"):
                continue
            path = os.path.join(dirpath, fn)
            seq = C.parse(open(path, "rb").read())
            rel = os.path.relpath(path, root)
            print("=" * 78)
            print(rel)
            for i, m in enumerate(seq.messages):
                mm = bytes(m.nas_mm)
                inner = mm[7:] if len(mm) > 7 and mm[1] in (1, 2, 3, 4) else mm
                print("  #%d %-52s %s" % (i, m.name[:52], inner.hex() or "(rrc only)"))
                if inner[:3] == b"\x7e\x00\x42":
                    val = split_7a(inner)
                    if val is None:
                        print("      IE 0x7A: absent")
                        continue
                    d = describe_7a(val)
                    print("      IE 0x7A: %s" % val.hex())
                    if d:
                        print("      -> supplied P=%d  declared L=%d  =>  %s" % d)


if __name__ == "__main__":
    main()
