#!/usr/bin/env python3
"""bsfz_py310_compat.py -- make a BaseSCOPE checkout parse on Python 3.10.

    python3 bsfz_py310_compat.py <basescope-src>            # apply
    python3 bsfz_py310_compat.py <basescope-src> --check    # report only
    python3 bsfz_py310_compat.py <basescope-src> --revert   # undo

WHY THIS EXISTS.  BaseSCOPE's trace replayer is written against Python 3.12: three of
its files use PEP 701 f-strings -- an expression spanning several lines, the same
quote character nested inside an interpolation, or a backslash inside one.  All three
are SYNTAX ERRORS before 3.12, so on a 3.10 host those modules do not import and the
bsfz_* harnesses cannot run at all.

That is not a hypothetical: hexhive014 runs Ubuntu 22.04, and BOTH the QEMU build and
afl-fuzz there are linked against libpython3.10 -- so the interpreter that runs a case
is 3.10 and cannot be swapped without rebuilding both.  python3.12 is not in that
release's apt.

WHAT IT CHANGES, and why it is safe.  Every one of the three sites is a LOG or __repr__
string.  The rewrites are behaviour-preserving by construction: an expression is
hoisted into a local, or a nested quote is changed from " to ', and nothing about what
is computed or emitted moves.  Nothing on the encode/decode path is touched.

    context/nrue.py          multi-line f-string expression   (on the bsfz path)
    context/lteue.py         multi-line f-string expression   (LTE, imported via config)
    config/lte_trace_cfg.py  nested same-type quotes          (LTE)

IT IS IDEMPOTENT AND REVERSIBLE.  A file that already compiles is skipped, so running
it twice is a no-op.  Each edited file is backed up beside itself as `<name>.py310bak`
and `--revert` puts them all back.  If a rewritten file does NOT compile afterwards,
its backup is restored immediately and the run fails -- a half-edited third-party
checkout is worse than an unpatched one.

THIS EDITS A CHECKOUT THAT IS NOT THIS REPOSITORY.  That is why it is a recorded,
reversible script rather than three edits typed over ssh: what changed, why, and how to
undo it are all in one file that lives in the tree that needed the change.
"""
import argparse
import os
import re
import shutil
import sys

SUFFIX = ".py310bak"

#: (relative path, [(pattern, replacement)]) -- regexes so indentation drift in the
#: upstream checkout does not silently turn a rewrite into a no-op.  Each pattern is
#: anchored on text distinctive enough that it cannot match twice.
REWRITES = [
    ("context/nrue.py", [(
        re.compile(
            r'logger\.debug\(f"AUTN\s+: \{\s*\n'
            r'\s*binascii\.hexlify\(\s*\n'
            r'\s*self\.nas_context\.autn_seq_xor_ak\s*\n'
            r'\s*\+ self\.nas_context\.autn_amf\s*\n'
            r'\s*\+ self\.nas_context\.autn_mac\s*\n'
            r'\s*\)\s*\n'
            r'\s*\}"\s*\n'
            r'\s*\)'),
        '_autn = binascii.hexlify(\n'
        '            self.nas_context.autn_seq_xor_ak\n'
        '            + self.nas_context.autn_amf\n'
        '            + self.nas_context.autn_mac\n'
        '        )\n'
        '        logger.debug(f"AUTN       : {_autn}")')]),

    ("context/lteue.py", [(
        re.compile(
            r'logger\.debug\(\s*\n'
            r'\s*f"AUTN\s+: \{binascii\.hexlify\(\s*\n'
            r'\s*self\.nas_context\.autn_seq_xor_ak\s*\n'
            r'\s*\+ self\.nas_context\.autn_amf\s*\n'
            r'\s*\+ self\.nas_context\.autn_mac\s*\n'
            r'\s*\)\}"\s*\n'
            r'\s*\)'),
        '_autn = binascii.hexlify(\n'
        '            self.nas_context.autn_seq_xor_ak\n'
        '            + self.nas_context.autn_amf\n'
        '            + self.nas_context.autn_mac\n'
        '        )\n'
        '        logger.debug(f"AUTN       : {_autn}")')]),

    ("config/lte_trace_cfg.py", [(
        re.compile(
            r'return f"\[\{"--->" if self\.direction == "in" else "<---"\}\] '
            r'messages: \{self\.messages\}"'),
        'return f"[{\'--->\' if self.direction == \'in\' else \'<---\'}] '
        'messages: {self.messages}"')]),
]


def _compiles(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            compile(fh.read(), path, "exec")
        return True, None
    except SyntaxError as e:
        return False, "%s:%s %s" % (os.path.basename(path), e.lineno, e.msg)


def check(root):
    bad = 0
    for rel, _ in REWRITES:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            print("  %-28s MISSING" % rel)
            continue
        ok, why = _compiles(p)
        print("  %-28s %s" % (rel, "compiles" if ok else "FAILS  " + why))
        bad += 0 if ok else 1
    return bad


def apply(root):
    changed, skipped, failed = [], [], []
    for rel, subs in REWRITES:
        p = os.path.join(root, rel)
        if not os.path.exists(p):
            failed.append((rel, "not found"))
            continue
        ok, _ = _compiles(p)
        if ok:
            skipped.append(rel)                 # already 3.10-clean, or already done
            continue
        with open(p, "r", encoding="utf-8") as fh:
            src = fh.read()
        out = src
        unmatched = 0
        for pat, repl in subs:
            # A FUNCTION, NOT A TEMPLATE.  re.sub processes escapes in a string
            # replacement, so a literal backslash-n in the new source -- which is
            # exactly what the trace_lib.py rewrite has to emit -- becomes a REAL
            # newline and the string it lands in is left unterminated.  Measured: the
            # first run of this script produced "trace_lib.py:429 unterminated string
            # literal" and the compile check reverted it.  A callable bypasses
            # template processing entirely.
            fn = repl if callable(repl) else (lambda _m, r=repl: r)
            out, n = pat.subn(fn, out)
            if n == 0:
                unmatched += 1
        if unmatched:
            failed.append((rel, "%d/%d rewrite(s) matched nothing -- upstream text "
                           "has moved" % (len(subs) - unmatched, len(subs))))
            continue
        bak = p + SUFFIX
        if not os.path.exists(bak):
            shutil.copy2(p, bak)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(out)
        ok, why = _compiles(p)
        if not ok:
            # A HALF-EDITED THIRD-PARTY CHECKOUT IS WORSE THAN AN UNPATCHED ONE.
            shutil.copy2(bak, p)
            failed.append((rel, "still fails after rewrite (%s) -- reverted" % why))
            continue
        changed.append(rel)
    for r in changed:
        print("  patched  %s  (backup %s%s)" % (r, r, SUFFIX))
    for r in skipped:
        print("  ok       %s  (already compiles)" % r)
    for r, why in failed:
        print("  FAILED   %s  -- %s" % (r, why))
    return 1 if failed else 0


def revert(root):
    n = 0
    for rel, _ in REWRITES:
        bak = os.path.join(root, rel + SUFFIX)
        if os.path.exists(bak):
            shutil.copy2(bak, os.path.join(root, rel))
            os.remove(bak)
            print("  reverted %s" % rel)
            n += 1
    print("  %d file(s) reverted" % n)
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("src", help="the 99_trace_replayer/src directory")
    ap.add_argument("--check", action="store_true", help="report only, change nothing")
    ap.add_argument("--revert", action="store_true", help="restore the backups")
    a = ap.parse_args(argv)
    root = os.path.abspath(a.src)
    if not os.path.isdir(root):
        raise SystemExit("bsfz_py310_compat: no such directory: %s" % root)
    print("bsfz_py310_compat: %s  (running python %s)"
          % (root, ".".join(map(str, sys.version_info[:3]))))
    if a.revert:
        raise SystemExit(revert(root))
    if a.check:
        raise SystemExit(1 if check(root) else 0)
    raise SystemExit(apply(root))


if __name__ == "__main__":
    main()
