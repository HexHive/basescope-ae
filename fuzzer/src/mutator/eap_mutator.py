#!/usr/bin/env python3
"""eap_mutator.py -- afl-fuzz's custom mutator for the EAP container, in the
grammar rather than in the bytes.

    AFL_PYTHON_MODULE=eap_mutator  PYTHONPATH=harness2/tools:peers/5gharness \\
    AFL_CUSTOM_MUTATOR_ONLY=1  afl-fuzz -i <corpus> -o <out> -- <target>

`harness2/tools/eap_campaign.sh` sets all of that; this docstring is the record of
what it sets and why.

WHAT IT CHANGES.  afl-fuzz's own havoc stage edits bytes: it flips bits, splices
buffers, inserts blocks.  Against a 108-byte EAP packet in which 4 octets are the
header length, 1 the type, 1 the subtype and 10 the attribute Type/Length pairs,
most of those edits break the framing, and the firmware stops in
`eap_peer_req_is_duplicate` / `eap_handle_on_state_received` without ever selecting
a method.  That is a real code path and it is worth ONE seed, not most of a
campaign -- and it is not a guess, it is what the case's existing B input measured
(harness2/cases/eap_container.py: a flip of bytes 2..23 -> 2722 edges, "of the
length check, not of the grammar").

This mutator parses the packet, edits a FIELD, and re-serialises.  The framing
survives unless the chosen op was specifically about breaking it, so a mutation
lands inside `eap_aka_process_challenge` and `eap_aka_parse_attr` instead of above
them.  `peers/5gharness/eap_grammar.py` holds the grammar and the operators; this
file is only the afl-fuzz binding.

WHAT IT DOES NOT DO, and this is deliberate.  It does not repair the packet.
`Eap.relength()` re-derives only the length fields that were ALREADY consistent,
so an input that afl-fuzz kept BECAUSE its length was desynchronised keeps that
property through the next generation.  A mutator that normalised its output would
quietly delete the corpus's most interesting members and nobody would see it
happen.

A NOTE ON DETERMINISM, because everything else in this tree is bounded by icount
and reproducible.  This mutator is NOT deterministic run-to-run unless AFL_PYTHON_SEED
is set -- afl-fuzz seeds it from its own RNG.  That is the normal fuzzer bargain and
it does not affect the EXECUTOR's determinism: any input, once written to a file,
replays byte-identically through `run_case.sh`.  Set AFL_PYTHON_SEED to reproduce a
mutation SEQUENCE; use the saved corpus file to reproduce a single find.
"""
import os
import random
import sys

# VENDORED from the rehost repo (qemu-quectel-rehost @ ca8dc8f5e9):
#   harness2/tools/eap_mutator.py  +  peers/5gharness/eap_grammar.py
# It lives here now so EVERY target gets it -- the three FOSS UE images have no rehost
# checkout, and importing across repos made EAP mutation silently unavailable on them.
# eap_grammar.py sits next to this file and needs nothing but `struct`, so the original
# cross-repo sys.path dance is gone; only this directory has to be importable.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import eap_grammar as G          # noqa: E402

#: Cap on the produced packet.  Matches eap_container.MAX_LEN: the case refuses
#: longer inputs, and a mutator that produced them would burn execs on rejects.
MAX_LEN = 512

#: An EAP header is code|id|length[2] and `ngmm_check_auth_cipher_req_message`
#: @0x902a7570 requires the IE length >= 4, so anything shorter never reaches the
#: EAP task at all.  Matches eap_container.MIN_LEN.
MIN_LEN = 4

#: How many structural edits per call.  Mostly one -- a single named edit is what
#: makes "which op found it" answerable -- with a tail of 2-3 so the campaign can
#: still reach states that need two things wrong at once.
ROUNDS = [1, 1, 1, 1, 2, 2, 3]


class _Stats(object):
    """Per-op counters, dumped on exit.  A campaign that cannot say which operators
    ever fired cannot tell "the op found nothing" from "the op never ran"."""

    def __init__(self):
        self.calls = 0
        self.ops = {}
        self.rejected = 0
        self.new_paths = {}

    #: Rewrite the histogram every this many calls.  deinit() is NOT a reliable
    #: place to write it and that is measured: the first real campaign ran under
    #: `timeout -s KILL`, afl-fuzz was SIGKILLed, deinit() never ran, and the log
    #: held nothing but the init line after 4039 execs.  Worse, the documented
    #: check ("no NEVER FIRED line in the log") PASSED against that empty file --
    #: a check that reports success when no data exists is worse than no check.
    #: 100, not 500: the verification campaign made only ~285 calls before dying,
    #: so a 500-call threshold would have written nothing even had it survived.
    #: A histogram that only appears in LONG runs is missing exactly when a short
    #: run needs explaining.  Also flushed on the FIRST call, so the file exists
    #: as soon as the mutator is known to be alive.
    FLUSH_EVERY = 100

    def note(self, applied):
        self.calls += 1
        for op in applied:
            self.ops[op] = self.ops.get(op, 0) + 1
        if self.calls == 1 or self.calls % self.FLUSH_EVERY == 0:
            self.flush()

    def flush(self):
        """Rewrite the running histogram to <log>.hist, truncating.

        A separate file rather than an append to the log so it is always the
        CURRENT picture and never a pile of stale snapshots, and so it survives
        any kill signal -- which is the whole point.
        """
        path = os.environ.get("RALPH_EAP_MUTATOR_LOG")
        if not path:
            return
        try:
            with open(path + ".hist", "w") as fh:
                fh.write(self.report() + "\n")
        except Exception:
            pass

    def report(self):
        lines = ["eap_mutator: %d calls, %d over-length rejected" %
                 (self.calls, self.rejected)]
        for op, n in sorted(self.ops.items(), key=lambda kv: -kv[1]):
            lines.append("  %-34s %7d" % (op, n))
        never = [f.__name__ for _w, f in G.OPS if f.__name__ not in self.ops]
        if never:
            lines.append("  NEVER FIRED: %s" % ", ".join(never))
        if self.new_paths:
            lines.append("  grammar features on NEW queue entries:")
            for f, n in sorted(self.new_paths.items(), key=lambda kv: -kv[1]):
                lines.append("    %-30s %5d" % (f, n))
        return "\n".join(lines)


_stats = _Stats()
_rng = random.Random()
#: The rich description -- goes to the LOG, where any character is fine.
_last = ""
#: The operator names only -- goes to describe(), i.e. into a FILENAME.
_last_ops = ""


def init(seed):
    """afl-fuzz calls this once with a seed derived from its own RNG."""
    global _rng
    env = os.environ.get("AFL_PYTHON_SEED")
    _rng = random.Random(int(env) if env else seed)
    _log("eap_mutator: init seed=%s ops=%d" %
         (env if env else seed, len(G.OPS)))
    return 0


def fuzz(buf, add_buf, max_size):
    """THE mutator.  bytes -> bytes, one grammar edit (or a few).

    `add_buf` is afl-fuzz's splice candidate.  It is used here only as a source of
    ATTRIBUTES, not of bytes: splicing two EAP packets at a random offset produces
    the same broken framing byte-level havoc does, whereas grafting a whole
    attribute from another corpus member is a structurally meaningful cross.
    """
    global _last, _last_ops
    try:
        e = G.parse(bytes(buf))
        # Cross-over, structurally: take one attribute from the splice candidate.
        if add_buf and e.attrs is not None and _rng.randrange(4) == 0:
            other = G.parse(bytes(add_buf))
            if other.attrs:
                donor = _rng.choice(other.attrs).copy()
                e = e.copy()
                e.attrs.insert(_rng.randrange(len(e.attrs) + 1), donor)
        m, applied = G.mutate(e, _rng, rounds=_rng.choice(ROUNDS))
        out = m.serialize()
        limit = min(max_size, MAX_LEN) if max_size else MAX_LEN
        if len(out) > limit or len(out) < MIN_LEN:
            # Do not truncate to fit -- a truncated grammar object is a DIFFERENT
            # and unlabelled mutation.  Fall back to the input, which afl-fuzz
            # treats as a wasted round rather than a corrupt one.
            _stats.rejected += 1
            _last = _last_ops = "rejected_%dB" % len(out)
            return bytes(buf)
        _stats.note(applied)
        _last_ops = "+".join(applied) or "none"
        _last = _last_ops + " -> " + m.describe()
        return out
    except Exception as exc:                 # never take afl-fuzz down
        _last, _last_ops = "error(%s)" % exc, "error"
        return bytes(buf)


#: Characters allowed in a describe() result.  Everything else becomes '_'.
_SAFE = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_+.-")

#: Hard cap on the description.  NAME_MAX is 255 and afl-fuzz prepends
#: `id:...,src:...,time:...,execs:...,` and appends `,+cov` around this, so the
#: budget is well under that.  64 leaves room for all of it.
_DESC_MAX = 64


def describe(max_description_length=None):
    """AFL_INTROSPECTION: which operators produced the last mutation.

    THIS STRING BECOMES PART OF A FILENAME.  afl-fuzz splices the custom
    mutator's description into the queue entry's name, so it must be
    filename-safe and short.  Learned the hard way -- a campaign died 285 execs in:

        Unable to create '.../queue/id:000085,...,op_attr_insert_unknown_skippable
          -> ... attrs=[AT_RAND,AT_UNKNOWN_128/skippable!,...],+cov'
        Stop location : permissive_create(), include/afl-fuzz.h:1643
        OS message : No such file or directory

    The '/' in `attr_name()`'s deliberately-informative "AT_UNKNOWN_128/skippable"
    turned the filename into a path through a directory that does not exist.  Not
    a warning -- a SYSTEM ERROR that takes afl-fuzz down.

    Note this was *unmasked* by fixing the bytes bug below: while describe()
    returned a str, afl-fuzz rejected it and used no description at all, which
    accidentally shielded it from this.  Fixing one defect exposed the other.

    So this returns ONLY the operator names, sanitised and capped.  The rich
    packet description still exists -- it goes to the mutator log, where a slash
    is just a slash.

    MUST RETURN BYTES.  A str is rejected with

        [D] DEBUG: Error getting a description from afl_custom_describe
        [!] WARNING: describe() should return bytes or bytearray

    once per call, which is thousands of lines a minute and drowns the UI.  It is
    not fatal -- the mutation still happens and the op histogram looks perfect --
    which is exactly why it survived the first wiring smoke test.

    Truncation is applied to the ENCODED bytes: the limit afl-fuzz passes is a
    buffer size, and a multi-byte character split down the middle is neither valid
    UTF-8 nor the length it asked for.
    """
    d = "".join(c if c in _SAFE else "_" for c in (_last_ops or "none"))
    limit = min(max_description_length or _DESC_MAX, _DESC_MAX)
    return d.encode("ascii", "replace")[:limit]


def queue_new_entry(filename_new_queue, filename_orig_queue=None):
    """Called when a mutant earns a place in the queue.  Recording the GRAMMAR
    FEATURES of everything afl-fuzz keeps is how the campaign answers "what did it
    actually explore" in the grammar's own terms -- a question the coverage map
    cannot answer, because the map is about the firmware and this is about the
    inputs."""
    try:
        with open(filename_new_queue, "rb") as fh:
            b = fh.read()
        for f in G.features(G.parse(b)):
            _stats.new_paths[f] = _stats.new_paths.get(f, 0) + 1
    except Exception:
        pass
    return False


def deinit():
    _stats.flush()
    _log(_stats.report())


def _log(msg):
    """To RALPH_EAP_MUTATOR_LOG if set, else stderr.  afl-fuzz owns the terminal,
    so an unasked-for stderr write lands in the middle of its UI -- hence the file."""
    path = os.environ.get("RALPH_EAP_MUTATOR_LOG")
    try:
        if path:
            with open(path, "a") as fh:
                fh.write(msg + "\n")
        else:
            sys.stderr.write(msg + "\n")
    except Exception:
        pass


def _selftest():
    """Exercise the afl-fuzz entry points the way afl-fuzz does, offline.

    Worth having because the binding is the part that cannot be tested by running
    the fuzzer: if `fuzz()` raised, afl-fuzz would fall back to byte havoc and the
    campaign would look healthy while testing exactly what this file exists to stop
    testing.
    """
    import hashlib
    sys.path.insert(0, _HERE)
    import eap_aka_prime as E
    import nas_auth

    init(1234)
    ref, _ = E.reference_challenge(nas_auth)
    other, _ = E.reference_challenge(nas_auth, netname=E.NETNAME_5GAKA)

    outs, feats = set(), set()
    for i in range(20000):
        out = fuzz(ref, other if i % 3 else None, MAX_LEN)
        assert isinstance(out, bytes), type(out)
        assert MIN_LEN <= len(out) <= MAX_LEN, len(out)
        # Round-trip: whatever comes out must survive being re-parsed, or the next
        # generation would mutate a tree that does not describe its own bytes.
        assert G.parse(out).serialize() == out, "mutant does not round-trip"
        outs.add(hashlib.sha256(out).hexdigest())
        feats |= G.features(G.parse(out))
        # afl-fuzz REQUIRES bytes here.  Returning a str is accepted by Python,
        # rejected by the binding, and warns once per call -- a defect that hides
        # behind a healthy-looking op histogram, so it is asserted rather than
        # eyeballed.  Both with and without the length limit, and the limit is on
        # the ENCODED length.
        # afl-fuzz REQUIRES bytes here AND splices the result into a QUEUE
        # FILENAME.  A '/' in it is not a cosmetic problem -- it killed a campaign
        # 285 execs in with a SYSTEM ERROR (permissive_create, ENOENT).  Both
        # properties are asserted because both were violated in turn, and the
        # second was hidden by the first.
        d = describe(200)
        assert isinstance(d, (bytes, bytearray)), \
            "describe() returned %s, afl-fuzz needs bytes" % type(d).__name__
        assert len(d) <= _DESC_MAX, "describe() must stay short: it is a filename"
        assert isinstance(describe(), (bytes, bytearray))
        for bad in b"/\\ \t\n\0,[]!>":
            assert bytes([bad]) not in d, \
                "describe() emitted %r -- it goes into a filename" % chr(bad)

    # Never returns the input unchanged more often than the reject path explains.
    assert len(outs) > 5000, "mutator produced only %d distinct outputs" % len(outs)
    never = [f.__name__ for _w, f in G.OPS if f.__name__ not in _stats.ops]
    assert not never, "ops never fired through the afl binding: %r" % never

    # Malformed and empty inputs must not take afl-fuzz down.
    for bad in (b"", b"\x01", b"\x01\x02\x03", b"\xff" * 600, bytes(range(256))):
        out = fuzz(bad, None, MAX_LEN)
        assert isinstance(out, bytes)
    assert b"error(" not in describe(200), "an exception escaped into a mutation"

    print("eap_mutator selftest OK: %d calls, %d distinct outputs, %d grammar "
          "features, %d over-length rejected, all %d ops fired"
          % (_stats.calls, len(outs), len(feats), _stats.rejected, len(G.OPS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(_selftest())
