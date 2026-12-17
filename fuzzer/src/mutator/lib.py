#!/usr/bin/env python
# encoding: utf-8

"""
AFL Mutator for pycrate

@author:     Eduard Vlad
@license: GPLv3
"""

import random

# Sub-mutators
from nas import mm_mutate, sm_mutate
from rrc import rrc_mutate
import eap as eap_layer

# Data format: BSFZ, the SAME blob the driver eats -- no second corpus format, no
# post_process step.  Avro used to sit in between (queue = Avro, target = BSFZ), costing a
# decode+encode per exec and requiring AFL_POST_PROCESS_KEEP_ORIGINAL: write_to_testcase()
# rewrites its caller's buffer with post_process's output and AFL saves THAT to the queue,
# silently filling the corpus with entries this mutator could no longer parse.  One format
# cannot diverge from itself.
from basescope_content import MODE_FULL, MODE_PREFIX_TARGET, Message, pack, parse

#: BOUND afl-fuzz's OWN address space, so a runaway decode raises instead of taking the
#: machine down.  A campaign has OOM-killed itself on this: one afl-fuzz reached
#: anon-rss 170 GB against a ~2.5 GB baseline, and with startup calibration disabled the
#: failure arrives in ~20 min instead of ~21 h, killing 26 of 28 instances at once with
#: "Unable to request new process from fork server (OOM?)".
#:
#: The source is pycrate decoding a mutant whose length field declares an enormous count
#: -- the decode-verify that runs on EVERY mutation.  Wrapping it in `except Exception`
#: buys nothing on its own: an allocation blowup does not raise, it grows until the kernel
#: intervenes.  An RLIMIT_AS makes it RAISE (MemoryError), which the existing handlers then
#: catch, so the two changes only work together.
#:
#: WHY THIS IS SAFE HERE, AND WHY IT IS ARMED LAZILY.  The obvious form -- `ulimit -v` on
#: afl-fuzz -- is unsafe, because the QEMU child inherits it and QEMU reserves large
#: virtual regions.  That inheritance is a question of WHEN.  afl-fuzz loads this module in
#: setup_custom_mutators() (afl-fuzz.c:2335) and only later spawns the forkserver in
#: afl_fsrv_start() (2737); the campaign log shows the same order, `eap_mutator: init`
#: then `Spinning up the fork server`.  QEMU is forked BY THE FORKSERVER, which inherited
#: its limits at spawn time.  So a limit set at import would reach QEMU -- and a limit set
#: on the first fuzz() call, which cannot happen until fuzzing starts, reaches only
#: afl-fuzz itself.  Hence: not at import, not in init(), but here.
#:
#: Cost is one setrlimit per process.  The alternative considered and rejected was a
#: subprocess with RLIMIT_AS, which costs a fork per mutation.
_AS_LIMIT_ARMED = False


def _arm_as_limit():
    """Cap this process's address space, once, on the first mutation."""
    global _AS_LIMIT_ARMED
    if _AS_LIMIT_ARMED:
        return
    _AS_LIMIT_ARMED = True                # set FIRST: never retry on a failed setrlimit
    try:
        import os
        import resource
        gb = float(os.environ.get("RALPH_MUT_AS_LIMIT_GB", "8"))
        if gb <= 0:                       # explicit opt-out
            return
        cap = int(gb * (1 << 30))
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        if hard != resource.RLIM_INFINITY:
            cap = min(cap, hard)
        resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
    except Exception:
        # A missing rlimit is not a reason to take the campaign down; it only means the
        # OOM guard is absent, which is the status quo ante.
        pass


def init(seed):
    """
    Called once when AFLFuzz starts up. Used to seed our RNG.

    @type seed: int
    @param seed: A 32-bit random value
    """
    random.seed(seed)
    # The EAP sub-mutator keeps its own RNG (it is the rehost's afl-fuzz mutator, reused
    # here); seed it from the same value so a campaign is reproducible end to end.  A no-op
    # when the rehost repo is not present.
    eap_layer.init(seed)


def deinit():
    pass


def _eap_donor(add_buf):
    """An EAP-bearing NAS message out of afl-fuzz's splice candidate, or None.

    add_buf is a BSFZ blob, not a NAS message, so it has to be unpacked before eap_mutator's
    cross-over operator can graft an ATTRIBUTE from it.  Handing it the raw blob would make
    every cross-over silently fall back to splicing the packet with itself."""
    if not add_buf:
        return None
    try:
        other = parse(add_buf)
        for om in other.messages:
            if om.nas_mm and "Authentication" in (om.name or ""):
                return om.nas_mm
    except Exception:
        pass
    return None



BYTE_HAVOC_OPS = 3
_MAX_FLIPS = 8


def _byte_havoc(b: bytearray, max_ops=BYTE_HAVOC_OPS, max_size=4096):
    if not b:
        b = bytearray()

    ops = random.randint(1, max_ops)
    for _ in range(ops):
        op = random.randrange(6)
        if op == 0 and len(b) > 0:
            i = random.randrange(len(b))
            b[i] ^= (1 << random.randrange(8))
        elif op == 1 and len(b) > 0:
            i = random.randrange(len(b))
            b[i] = random.getrandbits(8)
        elif op == 2 and len(b) < max_size:
            # insert 1-32 random bytes
            run = random.randint(1, 32)
            i = random.randrange(len(b) + 1)
            b[i:i] = bytes(random.getrandbits(8) for _ in range(run))
        elif op == 3 and len(b) > 1:
            # delete 1-32 bytes
            run = min(random.randint(1, 32), len(b))
            i = random.randrange(len(b) - run + 1)
            del b[i:i+run]
        elif op == 4 and len(b) > 1 and len(b) < max_size:
            # duplicate a random slice
            s = random.randrange(len(b))
            e = random.randrange(s+1, len(b)+1)
            i = random.randrange(len(b)+1)
            slice_bytes = b[s:e]
            if len(b) + len(slice_bytes) <= max_size:
                b[i:i] = slice_bytes
        elif op == 5 and len(b) > 4:
            # shuffle a small window
            start = random.randrange(len(b) - 1)
            end = min(len(b), start + random.randint(2, 16))
            window = list(b[start:end])
            random.shuffle(window)
            b[start:end] = window

    if len(b) > max_size:
        del b[max_size:]
    return b


def _or_havoc(before, after):
    """Grammar mutation, or byte havoc when the grammar could not produce one.

    The sub-mutators give up and return their input unchanged in two situations, both of which
    used to burn the exec on a byte-identical replay of the seed:

      * `mm_mutate` retries 3x and returns `payl` when no grammar mutation is possible at all
        ("No grammar mutation possible after 3 iterations (NOP)!"), and again when the mutation
        destroyed the message identity so the result will not re-parse.
      * the same shape applies to sm_mutate / rrc_mutate returning their input.

    MEASURED consequence of giving up: grammar produced only 3 distinct NAS message-types over
    2000 mutants -- exactly the seeds' own -- against 199 for byte havoc, and reached 36 distinct
    NAS decoders against 59.  The 25 decoders it never reached (registration_accept_t,
    security_mode_command_t, identity_request_t, the pdu_session_* family) are unreachable
    precisely because identity-changing mutants were reverted here.

    The stated reason for reverting them does not survive measurement.  nas.py argues that a
    mutant which fails re-parse makes the driver fall back to the seed's CAPTURED bytes, carrying
    a stale MAC, so the modem drops it below NAS and the exec tests nothing.  What the driver
    actually does on `ValueError('No handler for NAS MM')` is set `mm_bytes = mm` -- the MUTATED
    cleartext -- and srsUE logs `Integrity check ok` followed by `Decoding failure` on those
    inputs.  They do reach the decoder.  So falling back to havoc tests something real rather
    than replaying the seed.
    """
    if after != before:
        return after
    return bytes(_byte_havoc(bytearray(before), max_ops=_MAX_FLIPS))


def fuzz(buf, add_buf, max_size):
    """
    Called per fuzzing iteration.

    @type buf: bytearray
    @param buf: The buffer that should be mutated.

    # =============================================================================
    # This is the message sequence (the whole sequence of messages
    # with *valid* random values), that we mutate. It does not only
    # contain the message sequence, but also a bitfield that indicates
    # whether a a context is maintained for a component (e.g. PDU Session ID
    # or Encryption Keys).
    #
    # We need a serialization/deserialization mechanism for the message sequence
    # since this is what the trace executor (trace_player) expects.
    #
    #
    # NOTE: We must ensure that the message containers are all clear text, since
    # the executor needs to parse and fill them with values. Eventually, he will
    # encrypt the message sequence, after parsing it.
    # =============================================================================

    @type add_buf: bytearray
    @param add_buf: A second buffer that can be used as mutation source.

    # =============================================================================
    # We don't splice messages together right now, since we already design
    # our corpus in a way that we have a sequence of messages. We just mutate
    # fields in the messages. (e.g. add new IEs, change values of IEs).
    # =============================================================================

    @type max_size: int
    @param max_size: Maximum size of the mutated output. The mutation must not
        produce data larger than max_size.

    @rtype: bytearray
    @return: A new bytearray containing the mutated data
    """

    _arm_as_limit()

    # 1. Parse the message sequence.  parse() never raises: a blob AFL has mangled beyond
    #    recognition degrades to a single raw-RRC message rather than killing the campaign.
    seq = parse(buf)
    if seq is None:
        return buf
    all_msgs = seq.messages

    # 1b. Fuzzable set: skip AuthenticationReject, and skip WAIT-Ns placeholders -- those are
    #     inert entries that only keep msgs[] aligned with the word (there is nothing to
    #     mutate in a clock warp), plus anything with no payload in any layer.
    def _fuzzable(m):
        if "AuthenticationReject" in m.name:
            return False
        if (m.name or "").startswith("WAIT-"):
            return False
        return bool(m.rrc or m.nas_mm or m.nas_sm)

    fuzzable_idx = [i for i, m in enumerate(all_msgs) if _fuzzable(m)]

    # 1c. Fall back if there's nothing to do (AuthReject cannot be mutated..)
    if not fuzzable_idx:
        return buf

    # 2. Pick the message to mutate.
    #    MODE_PREFIX_TARGET pins it to the LAST message: everything before it is the
    #    immutable prefix that keys the in-RAM snapshot node, so mutating it would re-key
    #    the node on every exec and destroy the whole point of the deep fork.
    #    MODE_FULL picks at random (weighted towards the end of the sequence) -- that is what
    #    lets successive mutations of a saved corpus entry accumulate across DIFFERENT
    #    messages, i.e. produce multi-message malformations.
    if seq.mode == MODE_PREFIX_TARGET:
        # The LAST FUZZABLE message, not simply the last.  The pin itself is the point of
        # mode 2 -- one fixed target per seed keeps the prefix constant, so the in-RAM
        # snapshot node stays keyed and the deep fork keeps paying off -- but `len-1` picked
        # the last entry even when the filter above had just excluded it (AuthenticationReject,
        # a WAIT-N clock warp, an empty message), and then mutated it anyway.  Taking the last
        # fuzzable index preserves the optimisation exactly: still one fixed target, still a
        # constant prefix, just a valid one.
        idx = fuzzable_idx[-1]
    else:
        idx = random.choices(fuzzable_idx, weights=range(1, len(fuzzable_idx) + 1), k = 1)[0]
    msg = all_msgs[idx]

    # 3. Actual mutation, in place on the Message.
    #
    # ONE layer per exec, chosen at random from those the message actually carries -- not the
    # uppermost one.  The old `sm elif mm else rrc` chain meant a layer could only ever be
    # mutated if no higher layer existed, which on the QUECTEL corpus left 432 of 560 messages
    # (77%) with an RRC layer that could never be touched and 50 whose MM layer was shadowed
    # by an SM.  The RRC bytes of a NAS-bearing message are not decoration: fill_rrc uses them
    # as the container template, and the one bug this harness has found so far was an RRC
    # container defect (dedicatedSIB1-Delivery).
    #
    # One layer and not all of them, deliberately: two simultaneous mutations cannot be
    # attributed by coverage feedback, and each extra edit is another chance to make the
    # message unparseable, which costs the whole exec (the driver falls back to the seed's
    # captured bytes and the modem drops them on a stale MAC).
    layers = []
    if msg.nas_sm:
        layers.append("sm")
    if msg.nas_mm:
        layers.append("mm")
    if msg.rrc:
        layers.append("rrc")
    pick = random.choice(layers)
    if pick == "sm":
        msg.nas_sm = _or_havoc(msg.nas_sm, sm_mutate(msg.nas_sm))
    elif pick == "mm":
        # EAP FIRST, when this message can carry one.  nas.py lists "EAPMsg"/"EAP" in
        # UNSUPPORTED_FIELDS, so an EAP container is invisible to the NAS mutator and would
        # otherwise reach the modem byte-identical to the seed forever.  Gated on the message
        # NAME rather than on a parse: only the Authentication* messages carry an EAP IE, so
        # this costs nothing on the other 90% of NAS traffic.  eap_mutate returns None when
        # there is no EAP container after all (5G-AKA carries RAND/AUTN, not EAP), and the
        # ordinary NAS mutation runs instead.
        out = None
        if "Authentication" in (msg.name or ""):
            out = eap_layer.eap_mutate(msg.nas_mm, lambda: _eap_donor(add_buf), max_size)
        msg.nas_mm = (out if out is not None
                      else _or_havoc(msg.nas_mm, mm_mutate(msg.nas_mm)))
    else:
        # rrc_mutate re-decodes its own output with pycrate (from_uper), which RAISES
        # CharpyErr('bitlen overflow') when a mutant's bit-length no longer matches the schema.
        # Uncaught, that reaches afl-fuzz as "python custom fuzz: call failed" and ABORTS THE WHOLE
        # INSTANCE (afl-fuzz-python.c:148).  MEASURED: 2 of 28 cells died exactly this way within
        # hours of the 24h run starting, both on multi-message corpora where this path runs often;
        # the traceback is rrc.py:837 rrc_mutate -> rrc.py:762 mutate_modify -> from_uper ->
        # charpy.get_uint.  The NAS branch has been guarded since the HAVOC_P work; this one never
        # was.  Falling back to byte havoc is the same contract _or_havoc already implements for
        # "the grammar could not produce a mutation".
        try:
            msg.rrc = _or_havoc(msg.rrc, rrc_mutate(msg.rrc_ch, msg.rrc))
        except Exception:
            msg.rrc = bytes(_byte_havoc(bytearray(msg.rrc), max_ops=_MAX_FLIPS))

    # 4. Context bits: flip ONE, not all of them.  Re-randomising the whole vector changes
    #    ~half the bits at once, so nothing can be attributed to a single context change and
    #    the fuzzer cannot walk the context space gradually.  Same 20% rate.
    if seq.context and random.random() < 0.2:
        b = random.randrange(len(seq.context))
        seq.context[b] = not seq.context[b]

    # 5. Serialize it again -- straight to the driver's wire format
    out = pack(seq.messages, seq.context, seq.mode)

    # NOTE: there used to be a gc.collect() here.  It cost ~52ms per exec: importing RRCNR +
    # NAS5G leaves ~250k GC-tracked objects permanently alive (the ASN.1 spec object graph),
    # and a full collection walks all of them on every single mutation.  Those objects are
    # immortal module globals, so the collection reclaimed nothing.  It was ~90% of the
    # mutator's runtime.  Leave the generational GC to do its own thing.

    return out


# NOTE: there is deliberately no afl_custom_post_process here.  fuzz() already emits BSFZ,
# which IS what the driver reads, so the corpus on disk is byte-for-byte what gets injected
# -- a saved queue entry or crash can be replayed straight into the UE:
#     ueransim-fuzz -c ue.yaml < out/default/crashes/id:000000,...


# Uncomment and implement the following methods if you want to use a custom
# trimming algorithm. See also the documentation for a better API description.


# def init_trim(buf):
#     '''
#     Called per trimming iteration.
#
#     @type buf: bytearray
#     @param buf: The buffer that should be trimmed.
#
#     @rtype: int
#     @return: The maximum number of trimming steps.
#     '''
#     global ...
#
#     # Initialize global variables
#
#     # Figure out how many trimming steps are possible.
#     # If this is not possible for your trimming, you can
#     # return 1 instead and always return 0 in post_trim
#     # until you are done (then you return 1).
#
#     return steps
#
# def trim():
#     '''
#     Called per trimming iteration.
#
#     @rtype: bytearray
#     @return: A new bytearray containing the trimmed data.
#     '''
#     global ...
#
#     # Implement the actual trimming here
#
#     return bytearray(...)
#
# def post_trim(success):
#     '''
#     Called after each trimming operation.
#
#     @type success: bool
#     @param success: Indicates if the last trim operation was successful.
#
#     @rtype: int
#     @return: The next trim index (0 to max number of steps) where max
#              number of steps indicates the trimming is done.
#     '''
#     global ...
#
#     if not success:
#         # Restore last known successful input, determine next index
#     else:
#         # Just determine the next index, based on what was successfully
#         # removed in the last step
#
#     return next_index
#
# def post_process(buf):
#     '''
#     Called just before the execution to write the test case in the format
#     expected by the target
#
#     @type buf: bytearray
#     @param buf: The buffer containing the test case to be executed
#
#     @rtype: bytearray
#     @return: The buffer containing the test case after
#     '''
#     return buf
# def post_run():
#     '''
#     Called after each time the execution of the target program by AFL++
#     '''
#     pass


def havoc_mutation(buf, max_size):
    """
    Perform a single custom mutation on a given input.

    @type buf: bytearray
    @param buf: The buffer that should be mutated.

    @type max_size: int
    @param max_size: Maximum size of the mutated output. The mutation must not
        produce data larger than max_size.

    # =============================================================================
    # Remove IEs from the message sequence, do not add new ones in Havoc.
    # =============================================================================

    @rtype: bytearray
    @return: A new bytearray containing the mutated data
    """

    # 1. Parse the message sequence
    seq = parse(buf)
    if seq is None or not seq.messages:
        return buf

    # 2. Pick a random message (with higher probability at the end of the message sequence)
    msg = seq.messages[random.randint(0, len(seq.messages) - 1)]
    msg.trunc = random.randint(1, 3) if msg.trunc == 0 else 0

    # 3. Serialize it again
    return pack(seq.messages, seq.context, seq.mode)


def havoc_mutation_probability():
    """
    Called for each `havoc_mutation`. Return the probability (in percentage)
    that `havoc_mutation` is called in havoc. Be default it is 6%.


    # =============================================================================
    # Let's start with 10% probability for now, otherwise we blow up the message
    # fields too much.
    # =============================================================================

    @rtype: int
    @return: The probability (0-100)
    """
    return 3


# def queue_get(filename):
#     '''
#     Called at the beginning of each fuzz iteration to determine whether the
#     test case should be fuzzed
#
#     @type filename: str
#     @param filename: File name of the test case in the current queue entry
#
#     @rtype: bool
#     @return: Return True if the custom mutator decides to fuzz the test case,
#         and False otherwise
#     '''
#     return True

# def queue_new_entry(filename_new_queue, filename_orig_queue):
#     '''
#     Called after adding a new test case to the queue
#
#     @type filename_new_queue: str
#     @param filename_new_queue: File name of the new queue entry
#
#     @type filename_orig_queue: str
#     @param filename_orig_queue: File name of the original queue entry
#     '''
#     pass
