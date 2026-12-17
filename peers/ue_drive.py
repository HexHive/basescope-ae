"""In-process driver for an embedded UE: plays the network side of the radio link.

Both modes do the same thing per step -- build a DL message against the live context
(keys, COUNTs, identifiers the UE has established so far), inject it, see what comes
back.  They differ only in where the sequence comes from and what the answer is for:

  LEARN (run)       an external L* learner writes a sequence to RALPH_BS_TRACE and reads
                    our per-symbol answer from RALPH_BS_OUTPUT.  Content is whatever the
                    context says it is.
  FUZZ  (fuzz_one)  AFL hands us a BSFZ seed on stdin, which specifies the sequence AND
                    the cleartext payload of every step; the mutator rewrites either.  We
                    still fill in what only the live context knows -- COUNTs, MACs,
                    ciphering -- which is why seed payloads are cleartext.

Env:
  RALPH_BS_TRACE        JSON list of symbols.  LEARN: the query, re-read every time.
                        FUZZ: fallback for an exec with no seed on stdin (that is how the
                        word-only POCs in data/3_crashes/*.json run).
  RALPH_BS_OUTPUT       our answer, one line per symbol.  LEARN only.
  RALPH_BS_PROMOTE_FILE {promote_at, node_sock}: park a snapshot node so a query resumes
                        from a prefix instead of replaying it.  LEARN only, opt-in.
  RALPH_UE_BOOT_SEQ     symbols the forkserver PARENT drove before forking, so they are
                        paid once instead of per exec.  Path or inline JSON.  LEARN camps
                        here; FUZZ leaves it empty so SIB1/Setup stay fuzzable.
  RALPH_BS_PREFIX       symbols driven INSIDE the exec, before the seed's word -- a state
                        access sequence from the learned model.  Unlike BOOT_SEQ this adds
                        no skip set, so the seed's own word is driven in full even where it
                        repeats a prefix symbol.  FUZZ only.  See _drive_prefix.
  RALPH_FUZZ_NODES      dir for mode-2 snapshot sockets.  Unset => mode-2 seeds still run,
                        just without the deep fork.
  RALPH_BS_CTX_SET      "a.b=1,..." overrides on the network-side context (see _ctx_set).
  ENABLE_BLACK_BOX      run WITHOUT coverage feedback (the baseline/grammar eval arms):
                        AFL's map is wiped after every exec, but the coverage is still
                        recorded out of band so the arm stays comparable.  See _bb_*.
"""

import json
import os
import sys
import time

import ue_bridge

# Every exec ends in child_exit() -> os._exit(), which does not flush Python's stdout, so
# without this every print here is silently discarded.
try:
    sys.stdout.reconfigure(line_buffering=True)
except Exception:
    pass

def _flag(name):
    """An on/off env var.  NOT bool(os.environ.get(...)): that makes "0" and "false" TRUE,
    so every attempt to switch one of these OFF by setting it to 0 silently left it ON."""
    return os.environ.get(name, "").strip().lower() not in ("", "0", "false", "no", "off")


TRACE = os.environ.get("RALPH_BS_TRACE")
OUTPUT = os.environ.get("RALPH_BS_OUTPUT")
PROMOTE_FILE = os.environ.get("RALPH_BS_PROMOTE_FILE")
BOOT_SEQ = os.environ.get("RALPH_UE_BOOT_SEQ")
PREFIX = os.environ.get("RALPH_BS_PREFIX")
NODES_DIR = os.environ.get("RALPH_FUZZ_NODES")
MOCK = _flag("RALPH_UE_MOCK_CONTROLLER")
DEBUG = _flag("RALPH_BS_DEBUG")

# Black-box arms.  AFL gets no coverage feedback; we keep the numbers ourselves.  Same env
# names the pre-embed executor used, so scripts/analysis/analyze_fuzz.py is unchanged.
BLACK_BOX = _flag("ENABLE_BLACK_BOX")
BB_OUT = os.environ.get("BLACK_BOX_AFL_OUT", "/tmp/afl_py_out")
BB_QUEUE = os.environ.get("BLACK_BOX_AFL_QUEUE_DIR", os.path.join(BB_OUT, "queue"))
BB_VIRGIN = os.environ.get("BLACK_BOX_AFL_VIRGIN_PATH", os.path.join(BB_OUT, "virgin_bits.bin"))
# Capacity to ALLOCATE, not AFL's map size -- the C side reads the real size from
# __afl_map_size per exec, because afl-fuzz sizes the map to the target's edge count
# (31069 for ueransim, not 64k) and only sets it inside __AFL_INIT(), which runs after
# bb_init.  Guessing 64k here would memset past a 31k shared segment on every exec.
BB_CAP = int(os.environ.get("BLACK_BOX_MAP_CAP") or (1 << 20))

OK, ERROR, NOINPUT = 0, 92, 90
PREFIX_FAILED = 91               # RALPH_BS_PREFIX could not be driven -- the WALK failed,
                                 # which says nothing about the seed.  Its own code so a
                                 # caller cannot read it as "the seed came out clean".

DL_DCCH = 1
MODE_FULL, MODE_PREFIX_TARGET = 1, 2   # mirrors basescope_content.MODE_*


# =========================================================================== #
# SHARED
# =========================================================================== #

class _DriveFailed(Exception):
    """A message could not be built, or a symbol could not be parsed."""


def _read_symbols(src):
    """Symbol list from a path OR from inline JSON.  Never raises; [] means drive nothing."""
    if not src:
        return []
    try:
        with open(src) as fh:
            return json.load(fh)
    except OSError:
        pass
    except ValueError:
        return []
    try:
        return json.loads(src)
    except ValueError:
        return []


def _expand(sym):
    if sym in ("RRC-MIBSIB1", "MIBSIB1"):
        return ["RRC-MIB", "RRC-SIB1"]
    return [sym]


def _parse_wait_ms(sym):
    spec = sym[len("WAIT-"):]
    if spec.endswith("ms"):
        return int(spec[:-2])
    if spec.endswith("s"):
        return int(spec[:-1]) * 1000
    raise _DriveFailed("bad WAIT symbol %r" % sym)


def _ctx_set(ctx):
    # Some findings are only reachable under a particular AMF configuration -- e.g.
    # nas_context.preferred_int_algo=0 makes the core select NIA0, without which "the UE
    # accepts unauthenticated 5GMM" cannot even be provoked.  That is a property of the
    # run, not of the message bytes, so a .bsfz cannot carry it.
    spec = os.environ.get("RALPH_BS_CTX_SET")
    if not spec:
        return
    for item in spec.split(","):
        if not item.strip():
            continue
        path, _, val = item.partition("=")
        obj = ctx
        parts = path.strip().split(".")
        for p in parts[:-1]:
            obj = getattr(obj, p)
        setattr(obj, parts[-1], int(val, 0))
        print("ue_drive: ctx override %s=%s" % (path.strip(), val))


class _BasescopeController:
    """BaseSCOPE's network side, in-process: it is the gNB+AMF the UE is talking to.

    Owns the NRContext -- keys, COUNTs, identifiers, negotiated algorithms -- and with it
    builds the DL messages and absorbs the UE's UL to keep that state true.  Backed by
    trace-replayer.
    """

    def __init__(self):
        cfg = os.environ["RALPH_UE_CFG"]
        import ueplay.trace_lib as tl
        from NR.RRC.handler import handle_ul_rrc
        from config.trace_cfg import JmpTraceConfig
        from NR.NAS.SM.context_fill import fill_nas_sm
        from NR.NAS.MM.context_fill import fill_nas_mm, plug_sm_and_encrypt
        from NR.RRC.context_fill import fill_rrc

        self._ctx = tl.create_nr_context(cfg)
        _ctx_set(self._ctx)
        self._ctx.generate_nas_context_keys()
        self._build = tl.build_pack_rec
        self._handle = handle_ul_rrc
        self._Msg = JmpTraceConfig.Message
        self._fill_nas_sm = fill_nas_sm
        self._fill_nas_mm = fill_nas_mm
        self._plug = plug_sm_and_encrypt
        self._fill_rrc = fill_rrc
    def build_dl(self, sym):
        """Build the message a symbol names, entirely from the context."""
        msg_def = self._Msg.from_str(sym)
        pdu, ch, _ = self._build(self._ctx, msg_def)
        return bytes(pdu), (DL_DCCH if ch is None else int(ch))

    def dl_context_fill(self, smsg, ctx_bits):
        """Build a DL message from a seed's CLEARTEXT layers, filled from the context.

        The seed supplies structure and payload; everything the UE would reject us for
        getting wrong -- NAS COUNT, integrity MAC, ciphering, identifiers -- comes from the
        live context here.  There is deliberately no verbatim-NAS path: replaying a
        captured MAC/COUNT only ever produces integrity rejects, never NAS coverage.

        Returns (pdu, channel).
        """
        def _b(i):
            return bool(ctx_bits[i]) if i < len(ctx_bits) else False

        oc = {"mod_any": _b(0), "mod_eap": _b(1), "mod_auth": _b(2),
              "mod_reg": _b(3), "mod_dereg": _b(4)}
        rrc, mm, sm, trunc, ch = smsg.rrc, smsg.nas_mm, smsg.nas_sm, smsg.trunc, smsg.rrc_ch
        sm_bytes, mm_bytes = sm, b""

        # A stage that throws falls back to the seed's captured bytes: an exec must never
        # abort.  For a secured message that means a stale MAC and a certain reject, so the
        # fallback is logged -- silence made "always throws" look like "always works".
        def _fell_back(stage, e):
            if DEBUG:
                print("ue_drive: dl_context_fill %s FELL BACK to captured bytes: %r" % (stage, e))

        if sm:
            try:
                sm = self._fill_nas_sm(self._ctx, sm, **oc) or sm_bytes
            except Exception as e:
                _fell_back("fill_nas_sm", e)
                sm = sm_bytes
        if mm:
            try:
                mm_msg, sec_hdr = self._fill_nas_mm(self._ctx, mm, **oc)
                mm_bytes, _ = self._plug(self._ctx, mm_msg, sm, sec_hdr)
                if trunc >= 2 and len(mm_bytes) >= 5:
                    mm_bytes = mm_bytes[:-5]
            except Exception as e:
                _fell_back("fill_nas_mm/plug", e)
                mm_bytes = mm
        try:
            final_rrc, _ = self._fill_rrc(self._ctx, ch, rrc, mm_bytes, **oc)
        except Exception as e:
            _fell_back("fill_rrc", e)
            final_rrc = rrc
        if trunc == 1 and len(final_rrc) >= 5:
            final_rrc = final_rrc[:-5]
        return bytes(final_rrc), int(ch)

    def ul_full(self, ch, pdu):
        """Feed one UL PDU back in: updates the context AND returns (name, rrc, nas).

        Load-bearing, not just reporting -- without it the context never learns the UE's
        real security caps from RegistrationRequest, so our SMC echoes defaults and the UE
        rejects it with UE_SECURITY_CAP_MISMATCH.
        """
        try:
            return self._handle(self._ctx, bytes(pdu), int(ch))
        except Exception as e:
            return ("UL?(%s)" % type(e).__name__, None, None)

class _MockController:
    """No pycrate, no crypto -- for smoke-testing the forkserver plumbing alone."""

    def build_dl(self, sym):
        return (b"\x00" + sym.encode()[:31], DL_DCCH)

    def ul_full(self, ch, pdu):
        return ("UL-ch%d-%dB" % (ch, len(pdu)), None, None)


def _load_controller():
    if MOCK:
        print("ue_drive: MOCK controller")
        return _MockController()
    return _BasescopeController()


def _reactive_boot(ctrl):
    """Drive BOOT_SEQ in the forkserver PARENT, so every child starts from that state."""
    ue_bridge.pump()
    if not BOOT_SEQ:
        return
    seq = _read_symbols(BOOT_SEQ)
    for raw in seq:
        for sym in _expand(raw):
            if sym.startswith("WAIT-"):
                ue_bridge.clock_warp(_parse_wait_ms(sym))
            else:
                pdu, ch = ctrl.build_dl(sym)
                ue_bridge.inject_dl(pdu, ch)
            ue_bridge.pump()
            names = [ctrl.ul_full(ch, pdu)[0] for (ch, pdu) in ue_bridge.drain_ul()]
            st = ue_bridge.drain_states()
            print("  boot %-58s -> UL=%s states=%s" % (sym, names or "EPSILON", st or "-"))
    print("ue_drive: reactive boot done (%d symbols), vtime=%d"
          % (len(seq), ue_bridge.vtime_ms()))


def _seed_msg(seed, index):
    """The seed's entry for word position `index`, or None to build from the context."""
    if seed is None or index >= len(seed.messages):
        return None
    smsg = seed.messages[index]
    if smsg is not None and (smsg.name or "").startswith("WAIT-"):
        return None
    return smsg


def _build_dl(ctrl, sym, index, seed):
    """Build the one message to send for this entry.  Exactly one encoder runs.

    That matters: encoding a secured message advances the DL NAS COUNT, so building a
    message we then discard burns a count the UE never sees.  It mostly just skips a
    number (the UE re-derives COUNT from the SQN byte we send), but not for the
    SecurityModeCommand installing a NEW security context -- 33.501 5.4.2.3 has the UE
    check that MAC against its own downlinkCount and then 0, never our SQN, so a skipped
    count is an unconditional integrity failure and no security context ever gets
    installed.  Hence the seed path returns early instead of overwriting a built message.
    """
    smsg = _seed_msg(seed, index)

    if smsg is not None and not smsg.rrc_only():
        try:
            return ctrl.dl_context_fill(smsg, seed.context)
        except Exception:
            pass                    # fall through to the context-only build

    try:
        pdu, ch = ctrl.build_dl(sym)
    except Exception as e:
        raise _DriveFailed("build_dl(%s): %r" % (sym, e))

    # RRC-only seed entry: a whole captured SDU, injected verbatim.  We still need the
    # build above -- for its channel, and because its COUNT is not being re-derived.
    if smsg is not None and smsg.rrc_only():
        sdu = smsg.rrc_sdu()
        if sdu is not None:
            pdu = bytes(sdu)
    return pdu, ch


def _drive(ctrl, sym, index, seed=None):
    """Drive one entry: warp the clock, or build + inject + pump.

    Returns (ul_msgs, states) -- ul_msgs is [(name, rrc, nas)], states the UE's FSM edges.
    Raises _DriveFailed if the entry could not be driven at all.
    """
    if sym.startswith("WAIT-"):
        ue_bridge.clock_warp(_parse_wait_ms(sym))
    else:
        pdu, ch = _build_dl(ctrl, sym, index, seed)
        ue_bridge.inject_dl(pdu, ch)
    ue_bridge.pump()
    ul_msgs = [ctrl.ul_full(ch, pdu) for (ch, pdu) in ue_bridge.drain_ul()]
    states = ue_bridge.drain_states()
    if DEBUG:
        print("ue_drive: DRIVE %-45s -> UL=%s"
              % (sym[:45], [m[0] for m in ul_msgs] or "EPSILON"))
    return ul_msgs, states


# =========================================================================== #
# LEARN -- one query per fork child; sequence in, answer out, both via files.
# =========================================================================== #

# Symbols the parent already drove, in the LEARNER's unexpanded vocabulary.  Learner-only:
# the fuzz path derives its skip set from BOOT_SEQ directly, so it cannot disagree with it.
# This one is a hand-written mirror of run_campaign.BOOT_SEQ and nothing checks that it
# still matches -- see the note in _run_one_query.
LEARNER_PREFORK = {"RRC-SIB1", "RRC-MIBSIB1", "RRC-Setup"}


def _out_sym(states, ul_names):
    ota = "+".join(ul_names) if ul_names else "EPSILON"
    if states:
        st = ";".join("%s:%s->%s" % (hex(t[0]), t[1], t[2]) for t in states)
        return "{%s} %s" % (st, ota)
    return ota


def _append_out(s):
    with open(OUTPUT, "a") as fh:
        fh.write(s + "\n")


def _read_promote():
    if not PROMOTE_FILE or not os.path.exists(PROMOTE_FILE):
        return None, None
    try:
        with open(PROMOTE_FILE) as fh:
            d = json.load(fh)
        return d.get("promote_at"), d.get("node_sock")
    except (OSError, ValueError):
        return None, None


def _run_one_query(ctrl):
    # Reassigned on a snapshot resume (a grandchild switches to its node's private
    # rundir), so these must be module-global for the switch to stick.
    global TRACE, OUTPUT, PROMOTE_FILE

    if OUTPUT:
        open(OUTPUT, "w").close()
    promote_at, node_sock = _read_promote()
    node_out_snap = None
    i = 0
    while True:
        # Re-read each turn: after a promote, a grandchild is handed a DIFFERENT (suffix)
        # trace in its node's rundir.  Flat learner => one pass over a fixed word.
        try:
            with open(TRACE) as fh:
                word = json.load(fh)
        except (OSError, ValueError):
            return NOINPUT

        # Park a node at promote_at, BEFORE driving symbol i, so its state is exactly the
        # prefix [0, promote_at) -- a COW snapshot the grandchild inherits.
        if node_sock is not None and promote_at == i:
            if OUTPUT and os.path.exists(OUTPUT):
                with open(OUTPUT) as fh:
                    node_out_snap = fh.read()
            ue_bridge.fork_promote(node_sock)
            # --- a grandchild resumes HERE (the node parent loops in fork_promote) ---
            nd = node_sock + ".d"
            os.makedirs(nd, exist_ok=True)
            TRACE = os.path.join(nd, "trace.json")
            OUTPUT = os.path.join(nd, "out.txt")
            PROMOTE_FILE = os.path.join(nd, "promote.json")
            promote_at, node_sock = _read_promote()   # this node's own deeper promote
            with open(OUTPUT, "w") as fh:
                fh.write(node_out_snap or "")         # prefix output; the suffix appends
            continue

        if i >= len(word):
            break
        sym = word[i]
        i += 1

        if sym in LEARNER_PREFORK:
            # Answer EPSILON without injecting: the parent already drove this, and the
            # learner needs one output per input symbol.  Skipping the LINE (rather than
            # the injection) would shift every later symbol's output back a slot, so a
            # shared prefix would disagree across words of different length -- a Mealy
            # causality break, surfacing as LearnLib's ConflictException.
            #
            # Two things this costs, both learner-only:
            #  - It is a CLAIM about what the parent did.  If LEARNER_PREFORK and
            #    run_campaign.BOOT_SEQ drift apart, the claim is false and the model is
            #    built on it silently -- nothing here can detect that.
            #  - It is position-independent, so a Setup in the MIDDLE of a word is skipped
            #    too.  The learner therefore cannot discover what a mid-session Setup does;
            #    the model always shows it as an EPSILON self-loop.
            _append_out(_out_sym([], []))
            continue

        try:
            ul_msgs, states = _drive(ctrl, sym, i - 1)
        except _DriveFailed:
            return ERROR
        _append_out(_out_sym(states, [m[0] for m in ul_msgs]))
    return OK


def run(rundir):
    ctrl = _load_controller()
    _reactive_boot(ctrl)
    print("ue_drive: milestone reached, entering forkserver")
    while True:
        ue_bridge.fork_child()
        code = _run_one_query(ctrl)
        ue_bridge.child_exit(code)


# =========================================================================== #
# FUZZ -- one AFL exec per fork child; the BSFZ seed on stdin is the whole input.
# =========================================================================== #

_FUZZ_CTRL = None
_FUZZ_WORD = None                  # fallback sequence, for an exec with no seed
_FUZZ_SKIP = frozenset()
_FUZZ_PREFIX = ()                  # state access sequence, driven per exec (RALPH_BS_PREFIX)


def init_fuzz():
    """Run ONCE in the forkserver parent, before __AFL_INIT()."""
    global _FUZZ_CTRL, _FUZZ_WORD, _FUZZ_SKIP, _FUZZ_PREFIX
    _FUZZ_CTRL = _load_controller()
    _FUZZ_SKIP = frozenset(x for raw in _read_symbols(BOOT_SEQ) for x in _expand(raw))
    _reactive_boot(_FUZZ_CTRL)     # empty BOOT_SEQ => just pump to pre-camp quiescence
    _FUZZ_WORD = [x for raw in _read_symbols(TRACE) for x in _expand(raw)]
    # NOT driven here: the prefix walks the UE into a state, and the forkserver parent is
    # shared by every exec, so walking it once would leak that state into all of them.
    _FUZZ_PREFIX = tuple(x for raw in _read_symbols(PREFIX) for x in _expand(raw))
    _bb_start()          # PARENT side: must precede __AFL_INIT(), which the C caller does next
    print("ue_drive: fuzz fork point (skip=%d), word=%d symbols, vtime=%d"
          % (len(_FUZZ_SKIP), len(_FUZZ_WORD), ue_bridge.vtime_ms()))


_BB_ON = False           # bb_init succeeded in the parent
_BB_T0 = 0               # ms at fork point, so queue times are campaign-relative


def _bb_start():
    """Arm out-of-band coverage.  PARENT only, before __AFL_INIT(): virgin bits are a
    MAP_SHARED mapping, so every exec child folds into the SAME map.  A private one would
    reset per fork and every exec would look like it discovered everything."""
    global _BB_ON, _BB_T0
    if not BLACK_BOX:
        return
    try:
        os.makedirs(BB_QUEUE, exist_ok=True)
    except OSError as e:
        print("ue_drive: black box DISABLED -- cannot create %s: %r" % (BB_QUEUE, e))
        return
    _BB_ON = bool(ue_bridge.bb_init(BB_CAP))
    _BB_T0 = int(time.time() * 1000)
    print("ue_drive: black box %s (cap=%d, queue=%s)"
          % ("ON" if _BB_ON else "FAILED", BB_CAP, BB_QUEUE))


def _bb_record(code):
    """Fold this exec into virgin bits and blind AFL.  Emits one EMPTY file per exec that
    found something, named exactly as analyze_fuzz.load_blackbox_series parses it:
        id:%06d,time:%d,hnb:%d,crash:%d,edges_found:%d
    (it reads only time: and edges_found:, from the NAME -- never the contents)."""
    if not _BB_ON:
        return
    try:
        # seq comes from a SHARED counter, not a Python global: this runs in the exec
        # child, so a local counter restarts at 0 every exec and every entry collides on
        # id:000000.
        hnb, edges, seq = ue_bridge.bb_finish()
        if not hnb:
            return
        name = "id:%06d,time:%d,hnb:%d,crash:%d,edges_found:%d" % (
            seq, int(time.time() * 1000) - _BB_T0, hnb,
            0 if code in (OK, None) else 1, edges)
        open(os.path.join(BB_QUEUE, name), "wb").close()
    except Exception as e:
        print("ue_drive: black box record failed: %r" % (e,))


def _seed_word(seed):
    """The seed's sequence.  gen_seeds emits one message per symbol (RRC-MIBSIB1 already
    split, WAIT-Ns kept as inert placeholders), each tagged with its name, so the names
    ARE the word and messages[i] belongs to word[i] by construction."""
    return [m.name for m in seed.messages]


def _fuzz_drive(ctrl, sym, index, seed):
    """_drive for a fuzz exec.  None on success, else an exit code."""
    try:
        _drive(ctrl, sym, index, seed)
    except _DriveFailed:
        return ERROR
    return None


def _drive_prefix(ctrl):
    """Walk the UE into a state before the seed's word runs.  None on success.

    The prefix is an access sequence out of the learned model, so it is the EXPERIMENT's
    setup, not part of the input under test -- two consequences, both deliberate:

      * content comes from the live context only (seed=None); a seed override belongs to
        the word, and its indices must not shift because of a prefix,
      * its verdict is not the exec's.  A walk that cannot be driven exits PREFIX_FAILED
        rather than ERROR.  A crash during the walk is of course unattributable either
        way -- that is what the walk-only control run is for.

    Prints the UE's own state vector (TRACK_ENUM var -> value) at the end of the walk: the
    model says which state this sequence should reach, and this is the only evidence of
    where the UE actually went.
    """
    state = {}
    for i, sym in enumerate(_FUZZ_PREFIX):
        try:
            _ul, states = _drive(ctrl, sym, i, None)
        except _DriveFailed:
            print("ue_drive: prefix FAILED at %d/%d (%s)" % (i + 1, len(_FUZZ_PREFIX), sym))
            return PREFIX_FAILED
        for t in states or ():
            state[hex(t[0])] = t[2]
    print("ue_drive: prefix done (%d symbols) state=%s"
          % (len(_FUZZ_PREFIX), json.dumps(state, sort_keys=True)))
    return None


def fuzz_one(data):
    # One wrapper so out-of-band coverage is folded in on EVERY exit path.  _fuzz_one has
    # several returns and it is the kind of thing that rots the moment another is added.
    code = _fuzz_one(data)
    _bb_record(code)
    return code


def _fuzz_one(data):
    ctrl = _FUZZ_CTRL
    if ctrl is None:
        return NOINPUT
    try:
        import basescope_content
        seed = basescope_content.parse(data) if data else None
    except Exception:
        seed = None

    if _FUZZ_PREFIX:
        code = _drive_prefix(ctrl)
        if code is not None:
            return code

    word = _seed_word(seed) if seed is not None else _FUZZ_WORD
    if not word:
        # A prefix with no word is the walk-only CONTROL run: it did what it was asked to.
        return OK if _FUZZ_PREFIX else NOINPUT

    if seed is not None and seed.mode == MODE_PREFIX_TARGET and NODES_DIR:
        return _fuzz_mode2(ctrl, word, seed, data)

    for i, sym in enumerate(word):
        if sym in _FUZZ_SKIP:
            continue
        code = _fuzz_drive(ctrl, sym, i, seed)
        if code is not None:
            return code
    return OK


# --------------------------------------------------------------------------- #
# MODE 2 (prefix + target) -- snapshot nodes.
#
# MODE_FULL replays the whole sequence every exec, so the deeper the interesting message
# the more budget goes on re-reaching it.  MODE_PREFIX_TARGET pays for a prefix ONCE: the
# first exec drives it and parks a node (a live process frozen at that state, listening on
# an AF_UNIX socket); later execs with the same prefix fork off that node and inject only
# the mutated target.  Keyed by the prefix symbols, so seeds sharing a prefix share a node.
# The node descends from the AFL forkserver parent, so it inherits the coverage shm and a
# grandchild's edges land in the map afl-fuzz reads.
# --------------------------------------------------------------------------- #
GO = b"\x00\x00\x00\x00"


def _prefix_key(seed):
    import hashlib
    names = [(m.name or "") for m in seed.messages[:-1]]
    return hashlib.sha1("\x00".join(names).encode("utf-8")).hexdigest()[:16]


def _read_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise OSError("node socket closed")
        buf += chunk
    return buf


def _node_run(sock_path, nodedir, data):
    """Fork one grandchild off the parked node, drive it, and RELAY its verdict.

    Never returns normally: the exec's result IS the grandchild's, so we reproduce it here
    -- including the death signal, or afl-fuzz would score a crash as a clean exit.
    """
    import signal as _signal
    import socket as _socket
    import struct as _struct

    os.makedirs(nodedir, exist_ok=True)
    with open(os.path.join(nodedir, "input.bsfz"), "wb") as fh:
        fh.write(data or b"")
    s = _socket.socket(_socket.AF_UNIX, _socket.SOCK_STREAM)
    s.settimeout(10.0)
    s.connect(sock_path)
    _read_exact(s, 4)                                   # hello from fs_loop
    s.sendall(GO)
    _read_exact(s, 4)                                   # grandchild pid
    status = _struct.unpack("i", _read_exact(s, 4))[0]  # raw wait(2) status
    s.close()
    if os.WIFSIGNALED(status):
        sig = os.WTERMSIG(status)
        _signal.signal(sig, _signal.SIG_DFL)
        os.kill(os.getpid(), sig)
    os._exit(os.WEXITSTATUS(status) if os.WIFEXITED(status) else ERROR)


def _fuzz_mode2(ctrl, word, seed, data):
    tgt = len(seed.messages) - 1        # gen_seeds guarantees this entry is a real target
    if tgt < 0:
        return NOINPUT
    sock = os.path.join(NODES_DIR, _prefix_key(seed) + ".sock")
    nodedir = sock + ".d"

    if os.path.exists(sock):            # HIT: resume, inject only the target
        try:
            _node_run(sock, nodedir, data)      # does not return
        except OSError:
            # A hit must NOT silently degrade into a re-mint: that exec would drive
            # prefix+target (many edges) while every other exec of the same input drives
            # only the target, and AFL would reject the input as unstable.
            try:
                os.unlink(sock)         # stale socket (node died) -> re-mint below
            except OSError:
                pass

    # MISS: drive this seed's own prefix, park a node here, then do the target inline.
    ue_bridge.map_detach()              # prefix edges must not appear in this exec's coverage
    try:
        for i, sym in enumerate(word):
            if i >= tgt or sym in _FUZZ_SKIP:
                continue
            code = _fuzz_drive(ctrl, sym, i, None)
            if code is not None:
                return code
    finally:
        ue_bridge.map_reattach()        # the node and its grandchildren inherit the REAL map

    os.makedirs(nodedir, exist_ok=True)
    if ue_bridge.mint_node(sock):
        # ---- resumed GRANDCHILD: one client, one target, then report to the node ----
        try:
            with open(os.path.join(nodedir, "input.bsfz"), "rb") as fh:
                blob = fh.read()
        except OSError:
            ue_bridge.child_exit(NOINPUT)
        try:
            import basescope_content
            sd = basescope_content.parse(blob) if blob else None
        except Exception:
            sd = None
        code = _fuzz_drive(ctrl, word[tgt], tgt, sd)
        _bb_record(code)          # child_exit() never returns, so record here
        ue_bridge.child_exit(OK if code is None else code)

    # ---- caller: node is parked; we are still at the prefix state ----
    code = _fuzz_drive(ctrl, word[tgt], tgt, seed)
    return OK if code is None else code
