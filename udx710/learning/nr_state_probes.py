"""state_probes.py -- harness2 Phase 1: the READ-ONLY NR state observation layer.

WHAT IT OBSERVES.  The NR/5G protocol state machines of the UNISOC image, and only
those: NR RRC + 5GMM(NGMM) + 5GSM(NGSM) + EAP, from `unisoc_states_nr.yaml`.  No
LTE, no 2G/3G, no superset file (DESIGN_SYMBOLS.md §9).

WHAT IT PRODUCES.  The FULL TRIPLE, per DESIGN_SYMBOLS.md §9 -- and one field more:

    (state_type, index, from, to)

`index` is not decoration.  One PC (set_nrrc_substate) writes TWELVE different
per-module NR RRC states, and one PC (ngsm_set_pdu_state) writes one state per PDU
session.  Without the index those collapse into a single symbol and the output
alphabet silently loses the resolution that makes it worth having.  For every other
hook the index is 0 and the record reads exactly as the design says.

HOW IT OBSERVES.  A breakpoint at the setter's STORE instruction: `old` is read out
of guest memory (the store has not executed yet), `new` out of the register being
stored.  Nothing is written, and no drain result may gate a send -- there is no
until_state() anywhere in harness2, deliberately (DESIGN_SYMBOLS.md §10).

THE TABLE IS THE YAML PLUS MEASUREMENT.  unisoc_states_nr.yaml gives the hook ids,
state_types, enums and confidence.  Its `hook.pc`/`old`/`new` fields are sometimes a
FUNCTION ENTRY with a symbolic address expression (`deref(0x91e3e448)+0x1bac`) rather
than the store itself.  Every one of those was disassembled and the store pc + the
register that carries the address + the register that carries the value were read off
the image; where the result disagrees with the yaml it is recorded in `note` below
and the MEASURED form is used.  The disagreements are real and were worth finding:

  * set_nrrc_substate's fields are u32 (`strd`), not the u16 the yaml records.  The
    GETTER reads a halfword, which is where the u16 came from; the store is a word.
  * eap_aka_state writes `r0 + 0x184`, not `*(r0) + 0x184` as `deref(r0)+0x184`
    reads -- r0 IS the aka context.
  * the EAP_SEND_RESPONSE node writer is at 0x903c2ea8; the yaml's 0x903c2ee8 is a
    `cmp r0,#3` (the printk verbosity test) in the same function.  Hooking the yaml
    pc would have observed nothing and the gap in the 3,4,5,_,7..12 sequence would
    have looked like the firmware simply not using that state.
  * the ngmm_* setters catalogued `when: entry` all copy their argument into r4 and
    store from there; hooking the store (and reading r4) is both simpler and exact.

WHAT IS NOT INSTALLED, AND WHY (nothing is quietly dropped):
  * nr_rrc_adapter_state (0x106).  The yaml itself carries `hook: {type: none}`:
    there is no scalar writer.  rra_get_state_for_nrrca SYNTHESISES the value from
    CB flag bits at +8/+0xc, so a watchpoint on those flags would report flag
    writes, not state transitions, and computing the state would mean re-running
    firmware logic in the harness.  Not faithfully observable; excluded.
  * eap_method_ret_state (0x403) and nr_rrc_adapter_state are the two `medium`
    confidence hooks.  MIN_CONF defaults to `high`, so 0x403 is excluded by
    default; RALPH_STATE_MIN_CONF=medium includes it.
"""
import os

# Canonicalize state_word() output (fold, dedup, lexicographic sort) so the symbol
# never depends on capture/interleaving order.  ON by default; RALPH_STATE_CANON=0
# keeps raw capture order (to validate the per-node clock re-base via snapshot_probe).
_STATE_CANON = os.environ.get('RALPH_STATE_CANON', '1') not in ('', '0')

# RALPH_STATE_RRC=1 re-adds the RRC-driven, pre-auth-churning cells (NR RRC main state
# and ngmm_conn_state) to sample().  OFF by default -- see sample() for the measured
# reason.  It exists so "with RRC vs without RRC" is an env var rather than a code edit.
_STATE_RRC = os.environ.get('RALPH_STATE_RRC', '0') not in ('', '0')

# RALPH_STATE_DROP=0x206,0x208,... removes those state types from sample() entirely.
# Exists because rebuilding the learner image to try one different annotation set costs
# ~40 minutes of QEMU build, and the whole question "which variables earn their place in
# the annotation" is answered by trying several.  Empty by default = drop nothing extra.
_STATE_DROP = frozenset(
    int(x, 0) for x in os.environ.get('RALPH_STATE_DROP', '').replace(';', ',').split(',')
    if x.strip())

# Address modes -- must match hw/arm/state_probes.h.
ADDR_ABS, ADDR_DEREF, ADDR_DEREF_IDX, ADDR_REG, ADDR_REG_DEREF, ADDR_SEL = range(6)
IDX_CONST, IDX_REG, IDX_STRIDE, IDX_MEM = range(4)

# set_nrrc_substate's live-field offsets, one per NRRC_STATE_TYPE (the setter's own
# switch 0..0xb).  Verified against the disassembly: every case is a `strd` pair, so
# the live field is a WORD even though the getter reads it as a halfword.
NRRC_STRUCT = 0x92BA67A4
NRRC_LIVE_OFF = [4, 8, 16, 24, 32, 40, 48, 60, 68, 76, 84, 88]
# CORRECTED from the firmware's own module-name table (see unisoc_states_nr.yaml
# nr_rrc_substate.notes).  Six of the twelve were wrong; in particular index 5 is the
# cell-SEARCH module and index 11 is SCG -- the old table had SCG at 5, so every
# "SCG" transition ever reported from index 5 was really a cell-search transition.
NRRC_MODULE = ["MAIN", "NULL", "IDLE", "INACTIVE", "CONN", "SRCH",
               "SIB", "MES", "CRH", "CFG", "ENG", "CONN_SCG"]


def _reg(pc, st, base_reg, off, new_reg, **kw):
    """A store `str <new_reg>, [<base_reg>, #off]` -- the common shape."""
    d = dict(pc=pc, state_type=st, addr_mode=ADDR_REG, a1=0, a2=off, a3=base_reg,
             width=4, new_reg=new_reg, gate_reg=-1, gate_val=0,
             idx_mode=IDX_CONST, i1=0, i2=0, i3=0)
    d.update(kw)
    return d


# --------------------------------------------------------------------------- #
# The probe table.  `id` matches unisoc_states_nr.yaml so the yaml stays the
# authority for enums/confidence and this file only carries WHERE to hook.
# --------------------------------------------------------------------------- #
PROBES = [
    # ---- NR RRC ---------------------------------------------------------- #
    # Both of these hook set_nrrc_substate's ENTRY (r0 = state_type, r1 = new), so
    # `old` comes out of memory before the store and `new` out of r1.  0x104 is the
    # main state, i.e. exactly the selector-0 case of 0x105; the yaml lists them as
    # two hooks and both are installed, with the duplicate resolved when the word is
    # built (see word() below) rather than by dropping a catalogued hook here.
    dict(id="nr_rrc_main_state", pc=0x8FBF5A9A, state_type=0x104,
         addr_mode=ADDR_SEL, a1=NRRC_STRUCT, a2=0, a3=0, width=4, new_reg=1,
         gate_reg=0, gate_val=0, idx_mode=IDX_CONST, i1=0, i2=0, i3=0,
         sel=NRRC_LIVE_OFF, conf="high",
         note="entry hook, gated on r0==0 (NRRC_STATE_TYPE main)"),
    dict(id="nr_rrc_substate", pc=0x8FBF5A9A, state_type=0x105,
         addr_mode=ADDR_SEL, a1=NRRC_STRUCT, a2=0, a3=0, width=4, new_reg=1,
         gate_reg=-1, gate_val=0, idx_mode=IDX_REG, i1=0, i2=0, i3=0,
         sel=NRRC_LIVE_OFF, conf="high",
         note="index = r0 = NRRC_STATE_TYPE; width 4 (strd), yaml says 2"),

    # ---- NAS 5GMM (NGMM).  All seven hooked at the STORE, address from the
    # register the setter already holds the control block in.  This is strictly
    # better than the yaml's `deref(0x91e3e448)+off`: same address, no pointer
    # chase, and it cannot fire before the block exists. -------------------- #
    _reg(0x8FF84008, 0x206, 1, 0x000, 4, id="ngmm_main_state", conf="high",
         note="ngmm_set_main_state store; yaml pc == this"),
    _reg(0x8FF8453C, 0x207, 0, 0x004, 4, id="ngmm_reg_sub_state", conf="high",
         note="ngmm_set_reg_sub_state store; yaml pc == this"),
    _reg(0x8FF84660, 0x208, 1, 0x008, 4, id="ngmm_dereg_sub_state", conf="high",
         note="ngmm_set_dereg_sub_state store; yaml pc == this"),
    _reg(0x8FF83C1E, 0x209, 0, 0x018, 4, id="ngmm_reg_status", conf="high",
         note="store inside ngmm_set_reg_status; yaml gave the entry 0x8ff83bf8"),
    _reg(0x8FF83CC6, 0x20A, 0, 0x01C, 4, id="ngmm_update_state", conf="high",
         note="store inside ngmm_set_update_state; yaml gave the entry 0x8ff83c9e"),
    _reg(0x9025D77E, 0x20B, 0, 0xBAC, 4, id="ngmm_conn_state", conf="high",
         note="r0 = CB+0x1000 here, so +0xbac == the yaml's CB+0x1bac"),
    _reg(0x8FF83BF2, 0x20C, 0, 0xF9C, 4, id="ngmm_sim_state", conf="high",
         note="store inside ngmm_set_sim_state; yaml gave the entry 0x8ff83bcc"),

    # ---- NAS 5GSM -------------------------------------------------------- #
    # index = the session's OWN pdu_session_id byte at ctx+0x12, which is what the
    # firmware's own trace prints ("pdu_session_id = %d").  The yaml's
    # (ctx - *0x92ca2190)/0x11f0 arithmetic would give the same number only if the
    # array base is populated; reading the id the firmware itself uses cannot be
    # wrong about which session this is.
    _reg(0x8F95327E, 0x304, 4, 0x000, 5, id="ngsm_pdu_session_state", conf="high",
         idx_mode=IDX_MEM, i1=0x12, i2=1, i3=4,
         note="ngsm_set_pdu_state store; index = *(u8)(ctx+0x12) = pdu_session_id. "
              "MEASURED WORKING: drb_ims gives hits=4 emits=4 same=0 bad=0, i.e. "
              "PDU[1] 0->1->2 and PDU[2] 0->1->2.  The hook was never the defect; "
              "see sample() -- the SNAPSHOT path had no 5GSM entry at all."),

    # ---- EAP peer state machine (RFC 4137 node) -------------------------- #
    # Hooked at the eleven pre_handle_for_state_X writers rather than at the
    # dispatcher: the dispatcher only READS the node, so `old` and `new` there are
    # the same value and it can never carry a transition.  The yaml says as much.
    _reg(0x903C3368, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_RECEIVED(3)"),
    _reg(0x903C3166, 0x400, 0, 0, 2, id="eap_peer_sm_state", conf="high",
         note="EAP_GET_METHOD(4)"),
    _reg(0x903C2F46, 0x400, 0, 0, 1, id="eap_peer_sm_state", conf="high",
         note="EAP_METHOD(5)"),
    _reg(0x903C2EA8, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_SEND_RESPONSE(6); yaml's 0x903c2ee8 is a cmp, not the store"),
    _reg(0x903C2B94, 0x400, 0, 0, 2, id="eap_peer_sm_state", conf="high",
         note="EAP_DISCARD(7)"),
    _reg(0x903C2AE4, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_IDENTITY(8)"),
    _reg(0x903C2A60, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_NOTIFICATION(9)"),
    _reg(0x903C2B4E, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_RETRANSMIT(10)"),
    _reg(0x903C2E20, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_SUCCESS(11)"),
    _reg(0x903C2D74, 0x400, 1, 0, 0, id="eap_peer_sm_state", conf="high",
         note="EAP_FAILURE(12)"),
    _reg(0x902FFCD2, 0x400, 2, 0, 1, id="eap_peer_sm_state", conf="high",
         note="EAP_IDLE(2), the no-transition-found fallback"),

    # ---- EAP SM_STEP decision (SM+0x18) ---------------------------------- #
    _reg(0x903C357E, 0x401, 0, 0x18, 1, id="eap_peer_sm_event", conf="high"),
    _reg(0x903C35A0, 0x401, 0, 0x18, 12, id="eap_peer_sm_event", conf="high",
         note="the only writer that stores from ip (r12)"),
    _reg(0x903C3438, 0x401, 1, 0x18, 0, id="eap_peer_sm_event", conf="high"),
    _reg(0x903C3486, 0x401, 0, 0x18, 1, id="eap_peer_sm_event", conf="high"),
    _reg(0x903C346E, 0x401, 0, 0x18, 1, id="eap_peer_sm_event", conf="high"),
    _reg(0x903C347A, 0x401, 0, 0x18, 1, id="eap_peer_sm_event", conf="high"),
    _reg(0x902FFCDA, 0x401, 0, 0x18, 1, id="eap_peer_sm_event", conf="high"),

    # ---- EAP-AKA' method state ------------------------------------------- #
    _reg(0x903A1CC6, 0x402, 4, 0x184, 6, id="eap_aka_method_state", conf="high",
         note="addr is r4+0x184 (r4 = arg0 = aka ctx), NOT *(r0)+0x184"),

    # ---- EAP method return struct (medium confidence) --------------------- #
    # index 0 = methodState (+4), index 1 = decision (+8).  0x903d118a is one `strd`
    # writing BOTH, so it carries two probes.
    _reg(0x903D118A, 0x403, 4, 0x4, 0, id="eap_method_ret_state", conf="medium",
         idx_mode=IDX_CONST, i1=0, note="strd r0,r1,[r4,#4]: methodState"),
    _reg(0x903D118A, 0x403, 4, 0x8, 1, id="eap_method_ret_state", conf="medium",
         idx_mode=IDX_CONST, i1=1, note="strd r0,r1,[r4,#4]: decision"),
    _reg(0x903D119C, 0x403, 4, 0x8, 0, id="eap_method_ret_state", conf="medium",
         idx_mode=IDX_CONST, i1=1, note="decision"),
    _reg(0x903D11AA, 0x403, 4, 0x4, 0, id="eap_method_ret_state", conf="medium",
         idx_mode=IDX_CONST, i1=0, note="methodState"),
    _reg(0x903D11B6, 0x403, 4, 0x4, 0, id="eap_method_ret_state", conf="medium",
         idx_mode=IDX_CONST, i1=0, note="methodState"),
]

# Catalogued in the yaml, deliberately NOT installed.  Stated, not dropped.
NOT_INSTALLED = {
    "nr_rrc_adapter_state":
        "yaml carries hook:{type:none} -- rra_get_state_for_nrrca SYNTHESISES the "
        "state from CB flag bits (+8/+0xc); there is no scalar writer, so any hook "
        "would report flag writes rather than state transitions",
}

CONF_RANK = {"low": 0, "medium": 1, "high": 2}

# --------------------------------------------------------------------------- #
# Enum names.  Purely for reading a trace back; the WORD is the numeric triple.
# --------------------------------------------------------------------------- #
ENUMS = {
    0x104: {0: "NULL", 1: "IDLE", 2: "INACTIVE", 3: "CONNECTED"},
    # 5GMM main state: the yaml pins only 0 = NGMM_NULL (it records 4 as
    # "REGISTERED-ish" and 5 merely as "seen").  The 24.501 names are deliberately
    # NOT written here -- a guessed label that reads like evidence is worse than a
    # number, and the raw value is what a trace is compared on anyway.
    # 5GMM main state, now PINNED EXACTLY from the image's ordered state-name block
    # (it used to record only 0, with 4 as "REGISTERED-ish" and 5 merely as "seen").
    # NOTE 4 == REGISTERED is the real "the UE registered" predicate -- see 0x209.
    0x206: {0: "NULL", 1: "REGISTERED_INITIATED", 2: "SERVICE_REQUEST_INITIATED",
            3: "DEREGISTERED_INITIATED", 4: "REGISTERED", 5: "DEREGISTERED",
            6: "MAX_NUM_STATE"},
    0x207: {0: "REG_NORMAL_SERVICE", 1: "REG_NON_ALLOWED_SERVICE",
            2: "REG_ATTEMPTING_REGISTRATION_UPDATE", 3: "REG_LIMITED_SERVICE",
            4: "REG_PLMN_SEARCH", 5: "REG_NO_CELL_AVAILABLE",
            6: "REG_UPDATE_NEEDED", 7: "MAX_NUM_SUBSTATE"},
    0x208: {0: "DEREG_NORMAL_SERVICE", 1: "DEREG_LIMITED_SERVICE",
            2: "DEREG_ATTEMPTING_REGISTRATION", 3: "DEREG_PLMN_SEARCH",
            4: "DEREG_NO_SUPI", 5: "DEREG_NO_CELL_AVAILABLE",
            6: "DEREG_ECALL_INACTIVE", 7: "DEREG_INITIAL_REGISTRATION_NEEDED",
            8: "MAX_NUM_SUBSTATE"},
    # NOT the 24.501 state machine -- the procedure / host-facing status.  See the
    # 0x209 note in unisoc_states_nr.yaml.
    0x209: {1: "REGISTERING", 2: "REGISTERED", 3: "EMERGENCY_REGISTERED",
            4: "DEREGISTERING", 5: "NOT_REGISTERED"},
    # NAS security algorithms (24.501 9.11.3.34).  0 == NULL == no security in force.
    0x20D: {0: "5G-IA0_NULL", 1: "128-5G-IA1", 2: "128-5G-IA2", 3: "128-5G-IA3"},
    0x20E: {0: "5G-EA0_NULL", 1: "128-5G-EA1", 2: "128-5G-EA2", 3: "128-5G-EA3"},
    0x304: {0: "INACTIVE", 1: "ACTIVE_PENDING", 2: "ACTIVE",
            3: "MODIFICATION_PENDING", 4: "INACTIVE_PENDING"},
    0x400: {0: "EAP_INITIALIZE", 1: "EAP_DISABLED", 2: "EAP_IDLE",
            3: "EAP_RECEIVED", 4: "EAP_GET_METHOD", 5: "EAP_METHOD",
            6: "EAP_SEND_RESPONSE", 7: "EAP_DISCARD", 8: "EAP_IDENTITY",
            9: "EAP_NOTIFICATION", 10: "EAP_RETRANSMIT", 11: "EAP_SUCCESS",
            12: "EAP_FAILURE"},
    0x402: {0: "AKA_CONTINUE", 1: "AKA_RESULT_SUCCESS", 2: "AKA_SUCCESS",
            3: "AKA_FAILURE"},
}

STATE_NAME = {
    0x104: "NRRC_MAIN", 0x105: "NRRC_SUB", 0x106: "NRRC_ADAPTER",
    0x206: "NGMM_MAIN", 0x207: "NGMM_REG_SUB", 0x208: "NGMM_DEREG_SUB",
    0x209: "NGMM_REG_STATUS", 0x20A: "NGMM_UPDATE", 0x20B: "NGMM_CONN",
    0x20C: "NGMM_SIM", 0x20D: "NGMM_SEC_INT", 0x20E: "NGMM_SEC_ENC",
    0x304: "NGSM_PDU", 0x400: "EAP_NODE",
    0x401: "EAP_EVENT", 0x402: "EAP_AKA", 0x403: "EAP_METHOD_RET",
}

_SPEC_ORDER = ("pc", "state_type", "addr_mode", "a1", "a2", "a3", "width",
               "new_reg", "gate_reg", "gate_val", "idx_mode", "i1", "i2", "i3")

# --------------------------------------------------------------------------- #
# BOUNDARY-SNAPSHOT sampling (DESIGN_SYMBOLS.md addendum).  Instead of rendering the
# ORDERED SEQUENCE of setter-ring records drained over a symbol's window, read the
# CURRENT VALUE of every state var directly from guest memory at the symbol boundary
# and diff it against the previous boundary's sample.  Rationale:
#   * The Mealy model says no input can be injected mid-window, so an intermediate
#     state (a transient A:x->y->x) is unreachable as an input/response and must not
#     split a symbol.  A boundary diff nets such a transient to nothing -- correct.
#   * The boundary MEMORY is deterministic: a fresh drive and a snapshot resume reach
#     byte-identical RAM at each quiesce boundary (proven via snapshot_probe: equal
#     ramhash+icount).  So the diff is deterministic too -- unlike the setter-ring
#     CAPTURE ORDER, which drains a timer-driven transient on a different tick phase
#     between the two paths and could catch one edge of a flap without its partner.
# Addresses come straight from unisoc_states_nr.yaml (fixed cell, or deref ptr+off).
_SAMPLE_NGMM = [(0x206, 0), (0x207, 4), (0x208, 8), (0x209, 0x18),
                (0x20A, 0x1C), (0x20B, 0x1BAC), (0x20C, 0xF9C),
                (0x20D, 0x1710), (0x20E, 0x1714)]   # NAS security context -- see below

# 0x20D / 0x20E nas security context -- NEW.  There was NO security-context hook at all
# before this, which is why "has the UE turned NAS security on yet?" was invisible to
# the learner even though it is the single most important pre/post-auth discriminator.
#
# THE STRUCT (static analysis of the image; VA = file_offset + 0x8f81fe00).  The NGMM CB
# holds four 0xC0-byte NAS security contexts:
#     CB+0x1704  CURRENT      <- the one in force; this is what we sample
#     CB+0x17D0  non-current native
#     CB+0x1890  backup
#     CB+0x1954  NEW/PENDING  <- built by ngmm_handle_sec_mode_cmd_hdlr
# and each context is laid out
#     +0x00 u8  present     +0x01 u8  ngKSI (7 == no key)
#     +0x04 u32 DL NAS COUNT    +0x08 u32 UL NAS COUNT
#     +0x0c u32 INTEGRITY algo  +0x10 u32 CIPHERING algo
#     +0x1c K_NAS_int   +0x3c K_NAS_enc   +0x9c K_AMF
# so CURRENT integrity = CB+0x1710 and CURRENT ciphering = CB+0x1714.
# Corroborated by the firmware's own "do I have a security context" predicate,
# ngmm_is_ksi_valid, which reads CB+0x1705 and tests (ngKSI & 7) != 7.
#
# INDEPENDENTLY MEASURED, and this is why the CURRENT context is sampled rather than
# the pending one: the NGMM CB was snapshotted at every input-symbol boundary of a
# drb_ims drive and diffed.  Within the `nas_smc` symbol's window, and no earlier one:
#     CB+0x1710  0 -> 2      CB+0x1714  0 -> 2     (current ctx algorithms)
#     CB+0x1954  0 -> 1      CB+0x1960/0x1964  0 -> 2   (pending ctx)
# 2 == 128-5G-IA2 / 128-5G-EA2, which matches the reference stream's SMC (NIA2).
#
# WHY SAMPLE AND NOT A STORE HOOK.  Promotion of pending -> current is a `memcpy` of
# 0xC0 bytes in ngmm_handle_smc_de_protect_data_cnf, not a `str`, so the moment the
# context actually takes force CANNOT be caught with the str-shaped probe the ring
# uses.  The boundary sampler has no such restriction -- it just reads the cell.  That
# makes this a variable the SNAPSHOT path can observe and the setter-ring path cannot,
# which is the opposite of the 5GSM case and worth knowing.
#
# SEMANTICS: 0 == 5G-IA0/5G-EA0 == NULL algorithm == no NAS security in force; non-zero
# == a real algorithm is installed.  "Security context active" is (0x20D != 0).
# MEASURED: 0 before the NAS SMC window, 2 after, stable thereafter.
# INFERRED: the 1/2/3 -> IA1/IA2/IA3 naming (24.501 9.11.3.34); the 0-vs-nonzero
# distinction that the harness actually depends on is measured, not inferred.
_SAMPLE_EAP = [(0x401, 0x18)]           # 0x400 is a DOUBLE deref -- see _eap_node()

# --------------------------------------------------------------------------- #
# 5GSM (0x304).  THE FIX FOR THE HEADLINE DEFECT.
#
# MEASURED, and the reason 5GSM was silent in every with-memory model so far: the
# learner runs with RALPH_STATE_SNAPSHOT=1, so the state half of every output symbol
# comes from sample() below -- NOT from the setter ring.  sample() had entries for
# NRRC, NGMM and EAP and NONE for 5GSM, so (0x304, *) could not appear no matter what
# the probe table said.  The ngsm_set_pdu_state probe was correct the whole time:
# armed against harness2/cases/drb_ims it reports hits=4 emits=4 same=0 bad=0 and the
# textbook sequence PDU[1] INACTIVE->ACTIVE_PENDING->ACTIVE, PDU[2] likewise.
#
# ADDRESSING, MEASURED (not inferred).  Reporting the probe's r4 as the record index
# on a live drb_ims drive gave ctx = 0x910A4F88 and 0x910A6178, and peeking the table
# at the same boundary gave:
#     *(0x92CA2190)     = 0x910A4F88   <- card 0's context array base
#     *(0x92CA2190 + 4) = 0x910C4E10   <- card 1
#     cid 0 @ 0x910A4F88 state=2 (ACTIVE)   id byte @+0x12 = 1
#     cid 1 @ 0x910A6178 state=2 (ACTIVE)   id byte @+0x12 = 2
#     cid 2..5 state=0 (INACTIVE)           id bytes 3..6
# so ctx(cid) == *(0x92CA2190 + card*4) + cid*0x11F0 exactly, state at +0, session id
# at +0x12.  That is the `percid` formula unisoc_states_nr.yaml already recorded --
# it was right, and it had simply never been wired into the snapshot path.
_NGSM_TBL = 0x92CA2190          # per-card table of PDU-session context arrays
_NGSM_STRIDE = 0x11F0           # MEASURED: 0x910A6178 - 0x910A4F88
_NGSM_ID_OFF = 0x12             # the session-id byte the firmware's own trace prints
_NGSM_MAX = 15                  # ngsm_get_context_by_cid rejects cid > 0xe, so 15 slots
                                # (0..14).  16 would read one slot PAST the array before
                                # the id self-check below could terminate the walk.


def _rd8(addr):
    import qemu_bridge
    try:
        return qemu_bridge.peek(addr, 1)[0]
    except Exception:
        return None


def _sample_ngsm(out, card=0):
    """(0x304, pdu_session_id) -> SM state, for every live context slot.

    WALKS UNTIL THE STRUCTURE STOPS MAKING SENSE rather than trusting a fixed count.
    Slot `cid` must carry session id `cid + 1` (MEASURED: ids 1..6 for cids 0..5); the
    first slot that does not ends the walk.  A fixed count would march off the end of
    the array into unrelated heap and invent transitions out of whatever lived there,
    which is exactly the failure mode this file elsewhere refuses to risk."""
    base = _deref(_NGSM_TBL + card * 4)
    if base is None:
        return
    for cid in range(_NGSM_MAX):
        a = base + cid * _NGSM_STRIDE
        sid = _rd8(a + _NGSM_ID_OFF)
        if sid != cid + 1:
            break
        v = _rd32(a)
        if v is not None:
            out[(0x304, sid)] = v & 0xFFFF


def _eap_node(out):
    """(0x400, 0) -> the RFC-4137 EAP peer node.

    DOUBLE deref, which is why this needs its own helper: the node is
    *(*(SM + 8)) per unisoc_states_nr.yaml, not *(SM + 0).  The old table read
    (0x400, 0) at SM+0 -- a different word entirely -- which is why 0x401 (SM+0x18,
    correctly addressed) moved 63 times in the 83,822-query model while 0x400 never
    moved at all."""
    sm = _deref(0x91E3E458)
    if sm is None:
        return
    node = _deref(sm + 8)
    if node is None:
        return
    v = _rd32(node)
    if v is not None:
        out[(0x400, 0)] = v & 0xFFFF


def _rd32(addr):
    import qemu_bridge
    import struct
    try:
        return struct.unpack("<I", qemu_bridge.peek(addr, 4))[0]
    except Exception:
        return None


def _deref(ptr):
    v = _rd32(ptr)
    return v if (v is not None and 0x80000000 <= v < 0x93000000) else None


def sample():
    """Current value of every directly-addressable NR-RRC/NGMM/EAP state var, as
    {(state_type, index): value}.  A var whose control block is not live yet is simply
    absent (its deref fails), so it contributes no transition until it exists."""
    out = {}
    # ---- NR RRC: OFF BY DEFAULT ------------------------------------------ #
    # WHY THE DEFAULT IS OFF, and this is the whole point of the rework.  Annotation
    # can only ever SPLIT states, so a variable that churns BEFORE the UE authenticates
    # spends the query budget subdividing the shallow region.  MEASURED on the two
    # reference models (auth/security edges dropped, BFS from s0):
    #     with_states    (annotated)  426 states =  389 pre-auth /  37 post-auth
    #     without_states (blind)      267 states =    4 pre-auth / 263 post-auth
    # The annotated model resolves SEVEN TIMES FEWER post-auth states than the blind
    # one.  RRC is the cause: 0x105's twelve-module multiplex alone was ~12,500 of the
    # transitions, essentially all of them cell-reselection / SIB / measurement churn
    # that happens long before authentication.  0x104 (main state) and 0x20B
    # (ngmm_conn_state, the single highest-firing variable at 4,775) are the same kind
    # of pre-auth RRC-driven churn one level up.
    # So the default annotation set is DEEP-ONLY.  RALPH_STATE_RRC=1 puts RRC main
    # state and ngmm_conn_state back, so the A/B is an env var and not a code edit.
    #
    # WHAT DROPPING RRC COSTS, stated rather than glossed: module 4 (NRRC_CONN) carries
    # the AS-security substates BEFORE_SEC_EST(129), WAIT_INTEGRITY_CHECK(130) and
    # WAIT_SEC_CFG(145).  Those are genuinely deep, so module 4 is the one worth adding
    # back if RRC detail is ever wanted again -- not the other eleven, and never the
    # full multiplex.
    if _STATE_RRC:
        v = _rd32(NRRC_STRUCT + NRRC_LIVE_OFF[0])
        if v is not None:
            out[(0x105, 0)] = v & 0xFFFF     # word() folds (0x105,0) -> 0x104
    b = _deref(0x91E3E448)
    if b is not None:
        for st, off in _SAMPLE_NGMM:
            if st == 0x20B and not _STATE_RRC:
                continue                     # ngmm_conn_state: RRC-driven pre-auth churn
            v = _rd32(b + off)
            if v is not None:
                out[(st, 0)] = v & 0xFFFF
    e = _deref(0x91E3E458)
    if e is not None:
        for st, off in _SAMPLE_EAP:
            v = _rd32(e + off)
            if v is not None:
                out[(st, 0)] = v & 0xFFFF
    _eap_node(out)
    _sample_ngsm(out)
    if _STATE_DROP:
        out = {k: v for k, v in out.items() if k[0] not in _STATE_DROP}
    return out


def delta_word(prev, cur):
    """Transitions half from two boundary snapshots: one triple per var whose value
    changed, rendered through the SAME fold+canonical path as word()."""
    recs = []
    for k in set(prev) | set(cur):
        a = prev.get(k)
        c = cur.get(k)
        if a is not None and c is not None and a != c:
            recs.append({"sym": (k[0], k[1], a, c)})
    return word(recs)


_installed = []          # probe_id -> the PROBES entry
_armed = False


def install(min_conf=None):
    """Install every probe at or above `min_conf` and arm them.  Idempotent.

    Returns (n_installed, n_skipped_by_confidence).  Safe to call when qemu_bridge
    has no state-probe surface (returns (0, 0)) so a peers run without the C support
    still boots.
    """
    global _armed
    if _armed:
        return len(_installed), 0
    try:
        import qemu_bridge
    except ImportError:
        return 0, 0
    if not hasattr(qemu_bridge, "state_probe_add"):
        return 0, 0

    want = CONF_RANK[min_conf or os.environ.get("RALPH_STATE_MIN_CONF", "high")]
    skipped = 0
    for p in PROBES:
        if CONF_RANK.get(p.get("conf", "high"), 2) < want:
            skipped += 1
            continue
        spec = [int(p[k]) for k in _SPEC_ORDER]
        pid = qemu_bridge.state_probe_add(spec, p.get("sel"))
        if pid < 0:
            continue
        while len(_installed) <= pid:
            _installed.append(None)
        _installed[pid] = p
    qemu_bridge.state_probes_arm()
    _armed = True
    return len(_installed), skipped


def probe(pid):
    return _installed[pid] if 0 <= pid < len(_installed) else None


def drain():
    """Take every transition observed since the last drain.

    A list of dicts; `sym` is the canonical output symbol.  READ-ONLY: nothing a
    case does may depend on this -- see DESIGN_SYMBOLS.md §10.
    """
    import qemu_bridge
    out = []
    while True:
        batch = qemu_bridge.state_drain()
        if not batch:
            break
        for st, pid, idx, frm, to, ic in batch:
            p = probe(pid) or {}
            out.append(dict(state_type=st, index=idx, frm=frm, to=to, icount=ic,
                            hook=p.get("id", "?"), sym=(st, idx, frm, to)))
        if len(batch) < 256:
            break
    return out


def reset():
    import qemu_bridge
    qemu_bridge.state_reset()


def dropped():
    import qemu_bridge
    return qemu_bridge.state_dropped()


def stats():
    """[(hook_id, pc, hits, emits, same, bad)] -- for the 'did every hook fire?'
    check.  A hook with hits == 0 has never been reached; a hook with bad > 0 could
    not resolve its address (null pointer or outside guest RAM) and reported nothing
    rather than inventing a transition."""
    import qemu_bridge
    rows = []
    for pid, p in enumerate(_installed):
        if p is None:
            continue
        s = qemu_bridge.state_stats(pid)
        if s is None:
            continue
        rows.append((p["id"], p["pc"], s[0], s[1], s[2], s[3]))
    return rows


# --------------------------------------------------------------------------- #
# Rendering
# --------------------------------------------------------------------------- #

def name(state_type, index, value):
    if state_type == 0x105:
        return ENUMS.get(0x104, {}).get(value, str(value))
    return ENUMS.get(state_type, {}).get(value, str(value))


def label(rec):
    st, idx = rec["state_type"], rec["index"]
    who = STATE_NAME.get(st, hex(st))
    if st == 0x105:
        who = "NRRC_" + (NRRC_MODULE[idx] if 0 <= idx < len(NRRC_MODULE)
                         else str(idx))
    elif st == 0x304:
        who = "NGSM_PDU[%d]" % idx
    elif st == 0x403:
        who += "[methodState]" if idx == 0 else "[decision]"
    return "%s %s->%s" % (who, name(st, idx, rec["frm"]), name(st, idx, rec["to"]))


def word(recs):
    """The transitions half of an output symbol: the triples, CANONICAL.

    The learner treats the transitions as an UNORDERED SET, so the symbol must not
    depend on the *capture* order.  The same prefix reached two ways (a fresh
    root-fork that drives every symbol, vs a snapshot resume that drives only the
    suffix) drains the timer-driven state records in a different INTERLEAVING -- the
    same set of triples, different order.  Rendering that in capture order made two
    equal state sets look like different symbols -> a spurious LearnLib
    ConflictException.  So render canonically: fold, dedup, lexicographically sort.

      * (0x105, index 0) IS (0x104, ...) -- the same store through the same PC,
        catalogued twice in the yaml.  It is folded onto 0x104 here instead of one
        of the two hooks being quietly left uninstalled.
      * exact duplicates collapse (the fold creates them; a set drops them).
      * sorted() gives one canonical order regardless of how the records arrived.
    """
    folded = []
    for r in recs:
        st, idx, frm, to = r["sym"]
        if st == 0x105 and idx == 0:
            st, idx = 0x104, 0
        folded.append((st, idx, frm, to))
    if _STATE_CANON:
        return tuple(sorted(set(folded)))
    # RALPH_STATE_CANON=0: keep CAPTURE order (collapse only consecutive dups).  Used to
    # VALIDATE the per-node clock re-base with snapshot_probe -- resume vs fresh must render
    # the same raw order iff the clock fix works; canonical sort would hide the difference.
    out = []
    for s in folded:
        if out and out[-1] == s:
            continue
        out.append(s)
    return tuple(out)
