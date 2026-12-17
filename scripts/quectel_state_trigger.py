#!/usr/bin/env python3
r"""In how many protocol states does each QUECTEL vector reproduce?

The QEMU-rehost twin of scripts/state_trigger.py.  Same question -- a curated crash
reproduces from ONE starting point, so how much of the protocol state space exposes it --
against a real baseband image instead of an open-source UE:

  * the learned state machine  --model, baked into the eval image as /impl/model.dot.
                               The STATE COUNT IS THE FILE'S, never a number written down
                               here.  The run prints it, and every count in the report is
                               out of it.
  * the findings               peers/pocs/basescope/craft.py -- 35 triaged vectors

For every state it drives a shortest access sequence out of the model, then delivers the
vector's bytes as the NEXT message, and asks whether the vector's own probe marker fired.

WHY THIS IS NOT run.sh.  peers/pocs/basescope/run.sh boots the guest per vector and
delivers at the ONE slot the crash was found at.  That answers "does it still reproduce",
which is the question already answered.  Here the delivery slot is the variable: the walk
puts the modem in a chosen state and the vector arrives there.

HOW A CELL RUNS.  A full guest boot per cell is not affordable at this scale (4264
cells); a fork is.  So this speaks the same fd 198/199 forkserver protocol as
learner/sul/qemu_sul_server.py: ONE boot per instance parked at the
basescope_drive milestone, then one FORK per cell.  Both per-cell inputs are re-read by
the child on every fork, which is what makes a parked boot reusable:

    RALPH_BS_TRACE        the walk -- a JSON word of BaseSCOPE symbol names
    RALPH_BS_FUZZ_INPUT   the trigger -- a BSFZ content override, re-read per fuzz_one
    (the override is UNNAMED, so it lands on the DEEPEST driven message -- the carrier
     appended after the walk.  RALPH_BS_FUZZ_AT is deliberately NOT used: the child
     inherits the parked boot's env, so a per-cell value could never reach it.)

THE FORK POINT IS THE MODEL'S s0.  basescope_drive forks at `phy:rrc_meas`, after the
reactive SIB1/Msg3/RRCSetup handshake -- a camped, RRC_CONNECTED modem.  That is exactly
what the model's s0 is (RRC-SIB1/RRC-Setup are EPSILON self-loops there), so a walk needs
no camping prefix and the camp symbols are never used as walk edges.

WHAT CANNOT BE MEASURED HERE, and it is a property of the model, not of this tool: the
`raw` vectors (bcch:sib1, ccch:rrc_setup) arrive BEFORE that fork point.  No state in a
model whose learner started from a camped modem can deliver them, so they are reported
separately rather than as 0-of-all-states.  Same shape as OAI 13_HOB in the sibling tool.

A VERDICT IS ONE RULE: A CRIT HOOK FIRED -> THE VECTOR REPRODUCED IN THAT STATE.  A crit
hook is the firmware's own fatal path -- ASSERT_FAILURE, SYS_FATAL, and the abort exception
handler every data abort runs through.  probe.c hooks those sites; with RALPH_CRIT_HOOKS armed
they also write a CRASH record to crash.txt.  Either counts, and nothing else is consulted:
not the vector's `expect` markers, not its `crit` string, not which assert it was, not whether
the site is one somebody has opinions about.

WHY THAT IS SOUND HERE, and it is measured rather than assumed FOR THE PASS IN FRONT OF YOU:
the report counts how many states took a fatal on a control and prints that, so the
justification is re-checked against the file in front of the reader, never quoted.
A modem fatal is not something this target does on its own, so a fatal after an injection is
the injection reproducing.

WHICH MAKES THE PROBE'S LINE CAP PART OF THE ORACLE, not a logging detail: probe.c stops
writing -- fatal sites included -- once a cell has spent its line budget, so a cut log cannot
be read as "no fatal".  The cap is set explicitly (--probe-cap, see PROBE_CAP), the cut is
recorded per cell, and a cut cell leaves the denominator instead of counting as a miss.

AND A FATAL IS SCORED BEFORE DELIVERY IS CHECKED, because a fatal is exactly the thing that
truncates a drive.  A cell that fired is a hit whatever its output word looks like; only a
cell that did NOT fire has to show it was a real chance to (see _tally).

CONTROLS, three per state (walk-only + one per carrier).  They are evidence and NOTHING ELSE
-- no control gates any cell, and no state is excluded on a control's account:

  * WALK-ONLY (vector="control"): the access sequence with no vector.  It says whether the
    walk drives at all -- the driver STOPS silently on a symbol it cannot build, and the
    signal is its own output word, one symbol out per symbol driven, so len(ul) < len(word).
    REPORTED, not enforced.  The same test is applied to each VECTOR cell in _tally, which
    is the one that matters: a cell answers for its own drive, not for some other cell's.
    (A `usable` set used to gate on this and was deleted -- it judged a vector cell by a
    control's drive status, sometimes a control for a carrier that vector never uses, and
    took the state away from all 25 vectors at once.  It could only lose data.)
  * WALK + BENIGN CARRIER (vector="control:<symbol>"): the same word a vector cell drives with
    the payload left out, so the driver builds the carrier's content itself.  This is what
    tells the reader whether a state dies on a clean message.  Reported, per state.
  * s0 (the empty walk) is the vector delivered at the fork point with nothing before it.  A
    key=no vector that does not reproduce there has had its meaning changed by the carrier
    choice, and its row is suspect; the report flags it.  A key=as/nas vector is SUPPOSED to
    stay quiet at s0 -- its precondition is a security context s0 does not have.

WHAT THE ORACLE DOES NOT DO IS NAME THE DEFECT, and that is a column, never a verdict.  Every
fatal is recorded with the site probe.c prints (msg/file/line, or the abort PC) plus the
bit-reader OOB-read count (VULN_MAPPING §F's OTA predictor), and report() lists per vector
which sites its hits landed on next to the sink craft.py claims.  Deciding what that means is
the writeup's job.  The first pass recorded only the marker NAME, which made it undecidable
from any tracked file, inst*/probe.log being gitignored.

USAGE (runs where the rehost tree is; no remote logic in here):

    quectel_state_trigger.py --rehost /path/to/qemu-quectel-rehost \
                             --model /path/to/model-latest.dot --out /path/to/outdir
    ... --instances 12          parallel parked boots (each wants ~3 cores)
    ... --vectors dcch-connctrl,dcch-srb3      a subset
    ... --states s0,s17,s5      a subset
    ... --probe-cap N           probe.c's per-cell line budget (see PROBE_CAP)
    ... --dry-run               print the plan, boot nothing
    ... --report-only           RE-SCORE and re-print from results.jsonl -- the verdict is
                                recomputed from each record's stored evidence, not read back
                                out of the boolean the run wrote

Needs pydot to read the learned model; the eval image has it.
"""
import argparse
import glob
import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from collections import OrderedDict, defaultdict

FORKSRV_FD = 198
GO = b"\x00\x00\x00\x00"

#: Skipped by basescope_drive (handled by the reactive boot BEFORE the fork), and inert
#: self-loops in the model, so never a walk edge.
CAMP = ("RRC-MIB", "RRC-SIB1", "RRC-MIBSIB1", "RRC-Setup")

#: vector kind -> the model-alphabet symbol that carries its bytes.  A vector's own `point`
#: names the slot it was FOUND at; after a walk the slot is wherever the walk ended, so
#: what the carrier has to supply is the right SDU SHAPE.
#:
#: WHICH LAYER a payload is delivered at is decided in payload_sdus, not here:
#:   * an `rrc*` payload goes in as the cleartext RRC SDU,
#:   * a `nas-prot` payload goes in at the driver's nas_mm layer, which protects it with the
#:     LIVE session keys and dl_sqn (basescope_drive's NAS-LAYER OVERRIDE branch).  That
#:     branch is wired: it re-nests the plaintext under the live NAS security context.
#:   * a plain `nas` payload goes in UNPROTECTED, wrapped in a DLInformationTransfer, in
#:     every state -- the transport its OTA reproducer uses (embed_peers._Shot.nas_tb:
#:     protect=False, as_security=False, at the pre-security slot).  See payload_sdus.
#:   * EXCEPT a multi-frame one, which the positional override rule cannot select at the NAS
#:     layer -- see payload_sdus, and the report says so per vector.
CARRIER = {
    "rrc":       "RRC-Reconfiguration",
    "rrc-sn3":   "RRC-Reconfiguration",
    "rrc-plain": "RRC-Reconfiguration",
    "nas":       "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
    "nas-prot":  "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
    "rrc-seq":   "RRC-Reconfiguration",
    "nas-seq":   "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
    # MIXED, and the entry here is only the FIRST frame's: nas-assmc is a protected DL NAS
    # message followed by a cleartext DL-DCCH RRC one, so no single symbol carries it.  The
    # per-frame carriers are chosen in build_cell; this entry makes the vector `drivable`
    # and picks the symbol its benign-carrier control uses.  See MIXED_KINDS.
    "nas-assmc": "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
}

#: Kinds whose stored payload is a framed MULTI-message blob `[n][id][len][payload]...`
#: (embed_peers._Shot.frames splits them the same way).
SEQ_KINDS = ("rrc-seq", "nas-seq", "nas-assmc")

#: Kinds whose payload is PLAINTEXT NAS that has to be security-wrapped at delivery IN EVERY
#: STATE.  Plain `nas` is not in here and must not be: its OTA reproducer delivers it
#: unprotected at the pre-security slot, so that is the transport its row measures.
#:
#: QST_PROT_PLAIN=1 sends them UNPROTECTED instead, and that is a real experiment rather
#: than a workaround.  Protecting them here CANNOT work: basescope_drive's own note records
#: that harness2 keys the inner NAS with K_NASINT_HW (the "000102 key world") while a
#: BaseSCOPE-driven session is the "d733" world, so the modem's NAS MAC check drops it --
#: measured before as bs16, and no (count, sec-header) pair fixes a key mismatch.  Sending
#: the same plaintext with SecHdr 0 asks the OTHER question: is the sink reachable with no
#: NAS security at all, which would make the finding STRONGER (no key), not weaker.
PROT_KINDS = () if os.environ.get("QST_PROT_PLAIN") else ("nas-prot", "nas-seq")

#: Kinds whose frames DO NOT ALL SIT AT THE SAME LAYER, so neither the positional rule (which
#: cannot select a NAS-bearing entry) nor the all-NAS named rule fits them.
#:
#: `nas-assmc` is X13: a PROTECTED RegistrationAccept that stores the 0x7A Extended Emergency
#: Number List, then a CLEARTEXT DL-DCCH AS SecurityModeCommand that makes the firmware
#: re-read it.  The order is the finding -- a normal attach sends its AS SMC before the
#: Registration Accept, when the 0x7A data does not exist yet -- so the two frames cannot be
#: collapsed into one layer without changing what the row measures.  Frame 0 goes in at the
#: driver's nas_mm layer (live keys, live dl_sqn, RALPH_BS_OV_SECHDR); frame 1 goes in as a
#: cleartext RRC SDU.  Both are selected BY NAME (rule 2), which accepts either shape.
#:
#: NOT in PROT_KINDS: that flag means "every frame is protected NAS", which is exactly the
#: thing that is false here, and payload_sdus would then hand the RRC frame to the NAS layer.
MIXED_KINDS = ("nas-assmc",)

#: RRC-layer carriers for the RRC frame of a MIXED payload, in preference order.  The override
#: replaces the whole cleartext RRC SDU, so a carrier contributes SHAPE and nothing else --
#: RRC-SecurityModeCommand is first because it is what the vector actually is, not because the
#: choice changes the bytes.  A pool is needed for the same reason NAS_CARRIERS is one: rule 2
#: is a SUBSTRING match, so a symbol that already occurs in this state's walk would hijack the
#: override to an earlier state.
#: RRC-SecurityModeCommand IS DELIBERATELY NOT IN HERE, even though the frame it carries IS
#: a SecurityModeCommand.  basescope_drive decides `is_as_smc` from the CARRIER SYMBOL's
#: name, and that branch re-derives the AS keys and restarts AS security as if this were the
#: FIRST SMC of the connection.  X13 needs the opposite: a SECOND SMC arriving on an ALREADY
#: ACTIVE context, which is the `elif as_active` branch (NIA2 over the live keys).  The
#: override replaces the whole cleartext SDU either way, so the carrier contributes the slot
#: and the security state -- and only a non-SMC symbol gives the right one.
#: The BENIGN message driven AFTER a mixed payload's trigger, so a DELAYED fault has
#: something to land on.  ConfigurationUpdateCommand first because that is the message the
#: working reproducer's own boot sends next.
TAIL_CARRIERS = (
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand2",
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand0",
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand4",
    "RRC-DLInformationTransfer-MM-5GMMStatus2",
)

RRC_CARRIERS = (
    # SMC FIRST AFTER ALL.  The `is_as_smc` branch re-derives the AS keys -- which is wrong
    # for a SECOND SMC on an active context, but RIGHT in a state whose walk never activated
    # AS security, and those are the only states in this model where X13's NAS precondition
    # survives (see the coverage note in build_mixed_cell).  pick_carriers skips it when the
    # walk already contains it, which is exactly the case where the other symbols are right.
    "RRC-SecurityModeCommand",
    "RRC-UECapabilityReq",
    "RRC-UEInformationReq",
    "RRC-Reconfiguration",
)

#: THE DL NAS COUNT is NOT scanned, and does not need to be: a `nas-prot` payload goes into
#: the override's nas_mm layer and the DRIVER protects it with the live k_nas_int/k_nas_enc
#: at the live dl_sqn (basescope_drive's NAS-layer branch), so the count the walk left behind
#: is the count that gets used.  Scanning it from out here cannot work -- the count is not
#: observable and a wrong (count, sec-header) pair is dropped by the sequence/MAC check
#: before any decoder runs.  RALPH_BS_OV_SECHDR (driver-side, default 2) is the one knob.

#: THE PROBE'S LINE CAP, and it is a correctness knob, not a disk-space one.
#:
#: probe.c opens with `static unsigned long cap = 20000, lines;` and vcpu_insn_exec starts
#: `if (lines > cap) return;` -- BEFORE the switch that dispatches to crit().  So once a
#: cell has printed 20 000 lines, ASSERT_FAILURE / SYS_FATAL / ABORT-PC stop being logged,
#: and a fatal that is not logged is scored `fired=False` by the one rule this tool has.
#: `lines` is process state inherited through the fork, so the budget is per CELL, minus
#: whatever the parked boot already spent (16 lines here).
#:
#: probe.c's own default is reachable: a cell that drives the bit reader into its
#: GUARD-DEFEATED loop prints tens of thousands of lines, so the budget has to clear that or
#: the cell is silenced mid-loop and scores fired=False with no `sites`.
#:
#: GUARD-DEFEATED is the only high-volume site with no per-site gate of its own (CHK-CURSOR
#: stops at 12, NAS-MSG at 24, PDCP-CP at 20), so it is what exhausts the budget.
#:
#: The value is a compromise and it is deliberate: high enough that nothing observed comes
#: near it, bounded so a genuinely unbounded loop cannot fill the disk (~110 B/line, so
#: ~110 MB for one runaway cell).  Truncation is also RECORDED per cell now -- `probe_lines`
#: plus a `truncated` flag -- so if this is ever hit again it is visible as a
#: non-measurement instead of as a negative.
PROBE_CAP = 1000000

#: HOW LONG THE GUEST KEEPS RUNNING AFTER THE TRIGGER.  A crash oracle needs this; a
#: membership-query learner does not, and the driver's default is the learner's.
#:
#: basescope_drive ends every drive with a tail pump:
#:
#:     tail = int(os.environ.get("RALPH_BS_TAIL", "0" if _OUTPUT_FILE else "18000"))
#:     while left > 0: yield from ctx.advance(quanta=min(step, left)); left -= adv
#:
#: `_OUTPUT_FILE` is RALPH_BS_OUTPUT, which THIS TOOL ALWAYS SETS -- it is how the driven
#: word is read back, and the delivery check depends on it.  So the default here is 0: the
#: loop never runs and the guest stops advancing the moment the last message is processed.
#: The driver's own comment says why that is right for the learner ("the output word is
#: already closed above, so the tail pump is pure dead time, ~18k quanta/query") and it is
#: exactly wrong for a fatal oracle.
#:
#: A FATAL IS NOT ALWAYS SYNCHRONOUS WITH THE MESSAGE THAT CAUSES IT: a payload that
#: corrupts an allocator structure raises SYS_FATAL at the NEXT allocation, which the guest
#: has to keep running to reach.  With no tail there is no next allocation, and a fatal that
#: is never reached is indistinguishable from a vector that reproduces in no state.
#:
#: THE DEFAULT IS 0, AND THE COST OF ANYTHING ELSE LANDS ON THE CELLS THAT MATTER.  The pump
#: runs after the drive whether or not the modem survived it, so a cell that took a fatal
#: pays it in full: ~27s against ~4.3s for a cell that did not.  Measured mid-pass, still in
#: the control phase, those cells were 13% of the count and 47% of the CPU-seconds -- and the
#: vector phase is where fatals are common, so the ratio only gets worse.
#:
#: No verdict measured so far has depended on the pump: the vector it was added for fires
#: identically at 0 and at 18000, being blocked on delivery rather than on time.
#:
#: The value is still PASSED rather than left unset, because popping RALPH_BS_TAIL does not
#: restore a neutral default -- it selects the driver's learner default -- so the pump stays a
#: number this tool chooses.  --tail raises it for a vector whose fatal really is delayed.
TAIL_QUANTA = 0

#: How many times a worker re-boots its instance before giving up on it.  A QEMU that dies
#: mid-queue used to end that worker, and with it every cell it had not reached yet -- so a
#: pass could stop measuring most of the matrix and still print a report that looked whole.
BOOT_TRIES = 4

#: The probe's own marker lines.  A vector's expect[] entries are prefixes of these.
#: `_` and lowercase ARE part of a marker name (BASESCOPE DL_SCH_parse, ASSERT_FAILURE2), so
#: the class cannot stop at the first underscore or every such name truncates.
_MARKER = re.compile(r"BASESCOPE [A-Z][A-Za-z0-9_-]*(?:=0x[0-9a-f]+)?")
#: A MODEM FATAL, with the site that identifies it.  probe.c:crit() prints msg/file/line for
#: every assert and SYS_FATAL; the abort wrapper prints the faulting PC.  Both are recorded
#: per cell so a row can be attributed AFTER the run -- the previous version kept only the
#: marker NAME, so nothing in results.jsonl could say WHICH assert a "BASESCOPE CRIT" was.
_CRIT = re.compile(r'BASESCOPE CRIT (\S+) msg="(.*?)" file="(.*?)" line=(\d+)')
_ABORT = re.compile(r"BASESCOPE ABORT-PC=(0x[0-9a-f]+)")

#: ASSERTS THE HARNESS ITSELF CAUSES, and which therefore say nothing about any payload.
#:
#: nr_pdcp_tx.c:1104 is  ASSERT(TRUE == SKL_LINKED_LIST_IS_EMPTY(served_sdu_linked_list_ptr))
#: in nr_pdcp_tx_cmd_srb_configure: the peer's reactive RLC ack DELIBERATELY LAGS ONE SDU
#: (nrphy_peer._maybe_reactive_ack -- "acking count-1 leaves the current SN in the TX buffer
#: so the MAC can transmit it"), so something is always on that list, and any injected message
#: that reconfigures SRB1 trips it.  smp.c:167 (ASSERT_FAILURE 0) is the sibling core halting
#: after it, so the two always appear together.
#:
#: MEASURED, on model-007: the walk ALONE trips it in 8/286 states, walk + one benign carrier
#: in 9-11/286, but walk + ANY injected payload in 153/286 -- and five unrelated vectors
#: report these exact sites in exactly those states, at identical counts.  Left in the oracle
#: it is a 53% false-positive floor that swallows most rows; the shipped negative control
#: dcch-allocfail scores 153/286 on it and 8/286 without it.
#:
#: Ignored for the VERDICT only.  Every fatal is still recorded per cell, so the attribution
#: table below still prints these sites and a reader can see they happened.
HARNESS_SITES = ("nr_pdcp_tx.c:1104", "smp.c:167")


def _real_fatals(r):
    """This cell's fatals, minus the ones the harness causes (HARNESS_SITES)."""
    out = []
    for f in (r.get("fatals") or []):
        site = f[0] if isinstance(f, (list, tuple)) and f else str(f)
        if not any(h in site for h in HARNESS_SITES):
            out.append(f)
    return out
#: Bit-reader OOB reads in this cell.  RECORDED, never scored: VULN_MAPPING §F uses this
#: counter to predict whether a crash reproduces over the air (0 = the lethal value was in the
#: payload, >=1 = it came off a wild cursor).  That is a question for the writeup, not for the
#: oracle here, so the number goes in the record and nothing in this file reads it.
_OOB_READ = re.compile(r"BASESCOPE BITREADER-OOB")


# =========================================================================== #
# MODEL
# =========================================================================== #

def _dequote(v):
    """pydot hands attribute values back with their DOT quoting intact."""
    if v is None:
        return None
    v = str(v)
    if len(v) >= 2 and v[0] == '"' and v[-1] == '"':
        v = v[1:-1].replace('\\"', '"').replace("\\\n", "").replace("\\\\", "\\")
    return v


def parse_model(path):
    """(initial, {src: [(input, dst, output), ...]}) from a learned Mealy DOT.

    THE DOT IS PARSED BY A DOT PARSER (pydot), not by a line regex.  The regex this
    replaced matched `src -> dst [label="in / out"];` anchored to a whole line and SKIPPED
    everything else in silence, which is the wrong failure mode for the one input that
    decides which states exist: a statement wrapped over two lines, a quoted node id, a
    second attribute beside `label`, an edge chain `a -> b -> c`, or an edge inside a
    subgraph all parse as valid DOT and would simply have vanished from the model -- and a
    state that vanishes is not an error here, it is a smaller denominator.

    ORDER, because BFS in access_sequences breaks ties by DOT edge order and the walks are
    the experiment.  pydot does NOT hand back raw file order: it groups parallel edges by
    (source, destination), so the list is "each DESTINATION in the order the file first
    mentions it, then that pair's parallel edges in file order".  That is exactly the order
    BFS reads -- it only ever uses the first edge that reaches a not-yet-seen destination,
    and for every source that edge is the same one under both orderings.  Checked, not
    argued: the access sequences this produces are identical to the previous parser's, and
    to the `states` of the plan.json the measured run used.

    THE INITIAL STATE is the LearnLib/AutomataLib export convention: an invisible marker
    node (`__start0 [shape=none label=""]`) with a single UNLABELLED edge into the root.
    So it is read off the graph -- an unlabelled edge whose source has no outgoing labelled
    edge -- rather than off the node's name.  If a model has no such edge, `s0` is the root
    by construction of the learner.
    """
    try:
        import pydot
    except ImportError:
        sys.exit("this needs pydot to read the learned model (pip install pydot).\n"
                 "  `make state-trigger-quectel` runs in an image that has it; on a bare\n"
                 "  host, install it rather than hand-parsing %s." % path)
    graphs = pydot.graph_from_dot_file(path)
    if not graphs:
        sys.exit("%s: not a DOT graph" % path)
    edges, labelled, unlabelled = OrderedDict(), set(), []
    for e in graphs[0].get_edges():
        src, dst = _dequote(e.get_source()), _dequote(e.get_destination())
        label = _dequote(e.get("label"))
        if label is None:
            unlabelled.append((src, dst))       # a start marker, or a decoration
            continue
        # A Mealy edge label is `input / output`.  Split at the FIRST separator: an input
        # symbol never contains one, an OUTPUT does -- 17 edges of this model carry
        # `ULInformationTransfer[ULNASTransport/PduSessionEstablishmentRequest]`, and
        # splitting at the last would move half the output into the alphabet.
        inp, sep, out = label.partition("/")
        if not sep:
            raise ValueError("%s: edge %s -> %s has label %r, which is not a Mealy "
                             "`input / output` pair" % (path, src, dst, label))
        labelled.add(src)
        edges.setdefault(src, []).append((inp.strip(), dst, out.strip()))
    initial = next((dst for src, dst in unlabelled if src not in labelled), None)
    for src, _dst in unlabelled:
        edges.pop(src, None)                    # the marker node is not a state
    if initial is None:
        initial = "s0"          # no start marker in the export; s0 is the learner's root
    return initial, edges


def access_sequences(initial, edges):
    """state -> shortest input word from `initial`.  BFS, DOT edge order, no camp edges."""
    seqs, queue = {initial: []}, [initial]
    while queue:
        cur = queue.pop(0)
        for inp, dst, _out in edges.get(cur, ()):
            if dst in seqs or dst == cur or inp in CAMP:
                continue
            seqs[dst] = seqs[cur] + [inp]
            queue.append(dst)
    return seqs


# =========================================================================== #
# CELLS
# =========================================================================== #

#: Where the vector -> paper-row join lives.  Not duplicated in here: VULN_MAPPING.md is the
#: authority, vuln_ids.json is its machine-readable form, and this only reads it.
_VULN_IDS = ("/impl/vuln_ids.json",                       # baked into the eval image
             os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "data", "3_crashes", "QUECTEL", "vuln_ids.json"))


def load_vuln_ids(path=None):
    """root cause -> {paper, section, desc}, or {} if the file is not around.

    KEYED ON ROOT CAUSE, so a vector inherits its paper ID through craft.Vector.site.  Three
    vectors share X2 and four share X11; a vector->ID table would have to be edited every time
    craft.py grows a sibling, and the sibling silently reporting no ID is exactly the confusion
    this is meant to remove.
    """
    for p in ([path] if path else _VULN_IDS):
        if p and os.path.exists(p):
            with open(p) as fh:
                return json.load(fh).get("by_root_cause", {})
    return {}


def paper_labels(VEC, ids):
    """vector name -> "X7" / "§C" / "?" -- the id its ROOT CAUSE carries in VULN_MAPPING.md."""
    out = {}
    for n, v in VEC.items():
        e = ids.get(v.site)
        out[n] = (e.get("paper") or "§" + e.get("section", "?")) if e else "?"
    return out


def lbl(v, paper):
    """"X7:dcch-connctrl" -- one format everywhere, so a name is never ambiguous alone."""
    return "%s:%s" % (paper.get(v, "?"), v) if paper else v


def load_vectors(rehost):
    sys.path.insert(0, os.path.join(rehost, "peers", "pocs", "basescope"))
    sys.path.insert(0, os.path.join(rehost, "harness2", "cases"))
    import craft
    return craft.VECTORS


def split_frames(blob):
    """`[n][id][len][payload]...` -> [payload, ...] -- embed_peers._Shot.frames()."""
    n, out, off = blob[0], [], 1
    for _ in range(n):
        ln = blob[off + 1]
        out.append(bytes(blob[off + 2:off + 2 + ln]))
        off += 2 + ln
    return out


def payload_sdus(vec, rehost):
    """(payloads, nas_layer) -- what to hand the driver, and at which layer.

    The driver re-frames PDCP/RLC/AS-security around whatever it gets, so the layer above
    is the part that has to be built here.  Three shapes:

      rrc*       the payload already IS an RRC SDU.               -> RRC layer
      nas        PLAINTEXT 5GMM, wrapped UNPROTECTED in a DLInformationTransfer.  -> RRC
      nas-prot   PLAINTEXT NAS handed to the driver's nas_mm layer, which protects it with
                 the LIVE k_nas_int/k_nas_enc at the live dl_sqn.  -> NAS layer
                 (Protecting it out here cannot work: these payloads travel with harness2's
                 K_NASINT_HW while a BaseSCOPE-driven session derives its own keys, so the
                 modem's MAC check drops them -- measured, and why the driver owns this.)

    THE TRANSPORT IS THE VECTOR'S, NOT THE WALK'S, and that is what makes the counts
    comparable.  Each vector is delivered the way its OTA reproducer delivers it -- kind
    `nas` through embed_peers._Shot.nas_tb (protect=False, as_security=False, pre-security
    slot), kind `nas-prot` through nas_prot_tb -- in EVERY state.  So a row answers one
    question, "in how many states does THIS message reproduce", and two rows in the same
    column answer the same one.

    A previous version picked the layer per state for kind `nas` (protected once the walk
    had done a NAS SMC, unprotected before), on the grounds that the modem drops unprotected
    5GMM after the SMC.  It does -- but that is the finding, not an obstacle to it: a state
    where the message cannot arrive is a state where the crash does not reproduce, which is
    exactly what this tool exists to count.  The rule also made X3 a union of two different
    experiments while X5, whose payload is equally plaintext 5GMM, stayed a single one, so
    their numbers would not be the same measurement.

    A MULTI-FRAME PROTECTED-NAS PAYLOAD IS DELIVERED PROTECTED, which took finding the right
    override rule rather than accepting the first one that did not work.  The obstacle was
    real: rule 3 (POSITIONAL) ends `return m if m.provides_rrc() else None`, and
    provides_rrc() is False the moment nas_mm is set, so a NAS-bearing entry at position i is
    silently inert.  A multi-frame payload sent that way has to fall back to PLAINTEXT NAS,
    a weaker precondition than the finding's, and then scores zero everywhere for a reason
    that is the transport rather than the firmware.

    But POSITIONAL is not the only rule that can reach a deep slot.  Rule 2 matches a message
    by NAME against the trace entry and it DOES accept a NAS-bearing message (the
    `m.provides_rrc() or m.nas_mm or m.nas_sm` test).  The reason naming was rejected before
    is sound but narrower than it looked: a name is a SUBSTRING match, and the carrier symbol
    also occurs INSIDE most walks, so one named override would land on the walk's first
    occurrence -- delivered from s0 however deep the row.

    The fix is to stop reusing one carrier.  Each frame gets its OWN carrier symbol, drawn
    from the DL-NAS carriers in the model alphabet and chosen so that no chosen symbol
    appears in -- or is a sanitised substring of -- this state's walk (see nas_carriers).
    Then each name matches exactly one entry, the one appended after the walk, and rule 2
    delivers frame i at carrier i on the NAS layer with the driver's live keys.

    Two things fall out that are worth having on their own: there is no padding, so the
    pull-ordinal alignment rule 3 needs does not apply, and the delivery is checkable from
    the record (`target` says deepest/nas-prot x N and `word` names the carriers).
    """
    sys.path.insert(0, os.path.join(rehost, "peers", "5gharness"))
    import rrc_dl
    parts = split_frames(vec.payload) if vec.kind in SEQ_KINDS else [bytes(vec.payload)]
    if not vec.kind.startswith("nas"):
        return parts, False
    # Frame count no longer decides this: a multi-frame payload reaches the NAS layer through
    # rule 2 (one named carrier per frame), not through the positional rule that cannot
    # select it.  So a protected-NAS kind goes in protected however many frames it has.
    if vec.kind in PROT_KINDS:
        return parts, True
    return [bytes(rrc_dl.build_dl_information_transfer(p, 0)) for p in parts], False


#: DL-NAS carriers, for a multi-frame protected-NAS payload that needs ONE CARRIER PER FRAME.
#:
#: All are DLInformationTransfer entries of the learned alphabet, so basescope_drive can
#: build each one itself (build_pack_rec) and the override only replaces its content.  The
#: trailing digit is the message's own security-header choice, which does NOT matter here:
#: the driver re-protects the plaintext with the live keys at RALPH_BS_OV_SECHDR, so the
#: carrier contributes the SDU shape and nothing else.
#:
#: Order is the preference order.  It starts with the single-frame carrier so a 1-frame
#: payload keeps exactly the delivery it had before this rule existed.
NAS_CARRIERS = (
    "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
    "RRC-DLInformationTransfer-MM-AuthenticationRequest2",
    "RRC-DLInformationTransfer-MM-AuthenticationRequest4",
    "RRC-DLInformationTransfer-MM-IdentityRequest0",
    "RRC-DLInformationTransfer-MM-IdentityRequest2",
    "RRC-DLInformationTransfer-MM-IdentityRequest4",
    "RRC-DLInformationTransfer-MM-5GMMStatus0",
    "RRC-DLInformationTransfer-MM-5GMMStatus2",
    "RRC-DLInformationTransfer-MM-5GMMStatus4",
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand0",
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand2",
    "RRC-DLInformationTransfer-MM-ConfigurationUpdateCommand4",
)


def _sanitize(s):
    """basescope_content._sanitize, byte for byte -- rule 2 compares these, so a different
    normalisation here would reason about a match the driver does not make."""
    return "".join(c for c in s.lower() if c.isalnum())


def pick_carriers(pool, walk, n, taken=()):
    """`n` distinct symbols FROM `pool` that rule 2 can target UNAMBIGUOUSLY after `walk`.

    `taken` are symbols already chosen for this cell from ANOTHER pool -- a mixed payload
    draws its NAS frame and its RRC frame from different pools, and the two must still not
    shadow each other.

    Rule 2 is a SUBSTRING match of the override's name against the trace entry, so a carrier
    is only usable if its sanitised name appears in exactly one entry of the finished word --
    the one appended after the walk.  Two ways that breaks, and both are excluded here:

      * the symbol occurs IN the walk, so the override would land on the walk's occurrence
        and the trigger would be delivered from an earlier state than the row claims;
      * the symbol's sanitised name is a SUBSTRING of some walk entry (or of another chosen
        carrier), which is the same failure with an extra step.

    Raises rather than falling back.  A silently wrong carrier is a cell that measures a
    different state than its name, which is precisely the class of bug this tool keeps
    finding in itself.
    """
    sw = [_sanitize(s) for s in walk]
    out = []
    for cand in pool:
        if len(out) == n:
            break
        sc = _sanitize(cand)
        if cand in walk or any(sc in e for e in sw):
            continue
        if any(sc in _sanitize(o) or _sanitize(o) in sc for o in list(out) + list(taken)):
            continue
        out.append(cand)
    if len(out) < n:
        raise RuntimeError(
            "need %d carriers that do not occur in the walk %s, found %d of %d in the pool "
            "%s -- add more alphabet symbols to it" % (n, walk, len(out), len(pool),
                                                       ", ".join(pool[:3]) + "..."))
    return out


def nas_carriers(walk, n):
    """The DL-NAS pool, for an all-protected-NAS multi-frame payload."""
    return pick_carriers(NAS_CARRIERS, walk, n)


def _is_pull(sym):
    """Does this walk symbol consume a PULL ordinal in the driver?

    basescope_drive bumps `_pull_ord` only AFTER build_pack_rec, and the camp / RRC-Setup /
    WAIT-N branches `continue` before that -- they occupy a word slot and no ordinal.  So the
    positional rule counts PULLS, not word entries, and padding per word entry would put
    every payload one slot late (and the deepest ones out of range, i.e. never delivered).
    No current walk contains such a symbol, which is exactly why this is worth pinning down
    in code rather than in a comment.
    """
    return not sym.startswith("WAIT-") and sym not in CAMP


def build_mixed_cell(vec, walk, rundir, rehost):
    """Write trace.json + ov.bsfz for a MIXED-LAYER vector (see MIXED_KINDS).  X13 is the
    only one today: a PROTECTED DL NAS RegistrationAccept, then a CLEARTEXT DL-DCCH AS
    SecurityModeCommand behind it.

    NEITHER of the two existing rules can express that.  The POSITIONAL rule (3) returns None
    for a NAS-bearing entry, so frame 0 would silently never be delivered; the all-NAS NAMED
    path hands every frame to the nas_mm layer, so frame 1 -- which is an RRC PDU, not a NAS
    one -- would be re-nested as 5GMM and decode as nothing.  Rule 2 (NAME is a substring of
    the trace entry) is the one that accepts EITHER shape (`m.provides_rrc() or m.nas_mm or
    m.nas_sm`), so each frame gets its own named carrier: frame 0 a DL-NAS one, frame 1 an
    RRC one, both absent from this state's walk so each name matches exactly the entry
    appended for it.

    ORDER IS THE FINDING, not a detail of the encoding.  The 0x7A data has to be STORED
    before the AS SecurityModeCommand re-reads it, and a normal attach sends its AS SMC
    first -- which is why the OTA reproducer needs a SECOND one, injected afterwards, and
    why this row is two appended messages rather than one.
    """
    import basescope_content as bc
    sys.path.insert(0, os.path.join(rehost, "peers", "5gharness"))
    import rrc_dl
    frames = split_frames(vec.payload)
    if len(frames) != 2:
        raise RuntimeError("%s: MIXED_KINDS expects [5GMM, cleartext RRC], got %d frames"
                           % (vec.name, len(frames)))
    nas_c = pick_carriers(NAS_CARRIERS, walk, 1)
    rrc_c = pick_carriers(RRC_CARRIERS, walk, 1, taken=nas_c)
    cs = nas_c + rrc_c
    # A THIRD, BENIGN MESSAGE AFTER THE TRIGGER, driven normally (no override entry, so
    # override_for returns None for it and basescope_drive builds its own content).
    #
    # THE FAULT IS DELAYED AND IT NEEDS SOMETHING TO HAPPEN AFTER IT.  In the reproducer
    # that works (peers/pocs/basescope, run.sh assmc-extemergnum) the ledger is:
    #     icount 586M  Registration Accept        <- stores the 0x7A
    #     icount 586M  the second AS SMC          <- the trigger
    #     icount 594M  Configuration Update Cmd   <- the boot's own next message
    #     icount 641M  ASSERT osa_threadx_buff_mgr.c:1035
    # The assert is 55M instructions past the trigger and PAST the next message.  A word
    # that ends at the trigger stops the drive there, and the state-trigger scored the
    # control floor in every state for exactly that reason.
    tail_c = pick_carriers(TAIL_CARRIERS, walk, 1, taken=cs)
    word = list(walk) + cs + tail_c
    # FRAME 0 GOES IN AT THE NAS LAYER, PROTECTED WITH THE LIVE KEYS.  It has to: the OTA
    # word delivers the Registration Accept over a NAS security context, and a plaintext
    # 5GMM is DISCARDED by the modem in every state past its own NAS SMC -- measured, the
    # answer was EPSILON in 251 of 426 states and RegistrationComplete in none, so the 0x7A
    # data was never stored and the AS SMC behind it had nothing to over-read.
    #
    # basescope_drive now owns that: a nas_mm-bearing override is re-protected with the
    # session's own k_nas_int/k_nas_enc at the live dl_sqn (nas_security_encode, the same
    # call gen_nas_mm makes) and re-wrapped in a DLInformationTransfer.  Two gates had to be
    # opened for it and BOTH were silent -- basescope_content rule 2 refused to SELECT a
    # NAS-bearing override, and the driver only applied one whose rrc_sdu() was not None.
    # OLD NOTE, kept because it is the trap: both frames used to go in at the RRC layer:
    #   * basescope_content.override_for rule 2 (the NAME match) ends `and m.provides_rrc()`,
    #     and provides_rrc() is `not (nas_sm or nas_mm)` -- so a NAS-bearing override is
    #     never SELECTED, whatever its name;
    #   * basescope_drive only applies an override under `_ov_msg.rrc_sdu() is not None`,
    #     and rrc_sdu() returns None for a NAS-bearing message -- so even a selected one is
    #     never INJECTED.
    # Measured before this: the modem answered the NAS carrier's OWN content
    # (ULInformationTransfer[AuthenticationResponse]) in every state, i.e. frame 0 was
    # silently dropped and the row scored the control floor.
    #
    # So frame 0 is wrapped in a DLInformationTransfer here and delivered as a cleartext RRC
    # SDU -- the SAME transport kind `nas` uses (payload_sdus, and X3 scores 188 through it),
    # with the driver's live AS keys over the top.  The 5GMM inside is PLAIN, which is what
    # the OTA reproducer's own bytes are (`7e 00 42 ...`, SecHdr 0).  A state whose NAS
    # security context makes the modem drop plain 5GMM is then a state where the finding does
    # not reproduce -- a measurement, which is the thing this tool counts.
    # rrc_ch=13 (basescope_content.NAS_OV_CH) OPTS THIS MESSAGE IN to NAS-layer selection.
    # It has to be opt-in: the nasprot-* vectors also carry named NAS-bearing messages and
    # depend on rule 2 DECLINING them, so a blanket rule silently rewrote their delivery
    # (nasprot-odac-crash: 27 attributed states -> 0).  Only this frame asks for it.
    msgs = [bc.Message(name=cs[0], rrc_ch=getattr(bc, "NAS_OV_CH", 13), nas_mm=frames[0]),
            bc.Message(name=cs[1], rrc_ch=3, rrc=frames[1])]
    with open(os.path.join(rundir, "trace.json"), "w") as fh:
        json.dump(word, fh)
    with open(os.path.join(rundir, "ov.bsfz"), "wb") as fh:
        fh.write(bc.pack(msgs, None, ""))
    return word, "named/nas-prot+rrc"


def build_cell(vec, walk, rundir, rehost):
    """Write trace.json + ov.bsfz for one (state, vector).  Returns (word, how).

    TARGETING, which is the whole correctness story, and it has two cases.

    ONE payload -> a single UNNAMED content message and `target=""`, which selects
    basescope_content rule 4: apply to the DEEPEST driven message.  That is the carrier
    appended after the walk, in every state, by construction.  Naming it would hand rule 2
    (name is a SUBSTRING of the entry) the decision, and the carrier symbol also occurs
    INSIDE most walks -- so the trigger would be delivered from s0 however deep the row.

    SEVERAL payloads -> rule 4 cannot express "the last k", so rule 3 (POSITIONAL: the
    i-th override applies at the i-th driven message) does the work.  Aligning it needs one
    blob entry per PULLED message (see _is_pull), so the walk's pulls are PADDED -- with
    messages carrying nas_mm, because Message.provides_rrc() is False for those and rule 3
    returns None for a non-content entry, i.e. "drive this one normally".  Padding with
    empty RRC would NOT work: an empty RRC is itself a legitimate override and would blank
    the walk's own messages.

    Which is also why a multi-frame payload must be on the RRC layer: rule 3 cannot select a
    NAS-bearing entry either.  payload_sdus guarantees that, and the guard below is a hard
    error rather than a comment -- an unselectable payload is a silent 0 in every state.
    """
    import basescope_content as bc
    if vec.kind in MIXED_KINDS:
        return build_mixed_cell(vec, walk, rundir, rehost)
    carrier = CARRIER[vec.kind]
    sdus, nas_layer = payload_sdus(vec, rehost)
    word = list(walk) + [carrier] * len(sdus)

    def _mk(x):
        # rrc_ch=NAS_OV_CH opts a NAS-layer override in to selection (see basescope_content).
        return (bc.Message(name="", rrc_ch=getattr(bc, "NAS_OV_CH", 13), nas_mm=x)
                if nas_layer else bc.Message(name="", rrc_ch=3, rrc=x))
    if len(sdus) == 1:
        # `deepest/nas` is a prefix of both names, so a reader keying on it sees every
        # NAS-layer cell whichever protection the vector asked for.
        how = ("deepest/nas-prot" if nas_layer else
               "deepest/nas-plain" if vec.kind.startswith("nas") else "deepest")
        msgs = [_mk(sdus[0])]
    elif nas_layer:
        # MULTI-FRAME AT THE NAS LAYER: one NAMED carrier per frame (rule 2), because the
        # positional rule cannot select a NAS-bearing entry and would deliver nothing.  The
        # carriers are distinct and absent from this walk, so each name matches exactly the
        # entry appended for it -- see nas_carriers.  No padding: rule 2 does not count
        # pulls, so the pull-ordinal alignment the RRC path needs does not apply here.
        cs = nas_carriers(walk, len(sdus))
        word = list(walk) + cs
        # rrc_ch=NAS_OV_CH here too: rule 2 only selects a NAS-bearing override that opts
        # in, so leaving this at 3 left every MULTI-FRAME nas-seq payload undelivered.
        msgs = [bc.Message(name=c, rrc_ch=getattr(bc, "NAS_OV_CH", 13), nas_mm=x)
                for c, x in zip(cs, sdus)]
        how = "named/nas-prot x%d" % len(sdus)
    else:
        # Padding must NOT be selectable.  An EMPTY message is not inert -- an empty RRC
        # is itself a legitimate override and would blank the walk's own message.  A
        # nas_mm-bearing entry is: provides_rrc() is False for it, and the positional rule
        # returns None for that, i.e. "drive this one normally".
        pad = [bc.Message(name="", rrc_ch=3, nas_mm=b"\x00")
               for s in walk if _is_pull(s)]
        msgs = pad + [_mk(x) for x in sdus]
        how = "positional+%dpad%s" % (len(pad), "/nas-plain"
                                      if vec.kind in PROT_KINDS else "")
        unsel = [i for i, m in enumerate(msgs[len(pad):]) if not m.provides_rrc()]
        if unsel:
            raise RuntimeError(
                "%s: payload entries %s are NAS-bearing, which the positional override rule "
                "cannot select -- the payload would never be delivered" % (vec.name, unsel))
    with open(os.path.join(rundir, "trace.json"), "w") as fh:
        json.dump(word, fh)
    with open(os.path.join(rundir, "ov.bsfz"), "wb") as fh:
        fh.write(bc.pack(msgs, None, ""))     # 3rd arg is TARGET, not mode
    return word, how


def write_control(walk, carriers, rundir):
    """A control cell: drive this word with NO override at all.  Returns (word, how).

    TWO KINDS OF CONTROL, and the second one is what makes "the modem died" mean anything.

      carriers = []       WALK-ONLY.  What the access sequence does by itself.
      carriers = [sym]    WALK + BENIGN CARRIER.  The same word a vector cell drives, with
                          the payload left out: basescope_drive builds the carrier's content
                          itself (build_pack_rec), so this is a well-formed message arriving
                          at exactly the slot the trigger would.  A state that takes a FATAL
                          on that is a state where the modem dies on a clean message, and it
                          cannot be evidence about any payload -- it leaves every denominator
                          instead of contributing a hit to all 21 crashing vectors at once.

    The first run had only the walk-only kind, so `dcch-allocfail` -- 8 bytes, shipped
    expect_repro=False precisely because its crash is NOT its payload's -- "fired" in 14
    states, and the extra hits of five other vectors sat inside those same 14.  Whether that
    is a property of the states or of the payloads is not decidable without this control.
    """
    word = list(walk) + list(carriers)
    with open(os.path.join(rundir, "trace.json"), "w") as fh:
        json.dump(word, fh)
    ov = os.path.join(rundir, "ov.bsfz")
    if os.path.exists(ov):
        os.unlink(ov)
    return word, ("walk-only" if not carriers else "benign:" + ",".join(carriers))


# =========================================================================== #
# ONE PARKED BOOT
# =========================================================================== #

class Instance:
    """A QEMU rehost parked at the basescope_drive milestone, forked once per cell.

    The boot happens ONCE per instance; every cell after it is a fork, and a fork is
    what makes the scale affordable -- the measured run came out at 3.3 s median per cell.
    Both
    per-cell inputs live at fixed paths inside this instance's rundir and are rewritten
    before each `go`, because basescope_drive re-reads them per fuzz_one.
    """

    def __init__(self, idx, rehost, root, boot_timeout, cpus=None, bs_src=None,
                 pydeps=None, probe_cap=PROBE_CAP, tail=TAIL_QUANTA):
        self.idx = idx
        self.probe_cap = probe_cap
        self.rundir = os.path.join(root, "inst%02d" % idx)
        self.run = os.path.join(self.rundir, "run")
        os.makedirs(self.run, exist_ok=True)
        self.trace = os.path.join(self.rundir, "trace.json")
        self.ov = os.path.join(self.rundir, "ov.bsfz")
        self.output = os.path.join(self.rundir, "out.txt")
        self.probe = os.path.join(self.run, "probe.log")
        self.crash = os.path.join(self.run, "crash.txt")
        with open(self.trace, "w") as fh:
            json.dump([], fh)
        self.dummy = os.path.join(self.rundir, "dummy_input.bin")
        with open(self.dummy, "wb") as fh:
            fh.write(b"\x00" * 8)

        ctl_r, ctl_w = os.pipe()
        st_r, st_w = os.pipe()
        self._ctl_w, self._st_r = ctl_w, st_r

        env = dict(os.environ)
        env.update({
            "RALPH_STATE_PROBES": "1",
            "RALPH_BS_TRACE": self.trace,
            "RALPH_BS_OUTPUT": self.output,
            "RALPH_BS_FUZZ_INPUT": self.ov,
            "RALPH_RUNDIR": self.run,
            "RALPH_FORKSRV_TRACE": "1",
            "RALPH_FORKSRV_TRACE_DIR": self.run,
            # The probe is the verdict, so it must be loaded: run.sh sets this per boot.
            # `cap` is NOT cosmetic -- see PROBE_CAP.  probe.c's default silences the
            # fatal sites after 20 000 lines, and this tool's ONLY oracle is a fatal site.
            "RALPH_QEMU_PLUGIN": "%s/peers/pocs/basescope/probe.so,log=%s,cap=%d"
                                 % (rehost, self.probe, probe_cap),
            "RALPH_CRIT_BASELINE": "%s/peers/5gharness/crit_baseline.txt" % rehost,
            # THE TAIL PUMP, and it has to be set rather than popped -- see TAIL_QUANTA.
            "RALPH_BS_TAIL": str(tail),
        })
        # basescope_drive._load_basescope() reads this, and its DEFAULT is an absolute
        # path from the machine the case was written on.  Unset, every child dies before
        # it drives a single symbol -- a 4-second exec, no probe markers, and a whole
        # matrix of clean-looking zeroes that mean nothing.
        if bs_src:
            env["BASESCOPE_SRC"] = bs_src
        # The trace replayer needs scapy / pycrate / CryptoMobile inside the GUEST's
        # embedded CPython.  A missing one raises at fuzz_one construction (child exit 92)
        # -- which looks exactly like a vector that did not reproduce, in every cell.
        if pydeps:
            env["PYTHONPATH"] = (pydeps + os.pathsep + env["PYTHONPATH"]
                                 if env.get("PYTHONPATH") else pydeps)
        # NO crit oracle: it exits the guest at the FIRST hook, and a boot trips benign
        # low-severity asserts of its own -- which would end the instance, not the cell.
        # The rest of this list is INHERITED STATE that silently changes what a cell means:
        # RALPH_BS_FUZZ_AT repoints every override and would break the deepest-message
        # targeting this tool's whole targeting story rests on (the docstring says it is "not
        # used" -- that has to be enforced, not assumed, because the value comes from whatever
        # shell ran the tool); DRIVE_SETUP/DRIVE_CAMP change which symbols are pre-fork and
        # therefore the pull ordinals the positional override counts; SNAPSHOT switches the
        # driver to the promote loop; REAL_NAS substitutes harness2 payloads for the driven
        # content; REACT/TAIL/WAIT_PUMP change the pump budgets a verdict depends on.
        # NB RALPH_BS_TAIL is NOT in this list any more: it is SET above.  Popping it left
        # the driver's learner-mode default of 0 in force, which is the bug TAIL_QUANTA
        # documents -- the guest stopped advancing at the trigger and every delayed fatal
        # was a false negative, uniformly, s0 included.
        for k in ("RALPH_CRIT_HOOKS", "RALPH_CRIT_HOOKS_ACTION", "RALPH_STOP_WHEN",
                  "RALPH_BS_FUZZ_AT", "RALPH_BS_DRIVE_SETUP", "RALPH_BS_DRIVE_CAMP",
                  "RALPH_BS_SNAPSHOT", "RALPH_BS_REAL_NAS", "RALPH_BS_HARNESS_FLOW",
                  "RALPH_BS_DUMP_SDU", "RALPH_BS_REACT",
                  "RALPH_BS_WAIT_PUMP", "RALPH_BS_GRANTS"):
            env.pop(k, None)

        def _preexec():
            os.dup2(ctl_r, FORKSRV_FD)
            os.dup2(st_w, FORKSRV_FD + 1)
            for fd in (ctl_r, ctl_w, st_r, st_w):
                if fd > 2 and fd not in (FORKSRV_FD, FORKSRV_FD + 1):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        # The THIRD argument is not optional in practice: without RALPH_FORKSRV_INPUT the
        # child exits 88 before fuzz_one runs -- no trace read, no symbol driven, no probe
        # marker.  qemu_sul_server.py passes its own dummy for the same reason.  Content is
        # irrelevant (and deliberately NOT a BSFZ blob, so the override comes from
        # RALPH_BS_FUZZ_INPUT rather than from this file).
        argv = ["./harness2/run_case.sh", "basescope_drive", self.run, self.dummy]
        if cpus:
            argv = ["taskset", "-c", cpus] + argv
        self.proc = subprocess.Popen(argv, cwd=rehost, env=env, preexec_fn=_preexec,
                                     close_fds=False, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        os.close(ctl_r)
        os.close(st_w)
        self._read(4, boot_timeout, "forkserver hello")
        # THE BOOT PREFIX comes out of every cell's line budget: probe.c's `lines` counter
        # is process state, so a forked child starts at whatever the parked boot spent and
        # is silenced at `lines > cap`.  Measure it once, here, so `truncated` per cell is
        # an arithmetic fact rather than an assumption about how chatty a boot is.
        self.boot_lines = self._tail(self.probe, 0).count("\n")
        self.lock = threading.Lock()

    def truncated(self, probe):
        """Did this cell run into the probe's line cap, i.e. is its log CUT?

        A cut log is not a negative, it is a NON-MEASUREMENT: the sites this tool's only
        oracle reads (ASSERT_FAILURE / SYS_FATAL / the abort handler) sit behind the same
        gate as the chatty ones, so a fatal after the cut is simply absent.

        Deliberately conservative in the safe direction.  Some sites print two lines per
        `lines++` (CRIT + NULL-MEMCPY, CURSOR-WILD + its last-in-bounds line), so counting
        PRINTED lines over-estimates the counter and can flag a cell that was merely close.
        Over-flagging costs a cell from the denominator; under-flagging would put a masked
        fatal in the numerator's complement, which is the failure this exists to end.
        """
        return self.boot_lines + probe.count("\n") >= self.probe_cap

    def _read(self, n, timeout, what):
        buf = b""
        deadline = time.time() + timeout
        while len(buf) < n:
            if time.time() > deadline:
                raise RuntimeError("timeout waiting for %s (instance %d)" % (what, self.idx))
            chunk = os.read(self._st_r, n - len(buf))
            if not chunk:
                raise RuntimeError("EOF from QEMU waiting for %s (instance %d)"
                                   % (what, self.idx))
            buf += chunk
        return buf

    def query(self, timeout):
        """One fork.  Returns (status, probe_delta, crash_tail, out_word)."""
        p_off = os.path.getsize(self.probe) if os.path.exists(self.probe) else 0
        c_off = os.path.getsize(self.crash) if os.path.exists(self.crash) else 0
        if os.path.exists(self.output):
            os.unlink(self.output)
        os.write(self._ctl_w, GO)
        self._read(4, timeout, "child pid")
        status = int.from_bytes(self._read(4, timeout, "child status"), "little")
        return (status, self._tail(self.probe, p_off), self._tail(self.crash, c_off),
                self._out_word())

    @staticmethod
    def _tail(path, off):
        if not os.path.exists(path):
            return ""
        with open(path, "rb") as fh:
            fh.seek(off)
            return fh.read().decode("utf-8", "replace")

    def _out_word(self):
        """The per-symbol UL word basescope_drive writes -- what the modem answered."""
        try:
            with open(self.output) as fh:
                return [l.strip() for l in fh if l.strip()]
        except OSError:
            return []

    def close(self):
        for fd in (self._ctl_w, self._st_r):
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            self.proc.terminate()
            self.proc.wait(timeout=20)
        except Exception:
            try:
                self.proc.kill()
            except Exception:
                pass


# =========================================================================== #
# VERDICT
# =========================================================================== #

def fatals(text):
    """Every MODEM FATAL in this probe delta, as [site, detail].

    THE SITE IS RECORDED, NOT JUST THE FACT.  probe.c:crit() prints
    `BASESCOPE CRIT <which> msg="..." file="..." line=N` for every assert and SYS_FATAL, and
    the abort wrapper prints the faulting PC.  The marker NAME alone -- what markers_of()
    keeps -- cannot say WHICH assert fired, so a "BASESCOPE CRIT" row would not be
    attributable from any tracked file, inst*/probe.log being gitignored.  Without the site
    a vector is credited with whatever died near it, which is a different finding.

    `file` is empty for a SYS_FATAL, so the message is the site key there.
    """
    out = []
    for which, msg, f, ln in _CRIT.findall(text):
        out.append(["%s:%s" % (f, ln) if f else (msg[:40] or "?"),
                    "%s %s" % (which, msg[:72])])
    for pc in _ABORT.findall(text):
        out.append(["abort@" + pc, "data abort"])
    return out


def verdict(probe, crash):
    """(fired, why).  ONE RULE: a crit hook fired -> the vector reproduced.

    A crit hook is the firmware's own fatal path -- ASSERT_FAILURE, SYS_FATAL, and the abort
    exception handler that every data abort runs through.  probe.c hooks those sites and prints
    `BASESCOPE CRIT <which> msg=... file=... line=...` at each; with RALPH_CRIT_HOOKS armed the
    same sites also write a CRASH record to <rundir>/crash.txt.  Either is a hit.

    NOTHING ELSE IS CONSULTED.  Not the vector's `expect` markers, not its `crit` string, not
    which assert it was, not whether the site is one somebody has opinions about.  A modem
    fatal does not happen on its own here -- report() counts the states whose own controls
    took one and prints it, so the claim is re-measured per pass -- so a fatal after an
    injection is the injection reproducing, and that is the measurement.  WHERE it died is recorded per cell (`sites`, `fatals`) and printed per row so
    the writeup can say more; the oracle says only whether it died.
    """
    crit = [d for _s, d in fatals(probe)]
    if crit:
        return True, "crit:" + crit[0][:60]
    if crash.strip():
        return True, "crash.txt:" + crash.strip().splitlines()[0][:60]
    return False, ""


def markers_of(text):
    return sorted(set(_MARKER.findall(text)))


def is_control(name):
    """Control cells are "control" (walk-only) and "control:<carrier>" (walk + benign)."""
    return name == "control" or name.startswith("control:")


# =========================================================================== #
# RUN
# =========================================================================== #

def run(plan, out_dir, rehost, instances, boot_timeout, timeout, cpus_per, bs_src,
        pydeps, cpu_offset=0, probe_cap=PROBE_CAP, tail=TAIL_QUANTA):
    cells = plan["cells"]
    res_path = os.path.join(out_dir, "results.jsonl")
    part = res_path + ".part"          # a killed pass must not destroy the last one
    fh_out = open(part, "w")
    lock = threading.Lock()
    q = list(cells)
    qi = [0]
    done = [0]
    ok = [0]                           # records that are a RESULT, i.e. not an ERROR
    VEC = load_vectors(rehost)

    def child_log(inst):
        logs = sorted(glob.glob(os.path.join(inst.run, "fork-*.log")))
        return "".join(inst._tail(f, 0) for f in logs)

    def save_cell(cell, rec, raw, probe):
        d = os.path.join(out_dir, "cells", cell["vector"], cell["state"])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "qemu.log"), "w") as fh:
            fh.write("\n".join(raw.splitlines()[-100:]) + "\n")
        with open(os.path.join(d, "probe.log"), "w") as fh:
            fh.write(probe)
        with open(os.path.join(d, "result.json"), "w") as fh:
            json.dump(rec, fh, indent=1)

    def emit(rec):
        with lock:
            fh_out.write(json.dumps(rec) + "\n")
            fh_out.flush()
            done[0] += 1
            # A RESULT is a cell that actually ran.  NOT-RUN counts with ERROR, or the
            # overwrite guard below would read a pass that measured nothing as complete.
            ok[0] += rec.get("verdict") not in ("ERROR", "NOT-RUN")
            if rec["fired"] or done[0] % 50 == 0:
                print("  [%4d/%4d] %-6s %-22s %s"
                      % (done[0], len(q), rec["state"], rec["vector"][:22],
                         rec["verdict"]), flush=True)

    def worker(i):
        cpus = None
        if cpus_per:
            # OFFSET, because pinning from core 0 is only right on an idle box.  A shared
            # machine usually has its other workload on the low cores, and a starved boot
            # does not fail -- it just runs ~10x slower per cell (measured: 3.3 s/cell
            # unpinned-and-idle vs 30 s/cell pinned onto a busy block).
            lo = cpu_offset + i * cpus_per
            cpus = "%d-%d" % (lo, lo + cpus_per - 1)
        # A DEAD INSTANCE USED TO TAKE THE REST OF THE QUEUE WITH IT.  The old shape was
        # boot-once, and a boot failure `return`ed while a mid-run exception emitted one
        # ERROR record and `break`ed -- so when the last live instance died, every cell
        # after it was simply never run.  It left no trace either: report() reads
        # `recs.get(s)` and skips a missing cell, so those states left the denominator in
        # silence and a half-finished pass printed as a finished one.  REBOOT instead, and
        # only give up on a worker after BOOT_TRIES failed boots in a row.
        for attempt in range(1, BOOT_TRIES + 1):
            with lock:
                if qi[0] >= len(q):
                    return                     # queue drained; nothing left to serve
            try:
                inst = Instance(i, rehost, out_dir, boot_timeout, cpus, bs_src, pydeps,
                                probe_cap, tail)
            except Exception as e:
                print("  instance %d FAILED to boot (attempt %d/%d): %s"
                      % (i, attempt, BOOT_TRIES, e), flush=True)
                continue
            print("  instance %d parked at the milestone%s"
                  % (i, "" if attempt == 1 else " (reboot %d)" % (attempt - 1)), flush=True)
            if _serve(inst, i):
                return                         # drained the queue with this boot
            print("  instance %d died mid-queue; rebooting" % i, flush=True)
        print("  instance %d gave up after %d boots -- its remaining cells fall to the "
              "other workers, and any left over are recorded NOT-RUN" % (i, BOOT_TRIES),
              flush=True)

    def _serve(inst, i):
        """Run cells on `inst` until the queue drains (True) or the instance dies (False)."""
        while True:
            with lock:
                if qi[0] >= len(q):
                    inst.close()
                    return True
                cell = q[qi[0]]
                qi[0] += 1
            t0 = time.time()
            for f in glob.glob(os.path.join(inst.run, "fork-*")):
                os.remove(f) if os.path.isfile(f) else shutil.rmtree(f, ignore_errors=True)
            probe = ""
            try:
                if is_control(cell["vector"]):
                    word, how = write_control(cell["walk"], cell.get("carriers") or (),
                                              inst.rundir)
                    status, probe, crash, ul = inst.query(timeout)
                    fat = fatals(probe)
                    # A control has no verdict of its own; what it produces is the BASELINE
                    # the vector cells of this state are scored against (see report()).
                    fired, why = False, ""
                else:
                    vec = VEC[cell["vector"]]
                    word, how = build_cell(vec, cell["walk"], inst.rundir, rehost)
                    status, probe, crash, ul = inst.query(timeout)
                    fat = fatals(probe)
                    fired, why = verdict(probe, crash)
                # DELIVERED: the driver emits one output symbol per DRIVEN word entry, so a
                # short output word means the drive stopped early -- which it does SILENTLY
                # (basescope_drive: `PULL FAILED at X -- STOP`, and this instance's stdout is
                # DEVNULL).  Such a cell is not evidence about anything: for a control the
                # state was never reached, for a vector the trigger may never have been sent.
                # Recorded per cell and enforced in the report, not left to be noticed.
                delivered = status == 0 and len(ul) == len(word)
                # TRUNCATED: probe.c stops logging -- fatal sites included -- once the
                # child's line budget is spent, so a cut log cannot be read as "no fatal".
                # Recorded, and the report drops such a cell from the denominator rather
                # than counting it against the vector.  See PROBE_CAP.
                cut = inst.truncated(probe)
                rec = {"state": cell["state"], "vector": cell["vector"],
                       "walk_len": len(cell["walk"]), "word": word, "target": how,
                       "status": status, "fired": fired, "why": why,
                       "delivered": delivered, "driven": len(ul),
                       "probe_lines": probe.count("\n"), "truncated": cut,
                       "verdict": ("FIRED " + why[:28]) if fired
                                  else ("PROBE-CUT" if cut else
                                        "-" if delivered else "UNDELIVERED"),
                       # `fatals` is the EVIDENCE, `sites` its index.  report() re-decides
                       # `fired` from these (_fired), so a finished run can be re-scored
                       # with --report-only without re-running it.
                       "fatals": fat, "sites": sorted({s for s, _d in fat}),
                       # §F's predictor: 0 = the payload carried the lethal value, >=1 = a
                       # wild cursor read it out of ambient memory.  Per cell, because it is
                       # the difference between a hit that would reproduce OTA and one that
                       # would not, and it is not derivable from the verdict.
                       "oob_reads": len(_OOB_READ.findall(probe)),
                       "markers": markers_of(probe), "crash": crash.strip()[:200],
                       "ul": ul, "secs": round(time.time() - t0, 1)}
            except Exception as e:
                rec = {"state": cell["state"], "vector": cell["vector"], "fired": False,
                       "verdict": "ERROR", "error": str(e), "markers": [],
                       "fatals": [], "sites": [],
                       "walk_len": len(cell["walk"]), "secs": round(time.time() - t0, 1)}
                save_cell(cell, rec, child_log(inst), probe)
                emit(rec)
                inst.close()
                return False              # this instance is done; the caller reboots
            save_cell(cell, rec, child_log(inst), probe)
            emit(rec)

    threads = [threading.Thread(target=worker, args=(i,)) for i in range(instances)]
    print("== booting %d instances in parallel" % instances, flush=True)
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # EVERY PLANNED CELL LEAVES A ROW.  If every worker exhausted BOOT_TRIES the tail of the
    # queue was never taken, and an ABSENT cell is invisible downstream -- _tally does
    # `recs.get(s)` and skips it, so the state quietly leaves that vector's denominator and
    # a truncated pass prints as a complete one.  Write the leftovers explicitly instead:
    # delivered=False puts them in the report's "not a measurement" bucket, and the NOT-RUN
    # verdict lets the reconciliation banner count them apart from a stalled drive.
    with lock:
        left = q[qi[0]:]
        qi[0] = len(q)
    for cell in left:
        emit({"state": cell["state"], "vector": cell["vector"],
              "walk_len": len(cell["walk"]), "fired": False, "verdict": "NOT-RUN",
              "delivered": False, "fatals": [], "sites": [], "markers": [],
              "error": "no instance survived to run this cell"})
    if left:
        print("  %d cells were never run (every instance exhausted its %d boots); they are "
              "recorded NOT-RUN" % (len(left), BOOT_TRIES), flush=True)
    fh_out.close()
    # ONLY overwrite the last pass with one that is at least as complete.  The Makefile
    # points QUECTEL_OUT at the TRACKED directory on purpose -- a new run replaces the
    # artifact -- so this is the last thing standing between a broken pass and a good
    # result, and `done[0] or ...` was not it: every cell leaves a row (ERROR from a dying
    # instance, NOT-RUN from the sweep above), so `done[0]` is len(cells) even for a pass
    # that measured nothing, and it would have replaced a 4592-cell results.jsonl with 4592
    # failures -- the outcome the .part was introduced to prevent, one indirection later.
    #
    # So gate on RESULTS (errors do not count) being either near-complete or better than
    # what is already there.  --vectors / --states subsets stay writable through the second
    # arm when the target is empty or smaller, and a deliberate re-run of a subset into a
    # full directory keeps the full one -- which is the safe way round, and the .part says
    # where the new rows are.
    prev = sum(1 for _ in open(res_path)) if os.path.exists(res_path) else 0
    if not os.path.exists(res_path) or ok[0] >= 0.9 * len(cells) or ok[0] > prev:
        os.replace(part, res_path)
    else:
        print("  %d of %d cells produced a result (%d errors) and the previous pass has "
              "%d rows\n  -- KEEPING the previous results.jsonl; this pass is in %s"
              % (ok[0], len(cells), done[0] - ok[0], prev, os.path.basename(part)),
              flush=True)
    return [json.loads(l) for l in open(res_path)]


# =========================================================================== #
# REPORT
# =========================================================================== #

def _drove(r):
    """Did this cell's word actually get driven to the end?

    Tolerant of records written before `delivered` existed: `status`, `word` and `ul` are in
    every record, so the same question can be re-asked of an old results.jsonl.
    """
    if r.get("verdict") == "ERROR":
        return False
    if r.get("delivered") is not None:
        return bool(r["delivered"])
    if r.get("status") not in (0, None):
        return False
    word, ul = r.get("word"), r.get("ul")
    if word is None or ul is None:
        return True                      # nothing recorded -> cannot tell, do not invent
    return len(ul) == len(word)


def _target(r):
    """This cell's `target` as a string.  Coerced because the field is not a string in every
    results.jsonl -- some passes wrote an int on their control rows -- and a report must not
    depend on which rows it happens to look at."""
    return str(r.get("target") or "")


def _unselectable(r):
    """Was this cell's payload impossible to select, i.e. never delivered?

    A POSITIONAL override of a NAS-bearing entry (`target` "positional.../nas") is one
    basescope_content's rule 3 returns None for, so the payload was never injected and the
    cell measured nothing.  build_cell does not emit that shape, but an older results.jsonl
    can contain it, and such a cell must be read as a non-measurement rather than a zero.
    """
    t = _target(r)
    return t.startswith("positional") and t.endswith("/nas")


def _truncated(r):
    """Was this cell's probe log CUT by probe.c's line cap?  See PROBE_CAP.

    Absent in a pass written before the cap was passed explicitly.  `False` is the right
    answer for those records only in the sense that nothing better is recoverable -- the
    header says so rather than this pretending otherwise.
    """
    return bool(r.get("truncated"))


def _fired(r, expects=None, effect=None):
    """THE VERDICT, RE-DECIDED FROM THE RECORD.  What makes --report-only a re-score.

    TWO ORACLES, and which one applies is the VECTOR's `effect`, decided in craft.py before
    the run rather than per cell:

      * a CRASHING vector (assert / fatal / data abort) is scored on the firmware's own
        fatal path, as before -- nothing else is consulted;
      * a NON-FAULTING vector (`oob read` / `oob write`) is scored on ITS OWN probe marker,
        because there is no fatal to wait for.  X13 is the case that forced this: the
        defective READ is the finding, and whether it goes on to trip the allocator's guard
        depends on where the block happens to sit -- so requiring the crash would measure
        the heap layout, not the reachability of the defect.  probe.c hooks the site
        (BASESCOPE ECC-REREAD / ECC-BADPTR) and the marker IS the evidence.

    The rule is verdict()'s, unchanged: a crit hook fired -> the vector reproduced.  It is
    applied to the EVIDENCE the run stored (`fatals`, and crash.txt's first line) rather
    than to the boolean the run wrote, so the scoring rule lives in one place and a finished
    pass can be re-scored without re-running it.  For a pass whose records carry the
    evidence this agrees with `r["fired"]` row for row; the value of deriving it anyway is
    that the next change to the rule does not need a re-run to take effect.

    A pass written BEFORE the fatal oracle carries no `fatals` at all; its `fired` came from
    per-vector `expect` markers and nothing here can turn that back into evidence.  Those
    records keep the verdict they were written with, and report() prints a banner saying the
    file is that kind of file.
    """
    # A VECTOR WITH ITS OWN MARKERS IS SCORED ON THEM.  "Its own" means every entry of its
    # expect list is a site-specific marker rather than the generic "BASESCOPE CRIT" -- e.g.
    # X13's ECC-COPY (the over-long copy inside mm_set_regn_stat_ext_ecc_info) or X5's
    # CAG-WILDPTR (ngmm_cag_info_dealloc about to dereference a non-NULL pointer that is not
    # in guest RAM).  Such a marker cannot be produced by another payload or by the walk, so
    # it is immune to the floor HARNESS_SITES documents -- which a fatal oracle is not.
    specific = [e for e in (expects or []) if e and "BASESCOPE CRIT" not in e]
    if specific and len(specific) == len(expects or []):
        got = r.get("markers") or []
        return any(any(m.startswith(e) or e in m for m in got) for e in specific)
    if effect in ("oob read", "oob write") and expects:
        got = r.get("markers") or []
        return any(any(m.startswith(e) or e in m for m in got) for e in expects)
    if "fatals" not in r and "sites" not in r:
        return bool(r.get("fired"))
    return bool(_real_fatals(r)) or bool((r.get("crash") or "").strip())


def _fatal_ctl(ctls):
    """Did any control for this state take a fatal the HARNESS did not cause?

    HARNESS_SITES are excluded for the same reason they are excluded from the verdict: a
    control that only tripped the PDCP served-list assert says nothing about the state."""
    return [c["vector"] for c in ctls if _real_fatals(c)]


def report(out_dir, vuln_ids=None):
    res = [json.loads(l) for l in open(os.path.join(out_dir, "results.jsonl"))]
    plan = json.load(open(os.path.join(out_dir, "plan.json")))
    neg = set(plan.get("negatives", []))
    # The paper ID of each vector, from the plan if this run wrote one, else resolved now
    # against the vector's root cause -- so an OLDER results.jsonl gets the IDs too.
    paper = plan.get("paper") or {}
    if not paper:
        ids = load_vuln_ids(vuln_ids)
        sinks = plan.get("sinks") or plan.get("sites") or {}
        paper = {v: ((ids[sinks[v]].get("paper") or "§" + ids[sinks[v]]["section"])
                     if sinks.get(v) in ids else "?") for v in sinks}
    L_ = lambda v: lbl(v, paper)

    def _ord(v):
        """Sort key: paper rows X1..X12 in NUMERIC order (string order puts X10 before X2),
        then the §C/§D ones, then anything unresolved."""
        p = paper.get(v, "?")
        if p.startswith("X") and p[1:].isdigit():
            return (0, int(p[1:]), v)
        return (1, 0, p + v) if p.startswith("§") else (2, 0, v)
    ctls = defaultdict(list)
    for r in res:
        if is_control(r["vector"]):
            ctls[r["state"]].append(r)
    runs = [r for r in res if not is_control(r["vector"])]
    # EVERY STATE THAT WAS MEASURED, and no gate in front of it.  A gate keyed on the
    # state's CONTROL cells would judge a vector cell by a DIFFERENT cell's drive status,
    # which _tally already tests per cell and more precisely.  a control for a carrier that vector never uses, and vetoed the state for all 25
    # vectors at once.  There is no case where it changes a correct verdict.  A cell that
    # fired is a hit; a cell that did not fire and did not drive is already `und`; a cell
    # that did not fire and DID drive is a real negative whatever some other cell did.
    states = sorted({r["state"] for r in res}, key=lambda s: int(s[1:]))
    # The controls stay -- as EVIDENCE, which is what they were always good for.  A state
    # whose walk-only or benign-carrier control stopped short, or took a fatal on a clean
    # message, is printed so the reader can weigh it.  Neither subtracts anything.
    nodrive = sorted((s for s, c in ctls.items() if not c or not all(_drove(r) for r in c)),
                     key=lambda s: int(s[1:]))
    fatal_ctl = sorted((s for s in ctls if _fatal_ctl(ctls[s])), key=lambda s: int(s[1:]))
    # A state with NO control record at all: it used to vanish from both lists in silence.
    noctl = [s for s in states if s not in ctls]
    by = defaultdict(dict)
    for r in runs:
        by[r["vector"]][r["state"]] = r
    # WALK DEPTH per state.  Two things read it and they are different questions:
    #   * MIN below -- the fewest transitions from s0 that still reach a firing state,
    #   * the depth confound -- the driver starts dl_count at 0 at the fork and bumps it per
    #     driven message, so depth is ALSO the trigger's PDCP COUNT / RLC SN.
    depth = {}
    for r in res:
        if r.get("walk_len") is not None:
            depth.setdefault(r["state"], r["walk_len"])

    def _min_walk(fired):
        """Fewest MODEL TRANSITIONS from s0 to a state where this vector reproduces.

        EXACT WITHIN THIS DESIGN, and the caveat is worth carrying: access_sequences is a
        BFS, so each state was driven with its own SHORTEST access sequence, and no untested
        path is shorter than the one its state was tested with.  What the number cannot see
        is a state that stayed quiet on its shortest path but would fire on a LONGER one --
        model states are equivalence classes over the learner's observed outputs, not over
        firmware memory.  Such a path is longer by construction, so this is an UPPER BOUND
        on the true minimum and never an under-count.
        """
        d = [(depth[s], s) for s in fired if s in depth]
        return min(d) if d else None

    def _tally(v):
        """(fired, denominator, undelivered) for one vector.  Nothing is subtracted.

        THE FATAL GATE COMES FIRST, and the order is the whole point.  This used to ask
        "did it drive to the end?" before "did it fire?", which makes a fatal that KILLS the
        drive disappear from the numerator AND the denominator -- and killing the drive is
        what a fatal does.  A dead guest never writes the last output symbols, so
        `len(ul) == len(word)` fails; QEMU dying outright fails `status == 0`.  Under the
        old order, arming the crit oracle (RALPH_CRIT_HOOKS, which exits the guest at the
        first hook) or hitting any fault severe enough to truncate the word would have
        turned every hit into a non-measurement.

        It did not bite the passes measured so far, and only by accident: RALPH_CRIT_HOOKS
        is popped in Instance.__init__, so the firmware runs on past its own asserts and
        every one of the 4592 cells came back status=0 with a full word.  A gate that is
        correct only while the thing it guards against cannot happen is not a gate.

        A cell that fired is a hit whatever else is true of it.  Only a cell that did NOT
        fire needs to prove it was a real chance to: driven to the end, selectable, and its
        probe log not cut short by the line cap.
        """
        recs, f, und = by[v], [], []
        _exp = (plan.get("expects") or {}).get(v)
        _eff = (plan.get("effects") or {}).get(v)
        for s in states:
            r = recs.get(s)
            if r is None:
                continue
            if _fired(r, _exp, _eff):
                f.append(s)                        # a fatal is a hit, delivered or not
            elif not _drove(r) or _unselectable(r) or _truncated(r):
                und.append(s)                      # trigger may never have been sent, or
                                                   # a fatal after it would not be logged
        denom = sorted(set(f) | ({s for s in states if s in recs} - set(und)),
                       key=lambda s: int(s[1:]))
        return f, denom, und

    def _sites(v, sts):
        """site -> how many of `sts` took a fatal there.  The attribution table.

        This is what makes a row checkable: `craft.py` says the vector's sink is
        `nrrc_connctrl.c:1611`, and this says which sites the hits ACTUALLY landed on.  A row
        whose hits are spread over a site the vector does not claim is a row about something
        else -- possibly a real finding, but not this one.
        """
        h = defaultdict(int)
        for s in sts:
            for site in by[v].get(s, {}).get("sites") or ():
                h[site] += 1
        return sorted(h.items(), key=lambda kv: -kv[1])

    L = []
    w = L.append
    w("=" * 100)
    w("STATE-DEPENDENT REPRODUCIBILITY -- QUECTEL vectors x learned state machine")
    w("=" * 100)
    w("")
    w("model    : %s" % plan["model"])
    w("states   : %d measured of %d in the plan%s%s%s"
      % (len(states), len(plan.get("states") or states),
         ", %d walk did not drive to the end (%s)" % (len(nodrive), " ".join(nodrive))
         if nodrive else "",
         ", %d fatal on a CLEAN message (%s)" % (len(fatal_ctl), " ".join(fatal_ctl))
         if fatal_ctl else "",
         ", %d with NO control cell (%s)" % (len(noctl), " ".join(noctl))
         if noctl else ""))
    w("           the two lists above are EVIDENCE, not a filter: every state that was")
    w("           measured is in every denominator, and each cell answers for itself.")
    w("vectors  : %d driven, %d pre-fork (not measurable on this axis)"
      % (len(by), len(plan["skipped"])))
    w("")
    # RECONCILIATION, and it is PER VECTOR because the loss is not uniform: the controls sit
    # at the head of the queue, so a pass that dies late has a control for every state and
    # vector cells for only some.  Without this a short row prints its own record count as
    # the denominator and reads as a finished measurement.
    planned = defaultdict(int)
    for c in plan.get("cells") or ():
        planned[c["vector"]] += 1
    short = [(v, len(by[v]), planned[v]) for v in sorted(by, key=_ord)
             if planned.get(v) and len(by[v]) < planned[v]]
    notrun = defaultdict(list)
    for r in res:
        if r.get("verdict") == "NOT-RUN":
            notrun[r["vector"]].append(r["state"])
    if short or notrun:
        w("PASS IS INCOMPLETE -- %d of %d planned cells have a record, and %d of those are"
          % (len(res), len(plan.get("cells") or res),
             sum(len(v) for v in notrun.values())))
        w("NOT-RUN (no instance survived to execute them).  A missing or NOT-RUN cell is a")
        w("NON-MEASUREMENT, never a miss, so it is out of the denominator -- but the counts")
        w("below are over fewer states than the plan asked for.  Re-run these:")
        for v, have, want in short:
            w("  %-30s %d of %d cells" % (L_(v), have, want))
        for v in sorted(notrun, key=lambda x: -len(notrun[x])):
            w("  %-30s %d NOT-RUN: %s"
              % (L_(v) if not is_control(v) else v, len(notrun[v]),
                 " ".join(sorted(notrun[v], key=lambda s: int(s[1:]))[:12])))
        w("")
    # PROVENANCE, printed rather than assumed: a results.jsonl written before the fatal
    # oracle has no `sites` and no benign-carrier control, so the rows below are whatever its
    # own pass decided.  Re-printing such a file must not look like a re-scored one.
    old = [r for r in res if not is_control(r["vector"]) and "sites" not in r]
    if old:
        w("PASS PREDATES THIS ORACLE -- %d of %d vector cells carry no fatal SITE and the run"
          % (len(old), len(runs)))
        w("had no benign-carrier control, so these rows are as the original pass scored them:")
        w("per-vector `expect` markers, no site attribution, no clean-message subtraction.")
        w("Re-run to re-score; --report-only cannot recover evidence that was not recorded.")
        w("")
    if len({r.get("run") for r in res}) > 1:
        w("MIXED PASSES IN ONE FILE -- %s.  Each row's provenance is per RECORD, not per file."
          % " | ".join(sorted(str(x) for x in {r.get("run") for r in res})))
        w("")
    # THE PROBE'S LINE CAP, when it bit.  probe.c silences its fatal sites along with its
    # chatty ones, so a cut log is a non-measurement and never a negative -- but a reader
    # has to be told the denominators moved, and how far.
    cut = [r for r in res if _truncated(r)]
    if cut:
        w("PROBE LOG CUT IN %d CELLS -- probe.c stops logging at its line cap, fatal sites"
          % len(cut))
        w("included, so those cells cannot say whether the vector fired.  They are dropped")
        w("from the DENOMINATOR (not counted as misses).  Raise --probe-cap and re-run them:")
        for v in sorted({r["vector"] for r in cut}):
            w("  %-30s %s" % (L_(v) if not is_control(v) else v,
                              " ".join(sorted((r["state"] for r in cut
                                               if r["vector"] == v),
                                              key=lambda s: int(s[1:])))[:60]))
        w("")
    elif not any("truncated" in r for r in res):
        w("PASS PREDATES THE PROBE-CAP FIX -- no record says whether its probe log was cut,")
        w("so a cell that hit probe.c's 20 000-line default is in these counts as a MISS.")
        w("Re-run to close that: a cut log is scored as a miss rather than a non-result.")
        w("")
    w("THE ORACLE IS ONE RULE: a crit hook fired -> the vector reproduced in that state.")
    w("A crit hook is the firmware's own fatal path -- ASSERT_FAILURE, SYS_FATAL, and the abort")
    w("exception handler every data abort runs through.  Nothing else is consulted: not the")
    w("vector's expect markers, not its crit string, not which assert it was.  The justification")
    # MEASURED FROM THIS PASS, not quoted: a claim the report cannot check against the file
    # in front of it is not a justification.
    _cf = sum(1 for s in ctls if _fatal_ctl(ctls[s]))
    w("is the controls, and it is measured HERE: a control took a fatal in %d of the %d states"
      % (_cf, len(ctls)))
    w("with one%s.  A modem fatal is not something this target does on its own, so a fatal"
      % ("" if not _cf else " (" + " ".join(fatal_ctl[:12]) + ")"))
    w("after an injection is the injection.")
    w("")
    w("OF is per-vector, because a cell whose word did not drive to the end is not a negative --")
    w("it is not a measurement.  WHERE each row's fatals landed is printed per vector below,")
    w("next to the sink craft.py claims: that is information for the writeup and it changes no")
    w("count here.")
    w("")
    w("Vector names are prefixed with the VULN_MAPPING.md id of their ROOT CAUSE: X1-X12 are")
    w("paper rows, §C is \"crashes in the emulator, not in the paper\", §D is \"not eligible\".")
    w("Vectors sharing a prefix share a defect -- read the group's number once, not each row's.")
    w("")
    w("MIN is the FEWEST MODEL TRANSITIONS from s0 that still reach a state where the vector")
    w("reproduces, with the state that achieves it.  Every state was driven with its own")
    w("BFS-shortest access sequence, so this is the model minimum (an upper bound on it -- see")
    w("_min_walk).  MIN 0 means it fires at the fork point itself, with no walk at all.")
    w("")
    w("%-30s %6s %5s  %-11s %-18s %s"
      % ("VECTOR", "FIRED", "OF", "MIN", "s0 (baseline)", "KIND"))
    w("-" * 100)
    negfired, plain, split = [], [], []
    for v in sorted(by, key=_ord):
        recs = by[v]
        fired, denom, und = _tally(v)
        base = "FIRES" if _fired(recs.get("s0", {}),
                                 (plan.get("expects") or {}).get(v),
                                 (plan.get("effects") or {}).get(v)) else recs.get("s0", {}).get("verdict", "-")
        # Which TRANSPORT each cell used.  It is now ONE per vector by construction
        # (payload_sdus no longer looks at the walk), so a vector whose cells are split
        # between the two can only come from an OLD results.jsonl -- and that file's row is
        # a union of two experiments, which the reader has to be told.
        tg = {_target(r) for r in recs.values()}
        if any("nas-plain" in t for t in tg) and any("nas-prot" in t for t in tg):
            split.append(v)
        elif any("nas-plain" in t for t in tg):
            plain.append(v)
        # A vector with expect_repro=False is a REPRODUCIBLE NEGATIVE -- craft.py ships it
        # so the negative stays checkable.  0/N is its correct answer, and calling that a
        # missing baseline reads as a broken row.  A negative that FIRES is the opposite: a
        # measured false positive, and printing "0 is the expected answer" beside a non-zero
        # count is how a failed control gets read as a passing one.
        if not denom:
            flag = ("   <-- NOT A MEASUREMENT: the payload could not be selected in any "
                    "cell (see payload_sdus) -- RE-RUN --vectors %s" % v)
        elif v in neg and fired:
            negfired.append((v, len(fired), len(denom)))
            flag = "   <-- NEGATIVE CONTROL FIRED %d/%d -- FALSE POSITIVES, see below" % (
                len(fired), len(denom))
        elif v in neg:
            flag = "   <-- NEGATIVE CONTROL: 0 is the expected answer, and it holds"
        elif not _fired(recs.get("s0", {}),
                        (plan.get("expects") or {}).get(v),
                        (plan.get("effects") or {}).get(v)) and plan.get("keys", {}).get(v) == "no":
            # ONLY a key=no vector is supposed to fire at s0.  A key=as / key=nas vector
            # CANNOT: s0 is the bare fork point, and its precondition is a security context
            # the walk has not established yet.  Flagging those was 15 rows of noise that
            # read as 15 broken measurements.
            flag = "   <-- baseline did NOT fire, and this vector needs no key: row suspect"
        else:
            flag = ""              # MUST reset: `flag` is loop-scoped, and without this
                                   # branch a row with a clean baseline inherits the
                                   # previous row's warning.
        mw = _min_walk(fired)
        w("%-30s %6d %5d  %-11s %-18s %s%s"
          % (L_(v)[:30], len(fired), len(denom),
             "-" if mw is None else "%d @%s" % mw,
             base, plan["kinds"].get(v, "?"), flag))
        if und:
            w("%-30s        %d cells are not a measurement (short output word, a payload the"
              % ("", len(und)))
            w("%-30s        override rule could not select, or a probe log cut short): %s"
              % ("", " ".join(und[:12]) + (" ..." if len(und) > 12 else "")))
    w("-" * 100)
    if negfired:
        w("")
        w("FALSE-POSITIVE FLOOR -- a vector craft.py ships with expect_repro=False fired in a")
        w("state whose own controls stayed clean.  Its crash is documented as NOT caused by")
        w("its payload, so each hit is a false positive of THIS oracle and the SITES below")
        w("say what it is being credited with.  A floor that survives the clean-carrier")
        w("control is a real one: it is the states where an arbitrary payload kills the modem,")
        w("and every crashing row shares it.  Subtract these state sets, do not average them:")
        for v, f, n in negfired:
            w("  %-30s %d/%d states  %s"
              % (L_(v), f, n, " ".join(sorted(set(_tally(v)[0])))))
            for site, k in _sites(v, _tally(v)[0])[:4]:
                w("  %-30s   %3d  %s" % ("", k, site))
    if split:
        w("")
        w("OLD PASS -- NAS TRANSPORT WAS CHOSEN PER STATE.  These rows were measured by a")
        w("version that sent a plaintext 5GMM payload PROTECTED in states whose walk had done")
        w("a NAS SMC and UNPROTECTED in the rest, so the count is a UNION OF TWO EXPERIMENTS")
        w("and is not comparable with a row measured under one transport.  The tool now sends")
        w("each vector the way its OTA reproducer does, in every state.  Re-run these:")
        for v in split:
            recs = by[v]
            pr = sorted((s for s, r in recs.items() if "nas-prot" in _target(r)),
                        key=lambda s: int(s[1:]))
            fired = set(_tally(v)[0])
            w("  %-30s protected in %d states (%d fired), unprotected in %d (%d fired)"
              % (L_(v), len(pr), len(fired & set(pr)),
                 len(recs) - len(pr), len(fired - set(pr))))
    if plain:
        w("")
        w("DELIVERED AS PLAINTEXT NAS IN EVERY STATE -- these arrive with NO NAS security at")
        w("all, so a hit is the STRONGER claim (no key) and a miss does not rule out the")
        w("protected path.  Two different reasons, and the second one is a tool limit:")
        for v in plain:
            # A single-frame `nas` payload is unprotected because that is the transport its
            # OTA reproducer uses -- the row's precondition, not a compromise.  A MULTI-FRAME
            # one is unprotected because the positional override rule cannot select a
            # NAS-bearing entry at all, which is the format's constraint and not a property
            # of the finding.  Printing both under one sentence read as if the second were
            # also a deliberate choice.
            multi = any(_target(r).startswith("positional")
                        for r in by[v].values())
            w("  %-30s %-9s %s"
              % (L_(v), plan["kinds"].get(v, ""),
                 "multi-frame: the positional rule cannot target the NAS layer"
                 if multi else "its own OTA transport (pre-security slot, unprotected)"))
    if plan["skipped"]:
        w("")
        w("NOT MEASURABLE ON THIS AXIS -- these arrive BEFORE the model's s0.  The learner")
        w("forked at a camped, RRC_CONNECTED modem, so no state in this model can deliver a")
        w("BCCH SIB1 or a DL-CCCH Msg4.  This is a limit of the model's state space, not a")
        w("result about the vectors: each still reproduces at its own slot via run.sh.")
        for v in plan["skipped"]:
            w("  %-30s %s" % (L_(v), plan["kinds"].get(v, "")))
    w("")
    w("PER-VECTOR STATE SETS")
    net = {}
    for v in sorted(by, key=_ord):
        recs = by[v]
        fired, denom, und = _tally(v)
        net[v] = set(fired)
        w("")
        w("  %s" % L_(v))
        w("    fires in %d/%d states" % (len(fired), len(denom)))
        w("    fires : %s" % (" ".join(fired) or "-"))
        # THE SHORTEST WHOLE ATTACK, from a modem parked at the fork point.  The walk half is
        # the model minimum; the trigger half is however many carrier messages this vector's
        # payload needs, which is 1 for everything except a *-seq kind.  NOT minimised --
        # a curated reproducer carries whatever the fuzzer emitted.  So the trigger half is
        # an UPPER bound and the total is labelled accordingly.
        mw = _min_walk(fired)
        if mw is not None:
            ntrig = max((len(r.get("word") or ()) - r.get("walk_len", 0)
                         for r in recs.values() if r.get("word")), default=1)
            w("    shortest : %d transition%s (%s) + %d trigger message%s = %d messages "
              "from the fork point"
              % (mw[0], "" if mw[0] == 1 else "s", mw[1], ntrig,
                 "" if ntrig == 1 else "s", mw[0] + ntrig))
            w("               the walk half is the model minimum; the trigger half is the "
              "curated PoC, unminimised")
            if mw[0]:
                w("               walk : %s"
                  % " ".join(x.replace("RRC-DLInformationTransfer-MM-", "MM-")
                             for x in ((plan.get("states") or {}).get(mw[1]) or [])))
        # WHERE it died, printed next to the sink craft.py claims.  This changes no count --
        # the verdict is already in -- it is here so a row can be read for what it is.
        own = (plan.get("sinks") or plan.get("sites") or {}).get(v) or ""
        own_pcs = {e.split("=", 1)[1] for e in (plan.get("expects") or {}).get(v, [])
                   if "ABORT-PC=" in e}
        hits = _sites(v, fired)
        if hits:
            w("    craft.py sink: %s%s"
              % (own or "-", "  (PC %s)" % " ".join(sorted(own_pcs)) if own_pcs else ""))
            w("    fatal sites over the %d firing states:" % len(fired))
            own_short = own.split(":")[0].split("/")[-1]
            for site, n in hits[:8]:
                mine = ((own_short and own_short in site)
                        or any(site == "abort@" + pc for pc in own_pcs))
                w("      %4d  %s%s" % (n, site, "  <-- its own sink" if mine else ""))
        hist = defaultdict(int)
        for s in states:
            for m in recs.get(s, {}).get("markers", []):
                hist[m] += 1
        if hist:
            w("    probe markers over all states:")
            for m, n in sorted(hist.items(), key=lambda kv: -kv[1])[:6]:
                w("      %4d  %s" % (n, m))
    # Two vectors with the SAME fired-state set are one measurement reported twice, whatever
    # their file names say -- read the group's count once.  Grouping by ROOT CAUSE (site) is
    # the sharper question and craft.py has the field; this is the cheap half.
    groups = defaultdict(list)
    for v, s in net.items():
        if s:
            groups[frozenset(s)].append(v)
    dup = {k: vs for k, vs in groups.items() if len(vs) > 1}
    if dup:
        w("")
        w("IDENTICAL STATE SETS -- these vectors fire in exactly the same states, so their")
        w("counts are not independent evidence.  Read each group's number ONCE:")
        for k, vs in sorted(dup.items(), key=lambda kv: -len(kv[1])):
            w("  %d states  %s" % (len(k), " ".join(L_(x) for x in sorted(vs))))
    # DEPTH is printed beside every state, and there is a confound to see: the driver starts
    # dl_count at 0 at the fork and bumps it per driven message, so the trigger's PDCP COUNT
    # and RLC SN are always len(walk).  Depth and slot cannot be varied apart -- padding the
    # walk to equalise the SN would change the state -- so the honest move is to make depth
    # visible and let the reader check that a vector's hits track the STATE SET and not just
    # "everything at depth >= k".
    depth = {}
    for r in res:
        if r.get("walk_len") is not None:
            depth.setdefault(r["state"], r["walk_len"])
    w("")
    w("PER-STATE COUNTS  (d = walk depth = the trigger's PDCP COUNT / RLC SN)")
    for s in states:
        hit = [L_(v) for v in sorted(by, key=_ord) if s in net.get(v, ())]
        w("  %-6s d%-2s %2d/%2d  %s"
          % (s, depth.get(s, "?"), len(hit), len(by), " ".join(hit)))
    bydepth = defaultdict(lambda: [0, 0])
    for s in states:
        d = bydepth[depth.get(s, -1)]
        d[0] += sum(1 for v in by if s in net.get(v, ()))
        d[1] += len(by)
    w("")
    w("BY WALK DEPTH -- hits / cells.  A vector-independent trend here is a depth effect,")
    w("not a state effect; the per-vector state sets above are what distinguishes them.")
    for d in sorted(k for k in bydepth if k >= 0):
        h, n = bydepth[d]
        w("  depth %d  %4d/%-4d  %s" % (d, h, n, "%.0f%%" % (100.0 * h / n) if n else "-"))
    text = "\n".join(L)
    with open(os.path.join(out_dir, "report.txt"), "w") as fh:
        fh.write(text + "\n")
    return text


# =========================================================================== #
# PREFLIGHT -- the environment mismatches that look like "reproduces nowhere"
# =========================================================================== #

#: The trace-replayer modules basescope_drive loads on the bsfz path.  The ones
#: bsfz_py310_compat.py rewrites use PEP 701 f-strings (an expression spanning lines, nested
#: same-type quotes), which parse on 3.12 and NOT on 3.10.  Anything outside this list is
#: not on the drive path, so it is not checked -- a preflight that blocks a working run is
#: worse than no preflight.
_DRIVE_PATH_MODULES = ("context/nrue.py", "ueplay/trace_lib.py", "context/lteue.py",
                       "config/lte_trace_cfg.py")


def preflight(rehost, bs_src):
    """Refuse to run in an environment that CANNOT produce a result, and say why.

    MEASURED, not hypothetical.  Both checks below come from a run that produced 328 cells
    of clean-looking nothing: the rehost's qemu-system-arm links the interpreter that runs
    the trace replayer INSIDE the guest, and on a tree built against libpython3.10 the
    replayer's 3.12-only f-strings raise SyntaxError at _load_basescope() -- the child exits
    92 before driving a single symbol.  Every cell then comes back with no marker, which is
    indistinguishable from a vector that reproduces in no state.

    So: compare the guest interpreter with THIS one (they are the same libpython, since the
    child is a fork of the parked boot), and compile the modules that child will import.
    """
    qemu = os.path.join(rehost, "build", "qemu-system-arm")
    want = "libpython%d.%d" % sys.version_info[:2]
    if os.path.exists(qemu) and shutil.which("ldd"):
        try:
            out = subprocess.run(["ldd", qemu], stdout=subprocess.PIPE,
                                 stderr=subprocess.DEVNULL, timeout=60).stdout.decode()
        except Exception:
            out = ""                       # cannot check -> do not pretend to have checked
        libs = sorted(set(re.findall(r"libpython\d+\.\d+", out)))
        if libs and want not in libs:
            sys.exit("PREFLIGHT: %s links %s but this is %s.\n"
                     "  The guest's embedded CPython is the one qemu links, so the trace\n"
                     "  replayer would run under %s while this process (and the source it\n"
                     "  hands over) is %s.  Run this under a matching interpreter -- e.g.\n"
                     "  `make state-trigger-quectel` (ubuntu:24.04 / libpython3.12), or a\n"
                     "  rehost tree built against %s."
                     % (qemu, ",".join(libs), want, ",".join(libs), want, want))
    bad = []
    for rel in _DRIVE_PATH_MODULES:
        path = os.path.join(bs_src, rel)
        if not os.path.exists(path):
            continue
        try:
            with open(path, "rb") as fh:
                compile(fh.read(), path, "exec")
        except SyntaxError as e:
            bad.append((rel, "line %s: %s" % (e.lineno, e.msg)))
    if bad:
        sys.exit("PREFLIGHT: the trace replayer does not parse under %s (python %d.%d):\n%s\n"
                 "  basescope_drive._load_basescope() would raise inside the guest and every\n"
                 "  child would exit 92 -- 0 markers in every cell, which reads as 'this\n"
                 "  vector reproduces in no state'.  Fix the interpreter or the source:\n"
                 "  python3 bsfz_py310_compat.py %s        # idempotent, --revert undoes it"
                 % (want, sys.version_info[0], sys.version_info[1],
                    "\n".join("    %-24s %s" % b for b in bad), bs_src))
    print("preflight: guest interpreter %s, %d drive-path modules parse"
          % (want, len(_DRIVE_PATH_MODULES)))


# =========================================================================== #

def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--rehost", required=True)
    ap.add_argument("--model", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--vectors", help="comma-separated subset (default: every drivable "
                                      "vector)")
    ap.add_argument("--states", help="comma-separated subset (default: every state in the "
                                     "model)")
    ap.add_argument("--instances", type=int, default=8)
    ap.add_argument("--cpu-offset", type=int, default=0,
                    help="first core to pin to (default 0).  On a shared box put this past "
                         "the other workload: a starved boot is ~10x slower per cell and "
                         "does not fail visibly.")
    ap.add_argument("--cpus-per", type=int, default=3,
                    help="cores per parked boot (0 = do not pin); a starved boot reports "
                         "false negatives, see peers/pocs/basescope/README.md")
    ap.add_argument("--basescope-src",
                    help="BaseSCOPE trace-replayer src (basescope_drive._load_basescope). "
                         "Auto-detected beside --rehost when omitted; its built-in default "
                         "is an absolute path from another machine.")
    ap.add_argument("--pydeps", help="extra PYTHONPATH for the guest's CPython "
                                     "(scapy / pycrate / CryptoMobile)")
    ap.add_argument("--boot-timeout", type=int, default=1500)
    ap.add_argument("--timeout", type=int, default=300)
    ap.add_argument("--probe-cap", type=int, default=PROBE_CAP,
                    help="probe.c line budget per cell (default %d).  probe.c's OWN default "
                         "is 20000 and it gates the FATAL sites too, so a chatty cell stops "
                         "logging the only thing this tool scores.  Lower it only to bound "
                         "disk; a cut log is recorded as a non-measurement, never a miss."
                         % PROBE_CAP)
    ap.add_argument("--tail", type=int, default=TAIL_QUANTA,
                    help="quanta to keep the guest running AFTER the trigger (default %d).  "
                         "Raise it for a vector whose fatal is DELAYED -- one that corrupts "
                         "an allocator structure and dies at the next allocation.  No cell "
                         "measured so far needs it (X11, the case it was added for, fires at "
                         "0 once delivered protected), and 18000 costs ~3-4x per cell; see "
                         "TAIL_QUANTA for the numbers." % TAIL_QUANTA)
    ap.add_argument("--vuln-ids",
                    help="VULN_MAPPING.md's machine-readable join (default: the copy baked "
                         "into the image, else data/3_crashes/QUECTEL/"
                         "vuln_ids.json).  Names print as X7:dcch-connctrl.")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args()

    out_dir = os.path.abspath(args.out)
    if args.report_only:
        print(report(out_dir, args.vuln_ids))
        return 0
    os.makedirs(out_dir, exist_ok=True)

    bs_src = args.basescope_src
    if not bs_src:
        for cand in (os.path.join(os.path.dirname(os.path.abspath(args.rehost)),
                                  "basescope-artifacts", "trace-replayer", "src"),
                     os.path.join(os.path.dirname(os.path.abspath(args.model)),
                                  "..", "..", "..", "trace-replayer", "src")):
            if os.path.isdir(cand):
                bs_src = os.path.abspath(cand)
                break
    if not bs_src or not os.path.isdir(bs_src):
        sys.exit("cannot find the BaseSCOPE trace-replayer src; pass --basescope-src")
    print("bs src   : %s" % bs_src)
    preflight(args.rehost, bs_src)

    initial, edges = parse_model(args.model)
    seqs = access_sequences(initial, edges)
    VEC = load_vectors(args.rehost)
    _ids = load_vuln_ids(args.vuln_ids)
    PAPER = paper_labels(VEC, _ids)
    if not _ids:
        print("NB no vuln_ids.json found -- vector names will print without their paper id")
    else:
        _un = sorted(n for n, p in PAPER.items() if p == "?")
        if _un:
            print("NB %d vectors have a root cause vuln_ids.json does not list: %s"
                  % (len(_un), " ".join(_un)))

    want_v = set(args.vectors.split(",")) if args.vectors else None
    want_s = set(args.states.split(",")) if args.states else None

    # A name that matches nothing used to produce an EMPTY plan, and the failure surfaced
    # as `min() arg is an empty sequence` twelve lines down -- or, for `--states all`, as no
    # failure at all, because "all" was a magic value meaning the same as omitting the flag.
    # Either way the run does not measure what the command line says it does, so both are
    # errors now.  Omitting a flag is still how you ask for everything.
    if want_v:
        unknown = sorted(want_v - set(VEC))
        if unknown:
            sys.exit("--vectors: no such vector in craft.VECTORS: %s" % " ".join(unknown))
    if want_s:
        unknown = sorted(want_s - set(seqs))
        if unknown:
            sys.exit("--states: no such state in the model%s: %s"
                     % (" (omit --states for all %d)" % len(seqs), " ".join(unknown)))

    drivable, prefork = [], []
    for n, v in sorted(VEC.items()):
        if want_v and n not in want_v:
            continue
        if v.kind in CARRIER:
            drivable.append(n)
        else:
            prefork.append(n)          # `raw`: BCCH/CCCH, before the fork point

    states = [s for s in sorted(seqs, key=lambda x: int(x[1:]))
              if not want_s or s in want_s]
    # ONE benign-carrier control per (state, carrier) -- the carriers in play, not all seven
    # kinds, so this costs len(states) x 2 cells for a full run rather than x 7.  It is the
    # control that decides whether a fatal is the payload's or the state's; without it every
    # crashing vector inherits a state that dies on a clean message.
    carriers = sorted({CARRIER[VEC[v].kind] for v in drivable})
    cells = [{"state": s, "vector": "control", "walk": seqs[s], "carriers": []}
             for s in states]
    cells += [{"state": s, "vector": "control:" + c, "walk": seqs[s], "carriers": [c]}
              for c in carriers for s in states]
    cells += [{"state": s, "vector": v, "walk": seqs[s]} for v in drivable for s in states]

    plan = {"model": args.model, "rehost": args.rehost, "initial": initial,
            "states": {s: seqs[s] for s in states}, "vectors": drivable,
            "skipped": prefork, "carriers": carriers,
            "negatives": [n for n in drivable if not VEC[n].expect_repro],
            "kinds": {n: VEC[n].kind for n in VEC},
            # `effects` picks the oracle (crash vs non-faulting marker); `sinks` and `expects`
            # are what the attribution table checks a row against -- NOT called "sites",
            # because a RECORD's "sites" are the fatals that cell actually took and the two
            # would read as the same thing; `keys` gates the s0-baseline warning.
            "effects": {n: VEC[n].effect for n in VEC},
            # The VULN_MAPPING.md id per vector, resolved through its root cause, so every
            # consumer of this plan (report, --report-only, anything downstream) names a
            # vector the same way the paper does without re-deriving the join.
            "paper": PAPER,
            "sinks": {n: VEC[n].site for n in VEC},
            "expects": {n: list(VEC[n].expect) for n in VEC},
            "keys": {n: VEC[n].key for n in VEC},
            "cells": cells}
    with open(os.path.join(out_dir, "plan.json"), "w") as fh:
        json.dump(plan, fh, indent=1)

    print("model    : %s" % args.model)
    print("states   : %d (walk depth %d..%d)"
          % (len(states), min(len(seqs[s]) for s in states),
             max(len(seqs[s]) for s in states)))
    print("vectors  : %d drivable" % len(drivable))
    print("           %d pre-fork, not measurable here: %s"
          % (len(prefork), " ".join(lbl(n, PAPER) for n in prefork)))
    prot = [n for n in drivable if VEC[n].kind in PROT_KINDS]
    if prot:
        print("           %d protected-NAS, delivered at the driver's NAS layer (live keys "
              "and dl_sqn): %s" % (len(prot), " ".join(prot)))
    # A multi-frame protected-NAS payload gets ONE NAMED CARRIER PER FRAME, because the
    # positional rule cannot select a NAS-bearing entry.  Said at plan time because it is
    # the difference between this row being a measurement and being a transport artefact:
    # these used to go in as plaintext and score 0 everywhere.
    for n in prot:
        if VEC[n].kind in SEQ_KINDS and len(split_frames(VEC[n].payload)) > 1:
            print("           %s: %d frames -> PROTECTED, one named carrier each "
                  "(see nas_carriers)" % (n, len(split_frames(VEC[n].payload))))
    # A plain `nas` payload keeps its OTA transport in EVERY state: unprotected 5GMM in a
    # DLInformationTransfer, which is embed_peers._Shot.nas_tb (protect=False).  Said at plan
    # time because it is the reason such a row is comparable with a nas-prot one.
    mixed = [n for n in drivable if VEC[n].kind in MIXED_KINDS]
    for n in mixed:
        print("           %s: MIXED -- frame 0 PROTECTED NAS, frame 1 cleartext RRC, one "
              "named carrier each (see build_mixed_cell)" % n)
    plain = [n for n in drivable if VEC[n].kind == "nas"]
    if plain:
        print("           %d plaintext-NAS, delivered UNPROTECTED (DLInformationTransfer) in "
              "every state, as OTA: %s" % (len(plain), " ".join(plain)))
    nctl = len(states) * (1 + len(carriers))
    print("cells    : %d (%d controls = %d walk-only + %d benign-carrier [%s], + %d vector)"
          % (len(cells), nctl, len(states), len(states) * len(carriers),
             " ".join(c.replace("RRC-DLInformationTransfer-MM-", "MM-") for c in carriers),
             len(cells) - nctl))
    print("oracle   : a crit hook fired (assert / SYS_FATAL / abort handler) -> reproduced."
          "  Same rule for all %d vectors." % len(drivable))
    noncrash = [n for n in drivable if VEC[n].effect in ("oob write", "oob read")]
    if noncrash:
        print("           NB craft.py records %d of them as NON-FAULTING (%s): they do not "
              "crash anywhere, so 0/N is their correct answer under this rule, not a miss."
              % (len(noncrash), " ".join(noncrash)))
    if args.dry_run:
        return 0

    run(plan, out_dir, args.rehost, args.instances, args.boot_timeout,
        args.timeout, args.cpus_per, bs_src, args.pydeps, args.cpu_offset,
        args.probe_cap, args.tail)
    print(report(out_dir, args.vuln_ids))
    return 0


if __name__ == "__main__":
    sys.exit(main())
