#!/usr/bin/env python3
r"""In how many protocol states is a finding triggerable?

The curated POCs in `data/3_crashes/` each fire from ONE starting point: a
fresh UE.  That answers "does the bug exist", not "how much of the protocol state space
exposes it" -- and for a state-dependent finding those are very different numbers.  This
tool answers the second one, by crossing the two artifacts this repo already has:

  * the learned state machine   evaluation/1_active_learning_results/SRS/basescope/
                                model_latest.dot  -- a complete Mealy machine.  How many
                                states it has is whatever the promoted model has TODAY, so
                                the plan records its hash and the report checks it.
  * the findings                data/3_crashes/SRS/*.bsfz|*.json

For every state it takes a shortest access sequence out of the model, drives the UE along
it, and then plays the POC's trigger from there.  Per (state, POC) it reports whether the
finding fired, using the same exit-code verdicts as scripts/repro_findings.sh.

    walk to state          play the trigger        verdict
    [MIBSIB1, Setup,  ...] [IdentityRequest4]  ->  ASan report -> triggerable

HOW THE WALK IS DRIVEN.  `RALPH_BS_PREFIX` (added to ue_drive.py for this) drives the
access sequence INSIDE the exec, before the seed's word, with content built from the live
context -- the same way the learner drove it.  It is deliberately not `RALPH_UE_BOOT_SEQ`:
that one also builds a SKIP SET, so any symbol shared between the walk and the POC would
be dropped from the POC, silently disarming the trigger.  The walk's own verdict is not
the exec's (own exit code 91), so nothing it does gets attributed to the POC.

THE POC'S CAMPING PREFIX IS STRIPPED.  A POC word starts with its own RRC-MIB/SIB1/Setup.
Replayed after a walk that already camped the UE, that re-camps mid-run and throws away
the state we just built -- every state would then trivially "trigger", measuring nothing.
So the LEADING camp symbols are removed and the walk supplies them instead.  Interior ones
are left alone: they are part of what the POC tests.  The model agrees with this split --
RRC-SIB1/RRC-Setup are inert EPSILON self-loops in every state, i.e. the learner also
camped before the query and its s0 is a camped, RRC-connected UE.

TWO CONTROLS, both necessary to read the number:

  * WALK-ONLY (poc="control"): the access sequence with no POC at all.  A state whose walk
    cannot be driven, or that crashes on the way, is NOT evidence about any finding -- it
    is excluded from that finding's denominator and reported separately.
  * s0 (the walk is just [MIBSIB1, Setup]) reproduces the plain repro_findings.sh replay (ae/experiments/e3_vulns.py)
    verdict.  If a POC does not fire there, the strip above changed its meaning and its
    whole row is suspect; the report flags that.

The walk-only run also records the UE's OWN state vector (the TRACK_ENUM probes the srsUE
instrumentation reports: `{0x6:0->1}` -> `{"0x6": 1}`).  The model is a hypothesis about a
DIFFERENT build (it was learned over the socket SUL against srsue-std); this is the
evidence for how well its states actually separate inside the embed UE, and the report
prints the distinct-vector count next to the state count.

USAGE (host):

    scripts/state_trigger.py                       # SRS, every state, every POC
    scripts/state_trigger.py --target OAI          # the OAI model + the OAI findings
    scripts/state_trigger.py --poc guti            # one POC
    scripts/state_trigger.py --states s0,s3,s7     # a few states
    scripts/state_trigger.py --dry-run             # print the plan, run nothing
    scripts/state_trigger.py --report-only         # re-print the report from results.jsonl

Results land in --out (default evaluation/3_state_triggerability/SRS): `plan.json`, the
stripped POCs, `results.jsonl` (one line per exec), `report.txt`.

INSIDE the container this same file is the executor (`--run /out/plan.json`); the host mode
only builds the plan and does the `docker run`.
"""
import argparse
import collections
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from collections import OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)

#: What the learner's forkserver parent drove before the first query, so the model's s0 is
#: a camped, RRC-connected UE.  Every walk starts here; see the module docstring.
#: `run_campaign.BOOT_SEQ` is the same for every embed target, so this is not per-target.
BOOT = ["RRC-MIBSIB1", "RRC-Setup"]

#: Per-UE defaults.  Everything else in this file is target-agnostic: the model DOT, the
#: POC dir and the driver (`peers/ue_drive.py`, bind-mounted into any *-fuzz
#: image) have the same shape for all three, so a target IS just these four paths.
TARGETS = {
    "SRS": {
        "model": "evaluation/1_active_learning_results/SRS/basescope/model_latest.dot",
        "pocs":  "data/3_crashes/SRS",
        "image": "basescope-srsue-fuzz",
        "out":   "evaluation/3_state_triggerability/SRS",
        "label": "srsUE",
    },
    "OAI": {
        "model": "evaluation/1_active_learning_results/OAI/basescope/model_latest.dot",
        "pocs":  "data/3_crashes/OAI",
        "image": "basescope-oai-fuzz",
        "out":   "evaluation/3_state_triggerability/OAI",
        "label": "OAI nr-uesoftmodem",
    },
    "UERANSIM": {
        "model": "evaluation/1_active_learning_results/UERANSIM/basescope/model_latest.dot",
        "pocs":  "data/3_crashes/UERANSIM",
        "image": "basescope-ueransim-fuzz",
        "out":   "evaluation/3_state_triggerability/UERANSIM",
        "label": "UERANSIM",
    },
}
DEFAULT_TARGET = "SRS"

#: Camping symbols.  Stripped from the HEAD of a POC word (the walk supplies them), and
#: never used as a walk edge -- they are inert self-loops in the model anyway.
CAMP = ("RRC-MIB", "RRC-SIB1", "RRC-MIBSIB1", "RRC-Setup")

#: Files in a POC directory that are METADATA, not findings.  collect_pocs takes every
#: .bsfz/.json in there, so a sidecar with a .json extension is otherwise driven as a POC
#: word and shows up as an extra row -- measured, reported, and meaningless.
SIDECARS = ("paper_ids.json", "vuln_ids.json")

#: exit code -> (verdict, is-the-finding-fired).  Same allowlist as repro_findings.sh: a
#: verdict must never be "non-zero", or a broken image scores a perfect run.  The one
#: difference is rc=1, which is only ASan-reported-without-abort when ASan actually said
#: so -- see _verdict.
VERDICTS = {
    134: ("ABORT/ASan", True),
    139: ("SEGV", True),
    0: ("clean", False),
    90: ("NOINPUT(driver)", False),
    91: ("PREFIX_FAILED", False),        # ue_drive.PREFIX_FAILED -- the WALK failed
    92: ("ERROR(driver)", False),
    126: ("NOT-EXECUTABLE", False),
    127: ("BINARY-MISSING", False),
}

#: [A-Z] too, or SEGV -- the most common OAI crash -- comes out as a null `asan` field and
#: a memory-safety finding reads as an unexplained abort.
_ASAN = re.compile(r"AddressSanitizer: ([A-Za-z-]+)")
#: One stack frame of an ASan report, symbolized (`in func file:line`) or not
#: (`(/usr/local/bin/oaiue-fuzz+0x1100221)`).  The images bake symbolize=0, so normally the
#: second: an offset into the binary, which is stable across runs where the PC is not.
_FRAME = re.compile(r"^\s*#\d+ 0x[0-9a-f]+\s+(?:in (?P<fn>\S+)|\((?P<mod>[^()]+)\))", re.M)

#: COLOUR CODES ARE STRIPPED BEFORE ANY OF THIS IS PARSED, and that is a correctness fix,
#: not a tidy-up.  OAI's logger ends a line with an ANSI reset that lands at the HEAD of the
#: next one, so the driver's own line does not start at column 0:
#:
#:     \x1b[0mue_drive: DRIVE RRC-DLInformationTransfer-MM-Secur... -> UL=[...]
#:
#: Every regex below used to be ^-anchored, which dropped such a line IN SILENCE -- 30 of
#: OAI's 544 DRIVE lines and 24 of 396 in the crash pass, i.e. the UL evidence for a cell
#: was lossy in a way nothing reported.  For `prefix done` the same miss is worse than
#: lossy: it made prefix_ok False, which drops the state from `usable` for EVERY poc
#: (run_plan), and it is the only place the UE's own state vector comes from.  A walk
#: cannot fail by losing a log line.
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

#: The driver's own lines.  `^.*?` keeps the match line-scoped (so these still cannot span
#: lines) while allowing whatever the UE left in front of it -- stripping ANSI fixes the
#: case seen so far, this fixes the class: any interleaved write with no trailing newline.
_PREFIX_DONE = re.compile(r"^.*?ue_drive: prefix done \((\d+) symbols\) state=(.*)$", re.M)
_PREFIX_FAIL = re.compile(r"^.*?ue_drive: prefix FAILED at (\S+) \((.*)\)$", re.M)
#: RALPH_BS_DEBUG's per-symbol line.  The UE's UL answer to the trigger is the BEHAVIOURAL
#: signal, recorded beside the verdict.
_DRIVE = re.compile(r"^.*?ue_drive: DRIVE (\S+).*?-> UL=(.*)$", re.M)
#: Lines the UE itself logs when it mishandles a message.  A second signal, and for some
#: findings the only one: the type confusion 1_guti_type_confusion is named after shows up
#: ONLY as the asn1 wrong-choice line -- srsUE reads a SUCI/S-TMSI as a 5G-GUTI, which is a
#: memory error just often enough to matter (identity type 4 is an ASan heap-buffer-overflow) and
#: silent otherwise.  An exit code alone cannot tell those apart.
#:
#: THE THIRD FIELD IS WHAT THE LINE MEANS, and it has to be there or the counts built from
#: these are nonsense in a way that reads as a result.  "mishandled" is the UE getting it
#: WRONG; "rejected" is the UE getting it RIGHT -- an integrity failure or a
#: not-compatible-with-current-state is the UE correctly refusing the message.  Summing the
#: two would score a UE that defends itself the same as one that falls over.
MISHANDLED, REJECTED = "mishandled", "rejected"
_MARKERS = (
    ("asn1-wrong-choice", re.compile(r'Invalid field access for choice type "[^"]+" \("([^"]+)"!="([^"]+)"\)'), MISHANDLED),
    ("asn1-unpack-fail",  re.compile(r"Failed to unpack|SRSASN_ERROR"), MISHANDLED),
    ("integrity-fail",    re.compile(r"Integrity check failure"), REJECTED),
    ("nas-wrong-state",   re.compile(r"Not compatibale with current state"), REJECTED),
)
_MARKER_KIND = {name: kind for name, _rx, kind in _MARKERS}
_ULNAME = re.compile(r"'([^']+)'")

#: A cell FIRES iff the UE corrupted memory: an ASan report, a SEGV, an abort.  Derived from
#: the RECORD, so --report-only re-scores an existing results.jsonl.
_MEM_VERDICTS = ("ABORT/ASan", "SEGV", "ASan-report")


def mem_fired(r):
    """Did the finding fire in this record, i.e. did the UE end on a memory-safety verdict."""
    v = r.get("verdict") or ""
    return bool(r.get("fired")) and bool(
        r.get("asan") or r.get("crash_site") or v in _MEM_VERDICTS or v.startswith("sig"))


def load_paper_ids(poc_dir):
    """POC name -> {paper, desc, type, paper_state}, from `paper_ids.json` beside the POCs.

    The join to `tab:bugs_found` lives in data/3_crashes/PAPER_MAPPING.md and
    its JSON form; NOTHING is duplicated here, and a missing file is not an error -- the
    report just prints bare names, exactly as it did before this existed.

    Keyed on the POC FILE NAME because that is the only identifier this tool has (the
    QUECTEL twin keys on root cause, which it can do because craft.Vector carries a `site`).
    Several POCs may share one id: the paper counts DEFECTS, and S1 is one defect with two
    files.  The report says so rather than printing the number twice.
    """
    p = os.path.join(poc_dir, "paper_ids.json")
    if not os.path.exists(p):
        return {}, {}
    with open(p) as fh:
        d = json.load(fh)
    return d.get("by_poc", {}), d.get("paper_rows_without_a_poc", {})


def _lbl(poc, ids, width=40):
    """"S10:11_buffer_overflow..." -- one format everywhere, so a row is never ambiguous.

    A POC with no entry gets `?:`, which is a visible gap rather than a silent one: an
    unmapped finding is the case where the report and the paper would disagree without
    saying so.
    """
    pid = (ids.get(poc) or {}).get("paper")
    return ("%s:%s" % (pid or "?", poc))[:width]


# =========================================================================== #
# MODEL -- parse the learned DOT and get one shortest access sequence per state
# =========================================================================== #

_EDGE = re.compile(r'^\s*(\w+)\s*->\s*(\w+)\s*\[label="(.*?)\s*/\s*(.*?)"\s*\];?\s*$')
_START = re.compile(r'^\s*(__start\d*)\s*->\s*(\w+)\s*;?\s*$')


def _inputs(label):
    """The input symbols on one edge.  A raw learned DOT has one per edge; the CLEANED
    form (analysis/cleanup_model.py) merges every input sharing a (target, output) into
    ONE edge and lists them in braces:

        label="{RRC-Reject,\\n RRC-Paging,\\n RRC-Release} / EPSILON"

    Both are accepted, because a hand-edited or prettified model is exactly what someone
    reaches for when they want to try a different state machine -- and taking that brace
    list as a single symbol would not fail loudly, it would fail as "every walk through
    this edge could not be driven", i.e. as states silently dropped.

    A Sigma abbreviation (Σ, Σ ∖ {...}) is NOT expanded: it stands for "the rest of the
    alphabet", which is a set this function cannot know.  Those edges are dropped, so a
    --abbrev cleaned model yields fewer reachable states, not wrong ones.
    """
    label = label.strip()
    if label.startswith("{") and label.endswith("}"):
        label = label[1:-1]
    # The list separator in a cleaned label is ",\n" as two LITERAL characters inside the
    # quoted label, so replace the sequence -- NOT str.strip("\\n"), which strips the
    # CHARACTERS "\" and "n" and would eat the last letter of any symbol ending in n.
    syms = [s.replace("\\n", " ").strip() for s in label.split(",")]
    return [s for s in syms if s and not s.startswith("Σ")]


def model_sha1(path):
    """Content hash of a model DOT.

    The plan records the model PATH, and a path is not an identity: `model_latest.dot` is
    what a later learning run overwrites.  When that happens every denominator in an
    already-written report belongs to a state machine that no longer exists at the name the
    report prints -- which is not hypothetical, it is what the promoted models (63184a6e)
    did to the passes shipped the day before: SRS 44 states -> 28, OAI 13 -> 50,
    UERANSIM 102 -> 99.  Nothing detected it because nothing had recorded it.
    """
    h = hashlib.sha1()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_model(path):
    """(initial_state, {src: [(input, dst, output), ...]}) from a learned Mealy DOT."""
    edges = OrderedDict()
    initial = None
    with open(path) as fh:
        for line in fh:
            m = _START.match(line)
            if m:
                initial = m.group(2)
                continue
            m = _EDGE.match(line)
            if not m:
                continue
            src, dst, inp, out = m.groups()
            if src.startswith("__start"):
                continue
            for sym in _inputs(inp):
                edges.setdefault(src, []).append((sym, dst, out))
    if initial is None:
        raise SystemExit("%s: no __start edge -- cannot tell which state is initial" % path)
    return initial, edges


def access_sequences(initial, edges):
    """state -> shortest input sequence from `initial`.  BFS, so shortest AND deterministic
    (edges keep DOT order).  Camp symbols are never taken: they are inert self-loops here,
    and a walk must not re-camp halfway."""
    seqs = {initial: []}
    queue = [initial]
    while queue:
        cur = queue.pop(0)
        for inp, dst, _out in edges.get(cur, ()):
            if dst in seqs or dst == cur or inp in CAMP:
                continue
            seqs[dst] = seqs[cur] + [inp]
            queue.append(dst)
    return seqs


# =========================================================================== #
# POCS -- read the curated findings and strip their camping prefix
# =========================================================================== #

def _bsfz():
    """basescope_content, from peers (host) or /impl/basescope-peers (container)."""
    for d in (os.path.join(REPO, "src", "embed_peers"), "/impl/basescope-peers"):
        if os.path.exists(os.path.join(d, "basescope_content.py")):
            sys.path.insert(0, d)
            break
    import basescope_content
    return basescope_content


def _strip(names, mode):
    """How many leading entries of a POC word the walk replaces.

    head  drop the LEADING camp symbols only -- the walk camps, so the POC must not.
    last  drop everything up to and including the LAST camp symbol.  Some POCs (6, 9)
          re-camp in the MIDDLE: the fuzzer found them from a cold UE, and the camping
          resets the UE, so only the suffix after it is the trigger.  Replayed after a
          walk, that interior re-camp throws the state away -- the walk becomes a no-op
          and the row measures nothing.  Under `last` the walk supplies that camping and
          the suffix is what gets tested.  It also drops whatever the earlier messages set
          up, so it is not a free choice: the s0 baseline is
          what says whether the trigger survived.
    none  drive the POC verbatim.  Only sensible with an empty walk.
    """
    if mode == "none":
        return 0
    if mode == "last":
        idx = [i for i, n in enumerate(names) if n in CAMP]
        if idx:
            return idx[-1] + 1
    n = 0
    while n < len(names) and names[n] in CAMP:
        n += 1
    return n


def _read_env_sidecar(path):
    """`export K="V"` lines from a POC's .env -- the network-side configuration a finding
    needs (RALPH_BS_CTX_SET), which message bytes cannot carry."""
    env = {}
    if not os.path.exists(path):
        return env
    for line in open(path):
        m = re.match(r'\s*(?:export\s+)?([A-Za-z_][A-Za-z_0-9]*)=(.*)', line)
        if m:
            env[m.group(1)] = m.group(2).strip().strip('"').strip("'")
    return env


def collect_pocs(poc_dir, out_dir, filt=None, strip="head"):
    """Every POC, with its camping prefix stripped, written into out_dir/pocs/.

    A .bsfz carries sequence AND payloads, so it is re-packed without the leading entries;
    a .json is a bare word and is just re-written shorter.  Returns plan entries.
    """
    bc = _bsfz()
    os.makedirs(os.path.join(out_dir, "pocs"), exist_ok=True)
    out = []
    files = sorted(f for f in os.listdir(poc_dir) if f.endswith((".bsfz", ".json"))
                   and f not in SIDECARS)
    for fn in files:
        name = fn.rsplit(".", 1)[0]
        if filt and filt not in name:
            continue
        src = os.path.join(poc_dir, fn)
        env = _read_env_sidecar(os.path.join(poc_dir, name + ".env"))
        raw = open(src, "rb").read() if fn.endswith(".bsfz") else None
        # A .json POC is a WORD: a flat list of symbol-name strings.  Anything else in this
        # directory that happens to end in .json is metadata, and a metadata file driven as
        # a word is a bogus extra row in every report (paper_ids.json did exactly that
        # before SIDECARS existed).  Checking the SHAPE as well as the name means the next
        # sidecar someone adds cannot repeat it.
        names = ([m.name for m in bc.parse(raw).messages] if raw is not None
                 else json.load(open(src)))
        if raw is None and not (isinstance(names, list)
                                and all(isinstance(x, str) for x in names)):
            print("  skipping %s: not a POC word (a list of symbol names)" % fn)
            continue
        names = list(names)
        cut = _strip(names, strip)

        # A POC whose word is camping ALL THE WAY DOWN (UERANSIM 17_NPD_sib1_bitstring:
        # the malformed SIB1 IS the trigger) has nothing left after the strip.  It used to
        # be dropped here, which quietly shrank the corpus -- the one outcome a measurement
        # tool must never produce.  Keep it, drive it VERBATIM, and mark it: only its COLD
        # row means anything, because in any other state its own camping overwrites the
        # walk.  Reported, with that caveat, instead of vanishing.
        camp_trigger = cut == len(names)
        if camp_trigger:
            cut = 0

        if raw is not None:
            seq = bc.parse(raw)
            dst = os.path.join(out_dir, "pocs", name + ".bsfz")
            with open(dst, "wb") as fh:
                fh.write(bc.pack(seq.messages[cut:], seq.context, seq.mode))
            kind = "bsfz"
        else:
            dst = os.path.join(out_dir, "pocs", name + ".json")
            with open(dst, "w") as fh:
                json.dump(names[cut:], fh)
            kind = "word"

        # RELATIVE to the out dir: the host writes it here, the container reads it under
        # /out, and an absolute host path would simply not exist there.
        out.append({"name": name, "kind": kind, "file": os.path.relpath(dst, out_dir),
                    "env": env, "word": names[cut:], "stripped": names[:cut],
                    "camp_trigger": camp_trigger,
                    # Same convention as repro_findings.sh: a POC we PATCHED must come out
                    # clean, so a hit on it is a surprise.
                    "expect_clean": "no_crash" in name})
    return out


# =========================================================================== #
# EXECUTOR -- runs INSIDE the container, one UE process per (state, POC)
# =========================================================================== #

def _base_env():
    """The environment scripts/repro_findings.sh sets, which the image expects."""
    env = dict(os.environ)
    env.update({
        "RALPH_UE_BOOT_SEQ": "",           # nothing pre-driven: no skip set, ever
        "RALPH_UE_CFG": os.environ["UE_TRACE_CFG"],
        "RALPH_EMBED_PEERS": "1",
        "RALPH_PEERS_DIR": "/impl/basescope-peers",
        "PYTHONHASHSEED": "0",
        "PYTHONPATH": "/impl/mutator:/impl/basescope-controller:/impl/basescope-peers",
    })
    return env


def _verdict(rc, out):
    """(verdict, fired).  rc=1 counts as a finding only if ASan actually reported: the UE
    exits 1 for plenty of dull reasons, and "non-zero == bug" is how a broken build scores
    a perfect run."""
    if rc in VERDICTS:
        return VERDICTS[rc]
    if rc == 1:
        return ("ASan-report", True) if _ASAN.search(out) else ("rc=1", False)
    if rc < 0:
        # subprocess reports a killed child as -N; repro_findings.sh sees the SHELL's
        # 128+N (134/139) and names those.  Same event, so use the same names -- OAI's
        # ASan aborts arrive here as -6 and would otherwise read as an unexplained "sig6".
        return ({6: ("ABORT/ASan", True), 11: ("SEGV", True)}
                .get(-rc, ("sig%d" % -rc, True)))
    return ("rc=%d" % rc, False)


def _crash_site(out, n=3):
    """Top `n` frames of the ASan report, as a stable fingerprint string.

    WHY IT IS RECORDED.  An exit code says a finding fired; it does NOT say WHICH bug
    fired.  Two curated POCs can carry different names, different words and still land on
    the same faulting instruction -- and then their two state counts are one number
    reported twice, not independent evidence.  With the site recorded the report can say
    so (see the ATTRIBUTION section) instead of leaving it to be noticed by hand.

    Only the FIRST frame block is used: ASan prints the allocation and free stacks after
    it, and those are not where the crash is.
    """
    m = re.search(r"ERROR: AddressSanitizer:", out)
    if not m:
        return None
    tail = out[m.end():]
    cuts = [i for i in (tail.find("allocated by"), tail.find("freed by"),
                        tail.find("SUMMARY:")) if i > 0]
    frames = []
    for fm in _FRAME.finditer(tail[:min(cuts) if cuts else len(tail)]):
        frames.append(fm.group("fn") or os.path.basename(fm.group("mod")))
        if len(frames) >= n:
            break
    return "|".join(frames) or None


def _run_one(job, timeout, keep_logs, out_dir):
    env = _base_env()
    # THE POC'S SIDECAR FIRST, THE EXPERIMENT'S VARIABLES AFTER IT.  A .env beside a POC is
    # network-side configuration (RALPH_BS_CTX_SET) -- but it is a free-form env file, and
    # one that happens to carry RALPH_UE_BOOT_SEQ would re-arm the skip set (silently
    # dropping from the POC any symbol the walk shares with it) while RALPH_BS_PREFIX would
    # overwrite the walk outright.  Either quietly disarms the thing being measured.  These
    # belong to the harness, so they are asserted last and a sidecar cannot reach them.
    env.update(job.get("env") or {})
    env["RALPH_UE_BOOT_SEQ"] = ""      # nothing pre-driven: no skip set, ever
    env["RALPH_BS_PREFIX"] = json.dumps(job["prefix"])
    env["RALPH_BS_DEBUG"] = "1"        # the per-symbol UL trace IS a result, not noise
    stdin_path = "/dev/null"
    poc_file = os.path.join(out_dir, job["file"]) if job.get("file") else None
    if job["kind"] == "bsfz":
        stdin_path = poc_file
        env["RALPH_BS_TRACE"] = ""
    elif job["kind"] == "word":
        env["RALPH_BS_TRACE"] = poc_file
    else:                                   # control: walk only, no POC
        env["RALPH_BS_TRACE"] = ""

    cmd = [os.environ["UE_BIN"]] + os.environ.get("UE_ARGS", "").split()
    t0 = time.time()
    try:
        with open(stdin_path, "rb") as fh:
            p = subprocess.run(cmd, stdin=fh, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, env=env, timeout=timeout)
        rc, out = p.returncode, p.stdout.decode("utf-8", "replace")
    except subprocess.TimeoutExpired as e:
        rc, out = 1000, (e.stdout or b"").decode("utf-8", "replace")
    out = _ANSI.sub("", out)           # before ANY parsing below -- see _ANSI
    secs = time.time() - t0

    if rc == 1000:
        verdict, fired = "TIMEOUT", False
    else:
        verdict, fired = _verdict(rc, out)

    done = _PREFIX_DONE.search(out)
    fail = _PREFIX_FAIL.search(out)
    # A WALK FAILS ONLY ON POSITIVE EVIDENCE THAT IT FAILED -- ue_drive's own `prefix
    # FAILED` line, or the exit code it reserves for exactly that (PREFIX_FAILED=91).  This
    # used to be `bool(done)`, i.e. "the completion line is missing, so the walk failed",
    # which turns any lost line into a state dropped from every poc's denominator, and gets
    # the empty walk (the COLD row, which prints no such line because _drive_prefix never
    # runs) wrong by construction.
    prefix_ok = not (rc == 91 or fail)
    # ONE PARSE WINDOW: every signal below is read from THIS run's whole output.  There used
    # to be two -- UL and markers were cut to the text after the `prefix done` line, while
    # asan/crash_site were read from everything -- so a single cell was scored
    # over two different spans, and where the marker went missing the cut silently fell back
    # to the full output for one half and not the other.  An exec IS one (state, POC) cell
    # in its own process; separating the walk from the POC is the walk-only CONTROL's job,
    # not a text slice.  The control run is the subtraction, and it is a real measurement.
    ul = [(sym, _ULNAME.findall(names)) for sym, names in _DRIVE.findall(out)]
    rec = {"state": job["state"], "poc": job["poc"], "kind": job["kind"], "rc": rc,
           "verdict": verdict, "fired": fired, "secs": round(secs, 2),
           "prefix_len": len(job["prefix"]),
           "prefix_ok": prefix_ok,
           "ue_state": json.loads(done.group(2)) if done else None,
           "prefix_failed_at": fail.group(1) if fail else None,
           "ul": ul, "ul_flat": sorted({n for _s, ns in ul for n in ns}),
           "markers": {name: len(rx.findall(out)) for name, rx, _k in _MARKERS
                       if rx.search(out)},
           "asan": (_ASAN.search(out).group(1) if _ASAN.search(out) else None),
           "crash_site": _crash_site(out)}
    if keep_logs:
        d = os.path.join(out_dir, "cells", job["poc"], job["state"])
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "ue.log"), "w") as fh:
            fh.write(out)
        with open(os.path.join(d, "result.json"), "w") as fh:
            json.dump(rec, fh, indent=1)
    return rec


def _error_rec(job, exc):
    """A cell that could not be run at all, as a RECORD rather than as a dead pass.

    `pool.map` re-raises on iteration, so one unreadable POC file or one exec that could
    not be spawned used to take the whole remaining queue with it -- and since the .part is
    only renamed at the end, the pass produced nothing.  Every field report() reads is
    present and empty, so an ERROR row is inert everywhere except the two places that count
    it: the completeness guard below, and the report's own banner.
    """
    return {"state": job["state"], "poc": job["poc"], "kind": job.get("kind"), "rc": None,
            "verdict": "ERROR", "fired": False, "error": str(exc),
            "secs": 0.0, "prefix_len": len(job.get("prefix") or ()), "prefix_ok": False,
            "ue_state": None, "prefix_failed_at": None,
            "ul": [], "ul_flat": [], "markers": {}, "asan": None, "crash_site": None}


def _coverage(rows):
    """(pocs, states) a results file measures -- the two dimensions a re-run can shrink."""
    return (len({r["poc"] for r in rows if r.get("poc") != "control"}),
            len({r["state"] for r in rows}))


def run_plan(plan_path, out_dir, jobs, timeout, keep_logs, force=False):
    """Execute the plan.  Controls FIRST and as a barrier: a state whose walk does not hold
    up is dropped before its POC execs are spent, and cannot pollute their verdicts."""
    plan = json.load(open(plan_path))
    # Write to .part and rename only on completion.  Opening results.jsonl "w" up front
    # truncated a COMPLETE previous run the instant a new pass started, so any pass that
    # was then killed -- for cores, for a wrong --target, for a typo -- destroyed the old
    # results with nothing left to re-report from.  A killed pass now leaves the previous
    # file untouched and its own partial output visibly named .part.  (Watch progress with
    # `wc -l results.jsonl.part`, not results.jsonl.)
    res_path = os.path.join(out_dir, "results.jsonl")
    part_path = res_path + ".part"
    results = []
    lock_out = open(part_path, "w")

    def emit(rec):
        lock_out.write(json.dumps(rec) + "\n")
        lock_out.flush()
        results.append(rec)

    def run_cell(job):
        try:
            return _run_one(job, timeout, keep_logs, out_dir)
        except Exception as e:                          # one dead cell, not a dead pass
            return _error_rec(job, e)

    controls = [{"state": s["state"], "poc": "control", "kind": "control",
                 "prefix": s["prefix"], "file": None, "env": {}}
                for s in plan["states"] if not s.get("cold")]
    print("== walk-only controls: %d" % len(controls), flush=True)
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for rec in pool.map(run_cell, controls):
            emit(rec)
            print("  %-6s walk=%-2d %-16s %s" % (rec["state"], rec["prefix_len"],
                                                 rec["verdict"],
                                                 json.dumps(rec["ue_state"] or {},
                                                            sort_keys=True)), flush=True)

    good = [r["state"] for r in results if r["prefix_ok"] and r["verdict"] == "clean"]
    bad = [r["state"] for r in results if r["state"] not in good]
    print("== usable states: %d/%d (dropped: %s)"
          % (len(good), len(controls), ", ".join(bad) or "-"), flush=True)

    by_state = {s["state"]: s for s in plan["states"]}
    good += [s["state"] for s in plan["states"] if s.get("cold")]
    work = [{"state": st, "poc": p["name"], "kind": p["kind"], "prefix": by_state[st]["prefix"],
             "file": p["file"], "env": dict(p["env"])}
            for p in plan["pocs"] for st in good]
    print("== POC execs: %d (%d POCs x %d states)"
          % (len(work), len(plan["pocs"]), len(good)), flush=True)
    n = 0
    with ThreadPoolExecutor(max_workers=jobs) as pool:
        for rec in pool.map(run_cell, work):
            emit(rec)
            n += 1
            if rec["fired"] or n % 25 == 0:
                print("  [%4d/%4d] %-6s %-45s %s" % (n, len(work), rec["state"],
                                                     rec["poc"][:45], rec["verdict"]),
                      flush=True)
    lock_out.close()
    # ONLY REPLACE THE LAST PASS WITH ONE THAT MEASURES AT LEAST AS MUCH.  The rename was
    # unconditional, so `--poc guti` into the default --out -- the obvious way to re-check
    # one finding -- silently replaced a 584-row full matrix with its own 90 rows, and the
    # .part safety net does not help when the short pass SUCCEEDS.  Coverage, not row
    # count, is the test: a pass that dropped a POC or a state is a narrower measurement
    # whatever its length, and the two dimensions are exactly what --poc / --states shrink.
    # An all-ERROR pass fails the first arm and cannot overwrite anything either.
    ok = [r for r in results if r.get("verdict") != "ERROR"]
    prev = []
    if os.path.exists(res_path):
        with open(res_path) as fh:
            prev = [json.loads(l) for l in fh if l.strip()]
    np_, ns_ = _coverage(ok)
    pp, ps = _coverage(prev)
    replaced = bool(not prev or force or (np_ >= pp and ns_ >= ps and ok))
    if replaced:
        os.replace(part_path, res_path)  # atomic: the old results survive until this point
        # THE PLAN THAT PRODUCED THESE RESULTS, kept beside them.  `plan.json` is written by
        # the HOST before the run, so the moment a pass is refused above, plan.json is the
        # refused pass's and results.jsonl is the previous one -- and a report built from
        # the pair prints one model's depths against another's states.  report() reads this
        # copy in preference, so the labels always come from the pass that wrote the numbers.
        shutil.copyfile(plan_path, os.path.join(out_dir, "plan.used.json"))
    else:
        print("== KEEPING the previous results.jsonl: it covers %d POCs x %d states and "
              "this pass covers %d x %d.\n   This pass is in %s -- re-run with --force to "
              "replace anyway." % (pp, ps, np_, ns_, os.path.basename(part_path)),
              flush=True)
    if len(ok) < len(results):
        print("== %d of %d cells could not be run and were recorded ERROR"
              % (len(results) - len(ok), len(results)), flush=True)
    return results, replaced


# =========================================================================== #
# REPORT
# =========================================================================== #

def report(out_dir, plan_path=None):
    # plan.used.json is the plan the results in this directory were actually produced by
    # (run_plan writes it only when it accepts the pass); plan.json is whatever was built
    # LAST, which after a refused narrow pass is a different experiment.  Prefer the former,
    # fall back to the latter for directories written before it existed.
    for cand in ("plan.used.json", "plan.json"):
        if plan_path:
            break
        if os.path.exists(os.path.join(out_dir, cand)):
            plan_path = os.path.join(out_dir, cand)
    plan_path = plan_path or os.path.join(out_dir, "plan.json")
    res_path = os.path.join(out_dir, "results.jsonl")
    results = [json.loads(l) for l in open(res_path)]
    controls = [r for r in results if r["poc"] == "control"]
    runs = [r for r in results if r["poc"] != "control"]

    order = {r["state"]: i for i, r in enumerate(controls)}      # walk order, not name order:
    COLD = "cold"
    usable = sorted({r["state"] for r in controls                # an ad-hoc walk is not sNN
                     if r["prefix_ok"] and r["verdict"] == "clean"}, key=order.get)
    dropped = [(r["state"], r["verdict"]) for r in controls
               if r["state"] not in set(usable)]
    vectors = defaultdict(list)
    for r in controls:
        if r["ue_state"] is not None:
            vectors[json.dumps(r["ue_state"], sort_keys=True)].append(r["state"])

    by_poc = defaultdict(dict)
    for r in runs:
        by_poc[r["poc"]][r["state"]] = r

    label = "srsUE"
    ids, no_poc = {}, {}
    # The model's own name for its initial state.  Every "baseline" below means THAT state,
    # not the literal string "s0": a model whose learner numbered its states differently
    # would otherwise get a `-` baseline and a "baseline did NOT fire" flag on every row,
    # which reads as twelve regressions instead of one wrong lookup.
    S0 = "s0"
    if plan_path and os.path.exists(plan_path):
        _pl = json.load(open(plan_path))
        label = _pl.get("label", label)
        S0 = _pl.get("initial") or S0
        # The plan carries the ids the RUN resolved, so a report re-printed later says what
        # that pass knew.  An older plan has none: resolve against the POC dir instead, so
        # --report-only picks the mapping up without a re-run.
        ids = _pl.get("paper_ids") or {}
        no_poc = _pl.get("paper_rows_without_a_poc") or {}
        if not ids and _pl.get("pocs_dir"):
            ids, no_poc = load_paper_ids(os.path.join(REPO, _pl["pocs_dir"]))
    L_ = lambda p, wd=40: _lbl(p, ids, wd)

    # DEPTH = TRANSITIONS FROM s0, and it is the model's own count: `path` is the BFS access
    # sequence, so len(path) is the shortest number of transitions that reaches this state.
    # BOOT (the camping the learner did before its first query) is NOT a transition of the
    # model and is not counted -- s0 is depth 0.
    #
    # The MINIMUM over a finding's firing states is therefore exact for this model: every
    # state was driven with its own shortest access sequence, so no shorter walk to any of
    # them exists.  It is not a claim about the shortest walk that exists in the UE -- a
    # state the learner did not distinguish cannot show up here.
    depth = {}
    if plan_path and os.path.exists(plan_path):
        for s in json.load(open(plan_path)).get("states", ()):
            if s.get("path") is not None:
                depth[s["state"]] = len(s["path"])
    for r in controls:                       # fallback for a results file with no plan
        if r["state"] not in depth and r.get("prefix_len") is not None:
            depth[r["state"]] = max(0, r["prefix_len"] - len(BOOT))

    def _mind(states):
        """Fewest transitions from s0 to any of `states` -- '-' if none, '?' if unknown."""
        d = [depth[s] for s in states if s in depth]
        return str(min(d)) if d else ("?" if states else "-")
    lines = []
    w = lines.append
    w("=" * 100)
    w("STATE-DEPENDENT TRIGGERABILITY -- %s findings x learned state machine" % label)
    w("=" * 100)
    w("")
    expect_clean = {p for p in by_poc if "no_crash" in p}
    camp_trig = set()
    # Whether this pass ran on the target's shipped image.  It decides what a hit on a
    # *_patched_no_crash POC MEANS: on the stock build the patch is in and a memory hit is
    # the patch failing; on a build with the fix reverted (…-unpatched-eap) the same hit is
    # the POINT of the pass.  Same row, opposite readings, and only the image separates them.
    stock = True
    if plan_path and os.path.exists(plan_path):
        plan = json.load(open(plan_path))
        camp_trig = {p["name"] for p in plan.get("pocs", ()) if p.get("camp_trigger")}
        w("model         : %s" % plan["model"])
        # A PATH IS NOT AN IDENTITY.  `model_latest.dot` is exactly the name a later
        # learning run overwrites, and when it does, every count below belongs to a state
        # machine that is no longer at the name printed above.  The plan carries the hash
        # and the state count it was built from; say so, and say it loudly when the file on
        # disk has moved on.  See model_sha1.
        want, nst = plan.get("model_sha1"), plan.get("model_states")
        mpath = os.path.join(REPO, plan["model"]) if plan.get("model") else None
        if nst:
            w("model states  : %d   (this pass's denominator)" % nst)
        if want and mpath and os.path.exists(mpath):
            have = model_sha1(mpath)
            if have != want:
                w("  !! THE FILE AT THAT PATH IS NOT THE MODEL THIS PASS RAN ON")
                w("     pass sha1 %s, file on disk %s -- every N/M below is out of the"
                  % (want[:12], have[:12]))
                w("     OLD model.  Re-run; do not read these counts against that file.")
        elif not want:
            w("  (no model fingerprint: this pass predates it, so whether the file at that")
            w("   path is still the model it measured CANNOT BE TOLD from here)")
        w("strip mode    : %s" % plan.get("strip", "head"))
        # Provenance: a POC's verdict is only meaningful against a stated binary.  The
        # *_patched_no_crash POCs are inert on the shipped image and fire on a build with
        # the fix reverted, so without this line the two reports are indistinguishable --
        # and the "PATCHED poc" label, which comes from the FILENAME, reads as wrong.
        img = plan.get("image")
        if img:
            stock = img == TARGETS.get(plan.get("target", ""), {}).get("image")
            w("image         : %s%s" % (img, "" if stock else "   <-- NOT the target default"))
    # WHAT s0 IS, spelled out, because MIN DIST is measured FROM it and a bare "0" invites
    # the reading "this bug needs no preconditions".  s0 is not a fresh UE: BOOT has already
    # camped it and driven it to RRC-connected, which for srsUE also means 5GMM
    # REGISTERED-INITIATED (nas_5g.cc:317, at the end of sending the RegistrationRequest).
    # That happens to satisfy the one real state guard in srsUE's 5GMM layer
    # (handle_registration_accept, nas_5g.cc:807), so a finding behind that guard reads as
    # distance 0 here and would NOT from an idle or deregistered UE.  "0 transitions" is a
    # statement about where the MODEL starts, not about the bug having no precondition.
    if plan_path and os.path.exists(plan_path):
        _b = json.load(open(plan_path)).get("boot")
        if _b:
            w("%s is not a fresh UE  : it is reached by %s, so every MIN DIST below is"
              % (S0, "+".join(_b)))
            w("                        counted FROM a camped, RRC-connected UE")
    w("states walked : %d  (usable %d, dropped %d)" % (len(controls), len(usable), len(dropped)))
    if dropped:
        w("  dropped     : %s" % ", ".join("%s(%s)" % d for d in dropped))
    w("distinct UE state vectors over the usable walks: %d" % len(vectors))
    w("  (%d model states end on %d distinct probe vectors.  NOT a contradiction: the"
      % (len(usable), len(vectors)))
    w("   learner separates states by observed TRANSITIONS ({0x1:2->1}), this fingerprint"
      % ())
    w("   records final VALUES, so two states reached by different paths can end alike.)")
    # CELLS THAT MEASURED NOTHING.  An ERROR row (the exec could not be spawned), a TIMEOUT
    # and a (usable state x POC) pair with no row at all are all counted as "did not fire"
    # by every column below, because `fired` is False on the first two and absent on the
    # third.  That is the arithmetic working as written and the meaning being wrong: a cell
    # that did not run is not evidence that the finding does not reach that state.  run_plan
    # says this on stdout, which nobody reads a year later; the report has to carry it.
    unmeasured = collections.Counter(r["verdict"] for r in runs
                                     if r["verdict"] in ("ERROR", "TIMEOUT"))
    absent = sum(1 for p in by_poc for s in usable if s not in by_poc[p])
    if unmeasured or absent:
        w("")
        w("CELLS THAT MEASURED NOTHING -- counted as 'did not fire' in every denominator")
        w("below, which is not what they mean.  Subtract them before reading any N/M:")
        for v, n in sorted(unmeasured.items()):
            w("  %-8s %4d cells" % (v, n))
        if absent:
            w("  %-8s %4d cells (usable state x POC with no record at all)"
              % ("MISSING", absent))
    w("")
    # The paper's own State column is NOT printed: it was measured against a different
    # learned model, so setting it beside a count out of THIS model's states compares two
    # denominators and reads as agreement or disagreement when it is neither.  The paper ID
    # still prefixes every row -- that names the DEFECT, which does not change with the
    # model -- and paper_ids.json keeps the claim for anyone who wants it.
    w("  TRIGGERABLE   states in which the finding fired: the UE corrupted memory (ASan,")
    w("                SEGV, an abort)")
    w("  ALL STATES    states walked and usable -- the denominator")
    w("  MIN DIST      fewest transitions from %s to a state where it fired.  %s itself is 0,"
      % (S0, S0))
    w("                so 0 means no walk is needed at all.")
    w("")
    w("%-46s %11s %10s %8s" % ("FINDING", "TRIGGERABLE", "ALL STATES", "MIN DIST"))
    w("-" * 80)
    diverge, klasses = {}, {}
    for poc in sorted(by_poc):
        recs = by_poc[poc]
        fired = [s for s in usable if mem_fired(recs.get(s, {}))]
        logged = [s for s in usable
                  if any(_MARKER_KIND.get(m) == MISHANDLED
                         for m in (recs.get(s, {}).get("markers") or ()))]
        klasses[poc] = (fired, logged)
        if poc in expect_clean and fired and stock:
            # A patched POC that corrupts memory ON THE PATCHED BUILD is the patch not
            # holding -- the single result in this table that must never be explained away
            # by a label.
            flag = ("  <-- PATCHED poc REGRESSED: %d memory hit(s) on the stock image, the "
                    "fix did not hold" % len(fired))
        elif poc in expect_clean and fired:
            flag = ("  <-- fires as memory in %d states, as intended: this image is NOT the "
                    "patched build" % len(fired))
        elif poc in expect_clean:
            flag = "  <-- PATCHED poc: expected clean"
        elif not mem_fired(recs.get(S0, {})):
            flag = "  <-- baseline did NOT fire"
        else:
            flag = ""
        # ANS: the UE sent SOMETHING back to the trigger.  Deliberately coarse -- what
        # it sent is in the per-finding histogram below; this column only separates "the UE
        # processed it" from "the UE ignored it", which is the question FIRED cannot answer.
        answered = [s for s in usable if recs.get(s, {}).get("ul_flat")]
        # Everything else that qualifies a row (which states, what the UE logged) is in the
        # sections below, out of the table.
        w("%-46s %11d %10d %8s%s"
          % (L_(poc, 46), len(fired), len(usable), _mind(fired), flag))
        diverge[poc] = (len(fired), len(answered))
    # A PAPER ROW WITH NO POC BELONGS IN THE TABLE, not in a note under it.  It is still a
    # row of tab:bugs_found, and a reader checking the paper against this file counts rows;
    # one that is absent reads as an oversight, or worse, is simply not noticed.  Printed
    # with "no PoC" where the count goes, so it can never be mistaken for a measured 0.
    for pid, desc in sorted(no_poc.items()):
        w("%-46s %11s %10s %8s  <-- %s" % ("%s:(no PoC in this directory)" % pid,
                                           "no PoC", "-", "-", desc))
    w("-" * 80)
    if no_poc:
        w("The %d row(s) marked `no PoC` are in the paper but have no reproducer here, so"
          % len(no_poc))
        w("this tool cannot measure them either way -- their paper number came from")
        w("somewhere else.  They are NOT zeros.")
    # Two files, one paper row: their counts are the same defect and must be read once.
    shared = defaultdict(list)
    for p in by_poc:
        pid = (ids.get(p) or {}).get("paper")
        if pid:
            shared[pid].append(p)
    dupes = {k: v for k, v in shared.items() if len(v) > 1}
    if dupes:
        w("")
        w("ONE PAPER ROW, SEVERAL POCS -- the paper counts DEFECTS, so these rows are not")
        w("independent evidence.  Read the group's number once (PAPER_MAPPING.md says which")
        w("of the two carries the crash):")
        for pid, ps in sorted(dupes.items()):
            w("  %-6s %s" % (pid, "  ".join(sorted(ps))))
    # THE UE MISHANDLED IT WHERE NOTHING FLAGGED IT.  The case this tool exists to not miss:
    # the type confusion 1_guti_type_confusion is NAMED after shows up only as the asn1
    # wrong-choice line.  Only MISHANDLED markers count; a UE that rejects the message is
    # not mishandling it.
    quiet_log = sorted(p for p, (m, lg) in klasses.items() if lg and len(lg) > len(m))
    if quiet_log:
        w("")
        w("LOG > TRIGGERABLE -- the UE's own log says it MISHANDLED the trigger in more")
        w("states than any exit code flagged.  Where these disagree, the marker is usually")
        w("the finding's own signal:")
        for p in quiet_log:
            m, lg = klasses[p]
            marks = sorted({k for s in lg for k in (by_poc[p][s].get("markers") or ())
                            if _MARKER_KIND.get(k) == MISHANDLED})
            w("  %-46s LOG %2d vs %2d flagged   %s"
              % (L_(p, 46), len(lg), len(m), ",".join(marks)))
    split = sorted(p for p, (f, a) in diverge.items() if a > f)
    if split:
        w("")
        w("ANS > TRIGGERABLE means the UE still processed the trigger in states where it did")
        w("not fire.  The histograms below say what the UE actually did in each:")
        for p in split:
            f, a = diverge[p]
            w("  %-58s flagged %2d, answered %2d" % (L_(p, 58), f, a))
    if camp_trig:
        w("")
        w("CAMP-TRIGGER: for these the malformed message IS the camping (a bad SIB1), so")
        w("there is nothing to strip and they are driven verbatim.  Only their COLD row is")
        w("meaningful -- in any other state their own camping overwrites the walk, so the")
        w("state count below measures re-camping, not reach:")
        for p in sorted(camp_trig):
            r = by_poc.get(p, {}).get(COLD, {})
            w("  %-58s cold: %s" % (L_(p, 58), r.get("verdict", "-")))
    cold_hits = sorted(p for p, recs in by_poc.items() if mem_fired(recs.get(COLD, {})))
    if cold_hits:
        w("")
        w("COLD = the trigger fired with NO walk at all -- no camping, no RRC connection.")
        w("For these the state count is NOT a measure of reach: the trigger has no")
        w("precondition in this target, so every state trivially exposes it.  (The embed")
        w("driver injects DL PDUs directly into RRC, so delivery itself needs no radio")
        w("link; over the air an SRB would still be required.)")
        for p in cold_hits:
            w("  %s" % L_(p))
    # ATTRIBUTION.  An exit code is the finding's only automatic verdict, and it is not
    # NAMED: it says "something fired here", not "the bug this file is named after fired
    # here".  Two POCs that fire in the same states with the same faulting frames are one
    # measurement reported twice.
    sig = {}
    for poc, recs in by_poc.items():
        fired = frozenset(s for s in usable if mem_fired(recs.get(s, {})))
        if not fired:
            continue
        sites = collections.Counter(recs[s].get("crash_site") for s in fired
                                    if recs[s].get("crash_site"))
        mark = sites.most_common(1)[0][0] if sites else None
        if mark:
            sig.setdefault((fired, mark), []).append(poc)
    collide = {k: v for k, v in sig.items() if len(v) > 1}
    if collide:
        w("")
        w("ATTRIBUTION -- findings that are indistinguishable HERE")
        w("Same fired-state set AND same signature (top ASan frames).  Their counts are not")
        w("independent: whatever the file names say, this harness sees one behaviour.  Read")
        w("the group's count ONCE, not once per row.")
        for (fired, mark), pocs in sorted(collide.items(), key=lambda kv: -len(kv[1])):
            w("  %d/%d states  %s" % (len(fired), len(usable), mark[:80]))
            for p in sorted(pocs):
                w("      %s" % L_(p))
    w("")
    w("PER-FINDING STATE SETS")
    for poc in sorted(by_poc):
        recs = by_poc[poc]
        quiet = [s for s in usable if s in recs and not mem_fired(recs[s])]
        fired, logged = klasses[poc]
        w("")
        w("  %s   [%s]" % (L_(poc, 80), (ids.get(poc) or {}).get("desc") or "no paper row"))
        # Each state is tagged with its DEPTH, and the shallowest is called out: "fires in
        # 16 states" and "is reachable in 2 transitions from s0" are different claims, and
        # the second is the one an attacker cares about.
        def _set(states):
            return " ".join("%s(d%d)" % (s, depth[s]) if s in depth else s
                            for s in states) or "-"

        def _shallow(states):
            d = [depth[s] for s in states if s in depth]
            if not d:
                return ""
            lo = min(d)
            return "   min %d transition%s from %s (%s)" % (
                lo, "" if lo == 1 else "s", S0,
                " ".join(s for s in states if depth.get(s) == lo))
        w("    fired  : %2d/%-2d%s" % (len(fired), len(usable), _shallow(fired)))
        w("             %s" % _set(fired))
        w("    quiet  : %s" % (" ".join(quiet) or "-"))
        hist = defaultdict(list)
        for st in usable:
            hist[" + ".join(recs[st]["ul_flat"]) if recs.get(st, {}).get("ul_flat")
                 else "(no answer)"].append(st)
        marks = defaultdict(list)
        for st in usable:
            for name in (recs.get(st, {}).get("markers") or {}):
                marks[name].append(st)
        if marks:
            # ANNOTATED, because the two kinds mean opposite things and an unlabelled list
            # invites summing them: `mishandled` is the UE getting it wrong, `rejected` is
            # the UE correctly refusing the message.  Only the first kind feeds LOG.
            w("    what the UE logged about the trigger:")
            for name, sts in sorted(marks.items(), key=lambda kv: -len(kv[1])):
                w("      %2d states  %-20s [%s]"
                  % (len(sts), name, _MARKER_KIND.get(name, "?")))
        w("    the UE's answer to the trigger:")
        for ans, sts in sorted(hist.items(), key=lambda kv: -len(kv[1])):
            marked = " ".join(("*" + s if s in set(fired) else s) for s in sts)
            w("      %2d states  %s" % (len(sts), ans.replace("RRC-ULInformationTransfer-MM-", "")[:80]))
            w("                 %s" % marked[:150])
    w("")
    # MINIMUM DEPTH, gathered in one place: the fewest model transitions from s0 that reach
    # a state where each finding fires.  Exact for this model (BFS access sequences), and it
    # is the number that says how deep into the protocol an attacker has to drive -- which
    # the state COUNT does not.  A finding at d0 needs no walk at all.
    w("MINIMUM TRANSITIONS FROM %s TO A FIRING STATE" % S0)
    for poc in sorted(by_poc):
        fired, _l = klasses[poc]
        if fired:
            w("  %-40s %8s" % (L_(poc), _mind(fired)))
    w("")
    # Depth and state identity move together -- a deeper walk is also a different state --
    # so a trend that is uniform across findings is a DEPTH effect and the per-finding sets
    # above are what separate the two.  Same reasoning as the QUECTEL twin's by-depth table.
    # Over the findings that are SUPPOSED to fire: the *_patched_no_crash ones are a control
    # group and cannot fire by design.
    scored = sorted(p for p in by_poc if p not in expect_clean)
    w("BY WALK DEPTH -- firing cells / cells, over the %d findings expected to fire%s"
      % (len(scored), " (%d PATCHED excluded)" % (len(by_poc) - len(scored))
         if len(scored) != len(by_poc) else ""))
    bydepth = defaultdict(lambda: [0, 0])
    for s in usable:
        if s not in depth:
            continue
        b = bydepth[depth[s]]
        for p in scored:
            b[0] += mem_fired(by_poc[p].get(s) or {})
        b[1] += len(scored)
    for d in sorted(bydepth):
        m_, tot = bydepth[d]
        w("  depth %-3d %5d/%-4d %3s"
          % (d, m_, tot, "%.0f%%" % (100.0 * m_ / tot) if tot else "-"))
    w("")
    w("PER-STATE COUNTS (how many findings does this state expose?)")
    npocs = len(by_poc)
    for s in usable:
        hit = [p for p in sorted(by_poc) if mem_fired(by_poc[p].get(s, {}))]
        w("  %-6s d%-2s %2d/%2d  %s"
          % (s, depth.get(s, "?"), len(hit), npocs, " ".join(L_(p) for p in hit)))
    w("")
    text = "\n".join(lines)
    with open(os.path.join(out_dir, "report.txt"), "w") as fh:
        fh.write(text + "\n")
    return text


# =========================================================================== #
# HOST -- build the plan, then hand it to the container
# =========================================================================== #

def build_plan(args, out_dir):
    initial, edges = parse_model(os.path.join(REPO, args.model))
    seqs = access_sequences(initial, edges)
    unreachable = sorted(set(edges) - set(seqs), key=lambda s: int(s[1:]))
    wanted = None
    if args.states and args.states != "all":
        wanted = set(args.states.split(","))

    states = []
    for st in sorted(seqs, key=lambda s: int(s[1:])):
        if wanted is not None and st not in wanted:
            continue
        if args.max_walk and len(seqs[st]) > args.max_walk:
            continue
        states.append({"state": st, "prefix": BOOT + seqs[st], "path": seqs[st]})

    # Ad-hoc walks, for the dimensions the model does NOT separate.  This model is a
    # 5GMM machine: no walk in it moves the RRC state (probe 0x6 never fires) and none
    # establishes AS security, so an RRC-layer finding comes out state-independent by
    # construction.  --walk lets a hand-written sequence be tested as its own "state", so
    # that claim can be checked instead of assumed.
    for i, spec in enumerate(args.walk or ()):
        name, _, syms = spec.rpartition(":")
        path = [x for x in syms.split(",") if x]
        states.append({"state": name or "w%d" % i, "prefix": BOOT + path, "path": path})

    # THE COLD ROW: the trigger with NO walk -- not even camping.  The embed driver injects
    # DL PDUs straight into RRC, so a message needs no radio connection to arrive, and a POC
    # that fires here has NO precondition at all.  Its "44/44" then says nothing about state
    # dependence, and the report must not let that be read as reach.  Not a state: it has no
    # walk to control, and it is kept out of every denominator.
    states.append({"state": "cold", "prefix": [], "path": [], "cold": True})

    # Baked into the plan so the CONTAINER (which has /out but not data/) can label its own
    # report, and so a report re-printed years later says what the run knew.
    ids, no_poc = load_paper_ids(os.path.join(REPO, args.pocs))
    pocs = collect_pocs(os.path.join(REPO, args.pocs), out_dir, args.poc, args.strip)
    plan = {"target": args.target, "label": TARGETS[args.target]["label"],
            "paper_ids": ids, "paper_rows_without_a_poc": no_poc,
            "model": args.model, "pocs_dir": args.pocs, "image": args.image,
            # IDENTITY, not just a path -- see model_sha1.  `model_states` is the count the
            # denominators come from, so a report can print it without re-reading the DOT
            # (the container has /out but not evaluation/).
            "model_sha1": model_sha1(os.path.join(REPO, args.model)),
            "model_states": len(seqs),
            "strip": args.strip,
            "initial": initial, "boot": BOOT, "states": states, "pocs": pocs,
            "unreachable": unreachable}
    with open(os.path.join(out_dir, "plan.json"), "w") as fh:
        json.dump(plan, fh, indent=1)
    return plan


def print_plan(plan):
    print("model      : %s" % plan["model"])
    print("initial    : %s   states in plan: %d   unreachable: %s"
          % (plan["initial"], len(plan["states"]), plan["unreachable"] or "-"))
    print("walk length: min %d, max %d (boot %s + path)"
          % (min(len(s["path"]) for s in plan["states"]),
             max(len(s["path"]) for s in plan["states"]), "+".join(plan["boot"])))
    print("pocs       : %d" % len(plan["pocs"]))
    for p in plan["pocs"]:
        print("  %-58s -%d camp  word=%s" % (p["name"], len(p["stripped"]),
                                             " ".join(x.replace("RRC-DLInformationTransfer-MM-", "MM-")
                                                      for x in p["word"])[:120]))
    print("execs      : %d controls + %d poc runs"
          % (len(plan["states"]), len(plan["states"]) * len(plan["pocs"])))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    # --target only SUPPLIES defaults for the four paths below; each stays overridable, so
    # an explicit --model/--out keeps working exactly as before this flag existed.
    ap.add_argument("--target", default=DEFAULT_TARGET, choices=sorted(TARGETS),
                    help="which UE (default %s) -- picks model/pocs/image/out" % DEFAULT_TARGET)
    ap.add_argument("--model")
    ap.add_argument("--pocs")
    ap.add_argument("--image")
    ap.add_argument("--out")
    ap.add_argument("--poc", help="only POCs whose name contains this")
    ap.add_argument("--states", default="all", help="all, or s0,s3,s7")
    ap.add_argument("--strip", default="head", choices=("head", "last", "none"),
                    help="how much of a POC word the walk replaces (see _strip)")
    ap.add_argument("--max-walk", type=int, default=0, help="skip states deeper than this")
    ap.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) - 2))
    ap.add_argument("--timeout", type=int, default=180)
    ap.add_argument("--walk", action="append", metavar="[NAME:]sym,sym",
                    help="an extra hand-written walk, tested as its own state (repeatable)")
    ap.add_argument("--force", action="store_true",
                    help="replace results.jsonl even with a NARROWER pass (fewer POCs or "
                         "states than the one already there) -- see run_plan")
    ap.add_argument("--keep-logs", action="store_true",
                    help="keep the UE output of every fired / failed-walk exec")
    ap.add_argument("--dry-run", action="store_true", help="build and print the plan only")
    ap.add_argument("--report-only", action="store_true", help="re-print from results.jsonl")
    ap.add_argument("--run", help="INSIDE the container: execute this plan")
    args = ap.parse_args()
    for key in ("model", "pocs", "image", "out"):
        if getattr(args, key) is None:
            setattr(args, key, TARGETS[args.target][key])

    if args.run:                       # container mode
        _res, replaced = run_plan(args.run, args.out, args.jobs, args.timeout,
                                  args.keep_logs, args.force)
        if replaced:
            print(report(args.out))
        else:
            # The results in this directory are the PREVIOUS pass's and this plan is not.
            # Re-writing report.txt now would label one pass's numbers with another pass's
            # model and strip mode -- the report would be wrong in exactly
            # the way that is invisible once it is committed.
            print("== NOT re-writing report.txt: results.jsonl is the previous pass and "
                  "this plan is not the\n   one that produced it.  `--force` to accept "
                  "this pass, or `--report-only` to re-print the\n   kept one.", flush=True)
        return 0

    out_dir = args.out if os.path.isabs(args.out) else os.path.join(REPO, args.out)
    if args.report_only:
        print(report(out_dir))
        return 0
    # --dry-run must not WRITE: build_plan lands plan.json AND the stripped POCs in the
    # out dir, so "print the plan, run nothing" silently overwrote the metadata of a
    # finished -- or running -- pass in a directory someone else owns.  Build into a temp
    # dir instead, so the flag means what it says.
    if args.dry_run:
        tmp = tempfile.mkdtemp(prefix="state_trigger-dry-")
        try:
            print_plan(build_plan(args, tmp))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return 0

    os.makedirs(out_dir, exist_ok=True)

    plan = build_plan(args, out_dir)
    print_plan(plan)
    if args.dry_run:
        return 0

    # The image bakes UE_BIN/UE_ARGS/UE_TRACE_CFG; peers is
    # bind-mounted over the baked copy exactly as e3_vulns.py does it, so an edit to
    # ue_drive.py (RALPH_BS_PREFIX lives there) takes effect without a rebuild.
    cmd = ["docker", "run", "--rm",
           "--user", "%d:%d" % (os.getuid(), os.getgid()),
           "-v", "%s/peers:/impl/basescope-peers:ro" % REPO,
           "-v", "%s:/st.py:ro" % os.path.abspath(__file__),
           "-v", "%s:/out" % out_dir,
           "--entrypoint", "python3", args.image,
           "/st.py", "--run", "/out/plan.json", "--out", "/out",
           "--jobs", str(args.jobs), "--timeout", str(args.timeout)]
    if args.keep_logs:
        cmd.append("--keep-logs")
    if args.force:
        cmd.append("--force")
    print("$ %s" % " ".join(cmd), flush=True)
    return subprocess.call(cmd)


if __name__ == "__main__":
    sys.exit(main())
