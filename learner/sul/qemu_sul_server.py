#!/usr/bin/env python3
"""qemu_learner SUL server.

Owns a POOL of QEMU-rehost forkserver instances (each parked at ONE milestone, each
with its own rundir) and exposes them to the Java LearnLib learner over a Unix socket.

Per query (a word = list of driver-token strings):
  pick a free instance -> rewrite its RALPH_BS_TRACE with the word -> "go" (one fork
  from the milestone) -> child runs the whole word and writes the per-symbol OUTPUT WORD
  to RALPH_BS_OUTPUT -> read it back, pad to len(word), return.

One entrypoint, fork-per-query, no JEP, no snapshot tree.  Parallelism = the pool size:
each instance runs one query at a time (its own rundir => no marker-file races), N
instances => N concurrent queries.

Protocol (line-delimited JSON over the Unix socket):
  client -> {"word": ["RRC-SIB1", "RRC-Setup", ...]}\n
  server -> {"output": ["RRCSetupRequest+...", "AuthenticationResponse", ...]}\n
The server answers concurrent connections; each grabs a free instance from the pool.
"""

import argparse
import json
import os
import queue
import socket
import re
import socketserver
import struct
import subprocess
import sys
import threading
import time

from snapshot_manager import SnapshotTree   # Phase 3: resume-from-prefix cache

FORKSRV_FD = 198          # child reads "go" here (fd 198); writes status on 199
GO = b"\x00\x00\x00\x00"
STOP_PAD = "STOP"         # pads a short output word (child stopped/crashed early)
ACTIVE_RUN = ".active_run"  # handshake file: the SUL writes the resolved run dir, learner reads it


# --------------------------------------------------------------------------- #
# RESUME: the run directory (cache.jsonl + config + models) and conflict recovery.
# --------------------------------------------------------------------------- #
def resolve_run_dir(run_root):
    """Return (run_dir, resuming).  LEARN_RESUME_DIR=<name> resumes run_root/<name> (must exist);
    otherwise mint a fresh timestamped run-YYYY_MM_DD_HH_MM_SS dir.  The learner finds this dir via
    the ACTIVE_RUN handshake file, so both containers agree on ONE dir without racing on a clock."""
    resume = os.environ.get("LEARN_RESUME_DIR", "").strip()
    if resume:
        rd = resume if os.path.isabs(resume) else os.path.join(run_root, resume)
        if not os.path.isdir(rd):
            sys.stderr.write("[resume] LEARN_RESUME_DIR=%r not found under %s -- abort\n"
                             % (resume, run_root))
            sys.exit(2)
        return rd, True
    rd = os.path.join(run_root, "run-" + time.strftime("%Y_%m_%d_%H_%M_%S"))
    os.makedirs(rd, exist_ok=True)
    return rd, False


def _first_conflict_index(path):
    """Index of the first record whose shared prefix disagrees with an earlier record's output
    (same logic as find_conflict.py) -- i.e. the newer, poisoned record -- or None if clean."""
    seen = {}
    n = 0
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
                w, o = rec["w"], rec["o"]
            except (ValueError, KeyError):
                n += 1
                continue
            if len(o) != len(w):
                o = o + [None] * (len(w) - len(o))
            hit = False
            for k in range(1, len(w) + 1):
                p = tuple(w[:k])
                op = tuple(o[:k])
                prev = seen.get(p)
                if prev is None:
                    seen[p] = op
                elif prev != op:
                    return n
            n += 1
    return None


def _drop_last_records(path, drop):
    """Truncate `path` to its all-but-last-`drop` non-empty records (atomic rewrite).
    Returns (kept, removed)."""
    with open(path) as fh:
        lines = [ln for ln in fh if ln.strip()]
    keep = lines[:-drop] if drop < len(lines) else []
    tmp = path + ".heal.tmp"
    with open(tmp, "w") as fh:
        fh.writelines(keep)
    os.replace(tmp, path)
    return len(keep), len(lines) - len(keep)


def heal_conflicts(cache_path, drop):
    """If the resumed cache holds a prefix conflict (a crashed run's poisoned tail), drop the last
    `drop` records and re-check -- looping in case the poison is deeper than one window.  This is
    the 'remove the last 100k queries and resume from there' recovery (drop=LEARN_RESUME_DROP)."""
    if drop <= 0 or not os.path.exists(cache_path):
        return
    for it in range(64):   # cap: 64 * drop records before we give up and let Java skip defensively
        idx = _first_conflict_index(cache_path)
        if idx is None:
            if it:
                sys.stderr.write("[resume] cache is conflict-free after %d truncation(s)\n" % it)
            return
        kept, removed = _drop_last_records(cache_path, drop)
        sys.stderr.write("[resume] CONFLICT at record ~%d -> dropped last %d records "
                         "(%d kept) and re-checking\n" % (idx, removed, kept))
        if kept == 0:
            break
    sys.stderr.write("[resume] WARNING: still conflicting after 64 truncations; proceeding "
                     "(the learner's ReplayOracle will skip any residual poisoned record)\n")


def write_active_run(run_root, run_dir):
    """Publish the resolved run dir for the learner container (atomic)."""
    path = os.path.join(run_root, ACTIVE_RUN)
    tmp = path + ".tmp"
    with open(tmp, "w") as fh:
        fh.write(run_dir + "\n")
    os.replace(tmp, path)


class QemuInstance:
    """One long-lived QEMU forkserver parked at the milestone."""

    def __init__(self, idx, qemu_dir, rundir, input_bin, extra_env, boot_timeout,
                 target_argv=None, cwd=None):
        self.idx = idx
        self.rundir = rundir
        os.makedirs(os.path.join(rundir, "run"), exist_ok=True)
        self.trace_file = os.path.join(rundir, "trace.json")
        self.output_file = os.path.join(rundir, "out.txt")
        # seed the trace so the milestone boot has a file to stat; overwritten per query
        with open(self.trace_file, "w") as fh:
            json.dump([], fh)

        # ctl: we WRITE "go" -> child reads on fd 198.  st: child WRITES status -> we read.
        ctl_r, ctl_w = os.pipe()
        st_r, st_w = os.pipe()
        self._ctl_w = ctl_w
        self._st_r = st_r

        env = dict(os.environ)
        # RALPH_BS_DRIVE_CAMP defaults OFF here -> POST-ATTACH (golden connection) fork.
        # Pass it via extra_env for the old WAIT_MSI camp-driving fork.
        env.update({
            "RALPH_STATE_PROBES": "1",
            # Same output model as the snapshot tree (snapshot_manager) so the two paths
            # can never disagree on a shared prefix.  Default ON; RALPH_STATE_SNAPSHOT=0
            # reverts to the setter-ring sequence model.
            "RALPH_STATE_SNAPSHOT": os.environ.get("RALPH_STATE_SNAPSHOT", "1"),
            "RALPH_BS_TRACE": self.trace_file,
            "RALPH_BS_OUTPUT": self.output_file,
            # per-instance rundir (embed UEs write ue_peers.out here; QEMU ignores it)
            "RALPH_RUNDIR": os.path.join(rundir, "run"),
        })
        env.update(extra_env)

        def _preexec():
            # dup2 targets 198/199 are NOT CLOEXEC (dup2 clears it) so they survive exec;
            # the CLOEXEC os.pipe() originals close on exec.  Mirrors fake_afl.py exactly.
            os.dup2(ctl_r, FORKSRV_FD)
            os.dup2(st_w, FORKSRV_FD + 1)
            for fd in (ctl_r, ctl_w, st_r, st_w):
                if fd > 2 and fd not in (FORKSRV_FD, FORKSRV_FD + 1):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        # Default target = the QEMU rehost driver; --target-argv/--cwd point it at an embed
        # UE binary instead (same fd 198/199 forkserver + RALPH_BS_TRACE/OUTPUT protocol).
        argv = list(target_argv) if target_argv else \
            ["./harness2/run_case.sh", "basescope_drive",
             os.path.join(rundir, "run"), input_bin]
        run_cwd = cwd or qemu_dir
        # close_fds=False (NOT pass_fds): on py3.14 the close_fds cleanup runs after
        # preexec and would close the dup2'd 198/199 -> "no AFL on fd 199".  os.pipe()
        # CLOEXEC flags keep other instances' pipes from leaking into this child.
        self.proc = subprocess.Popen(
            argv, cwd=run_cwd, env=env,
            preexec_fn=_preexec, close_fds=False,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(ctl_r)
        os.close(st_w)

        # Block until the forkserver reaches the milestone and sends its 4-byte hello.
        # This is the one-time boot (~11 min); after it, "go" forks are µs.
        self.proc  # keep a ref
        self._read_exactly(st_r, 4, boot_timeout, "forkserver hello")
        self._lock = threading.Lock()

    @staticmethod
    def _read_exactly(fd, n, timeout, what):
        # timeout is advisory; the boot can be long.  Blocking read is fine because each
        # instance has its own thread in the pool.
        buf = b""
        while len(buf) < n:
            chunk = os.read(fd, n - len(buf))
            if not chunk:
                raise RuntimeError("EOF from QEMU while waiting for %s" % what)
            buf += chunk
        return buf

    def query(self, word):
        """Run one word; return an output word of exactly len(word) symbols."""
        with self._lock:
            with open(self.trace_file, "w") as fh:
                json.dump(list(word), fh)
            open(self.output_file, "w").close()          # fresh (child also truncates)
            os.write(self._ctl_w, GO)                    # fork one child from the milestone
            self._read_exactly(self._st_r, 4, 60, "child pid")
            self._read_exactly(self._st_r, 4, 600, "child status")
            try:
                with open(self.output_file) as fh:
                    out = [ln.rstrip("\n") for ln in fh if ln.strip() != ""]
            except FileNotFoundError:
                out = []
        # Mealy: the learner requires len(output) == len(input).  Pad a short word (the
        # child stopped/crashed before finishing) so learning never crashes on it.
        if len(out) < len(word):
            out = out + [STOP_PAD] * (len(word) - len(out))
        elif len(out) > len(word):
            out = out[:len(word)]
        return out

    def close(self):
        try:
            os.close(self._ctl_w)      # closing ctl makes the forkserver exit
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


# REPORT_STATES=0 drops the STATE-TRANSITION half of every output symbol, leaving only the
# over-the-air response.  A driver emits e.g.
#     {0x4:0->1;0x2:2->3} RRC-ULInformationTransfer-MM-RegistrationComplete
# and with states off the learner sees just
#     RRC-ULInformationTransfer-MM-RegistrationComplete
#
# This is the "with memory / without memory" comparison, and it belongs HERE rather than in
# any UE: the annotation format is identical across all four SULs -- the three embed UEs
# (ue_drive._out_sym) and the QEMU rehost (harness2/cases/basescope_drive.py) -- and
# SulServer.query is the one point every one of them passes through.  So no UE patchset
# changes, and the QEMU target gets it for free.
#
# Dropping the annotation MERGES states the learner would otherwise split: two responses
# that differ only in which memory variables moved become the same symbol.  Expect a much
# smaller model, and expect it to be a different model, not a cleaner view of the same one.
REPORT_STATES = os.environ.get("REPORT_STATES", "1").strip().lower() \
    not in ("0", "false", "no", "off", "")
_STATE_ANNOT = re.compile(r"^\{[^}]*\}\s*")


def strip_states(out):
    """Drop the {...} state annotation from each output symbol when REPORT_STATES=0."""
    if REPORT_STATES:
        return out
    return [_STATE_ANNOT.sub("", sym) for sym in out]


class SulServer:
    def __init__(self, n_instances, qemu_dir, work_root, input_bin, extra_env, boot_timeout,
                 snapshot=False, tree_k=2, max_nodes=4096, shared=False,
                 target_argv=None, cwd=None):
        self.pool = queue.Queue()
        self.instances = []
        self.target_argv = target_argv
        self.cwd = cwd
        self.snapshot = snapshot or shared
        self.shared = shared
        if shared:
            # ONE SHARED TREE, many concurrent workers (the learner config): every
            # worker warms the SAME cache.  Concurrency comes from the threading
            # socket server -> concurrent SulServer.query -> SnapshotTree.query, whose
            # per-node locks let different-node queries run in parallel.  No pool.
            rundir = os.path.join(work_root, "shared")
            os.makedirs(rundir, exist_ok=True)
            sys.stderr.write("[sul] booting ONE shared snapshot tree...\n"); sys.stderr.flush()
            self.tree = SnapshotTree(qemu_dir, rundir, input_bin, extra_env=extra_env,
                                     boot_timeout=boot_timeout, K=tree_k, max_nodes=max_nodes,
                                     target_argv=self.target_argv, cwd=self.cwd)
            self.instances = [self.tree]
            sys.stderr.write("[sul] shared tree booted; ready\n"); sys.stderr.flush()
            return
        # snapshot=True boots a POOL of per-core SNAPSHOT TREES (each its own resume-from-
        # prefix cache) instead of flat forkservers; each still handles one query at a time
        # (its own rundir => no marker races), N instances => N concurrent query streams.
        # Boot instances in parallel; ready ones join the pool.
        def _boot(i):
            rundir = os.path.join(work_root, "inst%02d" % i)
            os.makedirs(rundir, exist_ok=True)
            if snapshot:
                inst = SnapshotTree(qemu_dir, rundir, input_bin, extra_env=extra_env,
                                    boot_timeout=boot_timeout, K=tree_k, max_nodes=max_nodes,
                                    target_argv=self.target_argv, cwd=self.cwd)
            else:
                inst = QemuInstance(i, qemu_dir, rundir, input_bin, extra_env, boot_timeout,
                                    target_argv=self.target_argv, cwd=self.cwd)
            self.instances.append(inst)
            self.pool.put(inst)
            sys.stderr.write("[sul] instance %d booted%s\n"
                             % (i, " (snapshot tree)" if snapshot else ""))
            sys.stderr.flush()
        ts = [threading.Thread(target=_boot, args=(i,)) for i in range(n_instances)]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
        sys.stderr.write("[sul] all %d instances ready\n" % n_instances)

    def query(self, word):
        if self.shared:
            out = self.tree.query(word)      # concurrent; the tree serializes per-node
        else:
            inst = self.pool.get()
            try:
                out = inst.query(word)
            finally:
                self.pool.put(inst)
        return strip_states(out)

    def stats(self):
        """Aggregate snapshot-tree stats across the pool (empty for flat mode)."""
        if not self.snapshot:
            return {}
        agg = {}
        nodes = 0
        peak = 0
        for t in self.instances:
            for k, v in t.stats.items():
                agg[k] = agg.get(k, 0) + v
            nodes += len(t.nodes) - 1
            peak = max(peak, getattr(t, "_peak", 0))
        agg["live_nodes"] = nodes
        agg["peak_par"] = peak
        return agg

    def close(self):
        for inst in self.instances:
            inst.close()


def serve(server, socket_path):
    if os.path.exists(socket_path):
        os.unlink(socket_path)

    # RALPH_SUL_TRACE=1: log worker DISPATCH -- since the learner opens one connection per
    # query, `in_flight` is the number of queries the learner is delivering CONCURRENTLY.
    # in_flight climbing to ~WORKERS => dispatch is parallel (bottleneck is downstream,
    # e.g. root.lock); stuck at 1 => the learner/oracle is serial (algorithm-bound).
    trace = os.environ.get("RALPH_SUL_TRACE") not in (None, "", "0")
    inflight = {"n": 0, "peak": 0}
    inflight_lock = threading.Lock()

    # RALPH_SUL_DUMP=<file>: append every (word -> output) as JSONL so a prefix CONFLICT
    # (same input, different output -> the learner's ConflictException) can be found
    # offline with find_conflict.py.  Also detect it LIVE: keep a prefix->output map and
    # log the first disagreement, with BOTH offending words.
    dump_path = os.environ.get("RALPH_SUL_DUMP")
    dump_fh = open(dump_path, "a", buffering=1) if dump_path else None
    dump_lock = threading.Lock()
    seen_prefix = {}            # prefix tuple -> (output tuple, first word that set it)

    def _record(word, out):
        with dump_lock:
            if dump_fh is not None:
                dump_fh.write(json.dumps({"w": list(word), "o": list(out)}) + "\n")
                dump_fh.flush()          # persist per-line into the OS cache -> survives a
                                         # SIGTERM/crash of the SUL (the old buffering=1 lost it)
            for k in range(1, len(word) + 1):
                p = tuple(word[:k])
                op = tuple(out[:k])
                prev = seen_prefix.get(p)
                if prev is None:
                    seen_prefix[p] = (op, list(word))
                elif prev[0] != op:
                    sys.stderr.write(
                        "[sul-CONFLICT] prefix=%s\n   output A=%s  (from word %s)\n"
                        "   output B=%s  (from word %s)\n"
                        % (list(p), list(prev[0]), prev[1], list(op), list(word)))
                    sys.stderr.flush()
                    break

    class Handler(socketserver.StreamRequestHandler):
        def handle(self):
            for raw in self.rfile:
                s = raw.decode().rstrip("\n")
                if not s.strip():
                    continue
                is_json = s.lstrip().startswith("{")
                if trace:
                    with inflight_lock:
                        inflight["n"] += 1
                        if inflight["n"] > inflight["peak"]:
                            inflight["peak"] = inflight["n"]
                        n_now, n_peak = inflight["n"], inflight["peak"]
                    sys.stderr.write("[sul-recv] in_flight=%d peak=%d %s\n"
                                     % (n_now, n_peak, s[:120]))
                    sys.stderr.flush()
                try:
                    word = json.loads(s)["word"] if is_json else s.split("\t")
                    out = server.query(word)
                    if dump_path:
                        _record(word, out)
                    if is_json:
                        reply = json.dumps({"output": out})
                    else:
                        reply = "\t".join(out)           # tab-delimited output word
                    self.wfile.write((reply + "\n").encode())
                    self.wfile.flush()
                except Exception as e:  # never take the server down on one bad query
                    reply = json.dumps({"error": str(e)}) if is_json else ("ERROR\t" + str(e))
                    self.wfile.write((reply + "\n").encode())
                    self.wfile.flush()
                finally:
                    if trace:
                        with inflight_lock:
                            inflight["n"] -= 1

    class Srv(socketserver.ThreadingUnixStreamServer):
        daemon_threads = True
        allow_reuse_address = True
        # default is 5; the learner opens a fresh connection PER query, so with N workers
        # the init burst races N connects at once -> a small backlog gives ECONNREFUSED.
        request_queue_size = 256

    srv = Srv(socket_path, Handler)
    sys.stderr.write("[sul] listening on %s\n" % socket_path)
    sys.stderr.flush()
    try:
        srv.serve_forever()
    finally:
        srv.server_close()
        os.unlink(socket_path)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--instances", type=int, default=1)
    ap.add_argument("--socket", default="/tmp/qemu_sul.sock")
    ap.add_argument("--qemu-dir", default=".", help="rehost source tree (QEMU target cwd)")
    ap.add_argument("--work-root", required=True, help="per-instance rundir root")
    ap.add_argument("--input-bin", required=True, help="dummy AFL input file")
    ap.add_argument("--target-argv", help="JSON list: launch this instead of the QEMU driver "
                    "(e.g. an embed UE binary).  Same fd 198/199 forkserver protocol.")
    ap.add_argument("--cwd", help="working dir for --target-argv (default: --qemu-dir)")
    ap.add_argument("--boot-timeout", type=int, default=1800)
    ap.add_argument("--env", action="append", default=[], help="EXTRA=val for the QEMU env")
    ap.add_argument("--snapshot", action="store_true",
                    help="per-core snapshot trees (pool) instead of flat replay")
    ap.add_argument("--shared", action="store_true",
                    help="ONE shared snapshot tree, many concurrent workers (learner config)")
    ap.add_argument("--tree-k", type=int, default=2, help="mint a node at K distinct queries")
    ap.add_argument("--max-nodes", type=int, default=4096, help="LRU-evict beyond this many nodes")
    ap.add_argument("--drive-camp", action="store_true",
                    help="drive the camp as symbols from WAIT_MSI (default: post-attach fork)")
    args = ap.parse_args()

    extra_env = dict(kv.split("=", 1) for kv in args.env)
    if args.drive_camp:
        extra_env["RALPH_BS_DRIVE_CAMP"] = "1"
    os.makedirs(args.work_root, exist_ok=True)

    # ---- RESUME: resolve the run dir, heal a crashed run's conflict, publish it to the learner --
    # The run dir (cache.jsonl + config + models) lives under LEARN_RUN_ROOT (default the parent of
    # --work-root, i.e. /out).  RALPH_SUL_DUMP is FORCED to <run_dir>/cache.jsonl regardless of any
    # inherited value, so the dump the learner replays and the dump we append to are the same file.
    run_root = os.environ.get("LEARN_RUN_ROOT") or os.path.dirname(os.path.abspath(args.work_root))
    os.makedirs(run_root, exist_ok=True)
    run_dir, resuming = resolve_run_dir(run_root)
    cache_path = os.path.join(run_dir, "cache.jsonl")
    if resuming:
        drop = int(os.environ.get("LEARN_RESUME_DROP", "100000"))
        sys.stderr.write("[resume] resuming run dir %s (conflict-drop=%d records)\n"
                         % (run_dir, drop))
        heal_conflicts(cache_path, drop)
    else:
        sys.stderr.write("[sul] new run dir %s\n" % run_dir)
    os.environ["RALPH_SUL_DUMP"] = cache_path      # serve() reads this; the learner replays it
    write_active_run(run_root, run_dir)

    # Remove any stale socket a prior run left in the (persistent) volume BEFORE the long
    # tree boot, so a client that probes for the file doesn't connect-refuse against a dead
    # inode during boot.  serve() rebinds it fresh once we're actually ready to accept.
    if os.path.exists(args.socket):
        try:
            os.unlink(args.socket)
        except OSError:
            pass
    target_argv = json.loads(args.target_argv) if args.target_argv else None
    server = SulServer(args.instances, args.qemu_dir, args.work_root,
                       args.input_bin, extra_env, args.boot_timeout,
                       snapshot=args.snapshot, tree_k=args.tree_k, max_nodes=args.max_nodes,
                       shared=args.shared, target_argv=target_argv, cwd=args.cwd)

    # LIVE stats: exec/s (delta), cache hit-rate, live nodes, peak parallelism, every 10s
    def _stats_loop():
        import time
        last, last_t = 0, time.time()
        while True:
            time.sleep(10)
            s = server.stats()
            if not s:
                continue
            execs = s.get("root_forks", 0) + s.get("node_forks", 0) + s.get("exact_hits", 0)
            now = time.time()
            dt = now - last_t or 1e-9
            rate = (execs - last) / dt
            last, last_t = execs, now
            hits = s.get("node_forks", 0) + s.get("exact_hits", 0)
            hitpct = (100.0 * hits / execs) if execs else 0.0
            sys.stderr.write(
                "[sul-live] execs=%d %.2f exec/s  hit=%.0f%%  nodes=%d  peak_par=%d  "
                "(root=%d node=%d exact=%d mints=%d)\n"
                % (execs, rate, hitpct, s.get("live_nodes", 0), s.get("peak_par", 0),
                   s.get("root_forks", 0), s.get("node_forks", 0),
                   s.get("exact_hits", 0), s.get("mints", 0)))
            sys.stderr.flush()
    if server.snapshot:
        threading.Thread(target=_stats_loop, daemon=True).start()

    try:
        serve(server, args.socket)
    finally:
        server.close()


if __name__ == "__main__":
    main()
