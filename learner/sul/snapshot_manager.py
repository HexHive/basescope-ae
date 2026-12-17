#!/usr/bin/env python3
"""SnapshotManager - the snapshot-tree cache (DESIGN_SNAPSHOT_LEARNING.md Phase 2+4).

Wraps ONE booted QEMU rehost forkserver (the milestone root) and turns the flat
"fork-per-query, replay the whole word" oracle into a resume-from-prefix cache:

  * A NODE is a parked sub-forkserver holding the COW image taken after some input
    prefix `p` (minted via ctx.promote + the C double-fork detach).  Keyed by `p`.
  * query(word): walk to the deepest existing node whose key is a prefix of `word`,
    fork ONE leaf grandchild off it, and drive only the suffix.  An exact-key hit
    returns the cached prefix output with NO fork at all.
  * Nodes are minted lazily for high-fanout prefixes (reuse-threshold K + depth-cap
    D) and evicted LRU when the tree is full.  It's a pure cache: a miss on an
    evicted prefix just replays from the nearest surviving ancestor, never wrong.

Phase 4 - ONE SHARED TREE, MANY CONCURRENT WORKERS.  This is the config a *learner*
wants (every worker warms the SAME cache, so a prefix any worker mints is instantly
reusable by all - the camp is paid once, not once per core).  Concurrency is made
safe by:
  * A per-NODE lock: a node's fs_loop socket + rundir serve one grandchild at a time,
    so same-node queries serialize but DIFFERENT-node queries run fully in parallel.
    In L* the query population fans out across many prefixes, so many nodes are live
    at once => real parallelism on one shared cache.
  * A per-NODE private rundir (node_sock + ".d"): the driver switches a grandchild's
    trace/output/promote files into it (basescope_drive.py, the ctx.promote branch),
    so grandchildren of different nodes never touch the same scratch files.
  * A tree lock guarding the trie (nodes / fanout / mint reservations).

Correctness contract (proven per-query by the Phase-1 probe, re-checked concurrently
in the selftest): tree.query(word) == the flat oracle's output for `word`, byte-exact.
This is the intended body of qemu_sul_server.SulServer.query (Phase 3), so LearnLib
never knows the tree exists.
"""
import collections
import json
import os
import socket
import subprocess
import sys
import threading
import time

FORKSRV_FD = 198
GO = b"\x00\x00\x00\x00"
STOP_PAD = "STOP"


def _is_wait(sym):
    """A WAIT-<N>s / WAIT-<N>ms symbol (a guest-clock warp).  Its multi-second warp fires a
    large timer burst that amplifies sub-tick resume jitter into a divergent output, and the
    divergence compounds through nested snapshot nodes -- so any word containing a WAIT is
    driven FRESH from root, never resumed or cached (nearest_ancestor / _pick_mint)."""
    return str(sym).startswith("WAIT-")


def _read_fd(fd, n, what):
    buf = b""
    while len(buf) < n:
        c = os.read(fd, n - len(buf))
        if not c:
            raise RuntimeError("EOF (fd) waiting for %s" % what)
        buf += c
    return buf


def _read_sock(s, n, what):
    buf = b""
    while len(buf) < n:
        c = s.recv(n - len(buf))
        if not c:
            raise RuntimeError("EOF (node) waiting for %s" % what)
        buf += c
    return buf


class Node:
    """A forkserver level: the root (fd 198/199) or a parked snapshot node (socket).

    lock serializes this node's socket+rundir (one grandchild at a time); rundir is
    this node's PRIVATE scratch dir so its grandchildren never collide with another
    node's."""

    __slots__ = ("key", "chan", "is_root", "prefix_output", "rundir", "last_used", "lock")

    def __init__(self, key, chan, is_root, prefix_output, rundir):
        self.key = tuple(key)
        self.chan = chan                    # root: (ctl_w_fd, st_r_fd); node: socket
        self.is_root = is_root
        self.prefix_output = list(prefix_output)
        self.rundir = rundir
        self.last_used = 0.0
        self.lock = threading.Lock()

    def go(self):
        if self.is_root:
            os.write(self.chan[0], GO)
        else:
            self.chan.sendall(GO)

    def read4(self, what):
        if self.is_root:
            return _read_fd(self.chan[1], 4, what)
        return _read_sock(self.chan, 4, what)

    def kill_node(self):
        if not self.is_root:
            try:
                self.chan.close()           # EOF -> node's fs_loop reads 0 -> _exit
            except OSError:
                pass


class SnapshotTree:
    def __init__(self, qemu_dir, rundir, input_bin, extra_env=None,
                 boot_timeout=1800, K=2, depth_cap=None, max_nodes=4096,
                 target_argv=None, cwd=None):
        self.rundir = os.path.abspath(rundir)
        os.makedirs(os.path.join(self.rundir, "run"), exist_ok=True)
        self.trace_file = os.path.join(self.rundir, "trace.json")
        self.output_file = os.path.join(self.rundir, "out.txt")
        self.promote_file = os.path.join(self.rundir, "promote.json")
        for p, v in ((self.trace_file, "[]"), (self.promote_file, "{}")):
            with open(p, "w") as fh:
                fh.write(v)

        self.K = int(K)
        self.depth_cap = depth_cap
        self.max_nodes = int(max_nodes)
        self.nodes = {}                     # key tuple -> Node
        self.fanout = collections.Counter()
        self._seen_at = collections.defaultdict(set)
        self._minting = set()               # prefixes a thread is currently minting
        # Prefixes that CANNOT be minted, so we stop trying.  A mint drives the prefix and
        # waits for the child to park; if a symbol in it CRASHES the UE, the child dies
        # before binding its socket and the mint burns its full 25s deadline.  Without this
        # the next query for the same prefix tries again -- observed on OAI with
        # RRC-DLInformationTransfer-MM-IdentityRequest2 (an ASan heap-buffer-overflow in
        # OAI's UPER encoder): node-0002..0006 in a row, 25s each, forever, which dragged a
        # campaign from ~10 exec/s down to 0.2.  One failure is enough to learn from.
        self._unmintable = {}               # prefix -> consecutive failures
        self._clock = 0
        self._sock_seq = 0
        self._tree_lock = threading.RLock()  # guards nodes / fanout / _seen_at / _minting
        self.stats = collections.Counter()
        self._active = 0                    # grandchildren driving RIGHT NOW
        self._peak = 0                      # max concurrent grandchildren seen (live parallelism)
        self._logf = open(os.path.join(self.rundir, "manager.log"), "w", buffering=1)
        # RALPH_SUL_TRACE=1 tees the manager log (MINT begin, fork dispatch, evict...) to
        # stderr so it shows in `docker compose logs`, instead of only manager.log.
        self._trace = os.environ.get("RALPH_SUL_TRACE") not in (None, "", "0")
        self._t0 = None                     # set after boot (time.time forbidden pre-import? no; set now)
        self._t0 = time.time()

        self._target_argv = list(target_argv) if target_argv else None
        self._cwd = cwd
        self._boot(qemu_dir, input_bin, extra_env or {}, boot_timeout)
        self.nodes[()] = Node((), (self._ctl_w, self._st_r), True, [], self.rundir)

    # ---- boot the milestone root (mirrors qemu_sul_server.QemuInstance) --------- #
    def _boot(self, qemu_dir, input_bin, extra_env, boot_timeout):
        ctl_r, ctl_w = os.pipe()
        st_r, st_w = os.pipe()
        self._ctl_w, self._st_r = ctl_w, st_r
        env = dict(os.environ)
        # NB: RALPH_BS_DRIVE_CAMP is NOT set here -- default is the POST-ATTACH (golden
        # connection) fork point, so RRC-SIB1/RRC-Setup are pre-fork and the camp is
        # amortized once at the milestone (no per-query re-camp, no universal hot node).
        # Pass RALPH_BS_DRIVE_CAMP=1 via extra_env to get the old WAIT_MSI camp-driving fork.
        env.update({
            "RALPH_STATE_PROBES": "1",
            "RALPH_BS_SNAPSHOT": "1",
            # Boundary-snapshot output model: the state half of each output symbol is a
            # memory SNAPSHOT diff at the quiesce boundary, not the setter-ring sequence.
            # REQUIRED for resume==fresh byte-identity (it also disables the sync-pump in
            # fork_server.c, whose extra peer step corrupted message suffixes -> the
            # multi-symbol conn_state ConflictException).  Default ON; set
            # RALPH_STATE_SNAPSHOT=0 to revert to the sequence model.
            "RALPH_STATE_SNAPSHOT": os.environ.get("RALPH_STATE_SNAPSHOT", "1"),
            "RALPH_BS_TRACE": self.trace_file,
            "RALPH_BS_OUTPUT": self.output_file,
            "RALPH_BS_PROMOTE_FILE": self.promote_file,
            "RALPH_BS_TAIL": "0",
        })
        env.update(extra_env)

        def _preexec():
            os.dup2(ctl_r, FORKSRV_FD)
            os.dup2(st_w, FORKSRV_FD + 1)
            for fd in (ctl_r, ctl_w, st_r, st_w):
                if fd > 2 and fd not in (FORKSRV_FD, FORKSRV_FD + 1):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        # Default target = the QEMU rehost driver; --target-argv/--cwd point it at an embed
        # UE binary instead (same fd 198/199 forkserver + promote protocol).
        argv = list(self._target_argv) if self._target_argv else \
            ["./harness2/run_case.sh", "basescope_drive",
             os.path.join(self.rundir, "run"), os.path.abspath(input_bin)]
        run_cwd = self._cwd or qemu_dir
        self.proc = subprocess.Popen(
            argv, cwd=run_cwd, env=env, preexec_fn=_preexec, close_fds=False,
            stdout=open(os.path.join(self.rundir, "qemu.log"), "w"),
            stderr=subprocess.STDOUT)
        os.close(ctl_r)
        os.close(st_w)
        _read_fd(self._st_r, 4, "forkserver hello")

    # ---- per-exec control files, in a NODE's private rundir -------------------- #
    def _prime(self, node, word, promote):
        with open(os.path.join(node.rundir, "trace.json"), "w") as fh:
            json.dump(list(word), fh)
        with open(os.path.join(node.rundir, "promote.json"), "w") as fh:
            json.dump(promote or {}, fh)
        open(os.path.join(node.rundir, "out.txt"), "w").close()

    def _read_output(self, node):
        try:
            with open(os.path.join(node.rundir, "out.txt")) as fh:
                return [ln.rstrip("\n") for ln in fh if ln.strip()]
        except FileNotFoundError:
            return []

    def _log(self, msg):
        line = ("[%7.1f %-16s] %s\n"
                % (time.time() - self._t0, threading.current_thread().name, msg))
        self._logf.write(line)
        if self._trace:
            sys.stderr.write("[sul-mgr] " + line)
            sys.stderr.flush()

    def _drive(self, node, word, promote=None):
        """Fork one child off `node`, drive it, block for its status.  CALLER holds
        node.lock (this touches node's single socket + rundir)."""
        tag = "MINT->%s" % (promote.get("node_sock", "?").rsplit("/", 1)[-1]) if promote else "leaf"
        self._prime(node, word, promote)
        t0 = time.time()
        node.go()
        node.read4("child pid")
        node.read4("child status")
        dt = time.time() - t0
        if dt > 4.0:
            self._log("SLOW drive %.1fs on node=%s (%s) word=%s" % (dt, node.key, tag, word))

    def _pad(self, out, word):
        if len(out) < len(word):
            out = out + [STOP_PAD] * (len(word) - len(out))
        return out[:len(word)]

    def _tick(self):
        with self._tree_lock:
            self._clock += 1
            return self._clock

    def _new_sock_path(self):
        with self._tree_lock:
            self._sock_seq += 1
            return os.path.join(self.rundir, "node-%04d.sock" % self._sock_seq)

    # ---- the cache operations (thread-safe) ------------------------------------ #
    def nearest_ancestor(self, word):       # call under _tree_lock
        # A WAIT-<N>s symbol warps the guest clock, firing a large ThreadX timer burst that
        # AMPLIFIES the sub-tick resume jitter (the fork/+1-icount fidelity gap that ordinary
        # message symbols stay below) into a divergent output (0x105).  The sensitivity is not
        # confined to the WAIT itself: any node whose prefix contains or leads into a WAIT is
        # "poisoned", and the divergence COMPOUNDS through nested nodes -- so a per-adjacency
        # rule is whack-a-mole.  Definitive fix: a word containing ANY WAIT is driven FRESH
        # from the root milestone fork (no resume).  A fresh drive is the deterministic ground
        # truth, so two fresh drives of the same prefix can never disagree -> no ConflictException.
        # Cost: WAIT-words are not cache-accelerated; correctness for the price of their speed.
        if any(_is_wait(s) for s in word):
            return self.nodes[()], list(word)
        for k in range(len(word), -1, -1):
            n = self.nodes.get(tuple(word[:k]))
            if n is not None:
                return n, list(word[k:])
        raise AssertionError("root node () missing")

    def query(self, word):
        word = tuple(word)
        with self._tree_lock:
            N, suffix = self.nearest_ancestor(word)
            N.last_used = self._clock = self._clock + 1
            if not suffix:                          # exact cached prefix: NO fork
                self.stats["exact_hits"] += 1
                return self._pad(list(N.prefix_output), word)
        # drive the leaf OUTSIDE the tree lock, under the node's OWN lock, so queries
        # on other nodes proceed concurrently.
        out = self._drive_on(N, list(word))
        if out is None and N.key:
            # the node drive failed (a dead/misbehaving node): a CACHE must never fail
            # a query.  Evict the bad node and replay from the root -- correct, just slow.
            self._log("node=%s drive FAILED; evict + root fallback  word=%s" % (N.key, word))
            with self._tree_lock:
                self.nodes.pop(N.key, None)
                self.stats["dead_node_evicts"] += 1
            out = self._drive_on(self.nodes[()], list(word))
            N = self.nodes[()]
        if out is None:
            out = []                                # even the root failed -> STOP-pad
        elif N.key and out[:len(N.key)] != N.prefix_output:
            # A grandchild that dies (uncaught exception, early "-- STOP" return, etc.)
            # AFTER the fork handshake but BEFORE it re-seeds its output file with
            # _node_out_snap leaves out.txt short or empty -- _read_output then returns
            # too little (or nothing), and _pad() below would STOP-pad the WHOLE word,
            # overwriting the manager's own ALREADY-VERIFIED prefix_output (established
            # once, honestly, at mint time) with STOP.  That is not SUT non-determinism;
            # it is this cache lying about a prefix it already knows the true answer to,
            # and is EXACTLY what produces spurious ConflictExceptions on a shared prefix
            # (e.g. two queries sharing prefix ['RRC-Paging'] "disagreeing" because one
            # of them hit a dead grandchild, not because the SUT actually disagreed).
            # The manager is the source of truth for anything up to N.key; splice it back
            # in and let only the SUFFIX (this grandchild's own new observation, if any)
            # come from out.txt.
            self._log("node=%s grandchild output does not start with cached prefix "
                      "(got=%r want=%r); splicing cached prefix back in  word=%s"
                      % (N.key, out[:len(N.key)], N.prefix_output, word))
            self.stats["prefix_output_spliced"] += 1
            out = list(N.prefix_output) + out[len(N.key):]
        with self._tree_lock:
            self.stats["node_forks" if N.key else "root_forks"] += 1
            to_mint = self._pick_mint(word, N)
        if to_mint is not None:
            try:
                self._mint(to_mint)                 # slow; under the parent's lock
            except Exception as e:                  # a lost cache opportunity, NOT a query failure
                self._log("MINT EXC prefix=%s: %s" % (list(to_mint), e))
                with self._tree_lock:
                    self._minting.discard(tuple(to_mint))
                    key = tuple(to_mint)
                    n = self._unmintable.get(key, 0) + 1
                    self._unmintable[key] = n
                    self.stats["unmintable"] = len(self._unmintable)
                    self._log("MINT BLACKLIST prefix=%s (failed %d x) -- serving from root "
                              "from now on; a symbol in it probably crashes the UE"
                              % (list(to_mint), n))
        return self._pad(out, word)

    def _drive_on(self, node, word):
        """Drive `word` on `node` under its lock; return the output word, or None if the
        drive raised (dead socket etc.)."""
        with node.lock:
            with self._tree_lock:
                self._active += 1
                if self._active > self._peak:
                    self._peak = self._active
                act = self._active
            if self._trace:
                # resume kind + how many drives are running concurrently RIGHT NOW.
                kind = "ROOT" if not node.key else ("node[%d]" % len(node.key))
                sfx = word[len(node.key):]
                sys.stderr.write("[sul-fork] %-7s active=%-2d node=%s +suffix=%s\n"
                                 % (kind, act, list(node.key), list(sfx)))
                sys.stderr.flush()
            try:
                self._drive(node, word, promote=None)
                return self._read_output(node)
            except Exception as e:
                self._log("DRIVE EXC node=%s: %s" % (node.key, e))
                return None
            finally:
                with self._tree_lock:
                    self._active -= 1

    def _pick_mint(self, word, nearest):            # under _tree_lock; RESERVES the mint
        # A word containing any WAIT is always driven fresh from root (see nearest_ancestor),
        # so caching one of its prefixes as a node would never be used -- and a node whose own
        # key contains a WAIT is exactly the poisoned kind we must not create.  Skip minting
        # entirely for WAIT-words.
        if any(_is_wait(s) for s in word):
            return None
        base = len(nearest.key)
        for d in range(base + 1, len(word)):        # exclude the full word (a leaf)
            p = word[:d]
            self._seen_at[p].add(word)
            hot = len(self._seen_at[p]) >= self.K
            capped = self.depth_cap and (d - base) >= self.depth_cap
            if p in self._unmintable:
                continue                    # known bad: serve from root instead of retrying
            if (hot or capped) and p not in self.nodes and p not in self._minting:
                self._minting.add(p)                # reserve so no one double-mints
                return p
        return None

    def _mint(self, prefix):
        prefix = tuple(prefix)
        node_sock = self._new_sock_path()
        node_rundir = node_sock + ".d"
        os.makedirs(node_rundir, exist_ok=True)
        try:
            with self._tree_lock:
                P, _ = self.nearest_ancestor(prefix)
            # drive P's child through `prefix`, promote after the last symbol -- under
            # P's lock (P's socket serves one at a time).  The minting child flushes
            # the prefix output to P's rundir before promoting.
            self._log("MINT begin prefix=%s parent=%s -> %s"
                      % (list(prefix), P.key, node_sock.rsplit("/", 1)[-1]))
            with P.lock:
                self._drive(P, list(prefix),
                            promote={"promote_at": len(prefix), "node_sock": node_sock})
                prefix_output = self._read_output(P)
            # The child writes one output line per symbol it drives, so SHORT output means it
            # died part way through -- a symbol in this prefix crashes the UE.  The node will
            # never bind its socket, so waiting out the 25s deadline below just burns 25s on a
            # process that is already gone.  Fail now; the caller blacklists the prefix.
            if len(prefix_output) < len(prefix):
                raise RuntimeError(
                    "mint child died after %d/%d symbols -- a symbol in this prefix crashes "
                    "the UE (out=%r)" % (len(prefix_output), len(prefix), prefix_output))
            # connect the parked node (the inner detached child is listen/accept-ing).
            # Fail-fast (25s): a node that never comes up is a BUG to diagnose, not a
            # 120s hang that freezes the learner's whole query batch.
            deadline = time.time() + 25
            tc = time.time()
            while True:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(node_sock)
                    break
                except (FileNotFoundError, ConnectionRefusedError, OSError):
                    s.close()
                    if time.time() > deadline:
                        self._log("MINT FAILED prefix=%s parent=%s: node never came up "
                                  "in 25s (out=%r)" % (list(prefix), P.key, prefix_output))
                        raise RuntimeError("node %s never came up" % node_sock)
                    time.sleep(0.05)
            ct = time.time() - tc
            if ct > 2.0:
                self._log("MINT slow-connect %.1fs prefix=%s" % (ct, list(prefix)))
            _read_sock(s, 4, "node hello")
            node = Node(prefix, s, False, prefix_output, node_rundir)
            with self._tree_lock:
                node.last_used = self._clock = self._clock + 1
                self.nodes[prefix] = node
                self.stats["mints"] += 1
            self._evict_if_full()
            return node
        finally:
            with self._tree_lock:
                self._minting.discard(prefix)

    def _evict_if_full(self):
        while True:
            with self._tree_lock:
                if len(self.nodes) - 1 <= self.max_nodes:
                    return
                victim = min((n for k, n in self.nodes.items() if k != ()),
                             key=lambda n: n.last_used)
                del self.nodes[victim.key]
                self.stats["evicts"] += 1
            with victim.lock:               # let any in-flight query finish first
                victim.kill_node()

    # ---- a flat replay for the correctness contract (no tree) ------------------ #
    def flat_query(self, word):
        root = self.nodes[()]
        with root.lock:
            self._drive(root, list(word), promote=None)
            out = self._read_output(root)
        return self._pad(out, word)

    def close(self):
        for k, n in list(self.nodes.items()):
            n.kill_node()
        try:
            os.close(self._ctl_w)
        except OSError:
            pass
        try:
            self.proc.wait(timeout=10)
        except Exception:
            self.proc.kill()


# --------------------------------------------------------------------------- #
# Selftest: prove the SHARED tree serves byte-identical answers to the flat oracle
# under CONCURRENT access, and report the fork savings + parallelism achieved.
# --------------------------------------------------------------------------- #
def _selftest(args):
    P = ["RRC-SIB1", "RRC-Setup"]
    SUF = [
        "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
        "RRC-DLInformationTransfer-MM-SecurityModeCommand3",
        "RRC-SecurityModeCommand",
        "RRC-DLInformationTransfer-MM-RegistrationAccept2",
    ]
    # A workload that shares [SIB1,Setup] and deeper prefixes across many distinct
    # words, so the tree mints several nodes that concurrent workers then share.
    workload = []
    for a in SUF:
        workload.append(P + [a])
        for b in SUF:
            workload.append(P + [a, b])

    t = SnapshotTree(args.qemu_dir, args.work_root, args.input_bin,
                     K=2, max_nodes=args.max_nodes)
    ok = True
    try:
        # 1. flat ground truth for every word (sequential, from the root)
        print("[selftest] computing %d flat baselines..." % len(workload), flush=True)
        base = {tuple(w): t.flat_query(w) for w in workload}

        # 2. warm the tree once (sequential) so nodes get minted
        for w in workload:
            got = t.query(w)
            if got != base[tuple(w)]:
                ok = False
                print("  WARM MISMATCH %s\n   tree=%s\n   flat=%s"
                      % (w[len(P):], got, base[tuple(w)]), flush=True)
        print("[selftest] warmed: stats=%s nodes=%d"
              % (dict(t.stats), len(t.nodes) - 1), flush=True)

        # 3. hammer the SHARED tree with W concurrent workers, all validating
        errors = []
        active = [0]
        peak = [0]
        alock = threading.Lock()

        def worker(wid, words):
            for w in words:
                with alock:
                    active[0] += 1
                    peak[0] = max(peak[0], active[0])
                try:
                    got = t.query(w)
                    if got != base[tuple(w)]:
                        errors.append((wid, w, got, base[tuple(w)]))
                finally:
                    with alock:
                        active[0] -= 1

        import random
        rng = random.Random(0x5eed)
        per = [[rng.choice(workload) for _ in range(args.rounds)]
               for _ in range(args.workers)]
        print("[selftest] %d workers x %d queries, concurrent..."
              % (args.workers, args.rounds), flush=True)
        threads = [threading.Thread(target=worker, args=(i, per[i]))
                   for i in range(args.workers)]
        for th in threads:
            th.start()
        for th in threads:
            th.join()

        ok = ok and not errors
        for wid, w, got, exp in errors[:5]:
            print("  CONCURRENT MISMATCH w%d %s\n   tree=%s\n   flat=%s"
                  % (wid, w[len(P):], got, exp), flush=True)
        print("\nstats: %s" % dict(t.stats), flush=True)
        print("nodes: %d, peak concurrent grandchildren: %d"
              % (len(t.nodes) - 1, peak[0]), flush=True)
    finally:
        t.close()
    print("\n=== SnapshotTree concurrent selftest: %s ===" %
          ("PASS (shared tree == flat under concurrency)" if ok else "FAIL"), flush=True)
    return 0 if ok else 1


if __name__ == "__main__":
    import argparse
    import sys
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu-dir", required=True)
    ap.add_argument("--input-bin", required=True)
    ap.add_argument("--work-root", default="/tmp/snaptree")
    ap.add_argument("--max-nodes", type=int, default=256)
    ap.add_argument("--workers", type=int, default=6)
    ap.add_argument("--rounds", type=int, default=12)
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    os.makedirs(args.work_root, exist_ok=True)
    sys.exit(_selftest(args) if args.selftest else
             (print("use --selftest") or 0))
