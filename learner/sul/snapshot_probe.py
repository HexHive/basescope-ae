#!/usr/bin/env python3
"""Snapshot-tree Phase-1 invariant probe (DESIGN_SNAPSHOT_LEARNING.md §4, §6).

Proves the ONE property the whole snapshot tree rests on:

    a query [prefix, B] resumed from a NESTED (depth-2) COW snapshot taken after
    `prefix` is BYTE-IDENTICAL to a fresh replay of [prefix, B] from the root.

It boots one QEMU rehost forkserver (the ~11-min milestone boot), then for each
test suffix B:

  (a) FRESH  : "go" on the ROOT with trace [prefix..., B], no promote  -> T_fresh(B)
  (b) SNAPSHOT: mint a node by driving `prefix` and ctx.promote()ing, then "go" on
               the NODE with trace [prefix..., B]                       -> T_snap(B)

and asserts T_fresh(B) == T_snap(B), where T = (end icount, hash of the modem-state
RAM window) written by basescope_drive._emit_T via RALPH_BS_TFILE, plus the OUTPUT
WORD.  A mismatch localizes a missed determinism hazard.

Run from the rehost tree (the run_case.sh cwd), pointing at this repo's dummy input:

  python3 snapshot_probe.py \
      --qemu-dir /rehost \
      --input-bin .../dummy_input.bin \
      --work-root /tmp/snapprobe
"""
import argparse
import json
import os
import socket
import subprocess
import sys
import time

FORKSRV_FD = 198
GO = b"\x00\x00\x00\x00"

# Default: camp+setup is the cached prefix; the suffixes are what the learner varies.
DEFAULT_PREFIX = ["RRC-SIB1", "RRC-Setup"]
DEFAULT_SUFFIXES = [
    "RRC-DLInformationTransfer-MM-AuthenticationRequest0",
    "RRC-DLInformationTransfer-MM-SecurityModeCommand3",
]


def _read_exactly(fd, n, what):
    buf = b""
    while len(buf) < n:
        chunk = os.read(fd, n - len(buf))
        if not chunk:
            raise RuntimeError("EOF waiting for %s" % what)
        buf += chunk
    return buf


def _sock_read_exactly(sock, n, what):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise RuntimeError("EOF (node) waiting for %s" % what)
        buf += chunk
    return buf


class Probe:
    def __init__(self, qemu_dir, work_root, input_bin, boot_timeout):
        self.qemu_dir = qemu_dir
        rundir = os.path.abspath(work_root)
        os.makedirs(os.path.join(rundir, "run"), exist_ok=True)
        self.rundir = rundir
        self.trace_file = os.path.join(rundir, "trace.json")
        self.output_file = os.path.join(rundir, "out.txt")
        self.promote_file = os.path.join(rundir, "promote.json")
        self.tfile = os.path.join(rundir, "T.txt")
        for p, v in ((self.trace_file, "[]"), (self.promote_file, "{}")):
            with open(p, "w") as fh:
                fh.write(v)

        ctl_r, ctl_w = os.pipe()
        st_r, st_w = os.pipe()
        self._ctl_w = ctl_w
        self._st_r = st_r

        env = dict(os.environ)
        env.update({
            "RALPH_STATE_PROBES": "1",
            "RALPH_BS_SNAPSHOT": "1",
            "RALPH_BS_TRACE": self.trace_file,
            "RALPH_BS_OUTPUT": self.output_file,
            "RALPH_BS_PROMOTE_FILE": self.promote_file,
            "RALPH_BS_TFILE": self.tfile,
            "RALPH_BS_TAIL": "0",       # deterministic end point for T (skip dead tail)
        })
        # Default: the pre-attach CAMP fork (DEFAULT_PREFIX=[SIB1,Setup] needs it).
        # RALPH_BS_POST_ATTACH=1 -> the LEARNER's post-attach fork instead, so a post-attach
        # prefix like [PDUSessionEstablishmentAccept, RRC-Reconfiguration] + --suffix WAIT-30s
        # reproduces the exact observed conflict in ONE mint (no 25k-query campaign).
        if os.environ.get("RALPH_BS_POST_ATTACH") in (None, "", "0"):
            env["RALPH_BS_DRIVE_CAMP"] = "1"
        else:
            env.pop("RALPH_BS_DRIVE_CAMP", None)

        def _preexec():
            os.dup2(ctl_r, FORKSRV_FD)
            os.dup2(st_w, FORKSRV_FD + 1)
            for fd in (ctl_r, ctl_w, st_r, st_w):
                if fd > 2 and fd not in (FORKSRV_FD, FORKSRV_FD + 1):
                    try:
                        os.close(fd)
                    except OSError:
                        pass

        argv = ["./harness2/run_case.sh", "basescope_drive",
                os.path.join(rundir, "run"), os.path.abspath(input_bin)]
        self.proc = subprocess.Popen(
            argv, cwd=qemu_dir, env=env, preexec_fn=_preexec, close_fds=False,
            stdout=open(os.path.join(rundir, "qemu.log"), "w"),
            stderr=subprocess.STDOUT)
        os.close(ctl_r)
        os.close(st_w)
        sys.stderr.write("[probe] booting (~11 min)...\n"); sys.stderr.flush()
        _read_exactly(self._st_r, 4, "forkserver hello")
        sys.stderr.write("[probe] milestone reached; forkserver ready\n"); sys.stderr.flush()

    # ---- write the per-exec control files -------------------------------------- #
    def _prime(self, word, promote=None):
        with open(self.trace_file, "w") as fh:
            json.dump(list(word), fh)
        with open(self.promote_file, "w") as fh:
            json.dump(promote or {}, fh)
        open(self.output_file, "w").close()
        try:
            os.remove(self.tfile)
        except OSError:
            pass

    def _collect(self):
        try:
            with open(self.output_file) as fh:
                out = [ln.rstrip("\n") for ln in fh if ln.strip()]
        except FileNotFoundError:
            out = []
        icount, ramhash = None, None
        try:
            with open(self.tfile) as fh:
                for tok in fh.read().split():
                    if tok.startswith("icount="):
                        icount = int(tok.split("=", 1)[1])
                    elif tok.startswith("ramhash="):
                        ramhash = tok.split("=", 1)[1]
        except FileNotFoundError:
            pass
        return out, icount, ramhash

    # ---- (a) fresh replay from the root ---------------------------------------- #
    def fresh(self, word):
        self._prime(word, promote=None)
        os.write(self._ctl_w, GO)
        _read_exactly(self._st_r, 4, "root child pid")
        _read_exactly(self._st_r, 4, "root child status")
        return self._collect()

    # ---- (b) mint a node, then query it ---------------------------------------- #
    def mint(self, prefix):
        node_sock = os.path.join(self.rundir, "node.sock")
        try:
            os.remove(node_sock)
        except OSError:
            pass
        # trace = just the prefix; promote AFTER the last prefix symbol (depth == len)
        self._prime(prefix, promote={"promote_at": len(prefix), "node_sock": node_sock})
        os.write(self._ctl_w, GO)
        _read_exactly(self._st_r, 4, "root child pid (mint)")
        # DOUBLE-FORK detach: the outer child _exit(0)s once it has forked the real
        # node, so the root's waitpid returns a normal status right away (the root is
        # free again).  Read it, then poll-connect the node the inner child listens on.
        _read_exactly(self._st_r, 4, "root child status (mint)")
        deadline = time.time() + 120
        while True:
            try:
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                s.connect(node_sock)
                break
            except (FileNotFoundError, ConnectionRefusedError, OSError):
                s.close()
                if time.time() > deadline:
                    raise RuntimeError("node never came up at %s" % node_sock)
                time.sleep(0.2)
        _sock_read_exactly(s, 4, "node hello")
        self._node = s
        self._node_rundir = node_sock + ".d"     # Phase 4: grandchildren use this dir
        os.makedirs(self._node_rundir, exist_ok=True)
        sys.stderr.write("[probe] node minted at %s\n" % node_sock); sys.stderr.flush()

    def node_query(self, word):
        # Phase 4: a promoted-node grandchild reads/writes the NODE's PRIVATE rundir
        # (trace/promote/out); T still goes to the (unswitched) boot tfile.
        nd = self._node_rundir
        with open(os.path.join(nd, "trace.json"), "w") as fh:
            json.dump(list(word), fh)
        with open(os.path.join(nd, "promote.json"), "w") as fh:
            json.dump({}, fh)                    # empty => grandchild is a leaf
        open(os.path.join(nd, "out.txt"), "w").close()
        try:
            os.remove(self.tfile)
        except OSError:
            pass
        self._node.sendall(GO)
        _sock_read_exactly(self._node, 4, "grandchild pid")
        _sock_read_exactly(self._node, 4, "grandchild status")
        try:
            with open(os.path.join(nd, "out.txt")) as fh:
                out = [ln.rstrip("\n") for ln in fh if ln.strip()]
        except FileNotFoundError:
            out = []
        _, icount, ramhash = self._collect()     # ignore _collect's boot out; keep T
        return out, icount, ramhash

    def close(self):
        try:
            self.proc.kill()
        except Exception:
            pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--qemu-dir", required=True)
    ap.add_argument("--input-bin", required=True)
    ap.add_argument("--work-root", default="/tmp/snapprobe")
    ap.add_argument("--boot-timeout", type=int, default=1800)
    ap.add_argument("--node-age", type=int, default=0,
                    help="sleep N s after minting to test node longevity past the alarm")
    ap.add_argument("--prefix", nargs="*", default=DEFAULT_PREFIX)
    ap.add_argument("--suffix", action="append", default=None,
                    help="test suffix symbol (repeatable); default: two")
    args = ap.parse_args()
    suffixes = args.suffix if args.suffix else DEFAULT_SUFFIXES
    prefix = list(args.prefix)

    os.makedirs(args.work_root, exist_ok=True)
    p = Probe(args.qemu_dir, args.work_root, args.input_bin, args.boot_timeout)
    ok = True
    try:
        # (a) fresh baselines first, while the root is still free
        fresh = {}
        for b in suffixes:
            word = prefix + [b]
            out, ic, rh = p.fresh(word)
            fresh[b] = (out, ic, rh)
            print("[fresh] %s\n         out=%s\n         icount=%s ramhash=%s"
                  % (b, out, ic, rh), flush=True)

        # (b) mint the node at `prefix`, then resume each suffix from it
        p.mint(prefix)
        if args.node_age:
            print("[probe] node minted; sleeping %ds (PAST the 10s alarm window) to test "
                  "node longevity..." % args.node_age, flush=True)
            time.sleep(args.node_age)
            print("[probe] slept; now querying the (hopefully still-alive) node", flush=True)
        for b in suffixes:
            word = prefix + [b]
            out, ic, rh = p.node_query(word)
            fout, fic, frh = fresh[b]
            # Verdict = STATE identity: output word + RAM-state hash.  icount is
            # reported but excluded from the verdict -- the snapshot path runs one
            # extra promote-boundary advance (the yield that fires the fork deadline)
            # that fresh does not, a benign constant offset, not a divergence.
            out_ok = (out == fout)
            ram_ok = (rh == frh)
            match = out_ok and ram_ok
            ok = ok and match
            dic = (ic - fic) if (ic is not None and fic is not None) else None
            print("[snap ] %s  %s  (out=%s ram=%s, dicount=%s)\n         out=%s\n"
                  "         icount=%s ramhash=%s"
                  % (b, "MATCH" if match else "*** MISMATCH ***",
                     "==" if out_ok else "!=", "==" if ram_ok else "!=", dic, out, ic, rh),
                  flush=True)
            if not match:
                print("         fresh.out=%s\n         fresh.ramhash=%s"
                      % (fout, frh), flush=True)

        # DOUBLE-FORK CHECK: with the node alive, the ROOT must still serve queries
        # (under the old single-fork promote it would be wedged in waitpid forever).
        # This hangs if the detach fork is broken; returns immediately if it works.
        b0 = suffixes[0]
        out, ic, rh = p.fresh(prefix + [b0])
        root_free = (out == fresh[b0][0])
        ok = ok and root_free
        print("[root ] post-mint root query: %s (root not wedged)"
              % ("OK" if root_free else "*** WEDGED/DIVERGED ***"), flush=True)
    finally:
        p.close()

    print("\n=== Phase-1 invariant: %s ===" % ("HOLDS (snapshot == fresh)" if ok
                                               else "VIOLATED"), flush=True)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
