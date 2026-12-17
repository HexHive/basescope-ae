#!/usr/bin/env python3
"""Run a qemu_learner campaign: boot the host SUL pool, then run the LearnLib learner in
the basescope Docker image over a bind-mounted Unix socket.

  run_campaign.py --qemu-dir DIR --input-bin FILE
                  [--preset full|mid|min | --alphabet-file FILE]
                  [--timers] [--instances N] [--learner ttt|lstar]
                  [--out DIR] [--socket PATH] [--run-secs S] [--image basescope-tools]

--run-secs 0 = run until the learner converges (BUILD complete); >0 = stop after S seconds.
"""
import argparse

try:
    from expand_alphabet import preset_names as _preset_names
except Exception:      # keep the old behaviour if the helper is unavailable
    def _preset_names(): return ["full", "mid", "min"]
import json
import os
import shlex
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
LEARNER_DIR = os.path.dirname(HERE)                     # learner

# ---------------------------------------------------------------------------
# Embed-UE learning targets.  Each drives an in-process embedded-CPython UE via
# the SAME fd 198/199 forkserver + RALPH_BS_TRACE/OUTPUT protocol as the QEMU
# rehost, so qemu_sul_server.py serves it unchanged (--target-argv/--cwd/--env).
# The SUL runs in the UE's own image (has the binary); the LearnLib learner runs
# in a java image; both share a bind-mounted Unix socket.  Flat forkserver by
# default (the user's "flat first, then snapshot"); pass --snapshot for trees.
# ---------------------------------------------------------------------------
BOOT_SEQ = json.dumps(["RRC-MIBSIB1", "RRC-Setup"])     # camp -> RRC_CONNECTED, then queries
EMBED_TARGETS = {
    "ueransim": {
        "image": "basescope-ue-embed",
        "argv": ["/usr/local/bin/ueransim-embed", "-c", "/impl/ue_configs/ueransim.yaml"],
        "peers": "/impl/basescope-peers",
        "cfg": "/impl/configs/UERANSIM.yaml",
        "instances": 6,
    },
    "srsue": {
        "image": "basescope-ue-embed",
        "argv": ["/usr/local/bin/srsue-embed", "/impl/ue_configs/srsue.conf"],
        "peers": "/impl/basescope-peers",
        "cfg": "/impl/configs/SRS.yaml",
        "instances": 6,
    },
    "oai": {
        "image": "basescope-ue-embed",
        "argv": ["/usr/local/bin/oaiue-embed", "--emulate-l1", "-O",
                 "/impl/ue_configs/oai.conf"],
        "peers": "/impl/basescope-peers",
        "cfg": "/impl/configs/OAI.yaml",
        "env": {"LD_LIBRARY_PATH": "/usr/local/lib"},   # OAI dlopens libldpc/coding by basename
        "instances": 3,                                 # OAI L1 emulation is ~30x heavier/exec
        "boot_timeout": 900,
    },
}


def run_embed(args):
    """Boot the embed-UE SUL (in the UE image) + the LearnLib learner (java image), sharing a
    host-bind-mounted Unix socket, bounded at --max-queries.  Output: run-out/{target}/{ts}/."""
    tgt = EMBED_TARGETS[args.target]
    image = args.image if args.image != "basescope-tools" else tgt["image"]
    instances = args.instances or tgt.get("instances", 4)
    workers = args.workers or instances
    boot_timeout = tgt.get("boot_timeout", 300)

    # alphabet (prebuilt preset file, or an explicit --alphabet-file)
    alpha = os.path.abspath(args.alphabet_file) if args.alphabet_file \
        else os.path.join(LEARNER_DIR, "config", "alpha_mid.txt")
    if not os.path.exists(alpha):
        sys.exit("alphabet not found: %s" % alpha)
    n_syms = sum(1 for l in open(alpha) if l.strip() and not l.lstrip().startswith("#"))

    # run-out/{target}/{ts}, resumable: --continue reuses the latest existing ts dir.
    base = os.path.abspath(os.path.join(args.out, args.target))
    os.makedirs(base, exist_ok=True)
    if args.cont:
        prev = sorted(d for d in os.listdir(base) if os.path.isdir(os.path.join(base, d)))
        ts = prev[-1] if prev else time.strftime("%Y_%m_%d_%H_%M_%S")
        print("[campaign] --continue -> %s" % ts, flush=True)
    else:
        ts = time.strftime("%Y_%m_%d_%H_%M_%S")
    out = os.path.join(base, ts)
    os.makedirs(out, exist_ok=True)
    sockdir = os.path.join(out, "sock")
    os.makedirs(sockdir, exist_ok=True)

    print("[campaign] target=%s image=%s instances=%d workers=%d alphabet=%d syms "
          "max-queries=%d report-states=%d out=%s"
          % (args.target, image, instances, workers, n_syms, args.max_queries,
             args.report_states, out), flush=True)

    sock = "/sock/sul.sock"
    sul_name = "embed-sul-%s-%s" % (args.target, ts.replace("_", ""))
    # The learner container needs a NAME too.  Without one it gets a random docker name and
    # nothing can find it again -- and terminate() below signals the `docker run` CLIENT,
    # which merely detaches: the container keeps running, still burning CPU against a socket
    # that cleanup() has already deleted.  Named, it can actually be removed.
    learner_name = "embed-learner-%s-%s" % (args.target, ts.replace("_", ""))

    # The query cache records OUTPUTS, and REPORT_STATES changes what an output IS.  Resuming
    # a with-memory cache under REPORT_STATES=0 would replay annotated answers the SUL would
    # no longer produce, silently mixing the two arms of the comparison in one model.
    stamp = os.path.join(out, "report_states")
    prev = None
    if os.path.exists(stamp):
        try:
            prev = open(stamp).read().strip()
        except OSError:
            prev = None
    if prev is not None and prev != str(args.report_states):
        sys.exit("[campaign] REFUSING: %s was learned with REPORT_STATES=%s, you asked for %s. "
                 "The cache stores outputs and the setting changes what an output is -- use a "
                 "fresh --out dir." % (out, prev, args.report_states))
    os.makedirs(out, exist_ok=True)
    with open(stamp, "w") as fh:
        fh.write(str(args.report_states))

    # env every embed UE learner needs (peers + controller on PYTHONPATH, deterministic hashing,
    # camp-to-RRC_CONNECTED boot so queries explore the auth/NAS state machine).
    env = {
        "RALPH_EMBED_PEERS": "1",
        "RALPH_UE_CFG": tgt["cfg"],
        "RALPH_PEERS_DIR": tgt["peers"],
        "RALPH_UE_BOOT_SEQ": BOOT_SEQ,
        "PYTHONHASHSEED": "0",
        **({"RALPH_BS_PUMP_STATS": "1"} if os.environ.get("PUMP_STATS") else {}),
        "PYTHONPATH": "/impl/basescope-controller:%s" % tgt["peers"],
    }
    env.update(tgt.get("env", {}))
    env_flags = " ".join("--env %s=%s" % (k, shlex.quote(v)) for k, v in env.items())
    # snapshot topology (default flat forkserver): --snapshot = N per-core trees,
    # --shared = ONE shared tree; both take --tree-k / --max-nodes.
    if args.shared:
        snap_flags = "--shared --tree-k %d --max-nodes %d" % (args.tree_k, args.max_nodes)
    elif args.snapshot:
        snap_flags = "--snapshot --tree-k %d --max-nodes %d" % (args.tree_k, args.max_nodes)
    else:
        snap_flags = ""

    unset = " ".join(tgt.get("unset", []))
    sul_inner = (
        (("unset %s; " % unset) if unset else "") +
        "touch /tmp/dummy.bin; mkdir -p /tmp/sulwork; "
        "exec python3 /impl/0_qemu_learner/sul/qemu_sul_server.py "
        "--instances %d --socket %s --work-root /tmp/sulwork --input-bin /tmp/dummy.bin "
        "--boot-timeout %d --cwd /impl --target-argv %s %s %s"
        % (instances, sock, boot_timeout, shlex.quote(json.dumps(tgt["argv"])),
           env_flags, snap_flags))

    learn_inner = (
        "java -cp '/impl/0_qemu_learner/app/build/libs/app.jar:"
        "/impl/0_qemu_learner/app/build/externalLibs/*' qemulearner.App "
        "--socket %s --alphabet-file /out/alpha.txt --learner %s --workers %d "
        "--max-queries %d --eq-bound %d --eq-rnd-length %d --eq-max-len %d --out /out"
        % (sock, args.learner, workers, args.max_queries, args.eq_bound, args.eq_rnd_length,
           args.eq_max_len))

    # stage the alphabet where the learner container (which mounts `out` at /out) can read it
    import shutil
    shutil.copyfile(alpha, os.path.join(out, "alpha.txt"))

    sul = learner = None
    conflict = False

    def cleanup():
        for name in (learner_name, sul_name):
            subprocess.run(["docker", "rm", "-f", name],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            os.unlink(os.path.join(sockdir, "sul.sock"))
        except OSError:
            pass

    # SIGTERM must run the finally: below.  Python's default handler exits the process
    # WITHOUT unwinding, so `timeout`, `kill`, `docker stop` or a killed `make` left the
    # detached SUL container running forever -- observed as containers from runs a day old.
    # Turning it into an exception is what makes cleanup() actually happen.
    def _on_sigterm(_sig, _frm):
        raise KeyboardInterrupt("SIGTERM")
    signal.signal(signal.SIGTERM, _on_sigterm)

    try:
        cleanup()
        # 1. SUL container (detached), UE image, socket on the shared bind mount
        # RALPH_SUL_DUMP -> JSONL of every (word->output) + live [sul-CONFLICT] on stderr
        # (a shared prefix that disagreed across forks/instances -> the ConflictException).
        peers_mount = ["-v", "%s:%s" % (os.path.abspath(args.peers_src), tgt["peers"])] \
            if args.peers_src else []
        # HARD RSS cap on the SUL container (the snapshot trees / forks live here) -- a bad
        # INSTANCES x MAX_NODES budget then fails cleanly instead of OOM-spiralling the host.
        mem_flags = ["--memory", args.mem_limit, "--memory-swap", args.mem_limit] \
            if args.mem_limit and args.mem_limit not in ("0", "0g") else []
        subprocess.run(
            ["docker", "run", "-d", "--name", sul_name,
             "-e", "RALPH_SUL_DUMP=/sock/sul_dump.jsonl",
             # On the CONTAINER, not in the `env` dict above: that dict becomes --env flags
             # to qemu_sul_server.py and is the environment of the UE CHILD processes.
             # strip_states() runs in the SERVER, so it needs the server's own environment.
             "-e", "REPORT_STATES=%d" % args.report_states,
             "-v", "%s:/impl/0_qemu_learner" % LEARNER_DIR,
             "-v", "%s:/sock" % sockdir] + peers_mount + mem_flags + [
             image, "bash", "-c", sul_inner], check=True,
            stdout=open(os.path.join(out, "sul.cid"), "w"))
        print("[campaign] booting %d %s SUL instances (timeout %ds/inst)..."
              % (instances, args.target, boot_timeout), flush=True)
        host_sock = os.path.join(sockdir, "sul.sock")
        deadline = time.time() + boot_timeout * 2 + 120
        while not os.path.exists(host_sock):
            alive = subprocess.run(["docker", "inspect", "-f", "{{.State.Running}}", sul_name],
                                   stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
                                   ).stdout.strip() == b"true"
            if not alive:
                subprocess.run(["docker", "logs", sul_name],
                               stdout=open(os.path.join(out, "sul.log"), "w"),
                               stderr=subprocess.STDOUT)
                print("[campaign] SUL container exited early -- see %s/sul.log" % out)
                cleanup(); sys.exit(1)
            if time.time() > deadline:
                print("[campaign] SUL socket never appeared -- see %s/sul.log" % out)
                subprocess.run(["docker", "logs", sul_name],
                               stdout=open(os.path.join(out, "sul.log"), "w"),
                               stderr=subprocess.STDOUT)
                cleanup(); sys.exit(1)
            time.sleep(3)
        time.sleep(2)
        print("[campaign] SUL ready; starting learner", flush=True)

        # 2. learner container (java image), same socket dir + out mounted
        learner = subprocess.Popen(
            ["docker", "run", "--rm", "--name", learner_name,
             "-v", "%s:/impl/0_qemu_learner" % LEARNER_DIR,
             "-v", "%s:/sock" % sockdir,
             "-v", "%s:/out" % out,
             args.learner_image, "bash", "-c", learn_inner],
            stderr=subprocess.STDOUT, stdout=open(os.path.join(out, "learner.log"), "w"))

        t = 0
        conflict = False
        while learner.poll() is None:
            if args.run_secs and t >= args.run_secs:
                print("[campaign] --run-secs reached; stopping", flush=True)
                break
            time.sleep(15); t += 15
            try:
                txt = open(os.path.join(out, "learner.log")).read()
            except OSError:
                txt = ""
            # the learner's main thread dies on a cache conflict, but its worker threads keep
            # the JVM alive: stop instead of waiting forever
            if "ConflictException" in txt:
                print("[campaign] learner stopped on a ConflictException", flush=True)
                conflict = True
                break
            rounds = [l.strip() for l in txt.splitlines()
                      if "round" in l or "complete" in l.lower() or "Budget" in l]
            print("[campaign t=%ds] %s" % (t, rounds[-1] if rounds else "(round 0 ...)"),
                  flush=True)
        if learner.poll() is not None:
            print("[campaign] learner exited rc=%d -> %s" % (learner.returncode, out), flush=True)
    finally:
        try:
            subprocess.run(["docker", "logs", sul_name],
                           stdout=open(os.path.join(out, "sul.log"), "w"),
                           stderr=subprocess.STDOUT)
        except Exception:
            pass
        # The snapshot manager's own log (MINT begin/FAILED/BLACKLIST, evictions) lives in the
        # container's work dir, so it died with the container -- exactly the diagnostics you
        # want after a slow or failed snapshot run.  Copy it out before cleanup removes it.
        try:
            subprocess.run(["docker", "cp", "%s:/tmp/sulwork" % sul_name,
                            os.path.join(out, "sulwork")],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=60)
        except Exception:
            pass
        # terminate() only kills the docker CLIENT; cleanup() is what actually stops the
        # container.  Both, in that order: the client first so it stops writing learner.log.
        if learner and learner.poll() is None:
            learner.terminate()
        cleanup()
    if conflict:
        sys.exit(3)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", choices=sorted(EMBED_TARGETS),
                    help="embed-UE learning target (omit for the QEMU rehost campaign)")
    ap.add_argument("--eq-bound", type=int, default=int(os.environ.get("EQ_BOUND") or 100),
                    help="test words per EQUIVALENCE round (randomised Wp-method).  The main "
                         "cost knob: each round runs up to this many words before the "
                         "hypothesis is accepted (default 100, as in the original learner)")
    ap.add_argument("--eq-rnd-length", type=int,
                    default=int(os.environ.get("EQ_RND_LENGTH") or 2),
                    help="EXPECTED length of the random middle section in a Wp test word, on "
                         "top of a fixed minimum of 2.  This is the word-LENGTH control "
                         "(default 2; the original raised it to 8 for QUECTEL)")
    ap.add_argument("--report-states", type=int,
                    default=int(os.environ.get("REPORT_STATES", "1") or 1),
                    help="1 = outputs carry the {state->transitions} annotation (with memory); "
                         "0 = strip it, so the learner sees only the over-the-air response "
                         "(without memory).  Filtered in the SUL, so no UE is rebuilt")
    ap.add_argument("--eq-max-len", type=int, default=int(os.environ.get("EQ_MAX_LEN") or 0),
                    help="hard ceiling on TOTAL Wp test-word length (0 = none).  Keeps queries "
                         "cheap when approximating the machine; each round logs how many "
                         "candidates it had to draw, since the reject rate grows with the "
                         "hypothesis")
    ap.add_argument("--max-queries", type=int, default=0,   # 0 = to convergence, as in App.java
                    help="stop after this many SUL executions (0 = learn to convergence)")
    ap.add_argument("--continue", dest="cont", action="store_true",
                    help="resume into the latest run-out/{target}/{ts} dir instead of a new one")
    ap.add_argument("--learner-image", default="basescope-tools",
                    help="java image that runs the LearnLib learner (embed mode)")
    ap.add_argument("--peers-src", help="host peers dir to bind-mount over the image's baked "
                    "peers (embed mode) -- iterate on ue_drive.py without rebuilding")
    ap.add_argument("--qemu-dir", help="rehost source tree; QEMU-campaign only")
    ap.add_argument("--input-bin", help="dummy AFL input file (host); QEMU-campaign only")
    # Choices read from alphabet.json (see expand_alphabet.preset_names): a literal
    # list silently rejects presets added to the config, so `basescope` would fail
    # here while --alphabet-file accepted it.
    ap.add_argument("--preset", choices=_preset_names())
    ap.add_argument("--alphabet-file", help="explicit alphabet (one token/line); overrides --preset")
    ap.add_argument("--timers", action="store_true")
    ap.add_argument("--instances", type=int, default=0,
                    help="SUL forkserver instances (0 = per-target default / 7 for QEMU)")
    ap.add_argument("--learner", default="ttt")
    ap.add_argument("--out", default=None,
                    help="output root (embed: run-out; QEMU: 0_qemu_learner/model-out)")
    ap.add_argument("--socket", default="/tmp/qemu_sul.sock")
    ap.add_argument("--work-root", default="/tmp/qemu_sulwork")
    ap.add_argument("--run-secs", type=int, default=0)
    ap.add_argument("--image", default="basescope-tools")
    ap.add_argument("--snapshot", action="store_true",
                    help="serve queries through per-core snapshot trees")
    ap.add_argument("--shared", action="store_true",
                    help="ONE shared snapshot tree (SUL --instances stays 1; use --workers for concurrency)")
    ap.add_argument("--tree-k", type=int, default=2)
    ap.add_argument("--max-nodes", type=int, default=4096,
                    help="snapshot-tree node cap (LRU); lower (~64-100) for --snapshot so N trees fit RAM")
    ap.add_argument("--mem-limit", default=None,
                    help="hard RSS cap on the embed SUL container (e.g. 200g); 0/empty = unlimited")
    ap.add_argument("--workers", type=int, default=0,
                    help="learner query concurrency (default: --instances; for --shared set higher)")
    ap.add_argument("--drive-camp", action="store_true",
                    help="WAIT_MSI camp-driving fork (default: post-attach golden-connection fork)")
    args = ap.parse_args()

    # embed-UE campaign: entirely separate orchestration (dockerised SUL + learner).
    if args.target:
        if args.out is None:
            args.out = os.path.join(os.getcwd(), "run-out")
        run_embed(args)
        return

    # ---- QEMU rehost campaign (original path) ----
    if not args.qemu_dir or not args.input_bin:
        sys.exit("QEMU campaign needs --qemu-dir and --input-bin (or pass --target for an embed UE)")
    if args.out is None:
        args.out = os.path.join(LEARNER_DIR, "model-out")
    if not args.instances:
        args.instances = 7
    workers = args.workers or args.instances

    # 1. alphabet
    alpha = os.path.abspath(args.alphabet_file) if args.alphabet_file \
        else os.path.join(args.work_root, "alpha.txt")
    if not args.alphabet_file:
        if not args.preset:
            sys.exit("need --preset or --alphabet-file")
        os.makedirs(args.work_root, exist_ok=True)
        cmd = [sys.executable, os.path.join(HERE, "expand_alphabet.py"),
               "--preset", args.preset, "--out", alpha]
        if args.timers:
            cmd.append("--timers")
        subprocess.run(cmd, check=True)
    n_syms = sum(1 for l in open(alpha) if l.strip())
    print("[campaign] alphabet = %d symbols (%s)" % (n_syms, alpha), flush=True)

    out = os.path.abspath(args.out)
    os.makedirs(out, exist_ok=True)
    os.makedirs(args.work_root, exist_ok=True)

    sul = learner = None

    def cleanup():
        for p in (learner, sul):
            try:
                if p and p.poll() is None:
                    p.terminate()
            except Exception:
                pass
        subprocess.run("docker ps -q --filter ancestor=%s | xargs -r docker kill" % args.image,
                       shell=True, stderr=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
        try:
            os.unlink(args.socket)
        except OSError:
            pass

    try:
        if os.path.exists(args.socket):
            os.unlink(args.socket)
        # 2. SUL pool (host)
        sul_cmd = [sys.executable, os.path.join(HERE, "qemu_sul_server.py"),
                   "--instances", str(args.instances), "--socket", args.socket,
                   "--qemu-dir", args.qemu_dir, "--work-root", args.work_root,
                   "--input-bin", args.input_bin, "--boot-timeout", "1800"]
        if args.snapshot:
            sul_cmd += ["--snapshot", "--tree-k", str(args.tree_k)]
        if args.shared:
            sul_cmd += ["--shared", "--tree-k", str(args.tree_k)]
        if args.drive_camp:
            sul_cmd += ["--drive-camp"]
        sul = subprocess.Popen(
            sul_cmd, stderr=subprocess.STDOUT, stdout=open(os.path.join(out, "sul.log"), "w"))
        print("[campaign] booting %d QEMU instances..." % args.instances, flush=True)
        for _ in range(1200):
            if os.path.exists(args.socket):
                break
            if sul.poll() is not None:
                print("[campaign] SUL server died -- see %s/sul.log" % out)
                cleanup(); sys.exit(1)
            time.sleep(3)
        time.sleep(3)
        print("[campaign] SUL ready; starting learner in %s" % args.image, flush=True)

        # 3. learner (Docker), host socket bind-mounted in
        learner = subprocess.Popen(
            ["docker", "run", "--rm",
             "-v", "%s:%s" % (args.socket, args.socket),
             "-v", "%s:%s" % (alpha, alpha),
             "-v", "%s:%s" % (out, out),
             "-v", "%s:/impl/0_qemu_learner" % LEARNER_DIR,
             args.image, "bash", "-c",
             "cd /impl/0_qemu_learner && java -cp 'app/build/libs/app.jar:app/build/externalLibs/*' "
             "qemulearner.App --alphabet-file %s --socket %s --learner %s --workers %d --out %s"
             % (alpha, args.socket, args.learner, workers, out)],
            stderr=subprocess.STDOUT, stdout=open(os.path.join(out, "learner.log"), "w"))

        # 4. wait (until converge, or --run-secs)
        t = 0
        while learner.poll() is None:
            if args.run_secs and t >= args.run_secs:
                print("[campaign] --run-secs reached; stopping", flush=True)
                break
            time.sleep(15); t += 15
            rounds = [l.strip() for l in open(os.path.join(out, "learner.log"))
                      if "round" in l or "complete" in l]
            try:
                live = [l.strip() for l in open(os.path.join(out, "sul.log"))
                        if "sul-live" in l]
            except OSError:
                live = []
            print("[campaign t=%ds] %s || %s"
                  % (t, rounds[-1] if rounds else "(round 0 ...)",
                     live[-1].replace("[sul-live] ", "") if live else "(warming)"),
                  flush=True)
        if learner.poll() is not None:
            print("[campaign] learner exited (%s)" %
                  ("converged" if learner.returncode == 0 else "rc=%d" % learner.returncode),
                  flush=True)
    finally:
        cleanup()


if __name__ == "__main__":
    main()
