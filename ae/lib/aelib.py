import concurrent.futures as cf
import json
import os
import shlex
import subprocess
import sys
import time
from pathlib import Path
AE_DIR = Path(__file__).resolve().parent.parent
REPO = AE_DIR.parent
RESULTS = AE_DIR / 'results'
LABEL = 'basescope-ae'

def env(name, default=None, cast=str):
    v = os.environ.get(name)
    return default if v in (None, '') else cast(v)

def env_list(name, default=''):
    return env(name, default).replace(',', ' ').split()

def paper():
    return json.loads((AE_DIR / 'data' / 'paper.json').read_text())

def now():
    return time.strftime('%H:%M:%S')

class Experiment:

    def __init__(self, name, claim):
        self.name, self.claim = (name, claim)
        self.dir = RESULTS / name
        self.dir.mkdir(parents=True, exist_ok=True)
        self.checks = []
        self.tables = []
        self.t0 = time.time()
        self._log = open(self.dir / 'notes.log', 'a')

    def log(self, msg, echo=False):
        self._log.write('[%s] %s\n' % (now(), msg))
        self._log.flush()

    def check(self, what, measured, expected, ok, note=''):
        self.checks.append(dict(what=what, measured=measured, paper=expected, ok=ok, note=note))
        self.log('%s %s: measured %s, expected %s %s' % ({True: 'PASS', False: 'FAIL', None: 'INFO'}[ok], what, measured, expected, note))

    def table(self, fname, header, rows):
        cols = [header] + [[str(c) for c in r] for r in rows]
        w = [max((len(r[i]) for r in cols)) for i in range(len(header))]
        txt = '\n'.join(('  '.join((c.ljust(w[i]) for i, c in enumerate(r))) for r in cols))
        (self.dir / (fname + '.txt')).write_text(txt + '\n')
        self.tables.append(txt)
        return txt

    def finish(self):
        failed = [c for c in self.checks if c['ok'] is False]
        res = dict(experiment=self.name, claim=self.claim, scale=env('AE_SCALE', 'ae'), seconds=round(time.time() - self.t0), checks=self.checks, passed=sum((1 for c in self.checks if c['ok'] is True)), failed=len(failed), info=sum((1 for c in self.checks if c['ok'] is None)))
        (self.dir / 'result.json').write_text(json.dumps(res, indent=1))
        if not self.checks:
            print('\n\n'.join(self.tables))
            print('%s: done' % self.name, flush=True)
            sys.exit(0)
        rows = [['check', 'measured', 'expected', 'result']] + [[c['what'], str(c['measured']), str(c['paper']), {True: 'PASS', False: 'FAIL', None: '-'}[c['ok']]] for c in self.checks]
        w = [max((len(r[i]) for r in rows)) for i in range(4)]
        print('\n'.join(('  '.join((c.ljust(w[i]) for i, c in enumerate(r))) for r in rows)))
        print('%s: %s' % (self.name, 'FAIL' if failed or not self.checks else 'PASS'), flush=True)
        sys.exit(1 if failed or not self.checks else 0)

def docker_run(image, cmd, mounts=(), envs=None, name=None, cpus=None, workdir=None, timeout=None, log=None, extra=()):
    argv = ['docker', 'run', '--rm', '--label', LABEL, '--init']
    if name:
        argv += ['--name', name]
    if cpus:
        argv += ['--cpuset-cpus', cpus]
    if workdir:
        argv += ['-w', workdir]
    for host, ctr in mounts:
        argv += ['-v', '%s:%s' % (host, ctr)]
    for k, v in (envs or {}).items():
        argv += ['-e', '%s=%s' % (k, v)]
    argv += list(extra) + [image, 'bash', '-c', cmd]
    try:
        p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=timeout)
        out, rc = (p.stdout.decode(errors='replace'), p.returncode)
    except subprocess.TimeoutExpired as e:
        if name:
            subprocess.run(['docker', 'rm', '-f', name], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        out, rc = ((e.stdout or b'').decode(errors='replace') + '\n[ae] TIMEOUT\n', 124)
    if log:
        Path(log).write_text('$ %s\n%s' % (' '.join((shlex.quote(a) for a in argv)), out))
    return (rc, out)

def cpu_slots(n, per):
    pool = os.environ.get('AE_CPUS', '').strip()
    if pool:
        cores = []
        for part in pool.split(','):
            a, _, b = part.partition('-')
            cores += list(range(int(a), int(b or a) + 1))
        groups = [cores[i:i + per] for i in range(0, len(cores) - per + 1, per)] or [cores]
        return [','.join(map(str, groups[i % len(groups)])) for i in range(n)]
    total = os.cpu_count() or 2
    slots, c = ([], 1 if total > per else 0)
    for _ in range(n):
        if c + per > total:
            c = 1 if total > per else 0
        slots.append('%d-%d' % (c, c + per - 1) if per > 1 else str(c))
        c += per
    return slots

def parallel(jobs, fn, items):
    with cf.ThreadPoolExecutor(max_workers=max(1, jobs)) as ex:
        futs = {}
        free = list(range(jobs))
        pending = list(items)
        while pending or futs:
            while pending and free:
                slot = free.pop(0)
                it = pending.pop(0)
                futs[ex.submit(fn, it, slot)] = (it, slot)
            done, _ = cf.wait(list(futs), return_when=cf.FIRST_COMPLETED)
            for f in done:
                it, slot = futs.pop(f)
                free.append(slot)
                yield (it, f.result())
