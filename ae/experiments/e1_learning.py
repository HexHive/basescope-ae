#!/usr/bin/env python3
import collections
import gzip
import json
import os
import re
import shutil
import subprocess
import time
from aelib import REPO, Experiment, docker_run, env, env_list, paper
EVAL = REPO / 'evaluation' / '1_active_learning_results'
PAPER_NAME = {'OAI': 'OAI', 'SRS': 'srsUE', 'UERANSIM': 'UERANSIM'}
CAMPAIGN = {'srsue': 'SRS', 'oai': 'OAI', 'ueransim': 'UERANSIM'}
UDX_RUN = 'run-2026_08_18_05_06_50'
UDX_EQ = dict(eq_bound=200, eq_rnd_length=5, eq_max_len=0)
UDX_WORKERS = 54
UDX_STATE_DROP = '0x206,0x208,0x209'
UDX_LAST_MODEL = 'model-007.dot'
UDX_MAX_QUERIES = 58000
PAPER_CFG = dict(learner='ttt', alphabet='alpha_basescope.txt', eq_bound=1000, eq_max_len=6, eq_rnd_length=6, workers=50)

def edges(dot):
    out = []
    for line in open(dot):
        m = re.match('\\s*(\\w+) -> (\\w+) \\[label="(.*?) / (.*?)"\\]', line)
        if m:
            out.append(m.groups())
    return out

def n_states(dot):
    return sum((1 for l in open(dot) if re.search('shape="?circle', l)))

def rq1(ex):
    P = paper()['rq1_udx710']
    dot = EVAL / 'QUECTEL' / 'EVAL' / 'final' / 'model-007.dot'
    E = edges(dot)
    msg = lambda o: re.sub('\\{[^}]*\\}', '', o).strip()
    silent = [e for e in E if '{' in e[3] and msg(e[3]) in ('EPSILON', '')]
    silent_wait = [e for e in silent if e[2].startswith('WAIT')]
    wait_moves = {e[0] for e in E if e[2].startswith('WAIT') and e[0] != e[1]}
    adj = collections.defaultdict(list)
    for s, d, i, _ in E:
        if 'SecurityMode' not in i:
            adj[s].append(d)
    seen, todo = ({'s0'}, ['s0'])
    while todo:
        for y in adj[todo.pop()]:
            if y not in seen:
                seen.add(y)
                todo.append(y)
    ex.check('UDX710 model: states', n_states(dot), P['states'], n_states(dot) == P['states'])
    ex.check('UDX710 model: transitions changing state without a message', len(silent), P['silent_state_changes'], len(silent) == P['silent_state_changes'])
    frac = len(silent_wait) / max(1, len(silent))
    ex.check('... of which timer expiry (WAIT)', '%d (%.0f%%)' % (len(silent_wait), 100 * frac), P['silent_state_changes_wait_fraction'], 0.2 <= frac <= 0.3)
    ex.check('UDX710 model: states in which waiting changes state', len(wait_moves), P['states_where_waiting_moves'], len(wait_moves) == P['states_where_waiting_moves'])
    ex.check('UDX710 model: states reachable without a SecurityModeCommand', len(seen), P['states_reachable_without_smc'], len(seen) == P['states_reachable_without_smc'])

def shipped(ex, L):
    for ue, name in PAPER_NAME.items():
        dot = EVAL / ue / 'basescope' / 'model_latest.dot'
        n = n_states(dot)
        ex.check('published %s model: states' % name, n, L[name]['states'], n == L[name]['states'])

def relearn_foss(ex, L, rows):
    out = ex.dir / 'learn'
    for ue in env_list('AE_LEARN_UES'):
        ue_dir = CAMPAIGN[ue]
        inst = env('AE_LEARN_INSTANCES', 10, int)
        ex.log('learning %s (paper configuration, %d instances, to convergence) ...' % (ue, inst))
        t0 = time.time()
        log = open(ex.dir / ('learn_%s.log' % ue), 'w')
        for attempt in range(3):
            rc = subprocess.call(['python3', str(REPO / 'learner' / 'sul' / 'run_campaign.py'), '--target', ue, '--out', str(out), '--learner-image', env('AE_TOOLS_IMAGE', 'basescope-tools'), '--learner', PAPER_CFG['learner'], '--alphabet-file', str(REPO / 'learner' / 'config' / PAPER_CFG['alphabet']), '--eq-bound', str(PAPER_CFG['eq_bound']), '--eq-max-len', str(PAPER_CFG['eq_max_len']), '--eq-rnd-length', str(PAPER_CFG['eq_rnd_length']), '--instances', str(inst), '--workers', str(PAPER_CFG['workers']), '--report-states', '1', '--max-queries', '0'], stdout=log, stderr=subprocess.STDOUT)
            if rc != 3:
                break
            ex.log('  %s: cache conflict, learning again from scratch' % ue)
        secs = time.time() - t0
        runs = sorted((out / ue).glob('*/learner.log'))
        txt = runs[-1].read_text() if runs else ''
        m = re.search('Learning complete! states=(\\d+) total execs=(\\d+)', txt)
        name = PAPER_NAME[ue_dir]
        if not m:
            ex.check('re-learned %s: converged' % name, 'rc=%d, no final model' % rc, 'converges', False, 'see %s' % (runs[-1] if runs else ex.dir / ('learn_%s.log' % ue)))
            continue
        st, q = (int(m.group(1)), int(m.group(2)))
        rows.append([name, '%.0fs' % secs, st, q, L[name]['duration'], L[name]['states'], L[name]['queries']])
        ex.check('re-learned %s: states' % name, st, L[name]['states'], st == L[name]['states'])
        ex.check('re-learned %s: queries' % name, q, L[name]['queries'], q == L[name]['queries'])

def relearn_udx710(ex, L, rows):
    secs = env('AE_QEMU_LEARN_SECS', 3600, int)
    if secs <= 0:
        return
    out = ex.dir / 'learn' / 'udx710'
    out.mkdir(parents=True, exist_ok=True)
    proj = 'basescope-ae-learn'
    shared = env('AE_QEMU_SHARED_TREE', '0') == '1'
    qjobs = max(1, env('AE_LEARN_INSTANCES', 10, int))
    compose = ['docker', 'compose', '-p', proj, '-f', str(REPO / 'docker-compose.yml')]
    envs = dict(os.environ, LEARN_OUT=str(out), ALPHABET='alpha_basescope.txt', LEARNER='ttt', REPORT_STATES='1', EQ_BOUND=str(UDX_EQ['eq_bound']), EQ_MAX_LEN=str(UDX_EQ['eq_max_len']), EQ_RND_LENGTH=str(UDX_EQ['eq_rnd_length']), RALPH_STATE_DROP=UDX_STATE_DROP, SNAPSHOT='', MAX_NODES='10', TREE_K='2', SHARED='1' if shared else '', MAX_QUERIES=str(UDX_MAX_QUERIES))
    envs.update(INSTANCES=str(1 if shared else qjobs), WORKERS=str(UDX_WORKERS))
    ex.log('learning the UDX710 up to %d queries (cap %ds)' % (UDX_MAX_QUERIES, secs))
    t0, logs, conflicts, attempt = (time.time(), '', 0, 0)
    while time.time() - t0 < secs - 60:
        attempt += 1
        subprocess.call(compose + ['down', '-v'], env=envs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.check_call(compose + ['up', '-d'], env=envs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            while time.time() - t0 < secs:
                time.sleep(30)
                st = subprocess.run(compose + ['ps', '-q', 'learner'], env=envs, stdout=subprocess.PIPE).stdout.strip()
                tail = subprocess.run(compose + ['logs', '--no-color', '--tail', '50', 'learner'], env=envs, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode(errors='replace')
                if not st or 'ConflictException' in tail or 'Learning complete!' in tail:
                    break
        finally:
            part = subprocess.run(compose + ['logs', '--no-color'], env=envs, stdout=subprocess.PIPE, stderr=subprocess.STDOUT).stdout.decode(errors='replace')
            logs += '\n===== attempt %d =====\n%s' % (attempt, part)
            subprocess.call(compose + ['down', '-v'], env=envs, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        if 'Learning complete!' in part or 'ConflictException' not in part:
            break
        conflicts += 1
        active = out / '.active_run'
        if active.exists():
            envs['LEARN_RESUME_DIR'] = os.path.basename(active.read_text().strip())
        ex.log('  conflict #%d after %ds -- resuming %s' % (conflicts, time.time() - t0, envs.get('LEARN_RESUME_DIR')))
    (ex.dir / 'learn_udx710.log').write_text(logs)
    rounds = re.findall('\\[round (\\d+)\\] states=(\\d+) execs=(\\d+)', logs)
    if not rounds:
        ex.check('re-learned UDX710: hypotheses', 'none in %ds' % secs, 'grows round by round', False, 'see learn_udx710.log')
        return
    r, st, q = map(int, rounds[-1])
    sizes = [int(s) for _, s, _ in rounds]
    rows.append(['UDX710', '%ds' % (time.time() - t0), st, q, L['UDX710']['duration'], L['UDX710']['states'], L['UDX710']['queries']])
    last = sorted(out.glob('run-*/' + UDX_LAST_MODEL))
    final = EVAL / 'QUECTEL' / 'EVAL' / 'final' / 'model-007.dot'
    ex.check('re-learned UDX710: hypothesis 7 is the paper model', '%d states, %d queries, round %d' % (st, q, r), '286 states (final/model-007.dot)', bool(last) and last[-1].read_bytes() == final.read_bytes(), 'hypothesis sizes per round: %s' % sizes)
    ex.check('re-learned UDX710: the hypothesis grows', sizes[-1], '> 1', sizes[-1] > 1, '%d cache conflict(s), each resumed' % conflicts)
    paper_run = EVAL / 'QUECTEL' / 'EVAL' / UDX_RUN
    my_run = max(out.glob('run-*/'), key=lambda p: p.stat().st_mtime)
    mine = sorted(my_run.glob('model-[0-9][0-9][0-9].dot'))
    same = [m for m in mine if (paper_run / m.name).exists() and m.read_bytes() == (paper_run / m.name).read_bytes()]
    ex.check("re-learned UDX710: hypotheses identical to the paper run's", '%d/%d' % (len(same), len(mine)), '%d/%d' % (len(mine), len(mine)), len(same) == len(mine) > 0, str(paper_run.relative_to(REPO)))
    paper_q = {}
    with gzip.open(paper_run / 'cache.jsonl.gz', 'rt') as f:
        for line in f:
            q = json.loads(line)
            paper_q[tuple(q['w'])] = q['o']
    asked = same_q = 0
    for c in my_run.glob('cache.jsonl'):
        for line in c.read_text().splitlines():
            if line.strip():
                q = json.loads(line)
                asked += 1
                same_q += paper_q.get(tuple(q['w'])) == q['o']
    ex.check('re-learned UDX710: queries answered as in the paper run', '%d/%d' % (same_q, asked), '%d/%d' % (asked, asked), same_q == asked > 0, '%s/cache.jsonl.gz' % UDX_RUN)
SEED_KNOBS = {'SRS': (10, 10, 2), 'UERANSIM': (10, 10, 2), 'OAI': (10, 12, 0), 'QUECTEL': (10, 10, 2)}

def seeds(ex):
    base = ex.dir / 'seeds'
    shutil.rmtree(base, ignore_errors=True)
    (base / '2_generated_seeds').mkdir(parents=True)
    rows = []
    for tgt, (n, l, c) in SEED_KNOBS.items():
        for lt in ('basescope',):
            rc, _ = docker_run(env('AE_TOOLS_IMAGE', 'basescope-tools'), 'bash /scripts/seed_generate.sh --target %s --learning-time %s --learning-base /base --seed-mode full --n %d --l %d --c %d' % (tgt, lt, n, l, c), mounts=[(EVAL, '/base/1_active_learning_results:ro'), (base / '2_generated_seeds', '/base/2_generated_seeds'), (REPO / 'scripts', '/scripts:ro'), (REPO / 'data', '/data:ro')], timeout=1800, log=ex.dir / ('seeds_%s_%s.log' % (tgt, lt)))
            gen = base / '2_generated_seeds' / tgt
            pub = REPO / 'evaluation' / '2_generated_seeds' / tgt
            n_pub = json.loads((pub / lt / 'alph' / 'cover_report.json').read_text())['seeds']
            words = sorted((p.name for p in (gen / lt).glob('s_cover_*.txt')))
            same_words = len(words) == n_pub and all(((gen / lt / w).read_bytes() == (pub / lt / w).read_bytes() for w in words))
            bsfz = sorted((gen / (lt + '_SERIAL')).glob('*.bsfz'))
            same_bytes = sum((1 for b in bsfz if (pub / (lt + '_SERIAL') / b.name).exists() and b.read_bytes() == (pub / (lt + '_SERIAL') / b.name).read_bytes()))
            rows.append([tgt, lt, len(words), n_pub, 'identical' if same_words else 'DIFFER', '%d/%d' % (same_bytes, len(bsfz))])
            ex.check('%s %s: regenerated seed words' % (tgt, lt), '%d seeds' % len(words), '%d seeds' % n_pub, rc == 0 and same_words and (len(bsfz) == len(words)), 'every word identical to the published corpus' if same_words else 'see seeds_%s_%s.log' % (tgt, lt))
    ex.table('seeds', ['target', 'model', 'seeds', 'published', 'words', 'bsfz byte-identical'], rows)

def main():
    ex = Experiment('e1_learning', 'RQ1 + tab:learning_results: learned state machines')
    L = paper()['learning']
    rq1(ex)
    shipped(ex, L)
    seeds(ex)
    rows = []
    relearn_foss(ex, L, rows)
    relearn_udx710(ex, L, rows)
    if rows:
        ex.table('learning_results', ['impl', 'time', 'states', 'queries', 'paper time', 'paper states', 'paper queries'], rows)
    ex.finish()
if __name__ == '__main__':
    main()
