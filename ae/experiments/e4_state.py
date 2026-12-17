#!/usr/bin/env python3
import json
import re
import shutil
import subprocess
import sys
from aelib import REPO, Experiment, docker_run, env, env_list, paper
PUB = REPO / 'evaluation' / '3_state_triggerability'
MODELS = PUB / 'models'
sys.path.insert(0, str(REPO / 'scripts'))
import state_trigger as st
STATE_VEC = {'X2': 'dcchplain-oob', 'X3': 'nas-nullcpy', 'X4': 'dcchplain-nascontainer', 'X5': 'nasprot-cagfree', 'X6': 'dcch-nia1', 'X7': 'dcch-connctrl', 'X8': 'dcch-secal', 'X9': 'dcch-pdcptx', 'X10': 'dcch-ccresp-ovf', 'X11': 'nasprot-odac-crash', 'X12': 'dcchplain-plmnassert', 'X13': 'assmc-extemergnum'}
ROW = re.compile('^\\s*(X\\d+):(\\S+)\\s+(\\d+)\\s+(\\d+)\\s+(\\d+|-)')

def parse_udx_report(txt):
    out = {}
    for line in txt.splitlines():
        m = ROW.match(line)
        if m and m.group(2) not in out:
            xid, vec, trig, tot, dist = m.groups()
            out[vec] = (int(trig), int(tot), None if dist == '-' else int(dist))
    return out

def keep(live, res):
    for f in ('plan.json', 'results.jsonl'):
        if (live / f).exists():
            shutil.copy(live / f, res / f)
    if (live / 'cells').is_dir():
        shutil.move(str(live / 'cells'), str(res / 'cells'))

def udx710(ex):
    V = paper()['udx710_vulns']
    img = env('AE_QEMU_IMAGE', 'basescope-qemu')
    work = ex.dir / 'work'
    work.mkdir(exist_ok=True)
    res = ex.dir / 'udx710'
    shutil.rmtree(res, ignore_errors=True)
    res.mkdir()
    pub = work / 'udx710_published'
    shutil.rmtree(pub, ignore_errors=True)
    shutil.copytree(PUB / 'QUECTEL-FINAL', pub)
    rc, txt = docker_run(img, 'python3 /impl/quectel_state_trigger.py --rehost /rehost --model /impl/model.dot --basescope-src /impl/basescope-src --vuln-ids /impl/vuln_ids.json --out /out --report-only', mounts=[(pub, '/out'), (REPO / 'scripts' / 'quectel_state_trigger.py', '/impl/quectel_state_trigger.py:ro')], timeout=1800, log=work / 'udx710_published.log')
    R = parse_udx_report((pub / 'report.txt').read_text() if (pub / 'report.txt').exists() else txt)
    rows = []
    for xid, vec in STATE_VEC.items():
        p = V[xid]
        got = R.get(vec)
        meas = '%d/%d,%s' % got if got else 'missing'
        want = '%d/%d,%d' % (p['states'], p['of'], p['min_transitions'])
        ok = bool(got) and got[0] == p['states'] and (got[2] == p['min_transitions'])
        rows.append([xid, vec, meas, want, 'yes' if ok else 'NO'])
        ex.check('%s (%s) state column, published sweep' % (xid, vec), meas, want, ok)
    rows.append(['X1', 'bcch-unkpc', '-', '1/286,1', 'n/a'])
    ex.log('X1 is a BCCH (SIB1) vector: it is delivered as a broadcast after the UE has left the cell, which the per-state RRC/NAS walk cannot do; its entry is from triage.')
    ex.table('udx710/state', ['paper', 'vector', 'measured', 'paper', 'match'], rows)
    states = env('AE_QEMU_STATES', 's0')
    live = work / 'udx710_live'
    shutil.rmtree(live, ignore_errors=True)
    live.mkdir()
    jobs = env('AE_QEMU_JOBS', 1, int)
    rc, txt = docker_run(img, 'python3 /impl/quectel_state_trigger.py --rehost /rehost --model /impl/model.dot --basescope-src /impl/basescope-src --vuln-ids /impl/vuln_ids.json --out /out --instances %d --cpus-per 3 --cpu-offset 1 --vectors %s %s' % (jobs, ','.join(STATE_VEC.values()), '' if states == 'all' else '--states ' + states), mounts=[(live, '/out'), (REPO / 'scripts' / 'quectel_state_trigger.py', '/impl/quectel_state_trigger.py:ro')], timeout=48 * 3600, log=work / 'udx710_live.log')
    pub_cells = {}
    for line in open(PUB / 'QUECTEL-FINAL' / 'results.jsonl'):
        r = json.loads(line)
        pub_cells[r['state'], r['vector']] = r['fired']
    agree = total = 0
    diffs = []
    if (live / 'results.jsonl').exists():
        for line in open(live / 'results.jsonl'):
            r = json.loads(line)
            key = (r['state'], r['vector'])
            if r['vector'] == 'control' or key not in pub_cells:
                continue
            total += 1
            if r['fired'] == pub_cells[key]:
                agree += 1
            else:
                diffs.append('%s@%s live=%s published=%s' % (key[1], key[0], r['fired'], pub_cells[key]))
    (res / 'live_diffs.txt').write_text('\n'.join(diffs) + '\n')
    keep(live, res)
    ex.check('UDX710 live re-measurement agrees with the published sweep (states %s)' % states, '%d/%d cells' % (agree, total), '%d/%d cells' % (total, total), total > 0 and agree == total, '%d differ, see udx710/live_diffs.txt' % len(diffs) if diffs else '' if total else 'no live cells -- see work/udx710_live.log')
FOSS_ROW = re.compile('^(\\w+):(\\S+)\\s+(\\d+|N/A)\\s+(\\d+)\\s+(\\d+|N/A|-)')

def _foss_report(ex, ue, out, ids, tag):
    rep = out / 'report.txt'
    res = {}
    for line in rep.read_text().splitlines() if rep.exists() else []:
        m = FOSS_ROW.match(line)
        if not m:
            continue
        pid, name, trig, tot, dist = m.groups()
        full = next((k for k in ids if k.startswith(name)), None)
        if full in res:
            continue
        claim = ids.get(full, {}).get('paper_state')
        meas = 'N/A' if trig == 'N/A' else '%s/%s' % (trig, tot)
        res[full] = (meas, claim)
    return res

def foss(ex):
    states = env('AE_FOSS_STATES', 'all')
    for ue in env_list('AE_STATE_FOSS', 'SRS OAI UERANSIM'):
        ids = json.loads((REPO / 'data' / '3_crashes' / ue / 'paper_ids.json').read_text())['by_poc']
        scored = {}
        work = ex.dir / 'work'
        work.mkdir(exist_ok=True)
        res = ex.dir / ue.lower()
        shutil.rmtree(res, ignore_errors=True)
        res.mkdir()
        for variant in (ue, ue + '-crash', ue + '-unpatched'):
            if not (PUB / variant).is_dir():
                continue
            pub = work / ('foss_%s_published' % variant)
            shutil.rmtree(pub, ignore_errors=True)
            shutil.copytree(PUB / variant, pub)
            with open(work / ('foss_%s_published.log' % variant), 'w') as log:
                subprocess.call(['python3', str(REPO / 'scripts' / 'state_trigger.py'), '--target', ue, '--model', str(MODELS / (ue + '.dot')), '--out', str(pub.relative_to(REPO)), '--report-only'], cwd=str(REPO), stdout=log, stderr=subprocess.STDOUT)
            scored[variant] = _foss_report(ex, ue, pub, ids, variant.lower())
        by_pid, rows = ({}, [])
        for poc, meta in ids.items():
            if not meta.get('paper'):
                continue
            if 'PATCHED' in meta['desc']:
                variant = ue + '-unpatched'
            else:
                variant = ue + '-crash' if poc in scored.get(ue + '-crash', {}) else ue
            meas = scored.get(variant, {}).get(poc, ('missing', None))[0]
            rows.append([meta['paper'], poc, variant, meas, meta['paper_state']])
            by_pid.setdefault(meta['paper'], []).append((meas, meta['paper_state']))
        ex.table('%s/state' % ue.lower(), ['paper', 'poc', 'sweep', 'measured', 'paper'], rows)
        meas_ids = {pid: v for pid, v in by_pid.items() if v[0][1] != 'N/A'}
        ok = [pid for pid, v in meas_ids.items() if any((m == c for m, c in v))]
        ex.check('%s: State column, published sweeps' % ue, '%d/%d' % (len(ok), len(meas_ids)), '%d/%d' % (len(meas_ids), len(meas_ids)), len(ok) == len(meas_ids) > 0, '; '.join(('%s %s vs %s' % (pid, v[0][0], v[0][1]) for pid, v in meas_ids.items() if pid not in ok)))
        live = work / ('foss_%s_live' % ue)
        shutil.rmtree(live, ignore_errors=True)
        with open(work / ('foss_%s_live.log' % ue), 'w') as log:
            subprocess.call(['python3', str(REPO / 'scripts' / 'state_trigger.py'), '--target', ue, '--model', str(MODELS / (ue + '.dot')), '--out', str(live.relative_to(REPO)), '--jobs', str(env('AE_JOBS', 4, int)), '--keep-logs'] + ([] if states == 'all' else ['--states', states]), cwd=str(REPO), stdout=log, stderr=subprocess.STDOUT)
        pub_cells = {}
        variant = ue + '-crash' if (PUB / (ue + '-crash')).is_dir() else ue
        if (PUB / variant / 'results.jsonl').exists():
            for line in open(PUB / variant / 'results.jsonl'):
                r = json.loads(line)
                if r.get('prefix_ok', True):
                    pub_cells[r['state'], r['poc']] = st.mem_fired(r)
        agree = total = 0
        diffs = []
        if (live / 'results.jsonl').exists():
            for line in open(live / 'results.jsonl'):
                r = json.loads(line)
                key = (r['state'], r['poc'])
                if r['poc'] == 'control' or key not in pub_cells or not r.get('prefix_ok', True):
                    continue
                total += 1
                if st.mem_fired(r) == pub_cells[key]:
                    agree += 1
                else:
                    diffs.append('%s@%s live=%s published=%s' % (key[1], key[0], st.mem_fired(r), pub_cells[key]))
        (res / 'live_diffs.txt').write_text('\n'.join(diffs) + '\n')
        keep(live, res)
        ex.check('%s: live re-measurement of the memory-safety PoCs agrees with the published sweep (states %s)' % (ue, states), '%d/%d cells' % (agree, total), '%d/%d cells' % (total, total), total > 0 and agree == total, '%d differ, see %s/live_diffs.txt' % (len(diffs), ue.lower()) if diffs else '' if total else 'no live cells -- see work/foss_%s_live.log' % ue)

def main():
    ex = Experiment('e4_state', 'RQ3: vulnerabilities trigger only in a subset of learned states')
    for f in ex.dir.iterdir():
        if f.name != 'notes.log':
            shutil.rmtree(f) if f.is_dir() else f.unlink()
    if 'udx710' in env_list('AE_STATE_TARGETS', 'udx710 foss'):
        udx710(ex)
    if 'foss' in env_list('AE_STATE_TARGETS', 'udx710 foss'):
        foss(ex)
    if not any((c['ok'] is False for c in ex.checks)):
        shutil.rmtree(ex.dir / 'work', ignore_errors=True)
    ex.finish()
if __name__ == '__main__':
    main()
