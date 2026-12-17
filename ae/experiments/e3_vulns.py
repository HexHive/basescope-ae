#!/usr/bin/env python3
import json
import re
import shutil
from aelib import REPO, Experiment, cpu_slots, docker_run, env, env_list, paper, parallel
UDX710_POCS = {'X1': 'bcch-unkpc', 'X2': 'ccch-oob', 'X3': 'nas-nullcpy', 'X4': 'dcchplain-nascontainer', 'X5': 'nasprot-cagfree', 'X6': 'dcch-nia1', 'X7': 'dcch-connctrl', 'X8': 'dcch-secal', 'X9': 'dcch-pdcptx', 'X10': 'dcch-ccresp-abort', 'X11': 'nasprot-odac-crash', 'X12': 'dcchplain-plmnassert', 'X13': 'assmc-extemergnum'}
FOSS = {'SRS': 'basescope-srsue-fuzz', 'OAI': 'basescope-oai-fuzz', 'UERANSIM': 'basescope-ueransim-fuzz'}
POC_DIR = REPO / 'data' / '3_crashes'
PER_BOOT_CORES = 3
SECS = 130

def run_udx710(ex):
    P = paper()['udx710_vulns']
    only = env_list('AE_VULNS')
    ids = [x for x in UDX710_POCS if not only or x in only]
    jobs = env('AE_QEMU_JOBS', 1, int)
    slots = cpu_slots(jobs, PER_BOOT_CORES)
    out = ex.dir / 'udx710'
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()

    def one(xid, slot):
        vec = UDX710_POCS[xid]
        rc, txt = docker_run(env('AE_QEMU_IMAGE', 'basescope-qemu'), 'bash peers/pocs/basescope/run.sh %s --crit -q -t %d --cpus %s -o /out/%s' % (vec, SECS, slots[slot], vec), mounts=[(out, '/out')], cpus=slots[slot], workdir='/rehost', timeout=SECS + 600)
        raw = out / vec / 'qemu_raw.log'
        lines = raw.read_text(errors='replace').splitlines()[-100:] if raw.exists() else []
        (out / ('%s_%s.log' % (xid, vec))).write_text('\n'.join(lines) + '\n')
        m = re.search('VERDICT: (.*)', txt)
        crash = re.search('CRASH (hook=\\S+.*)', txt)
        return (m.group(1).strip() if m else 'no verdict (rc=%d)' % rc, crash.group(1).strip() if crash else '')
    rows, n_ok = ([], 0)
    ex.log('UDX710: %d PoC(s), %d boot(s) in parallel, %d cores each' % (len(ids), jobs, PER_BOOT_CORES))
    for xid, (verdict, crash) in parallel(jobs, one, ids):
        good = verdict.startswith('REPRODUCED')
        n_ok += good
        rows.append([xid, UDX710_POCS[xid], P[xid]['type'], P[xid]['threat']])
    rows.sort(key=lambda r: int(r[0][1:]))
    rows = [r[1:] for r in rows]
    ex.table('udx710_pocs', ['vector', 'type', 'threat'], rows)
    ex.check('UDX710 vulnerabilities reproduced in the rehost', '%d/%d' % (n_ok, len(ids)), '%d/13' % len(ids), n_ok == len(ids))

def run_foss(ex):
    for ue, image in FOSS.items():
        ids = json.loads((POC_DIR / ue / 'paper_ids.json').read_text())['by_poc']
        logs = ex.dir / ue
        shutil.rmtree(logs, ignore_errors=True)
        logs.mkdir()
        rc, txt = docker_run(image, 'bash /r.sh', mounts=[(POC_DIR / ue, '/data:ro'), (REPO / 'scripts' / 'repro_findings.sh', '/r.sh:ro'), (logs, '/out')], timeout=3600, log=ex.dir / ('repro_%s.log' % ue))
        rows, fired, failed = ([], 0, 0)
        for line in txt.splitlines():
            m = re.match('^(ok  |FAIL) (\\S+)\\s+(.*?)\\s*(\\S+)$', line)
            if not m:
                continue
            status, verdict, asan, name = m.groups()
            pid = ids.get(name, {}).get('paper', '?')
            rows.append([pid, name, verdict, asan.strip(), 'yes' if status.strip() == 'ok' else 'NO'])
            fired += status.strip() == 'ok'
            failed += status == 'FAIL'
        ex.table('foss_pocs_%s' % ue, ['paper', 'poc', 'verdict', 'asan', 'as expected'], rows)
        ex.check('%s PoCs behave as recorded' % ue, '%d/%d' % (fired, len(rows)), '%d/%d' % (len(rows), len(rows)), failed == 0 and len(rows) > 0, '' if rows else 'no PoC result lines -- see repro_%s.log' % ue)

def main():
    ex = Experiment('e3_vulns', 'RQ3: all 13 UDX710 vulnerabilities and the open-source memory-safety findings reproduce from their PoCs')
    if 'udx710' in env_list('AE_VULN_TARGETS', 'udx710 foss'):
        run_udx710(ex)
    if 'foss' in env_list('AE_VULN_TARGETS', 'udx710 foss'):
        run_foss(ex)
    ex.finish()
if __name__ == '__main__':
    main()
