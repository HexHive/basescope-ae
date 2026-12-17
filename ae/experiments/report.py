#!/usr/bin/env python3
import json
from aelib import RESULTS
MARK = {True: 'PASS', False: '**FAIL**', None: 'info'}

def main():
    lines = ['# BaseSCOPE artifact evaluation -- results', '']
    summary = []
    for res in sorted(RESULTS.glob('e*/result.json')):
        r = json.loads(res.read_text())
        summary.append('| %s | %s | %s | %d | %d | %d | %ds |' % (r['experiment'], r['claim'], r['scale'], r['passed'], r['failed'], r['info'], r['seconds']))
        lines += ['## %s' % r['experiment'], '', r['claim'], '', '| check | measured | paper | verdict | note |', '|---|---|---|---|---|']
        for c in r['checks']:
            lines.append('| %s | %s | %s | %s | %s |' % (c['what'], c['measured'], c['paper'], MARK[c['ok']], c['note'].replace('|', '/')))
        lines.append('')
    if not summary:
        print('no results yet: run ./ae.sh <experiment> first')
        return
    head = ['| experiment | claim | scale | pass | fail | info | time |', '|---|---|---|---|---|---|---|'] + summary + ['']
    out = lines[:2] + head + lines[2:]
    (RESULTS / 'REPORT.md').write_text('\n'.join(out) + '\n')
    print('\n'.join(head))
    print('full report: %s' % (RESULTS / 'REPORT.md'))
if __name__ == '__main__':
    main()
