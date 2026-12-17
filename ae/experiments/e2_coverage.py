#!/usr/bin/env python3
import shutil
import statistics as st
import sys
from aelib import REPO, Experiment, cpu_slots, docker_run, env, env_list, paper, parallel
sys.path.insert(0, str(REPO / 'scripts' / 'analysis'))
from analyze_fuzz import load_afl_series, load_blackbox_series
SEEDS = REPO / 'evaluation' / '2_generated_seeds'
IMAGE = {'srsue': 'basescope-srsue-fuzz', 'oai': 'basescope-oai-fuzz', 'ueransim': 'basescope-ueransim-fuzz', 'quectel': 'basescope-qemu'}
PAPER_TARGET = {'srsue': 'srsUE', 'oai': 'OAI', 'ueransim': 'UERANSIM', 'quectel': 'UDX710'}
SEED_TGT = {'srsue': 'SRS', 'oai': 'OAI', 'ueransim': 'UERANSIM', 'quectel': 'QUECTEL'}
BLIND = ('stateless_nocov',)
STATELESS = ('stateless_nocov', 'stateless')

def seed_dir(arm, tgt):
    if arm in STATELESS:
        return SEEDS / 'STATELESS_SERIAL'
    return SEEDS / SEED_TGT[tgt] / ('random_walk_SERIAL' if arm == 'random_walk' else 'basescope_SERIAL')

def cells(arms):
    out = []
    for tgt in env_list('AE_FUZZ_TARGETS'):
        for arm in arms:
            for rep in range(1, env('AE_FUZZ_REPS', 1, int) + 1):
                out.append((tgt, arm, rep))
    return out

def paper_at(P, tgt, arm, secs):
    curve = P['coverage_curve'].get(tgt, {}).get(arm)
    if not curve or secs < 900:
        return None
    pts = sorted(((float(h), v) for h, v in curve.items()))
    h = min(secs / 3600, pts[-1][0])
    for (h0, v0), (h1, v1) in zip(pts, pts[1:]):
        if h0 <= h <= h1:
            return v0 + (v1 - v0) * (h - h0) / (h1 - h0)
    return pts[0][1]

def final_edges(run, arm):
    ts, es = (load_blackbox_series if arm in BLIND else load_afl_series)(run)
    return (es[-1], ts[-1]) if es else (None, None)
ARM_COLOR = {'stateless_nocov': '#c1502e', 'stateless': '#e0913a', 'random_walk': '#4a8b3b', 'basescope': '#6b4c9a'}

def plot(out, runs, cells, label, secs):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    from matplotlib.ticker import FuncFormatter
    targets = [t for t in PAPER_TARGET if any((c[0] == t for c in cells))]
    arms = [a for a in ARM_COLOR if any((c[1] == a for c in cells))]
    if not targets or not arms:
        return None
    grid = [secs * i / 400 for i in range(401)]
    fig, axes = plt.subplots(1, len(targets), figsize=(7.0, 1.45), squeeze=False)
    for ax, tgt in zip(axes[0], targets):
        top = 0
        for arm in arms:
            curves = []
            for t, a, rep in cells:
                if (t, a) != (tgt, arm):
                    continue
                run = runs / t / a / str(rep)
                ts, es = (load_blackbox_series if arm in BLIND else load_afl_series)(run)
                if not es:
                    continue
                end = ts[-1]
                for f in (run / 'afl').glob('*/fuzzer_stats'):
                    for line in f.read_text().splitlines():
                        if line.startswith('run_time'):
                            end = max(end, float(line.split(':')[1]))
                y, i, best = ([], 0, 0)
                for g in grid:
                    while i < len(ts) and ts[i] <= g:
                        best = max(best, es[i])
                        i += 1
                    y.append(best if g <= end + 60 else None)
                curves.append(y)
            if not curves:
                continue
            xs, mean, lo, hi = ([], [], [], [])
            for k, g in enumerate(grid):
                v = [c[k] for c in curves if c[k] is not None]
                if v:
                    xs.append(g / 3600)
                    mean.append(sum(v) / len(v))
                    lo.append(min(v))
                    hi.append(max(v))
            ax.plot(xs, mean, color=ARM_COLOR[arm], lw=1.3, label=label[arm])
            ax.fill_between(xs, lo, hi, color=ARM_COLOR[arm], alpha=0.16, lw=0)
            top = max(top, max(hi))
        h = secs / 3600
        step = 6 if h > 12 else 1 if h <= 6 else 2
        ticks = [x for x in range(0, int(h) + 1, step)]
        ax.set_xlim(0, h)
        ax.set_xticks(ticks)
        ax.set_xticklabels(['%dh' % x for x in ticks])
        ax.set_ylim(0, top * 1.12 if top else 1)
        ax.yaxis.set_major_locator(plt.MaxNLocator(3))
        ax.yaxis.set_major_formatter(FuncFormatter(lambda v, _: '%gk' % (v / 1000) if v >= 1000 else '%g' % v))
        ax.set_xlabel('wall-clock time', fontsize=6.2, labelpad=1)
        ax.tick_params(labelsize=6.2, width=0.6, length=2.5, pad=1.5)
        for side in ('top', 'right'):
            ax.spines[side].set_visible(False)
        for side in ('left', 'bottom'):
            ax.spines[side].set_linewidth(0.6)
        ax.text(0.04, 0.95, PAPER_TARGET[tgt], transform=ax.transAxes, fontsize=6.8, fontweight='bold', va='top')
    handles, labels = axes[0][0].get_legend_handles_labels()
    for ax in axes[0][1:]:
        for hd, lb in zip(*ax.get_legend_handles_labels()):
            if lb not in labels:
                handles.append(hd)
                labels.append(lb)
    fig.legend(handles, labels, loc='upper center', ncol=len(labels), fontsize=7, frameon=False, bbox_to_anchor=(0.5, 1.12), handlelength=1.8, columnspacing=1.2)
    fig.tight_layout(pad=0.2, w_pad=0.6)
    fig.savefig(out / 'plot.pdf', bbox_inches='tight')
    fig.savefig(out / 'plot.png', dpi=200, bbox_inches='tight')
    plt.close(fig)
    return out / 'plot.pdf'

def crash_inputs(run):
    n = 0
    for d in (run / 'afl').glob('*/crashes'):
        n += sum((1 for f in d.iterdir() if f.name.startswith('id:')))
    return n

def main():
    ex = Experiment('e2_coverage', 'RQ2: state-aware seeds reach the most coverage (fig:result) and the most crash sites (tab:crash_diversity)')
    P = paper()
    arms = [a.split(':') for a in env_list('AE_ARMS')]
    label = {a: l.replace('_', ' ') for a, l in arms}
    secs = env('AE_FUZZ_SECS', 600, int)
    todo = cells([a for a, _ in arms])
    qemu_cores = env('AE_QEMU_FUZZ_CORES', 1, int)
    jobs = min(env('AE_JOBS', 1, int), len(arms))
    slots = cpu_slots(jobs, 1)
    qslots = slots if qemu_cores == 1 else cpu_slots(max(1, env('AE_QEMU_JOBS', 1, int)), qemu_cores)
    runs = ex.dir / 'runs'
    ex.log('%d cells x %ds, one target at a time, its %d arms in parallel' % (len(todo), secs, jobs))

    def one(cell, slot):
        tgt, arm, rep = cell
        out = runs / tgt / arm / str(rep)
        shutil.rmtree(out, ignore_errors=True)
        out.mkdir(parents=True)
        envs = dict(OUT='/out', DURATION=secs, SEEDS='/seeds', AFL_NO_AFFINITY=1, MUTATOR='lib')
        if arm in BLIND:
            envs.update(BLACKBOX=1, BLACK_BOX_AFL_OUT='/out/black_box_cov')
        if tgt == 'quectel':
            cpus = qslots[slot]
            envs['CPUS'] = cpus.split('-')[0]
            script = '/impl/run_quectel_fuzz.sh'
        else:
            cpus = slots[slot]
            script = '/impl/run_ue_fuzz.sh'
        rc, _ = docker_run(IMAGE[tgt], 'bash %s' % script, mounts=[(out, '/out'), (seed_dir(arm, tgt), '/seeds:ro')], envs=envs, cpus=cpus, timeout=secs + (3 * 3600 if tgt == 'quectel' else 1800), log=out / 'campaign.log')
        return rc
    only = env_list('AE_FUZZ_ONLY')
    run_cells = [c for c in todo if not only or '%s/%s' % c[:2] in only or '%s/%s/%d' % c in only]
    if only:
        ex.log('re-running %d cell(s): %s' % (len(run_cells), ' '.join(only)))
    groups = {}
    for c in run_cells:
        groups.setdefault((c[0], c[2]), []).append(c)
    order = sorted(groups, key=lambda k: (k[1], list(PAPER_TARGET).index(k[0])))
    for key in order:
        group = groups[key]
        j = min(len(group), jobs if key[0] != 'quectel' or qemu_cores == 1 else max(1, env('AE_QEMU_JOBS', 1, int)))
        ex.log('campaign %s/%d: %d arm(s), %d at a time' % (key[0], key[1], len(group), j))
        for cell, rc in parallel(j, one, group):
            ex.log('  %s/%s/%d finished rc=%s' % (cell + (rc,)))
    rows, per = ([], {})
    for tgt, arm, rep in todo:
        run = runs / tgt / arm / str(rep)
        e, t = final_edges(run, arm)
        per.setdefault((tgt, arm), []).append((e, crash_inputs(run)))
    for (tgt, arm), vals in per.items():
        edges = [e for e, _ in vals if e is not None]
        crashes = sum((c for _, c in vals))
        pt = P['coverage_final_edges'][PAPER_TARGET[tgt]].get(label[arm], {})
        at = paper_at(P, PAPER_TARGET[tgt], label[arm], secs)
        rows.append([PAPER_TARGET[tgt], label[arm], len(edges), '%.0f' % st.mean(edges) if edges else 'no data', '%.0f' % at if at is not None else '-', pt.get('mean', '-'), crashes])
    ex.table('coverage', ['target', 'arm', 'runs', 'final edges (mean)', 'paper at %gh' % (secs / 3600), 'paper at 24h', 'crash inputs'], rows)
    fig = plot(ex.dir, runs, todo, label, secs)
    if fig:
        ex.log("figure (fig:result's layout): %s" % fig)
    ex.finish()
if __name__ == '__main__':
    main()
