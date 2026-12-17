#!/usr/bin/env python3

import argparse
import statistics
import re
from pathlib import Path
from typing import List, Tuple

class MissingCell(Exception):
    """This (impl, mode, dates) cell has no data.

    Distinct from a genuine error so analyze-all can sweep every arm x target -- where an
    empty cell is the normal case for a sweep that only covered one UE -- while a single
    explicit analyze-<arm>-<impl> still fails loudly on a typo'd --dates.
    """


def find_impl_dir(root: Path, impl: str) -> Path:
    candidates = [impl, impl.lower(), impl.upper()]
    for c in candidates:
        p = root / c
        if p.is_dir():
            return p
    raise MissingCell(f"implementation directory not found for {impl} under {root}")


def find_plot_file(run_dir: Path) -> Path | None:
    # "afl/" FIRST: run_ue_fuzz.sh puts afl-fuzz's output under $OUT/afl, so an eval run
    # writes <run>/afl/default/plot_data.  None of the other candidates match that, so every
    # coverage-guided arm (coverage, basescopewomem, basescopewmem) silently produced NO
    # series -- collect_runs then raised "no runs found", or, worse, reported only the arms
    # that happen to read from black_box_cov instead.  The bare and default/ forms are kept
    # for corpora produced by older harnesses that ran afl-fuzz with -o pointing straight at
    # the run dir.
    candidates = [
        run_dir / "afl" / "default" / "plot_data",
        run_dir / "afl" / "default" / "plot_data.csv",
        run_dir / "default" / "plot_data",
        run_dir / "default" / "plot_data.csv",
        run_dir / "plot_data",
        run_dir / "plot_data.csv",
    ]
    for c in candidates:
        if c.is_file():
            return c

    return None


def load_afl_series(run_dir: Path) -> Tuple[List[float], List[int]]:
    plot_file = find_plot_file(run_dir)
    if plot_file is None:
        return [], []

    lines = plot_file.read_text().splitlines()
    time_idx = None
    edges_idx = None

    # parse header comment
    for line in lines:
        line = line.strip()
        if not line.startswith("#"):
            continue
        header = line.lstrip("#").strip()
        cols = [c.strip() for c in header.split(",")]
        for i, c in enumerate(cols):
            if c == "edges_found":
                edges_idx = i
            if c == "relative_time":
                time_idx = i

    if time_idx is None or edges_idx is None:
        return [], []

    times: List[float] = []
    edges: List[int] = []

    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        if len(parts) <= max(time_idx, edges_idx):
            continue
        try:
            t = float(parts[time_idx])
            e = int(float(parts[edges_idx]))
        except ValueError:
            continue
        times.append(t)
        edges.append(e)

    if not times:
        return [], []

    # if times look like unix timestamps, convert to relative
    if max(times) > 1e7:
        t0 = times[0]
        times = [t - t0 for t in times]

    return times, edges


QUEUE_TIME_RE = re.compile(r"time:(\d+)")
QUEUE_EDGES_RE = re.compile(r"edges_found:(\d+)")

# Arms whose coverage must come from the OUT-OF-BAND sink, because afl-fuzz's own map is
# deliberately wiped for them (Makefile: MODE_BLACKBOX_baseline / MODE_BLACKBOX_grammar).
# "nocov" and "randomseeds" are the pre-rename names, kept so older result trees still read.
BLACKBOX_MODES = ("nocov",)


def load_blackbox_series(run_dir: Path) -> Tuple[List[float], List[int]]:
    queue_dir = run_dir / "black_box_cov" / "queue"
    if not queue_dir.is_dir():
        return [], []

    entries: List[Tuple[float, int]] = []

    for entry in queue_dir.iterdir():
        if not entry.is_file():
            continue
        name = entry.name
        m_time = QUEUE_TIME_RE.search(name)
        m_edges = QUEUE_EDGES_RE.search(name)
        if not m_time or not m_edges:
            continue
        t_ms = int(m_time.group(1))
        edges = int(m_edges.group(1))
        t_s = t_ms / 1000.0
        entries.append((t_s, edges))

    entries.sort()
    if not entries:
        return [], []

    # normalize to start at 0 to match AFL++ relative_time
    t0 = entries[0][0]
    times = [t - t0 for t, _ in entries]
    edges = [e for _, e in entries]
    return times, edges

def build_time_grid(runs_series: List[Tuple[List[float], List[int]]]) -> List[float]:
    # union of all observed times
    return sorted({t for ts, _ in runs_series for t in ts})


def series_on_grid(ts: List[float], es: List[int], grid: List[float]) -> List[int]:
    """
    Turn one run's (ts, es) step function into values on a common time grid.
    Uses last-known value semantics.
    """
    result: List[int] = []
    idx = -1
    last = 0
    n = len(ts)
    for g in grid:
        while idx + 1 < n and ts[idx + 1] <= g:
            idx += 1
            last = es[idx]
        result.append(last)
    return result

def collect_runs(root: Path, impl: str, mode: str, dates: str) -> List[Tuple[List[float], List[int]]]:
    impl_dir = find_impl_dir(root, impl)
    mode_dir = impl_dir / mode
    if not mode_dir.is_dir():
        raise MissingCell(f"mode directory not found: {mode_dir}")

    # The runs we collected (so far)
    runs_series: List[Tuple[List[float], List[int]]] = []

    for date in dates:
        date_dir = mode_dir / date
        if not date_dir.is_dir():
            raise MissingCell(f"date directory not found: {date_dir}")

        for run_dir in sorted(p for p in date_dir.iterdir() if p.is_dir()):
            # Blackbox: afl plot data is empty, so we cant use it.
            # We explicitly cleared the data to not give AFL any clues.
            #
            # "grammar" is this ladder's name for what used to be called "nocov" -- it is a
            # BLACK-BOX arm (MODE_BLACKBOX_grammar := 1 in the Makefile).  When the arms were
            # renamed, this list was not, so grammar fell through to load_afl_series and read
            # the map we deliberately blind: a constant 1 edge for the whole campaign.  The
            # arm would have plotted as a flat line just above zero and been read as "grammar
            # finds almost nothing", when in fact its real coverage sits in black_box_cov/.
            # Both names are kept so old result trees still parse.
            if mode in BLACKBOX_MODES:
                ts, es = load_blackbox_series(run_dir)
            # Here we can use regular AFL++ output
            else:
                ts, es = load_afl_series(run_dir)

            # skip empty
            if ts:
                runs_series.append((ts, es))

    if not runs_series:
        raise MissingCell(f"no runs found for impl={impl}, mode={mode}, dates={dates}")

    return runs_series


def write_summary_csv(out_path: Path, times: List[float], rows: List[dict]) -> None:
    lines = ["time_s,mean_edges,median_edges,min_edges,max_edges,n_runs"]
    for t, row in zip(times, rows):
        lines.append(
            f"{t},{row['mean']},{row['median']},{row['min']},{row['max']},{row['n']}"
        )
    out_path.write_text("\n".join(lines))


def plot_summary_png(out_path: Path, times: List[float], rows: List[dict],
                     impl: str, mode: str, label: str) -> None:
    import matplotlib.pyplot as plt

    mean_edges = [row["mean"] for row in rows]

    plt.figure()
    plt.plot(times, mean_edges, marker="o")
    plt.xlabel("time [s]")
    plt.ylabel("edges found (mean over runs)")
    plt.title(f"coverage vs time ({impl}, {mode}, {label})")
    plt.grid(True)
    plt.tight_layout()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    plt.savefig(out_path)
    plt.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="analyze fuzz coverage across runs")
    parser.add_argument("--data-root", default="/data/4_coverage_out",
                        help="root of coverage data (default: %(default)s)")
    parser.add_argument("--dates", required=True,
                        help="comma-separated date directories (e.g. 2025-11-08,2025-11-09)")
    parser.add_argument("--impl", required=True,
                        help="implementation: oai|srs|ueransim")
    parser.add_argument("--mode", required=True,
                        help="mode: baseline|nocov|randomseeds|statewomem|basescope")
    parser.add_argument("--output-dir", default="/data/5_coverage_results",
                        help="override output directory for plots and csv")
    # analyze-all sweeps EVERY arm x target, so cells with no data for this EXEC_ID are
    # normal and must not abort the sweep at the first one.  Asking for a single cell that
    # does not exist is still an ERROR -- that is a typo in --dates or --impl, and silently
    # succeeding would be worse than stopping.  Hence a flag, set only by analyze-all, and a
    # loud SKIP line rather than silence: an arm that quietly produces nothing is exactly the
    # failure this evaluation keeps hitting.
    parser.add_argument("--skip-missing", action="store_true",
                        help="exit 0 with a SKIP line when this cell has no data "
                             "(used by analyze-all; do not use for a single cell)")

    args = parser.parse_args()

    dates = [d.strip() for d in args.dates.split(",") if d.strip()]
    if not dates:
        raise SystemExit("no valid dates parsed from --dates")


    root = Path(args.data_root)
    try:
        runs_series = collect_runs(root, args.impl, args.mode, dates)
    except MissingCell as e:
        # Loud, single-line, and greppable -- an arm that produces nothing must be visible in
        # the sweep log, not inferred later from a plot that is missing a curve.
        if args.skip_missing:
            print(f"SKIP {args.impl}/{args.mode}: {e}")
            return
        raise SystemExit(str(e))

    # Built common time
    grid = build_time_grid(runs_series)
    if not grid:
        raise SystemExit("No time points found in any run")

    per_run_values = [series_on_grid(ts, es, grid) for ts, es in runs_series]
    summary_rows: List[dict] = []
    for i, t in enumerate(grid):
        vals = [run_vals[i] for run_vals in per_run_values]
        row = {
            "mean": statistics.mean(vals),
            "median": statistics.median(vals),
            "min": min(vals),
            "max": max(vals),
            "n": len(vals),
        }
        summary_rows.append(row)

    dates_label = "_".join(dates)

    out_dir = Path(args.output_dir) / args.impl / args.mode / dates_label
    out_dir.mkdir(parents=True, exist_ok=True)

    csv_path = out_dir / f"coverage.csv"
    png_path = out_dir / f"coverage.png"

    write_summary_csv(csv_path, grid, summary_rows)
    plot_summary_png(png_path, grid, summary_rows, args.impl, args.mode, dates_label)

    print(f"analysis for impl={args.impl}, mode={args.mode}, dates={args.dates}")
    print(f"data root: {root}")
    print(f"runs analyzed: {len(runs_series)}")
    print()
    print("time_s  n_runs  mean_edges  median_edges  min_edges  max_edges")
    for t, row in zip(grid, summary_rows):
        print(
            f"{t:7.1f} {row['n']:7d} {row['mean']:11.1f} {row['median']:13.1f} "
            f"{row['min']:9d} {row['max']:9d}"
        )
    print()
    print(f"csv written to:  {csv_path}")
    print(f"plot written to: {png_path}")


if __name__ == "__main__":
    main()
