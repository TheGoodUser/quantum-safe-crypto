"""Charts for a run (needs matplotlib; everything else in qsbench does not).

Figures are sized for one column of a two-column paper (3.5 in wide) and
written as both PDF (for LaTeX) and PNG (for Word and the README).
"""
import os

from . import paths, results

COLORS = {"ML-KEM-512": "#257de0", "RSA-2048": "#f47230", "X25519": "#00b894"}
TEXT = "#191919"
MUTED = "#666666"
GRID = "#e3e3e3"
OP_LABELS = {"keygen": "Key generation", "encaps": "Encaps /\nencryption",
             "decaps": "Decaps /\ndecryption"}


def _setup():
    try:
        import matplotlib
    except ImportError:
        raise SystemExit("Figures need matplotlib: run ./setup.sh, or pip install matplotlib")
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({
        "font.family": "serif", "font.serif": ["Times New Roman", "Times", "DejaVu Serif"],
        "font.size": 7.5, "axes.titlesize": 8, "axes.labelsize": 7.5, "legend.fontsize": 7,
        "xtick.labelsize": 7, "ytick.labelsize": 7, "axes.edgecolor": MUTED,
        "axes.labelcolor": TEXT, "xtick.color": MUTED, "ytick.color": MUTED, "text.color": TEXT,
        "axes.spines.top": False, "axes.spines.right": False, "pdf.fonttype": 42,
    })
    return plt


def _fmt_us(v):
    if v >= 1000:
        return "{:,.0f}".format(v)
    return "%.1f" % v if v >= 10 else "%.2f" % v


def _bars(ax, cats, series, log, label_fmt, errors=None):
    import numpy as np
    x = np.arange(len(cats))
    width = 0.8 / len(series)
    for i, (name, values) in enumerate(series):
        pos = x - 0.4 + width * (i + 0.5)
        yerr = None
        if errors and errors.get(name):
            lo, hi = zip(*errors[name])
            yerr = [[max(v - l, 0) for v, l in zip(values, lo)],
                    [max(h - v, 0) for v, h in zip(values, hi)]]
        ax.bar(pos, values, width - 0.03, color=COLORS[name], label=name, zorder=2,
               yerr=yerr, ecolor=TEXT, error_kw={"elinewidth": 0.7, "capsize": 1.5})
        for p, v in zip(pos, values):
            ax.text(p, v * (1.25 if log else 1.02), label_fmt(v), ha="center", va="bottom",
                    fontsize=5.5, color=TEXT, rotation=90 if log else 0)
    ax.set_xticks(x)
    ax.set_xticklabels(cats)
    if log:
        ax.set_yscale("log")
    ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0)
    ax.tick_params(axis="x", length=0)


def _save(fig, out_dir, stem):
    fig.savefig(os.path.join(out_dir, stem + ".pdf"), bbox_inches="tight")
    fig.savefig(os.path.join(out_dir, stem + ".png"), dpi=300, bbox_inches="tight")


def make_figures(run_dir, out_dir=None):
    plt = _setup()
    data = results.load_run(run_dir)
    out_dir = out_dir or os.path.join(run_dir, "figures")
    os.makedirs(out_dir, exist_ok=True)
    algs = [a for a in paths.SCHEMES if a in data["timing"]]
    t = data["timing"]

    # 1. Time per operation, log scale, with 95% CI of the mean.
    fig, ax = plt.subplots(figsize=(3.5, 2.5))
    series, errors = [], {}
    for a in algs:
        series.append((a, [t[a][op]["mean"] for op in paths.OPERATIONS]))
        if all(t[a][op]["ci_low"] is not None for op in paths.OPERATIONS):
            errors[a] = [(t[a][op]["ci_low"], t[a][op]["ci_high"]) for op in paths.OPERATIONS]
    _bars(ax, [OP_LABELS[o] for o in paths.OPERATIONS], series, True, _fmt_us, errors)
    ymax = max(v for _, vals in series for v in vals)
    ax.set_ylim(1, ymax * 40)
    ax.set_ylabel("Mean time per operation (µs, log scale)")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.12))
    _save(fig, out_dir, "fig_timing")
    plt.close(fig)

    # 2. Sizes.
    s = data["sizes"]
    fig, ax = plt.subplots(figsize=(3.5, 2.3))
    series = [(a, [s[a]["pk"], s[a]["sk"], s[a]["ct"]]) for a in algs]
    _bars(ax, ["Public key", "Secret key", "Ciphertext"], series, True,
          lambda v: "{:,}".format(int(v)))
    ax.set_ylim(10, 2e4)
    ax.set_ylabel("Size (bytes, log scale)")
    ax.legend(frameon=False, ncol=3, loc="upper center", bbox_to_anchor=(0.5, 1.13))
    _save(fig, out_dir, "fig_sizes")
    plt.close(fig)

    # 3. Stability: each round's mean relative to the overall mean.
    rounds = data["rounds"]
    n_rounds = max(len(v) for a in rounds.values() for v in a.values())
    if n_rounds > 1:
        fig, axes = plt.subplots(1, 3, figsize=(7.0, 2.0), sharey=True)
        for ax, op in zip(axes, paths.OPERATIONS):
            for a in algs:
                vals = rounds[a][op]
                m = t[a][op]["mean"]
                ax.plot(range(1, len(vals) + 1), [100 * v / m for v in vals], marker="o",
                        markersize=2.5, linewidth=1, color=COLORS[a], label=a)
            ax.axhline(100, color=MUTED, linewidth=0.6, linestyle=":")
            ax.set_title(OP_LABELS[op].replace("\n", " "))
            ax.set_xlabel("Round")
            ax.grid(axis="y", color=GRID, linewidth=0.6)
        axes[0].set_ylabel("Round mean / overall mean (%)")
        handles, labels = axes[0].get_legend_handles_labels()
        fig.legend(handles, labels, frameon=False, ncol=3, loc="upper center",
                   bbox_to_anchor=(0.5, 1.0))
        fig.tight_layout(rect=(0, 0, 1, 0.9))
        _save(fig, out_dir, "fig_rounds")
        plt.close(fig)

    # 4. Memory above the empty process.
    mem = {a: v for a, v in data["memory"].items() if v is not None}
    if mem:
        fig, ax = plt.subplots(figsize=(3.5, 2.0))
        names = [a for a in algs if a in mem]
        ax.bar(names, [mem[a] for a in names], color=[COLORS[a] for a in names], width=0.55,
               zorder=2)
        for i, a in enumerate(names):
            ax.text(i, mem[a] * 1.02, "{:,.0f} KB".format(mem[a]), ha="center", va="bottom",
                    fontsize=6.5)
        ax.set_ylabel("Peak RSS above baseline (KB)")
        ax.grid(axis="y", color=GRID, linewidth=0.6, zorder=0)
        ax.tick_params(axis="x", length=0)
        _save(fig, out_dir, "fig_memory")
        plt.close(fig)
    return out_dir
