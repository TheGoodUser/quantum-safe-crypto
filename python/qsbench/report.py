"""Plain-text tables for the terminal, and summary.md inside a run."""
import os

from . import paths, results

OP_NAMES = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps"}


def _us(v):
    if v is None:
        return "-"
    return "{:,.0f}".format(v) if v >= 1000 else "%.2f" % v


def _table(headers, rows, align=None):
    widths = [max(len(str(x)) for x in col) for col in zip(headers, *rows)]
    align = align or ["<"] + [">"] * (len(headers) - 1)
    line = lambda cells: "  ".join("%*s" % (-w if a == "<" else w, c)
                                   for c, w, a in zip(cells, widths, align))
    out = [line(headers), "  ".join("-" * w for w in widths)]
    out += [line([str(c) for c in r]) for r in rows]
    return "\n".join(out)


def text_summary(run_dir):
    d = results.load_run(run_dir)
    env = d["environment"]
    lines = []
    lines.append("Run: %s" % d["name"])
    if env:
        lines.append("CPU: %s (%s logical CPUs), %s%s" % (
            env.get("cpu_model", "?"), env.get("logical_cpus", "?"), env.get("os", "?"),
            ", WSL2" if env.get("wsl") else ""))
        kb = env.get("kembench", {})
        if kb:
            lines.append("liboqs %s, %s, g++ %s" % (kb.get("liboqs_version", "?"),
                                                  kb.get("openssl_version", "?"),
                                                  kb.get("compiler", "?")))
    lines.append("")
    rows = []
    for a in paths.SCHEMES:
        for op in paths.OPERATIONS:
            t = d["timing"].get(a, {}).get(op)
            if not t:
                continue
            ci = ("%s - %s" % (_us(t["ci_low"]), _us(t["ci_high"]))
                  if t["ci_low"] is not None else "n/a (1 round)")
            cv = "%.1f" % t["cv"] if t["cv"] is not None else "-"
            rows.append([a, OP_NAMES[op], t["rounds"], "{:,}".format(t["calls"]), _us(t["mean"]),
                         ci, _us(t["median"]), _us(t["p95"]), cv])
    lines.append("Time per operation (microseconds)")
    lines.append(_table(["Scheme", "Op", "Rounds", "Calls", "Mean", "95% CI of mean", "Median",
                         "p95", "CV %"], rows))
    lines.append("")
    if d["speedups"]:
        rows = []
        for op in paths.OPERATIONS:
            for other in ("RSA-2048", "X25519"):
                s = d["speedups"].get(op, {}).get(other)
                if not s:
                    continue
                ci = ("%.3g - %.3g" % (s["ci_low"], s["ci_high"])) if s["ci_low"] else "-"
                rows.append([OP_NAMES[op], "%s / ML-KEM-512" % other, "%.3g" % s["ratio"], ci])
        lines.append("Speed-up of ML-KEM-512 (ratio of times, >1 means ML-KEM-512 is faster)")
        lines.append(_table(["Op", "Ratio", "Value", "95% CI"], rows))
        lines.append("")
    rows = [[a, s["pk"], s["sk"] if s["sk_min"] == s["sk_max"] else "%d (%d-%d)" % (
        s["sk"], s["sk_min"], s["sk_max"]), s["ct"], s["pk"] + s["ct"]]
            for a, s in d["sizes"].items()]
    lines.append("Sizes (bytes)")
    lines.append(_table(["Scheme", "Public key", "Secret key", "Ciphertext", "pk + ct"], rows))
    lines.append("")
    if d["memory"]:
        rows = [[a, "{:,.0f}".format(v)] for a, v in d["memory"].items() if v is not None]
        lines.append("Peak RSS above the empty process (KB, median of rounds; baseline %s KB)"
                     % ("{:,.0f}".format(d["baseline_kb"]) if d["baseline_kb"] else "?"))
        lines.append(_table(["Scheme", "KB"], rows))
    cc = os.path.join(run_dir, "crosscheck.csv")
    if os.path.exists(cc):
        rows = [[r["algorithm"], r["openssl_speed_operation"], _us(float(r["openssl_us_per_op"])),
                 "%s %s" % (r["our_operation"], _us(float(r["our_mean_us"]))),
                 "%.2f" % float(r["ours_over_openssl"])]
                for r in results.read_csv(cc) if not r["algorithm"].startswith("#")]
        lines.append("")
        lines.append("Cross-check against `openssl speed` (microseconds per operation)")
        lines.append(_table(["Scheme", "openssl speed", "us", "this harness", "ratio"], rows))
    return "\n".join(lines)


def write_markdown(run_dir):
    with open(os.path.join(run_dir, "summary.md"), "w") as f:
        f.write("# Benchmark summary\n\n```text\n%s\n```\n" % text_summary(run_dir))
