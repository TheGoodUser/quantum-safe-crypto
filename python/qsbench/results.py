"""Reading and writing the files of one benchmark run.

A run lives in results/<run id>/ and contains:

  environment.json   machine and software (see environment.py)
  raw/round_NNN.txt  exactly what kembench printed in that round
  rounds.csv         one row per round, scheme and operation
  summary.csv        the rounds combined (see stats.summarize_operation)
  speedups.csv       ML-KEM-512 against the two classical schemes
  sizes.csv          key and ciphertext sizes in bytes
  memory.csv         peak resident memory, median over rounds
  figures/           PNG and PDF charts
"""
import csv
import json
import os
from statistics import median

from . import paths, stats

MEMORY_NAMES = {"kyber": "ML-KEM-512", "mlkem512": "ML-KEM-512", "rsa": "RSA-2048",
                "rsa2048": "RSA-2048", "x25519": "X25519", "baseline": "baseline"}

ROUND_FIELDS = ["round", "algorithm", "operation", "iterations", "mean_us", "median_us",
                "p95_us", "stddev_us", "min_us", "max_us"]
SUMMARY_FIELDS = ["algorithm", "operation", "rounds", "calls", "mean_us", "ci95_low_us",
                  "ci95_high_us", "median_us", "p95_us", "within_round_sd_us",
                  "between_round_sd_us", "between_round_cv_percent"]


def parse_output(text):
    """Split kembench output into timing, size and memory records."""
    timings, sizes, memory = [], {}, {}
    for line in text.splitlines():
        f = line.strip().split(",")
        if f[0] == "T" and len(f) >= 8:
            rec = {"algorithm": f[1], "operation": f[2], "iterations": int(f[3]),
                   "mean_us": float(f[4]), "median_us": float(f[5]), "p95_us": float(f[6]),
                   "stddev_us": float(f[7])}
            rec["min_us"] = float(f[8]) if len(f) > 8 else ""
            rec["max_us"] = float(f[9]) if len(f) > 9 else ""
            timings.append(rec)
        elif f[0] == "S" and len(f) >= 6:
            sizes[f[1]] = [int(x) for x in f[2:6]]
        elif f[0] == "M" and len(f) >= 3:
            memory[MEMORY_NAMES.get(f[1], f[1])] = int(f[2])
    return timings, sizes, memory


def write_csv(path, fields, rows):
    with open(path, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for row in rows:
            w.writerow({k: _fmt(row.get(k, "")) for k in fields})


def read_csv(path):
    with open(path, newline="") as f:
        return list(csv.DictReader(f))


def _fmt(v):
    if v is None:
        return ""
    if isinstance(v, float):
        return "%.3f" % v
    return v


def _num(v):
    return float(v) if v not in ("", None) else None


# --- Building the summary files --------------------------------------------

def summarize_run(run_dir):
    """(Re)compute summary.csv, speedups.csv, sizes.csv and memory.csv from
    the raw output files of a run. Safe to call repeatedly."""
    raw_dir = os.path.join(run_dir, "raw")
    round_rows, sizes_seen, memory_seen = [], {}, {}
    for name in sorted(os.listdir(raw_dir)):
        if not name.endswith(".txt"):
            continue
        rnd = int("".join(c for c in name if c.isdigit()) or 0)
        with open(os.path.join(raw_dir, name)) as f:
            timings, sizes, memory = parse_output(f.read())
        for t in timings:
            round_rows.append(dict(t, round=rnd))
        for alg, s in sizes.items():
            sizes_seen.setdefault(alg, []).append(s)
        for alg, kb in memory.items():
            memory_seen.setdefault(alg, []).append(kb)

    if not round_rows:
        raise ValueError("no timing records found in %s" % raw_dir)
    write_csv(os.path.join(run_dir, "rounds.csv"), ROUND_FIELDS, round_rows)

    summary = []
    for alg in paths.SCHEMES:
        for op in paths.OPERATIONS:
            recs = [{"n": r["iterations"], "mean": r["mean_us"], "median": r["median_us"],
                     "p95": r["p95_us"], "sd": r["stddev_us"]}
                    for r in round_rows if r["algorithm"] == alg and r["operation"] == op]
            if not recs:
                continue
            s = stats.summarize_operation(recs)
            summary.append({
                "algorithm": alg, "operation": op, "rounds": s["rounds"], "calls": s["calls"],
                "mean_us": s["mean"], "ci95_low_us": s["ci_low"], "ci95_high_us": s["ci_high"],
                "median_us": s["median"], "p95_us": s["p95"],
                "within_round_sd_us": s["within_sd"], "between_round_sd_us": s["between_sd"],
                "between_round_cv_percent": s["cv_percent"]})
    write_csv(os.path.join(run_dir, "summary.csv"), SUMMARY_FIELDS, summary)

    # Speed-ups from per-round ratios (paired by round).
    by_key = {}
    for r in round_rows:
        by_key.setdefault((r["algorithm"], r["operation"]), {})[r["round"]] = r["mean_us"]
    speedups = []
    for op in paths.OPERATIONS:
        base = by_key.get(("ML-KEM-512", op), {})
        for other in ("RSA-2048", "X25519"):
            o = by_key.get((other, op), {})
            common = sorted(set(base) & set(o))
            if not common:
                continue
            ratio, lo, hi = stats.ratio_ci([o[i] for i in common], [base[i] for i in common])
            speedups.append({"operation": op, "versus": other, "rounds": len(common),
                             "ratio": ratio, "ci95_low": lo, "ci95_high": hi})
    write_csv(os.path.join(run_dir, "speedups.csv"),
              ["operation", "versus", "rounds", "ratio", "ci95_low", "ci95_high"], speedups)

    size_rows = []
    for alg in paths.SCHEMES:
        if alg not in sizes_seen:
            continue
        cols = list(zip(*sizes_seen[alg]))
        sk = cols[1]
        size_rows.append({
            "algorithm": alg, "public_key_bytes": int(median(cols[0])),
            "secret_key_bytes": int(median(sk)), "ciphertext_bytes": int(median(cols[2])),
            "shared_secret_bytes": int(median(cols[3])),
            "secret_key_bytes_min": min(sk), "secret_key_bytes_max": max(sk)})
    write_csv(os.path.join(run_dir, "sizes.csv"),
              ["algorithm", "public_key_bytes", "secret_key_bytes", "ciphertext_bytes",
               "shared_secret_bytes", "secret_key_bytes_min", "secret_key_bytes_max"], size_rows)

    mem_rows = []
    base_kb = median(memory_seen["baseline"]) if "baseline" in memory_seen else None
    for alg in ["baseline"] + paths.SCHEMES:
        if alg not in memory_seen:
            continue
        kb = median(memory_seen[alg])
        mem_rows.append({"algorithm": alg, "peak_rss_kb": kb,
                         "above_baseline_kb": (kb - base_kb) if base_kb is not None else "",
                         "rounds": len(memory_seen[alg]),
                         "min_kb": min(memory_seen[alg]), "max_kb": max(memory_seen[alg])})
    write_csv(os.path.join(run_dir, "memory.csv"),
              ["algorithm", "peak_rss_kb", "above_baseline_kb", "rounds", "min_kb", "max_kb"],
              mem_rows)


# --- Loading ----------------------------------------------------------------

def list_runs():
    """Run directories under results/, newest first (by recorded time)."""
    if not os.path.isdir(paths.RESULTS):
        return []
    runs = []
    for name in os.listdir(paths.RESULTS):
        d = os.path.join(paths.RESULTS, name)
        if os.path.isfile(os.path.join(d, "summary.csv")):
            env = load_environment(d)
            runs.append((env.get("recorded_at", ""), name))
    return [name for _, name in sorted(runs, reverse=True)]


def resolve_run(name=None):
    """Path of the named run, or of the newest measured run (the shipped
    reference data is only used when nothing else exists)."""
    if name:
        d = name if os.path.isdir(name) else os.path.join(paths.RESULTS, name)
        if not os.path.isfile(os.path.join(d, "summary.csv")):
            raise FileNotFoundError("no benchmark run found at %s" % d)
        return os.path.abspath(d)
    runs = list_runs()
    own = [r for r in runs if not load_environment(os.path.join(paths.RESULTS, r)).get("reference")]
    pick = (own or runs or [None])[0]
    if pick is None:
        raise FileNotFoundError("no benchmark results yet - run './qsbench run' first")
    return os.path.join(paths.RESULTS, pick)


def load_environment(run_dir):
    try:
        with open(os.path.join(run_dir, "environment.json")) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def load_run(run_dir):
    """Everything about a run as plain Python data (also served to the web UI)."""
    summary = {}
    for r in read_csv(os.path.join(run_dir, "summary.csv")):
        summary.setdefault(r["algorithm"], {})[r["operation"]] = {
            "rounds": int(r["rounds"]), "calls": int(r["calls"]),
            "mean": float(r["mean_us"]), "ci_low": _num(r["ci95_low_us"]),
            "ci_high": _num(r["ci95_high_us"]), "median": float(r["median_us"]),
            "p95": float(r["p95_us"]), "within_sd": _num(r["within_round_sd_us"]),
            "between_sd": _num(r["between_round_sd_us"]),
            "cv": _num(r["between_round_cv_percent"])}
    rounds = {}
    for r in read_csv(os.path.join(run_dir, "rounds.csv")):
        rounds.setdefault(r["algorithm"], {}).setdefault(r["operation"], []).append(
            float(r["mean_us"]))
    speedups = {}
    p = os.path.join(run_dir, "speedups.csv")
    if os.path.exists(p):
        for r in read_csv(p):
            speedups.setdefault(r["operation"], {})[r["versus"]] = {
                "ratio": _num(r["ratio"]), "ci_low": _num(r["ci95_low"]),
                "ci_high": _num(r["ci95_high"])}
    sizes = {r["algorithm"]: {"pk": int(r["public_key_bytes"]), "sk": int(r["secret_key_bytes"]),
                              "ct": int(r["ciphertext_bytes"]),
                              "ss": int(r["shared_secret_bytes"]),
                              "sk_min": int(r.get("secret_key_bytes_min") or r["secret_key_bytes"]),
                              "sk_max": int(r.get("secret_key_bytes_max") or r["secret_key_bytes"])}
             for r in read_csv(os.path.join(run_dir, "sizes.csv"))}
    memory, baseline_kb = {}, None
    for r in read_csv(os.path.join(run_dir, "memory.csv")):
        if r["algorithm"] == "baseline":
            baseline_kb = float(r["peak_rss_kb"])
        else:
            memory[r["algorithm"]] = _num(r["above_baseline_kb"])
    return {"name": os.path.basename(run_dir), "order": paths.SCHEMES, "timing": summary,
            "rounds": rounds, "speedups": speedups, "sizes": sizes, "memory": memory,
            "baseline_kb": baseline_kb, "environment": load_environment(run_dir)}
