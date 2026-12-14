"""Generate the paper's numbers, tables and figures from a results folder.

paper/main.tex never contains a measured value directly. It loads
paper/generated/results.tex (macros such as \\KemKeygenMean) and the table
files next to it, all written here. Re-running `./qsbench paper` after a new
benchmark therefore updates every number in the paper at once.
"""
import math
import os
import re
import shutil
import subprocess

from . import figures, paths, results

GEN_DIR = os.path.join(paths.PAPER, "generated")
FIG_DIR = os.path.join(paths.PAPER, "figures")
REFERENCE_RUN = "reference_i5-13420H_single-run"

PREFIX = {"ML-KEM-512": "Kem", "RSA-2048": "Rsa", "X25519": "X"}
OPCAP = {"keygen": "Keygen", "encaps": "Encaps", "decaps": "Decaps"}
OPROW = {"keygen": "KeyGen", "encaps": "Encaps", "decaps": "Decaps"}
RSA_OPROW = {"keygen": "KeyGen", "encaps": "Encrypt", "decaps": "Decrypt"}


def default_comparison():
    d = os.path.join(paths.RESULTS, REFERENCE_RUN)
    return d if os.path.isfile(os.path.join(d, "summary.csv")) else None


# --- number formatting ------------------------------------------------------

def num(v, digits=3):
    """Three significant figures below 1000, whole numbers above, with LaTeX
    thousands separators: 8.41, 14.3, 581, 171{,}251."""
    if v is None:
        return "--"
    if abs(v) >= 1000:
        return "{:,.0f}".format(v).replace(",", "{,}")
    if v == 0:
        return "0"
    decimals = max(0, digits - 1 - int(math.floor(math.log10(abs(v)))))
    return "%.*f" % (decimals, v)


def ratio(v):
    if v is None:
        return "--"
    if v >= 1000:
        e = int(math.floor(math.log10(v)))
        return r"%.1f\times10^{%d}" % (v / 10 ** e, e)
    return num(v, 3)


def tex_escape(s):
    for a, b in (("\\", r"\textbackslash{}"), ("&", r"\&"), ("%", r"\%"), ("_", r"\_"),
                 ("#", r"\#"), ("(R)", ""), ("(TM)", "")):
        s = s.replace(a, b)
    return " ".join(s.split())


# --- export -----------------------------------------------------------------

def _macros(data, env, compare):
    t, sp, sz = data["timing"], data["speedups"], data["sizes"]
    m = {}

    def put(name, value):
        m[name] = value

    rounds = min(t[a][op]["rounds"] for a in t for op in t[a])
    put("Rounds", str(rounds))
    put("RunName", tex_escape(data["name"]))
    for a, p in PREFIX.items():
        for op in paths.OPERATIONS:
            x = t[a][op]
            base = p + OPCAP[op]
            put(base + "Mean", num(x["mean"]))
            put(base + "Median", num(x["median"]))
            put(base + "Pninetyfive", num(x["p95"]))
            put(base + "CILow", num(x["ci_low"]))
            put(base + "CIHigh", num(x["ci_high"]))
            put(base + "CV", num(x["cv"], 2) if x["cv"] is not None else "--")
            put(base + "Calls", "{:,}".format(x["calls"]).replace(",", "{,}"))
            put(base + "PerRound", "{:,}".format(x["calls"] // max(x["rounds"], 1)).replace(",", "{,}"))
    # RSA key generation in milliseconds reads better in the text.
    rk = t["RSA-2048"]["keygen"]
    put("RsaKeygenMeanMs", num(rk["mean"] / 1000))
    put("RsaKeygenCILowMs", num(rk["ci_low"] / 1000) if rk["ci_low"] else "--")
    put("RsaKeygenCIHighMs", num(rk["ci_high"] / 1000) if rk["ci_high"] else "--")
    put("RsaKeygenMedianMs", num(rk["median"] / 1000))
    put("RsaKeygenPninetyfiveMs", num(rk["p95"] / 1000))

    for op in paths.OPERATIONS:
        for other, p in (("RSA-2048", "Rsa"), ("X25519", "X")):
            s = sp.get(op, {}).get(other, {})
            put("Speedup%s%s" % (p, OPCAP[op]), ratio(s.get("ratio")))
            put("Speedup%s%sLow" % (p, OPCAP[op]), ratio(s.get("ci_low")))
            put("Speedup%s%sHigh" % (p, OPCAP[op]), ratio(s.get("ci_high")))

    x_ratios = [sp[op]["X25519"]["ratio"] for op in paths.OPERATIONS]
    put("SpeedupXMin", num(min(x_ratios), 2))
    put("SpeedupXMax", num(max(x_ratios), 2))
    all_faster = all(sp[op][o]["ratio"] > 1 for op in paths.OPERATIONS for o in sp[op])
    put("FasterEverywhere", "faster than both classical schemes on every operation"
        if all_faster else "faster than the classical schemes on most, but not all, operations")

    # Encaps vs decaps of ML-KEM-512.
    e, d = t["ML-KEM-512"]["encaps"]["mean"], t["ML-KEM-512"]["decaps"]["mean"]
    diff = 100 * abs(d - e) / min(d, e)
    if d >= e:
        sentence = ("Decapsulation is %s\\%% slower than encapsulation, which matches the "
                    "algorithm: it decrypts and then re-encrypts for the Fujisaki--Okamoto check, "
                    "while encapsulation only encrypts." % num(diff, 2))
    else:
        sentence = ("Encapsulation is %s\\%% slower than decapsulation, although decapsulation "
                    "does more work (it re-encrypts for the Fujisaki--Okamoto check); encapsulation "
                    "also draws fresh random bytes and hashes the public key, which may explain "
                    "the difference, but we did not profile to confirm this." % num(diff, 2))
    put("KemEncDecSentence", sentence)
    put("RsaDecOverEnc", num(t["RSA-2048"]["decaps"]["mean"] / t["RSA-2048"]["encaps"]["mean"], 2))
    put("XEncOverDec", num(t["X25519"]["encaps"]["mean"] / t["X25519"]["decaps"]["mean"], 3))
    per_s = 1e6 / t["ML-KEM-512"]["keygen"]["mean"]
    put("KemKeygensPerSecond", num(float("%.2g" % per_s)))

    # Sizes and the bandwidth trade-off.
    wire = {a: sz[a]["pk"] + sz[a]["ct"] for a in sz}
    put("KemWire", str(wire["ML-KEM-512"]))
    put("RsaWire", str(wire["RSA-2048"]))
    put("XWire", str(wire["X25519"]))
    put("RsaSkRange", "%d--%d" % (sz["RSA-2048"]["sk_min"], sz["RSA-2048"]["sk_max"])
        if sz["RSA-2048"]["sk_min"] != sz["RSA-2048"]["sk_max"] else str(sz["RSA-2048"]["sk"]))
    put("RsaSk", str(sz["RSA-2048"]["sk"]))
    put("PkOverRsa", num(sz["ML-KEM-512"]["pk"] / sz["RSA-2048"]["pk"], 2))
    put("PkOverX", num(sz["ML-KEM-512"]["pk"] / sz["X25519"]["pk"], 2))
    put("CtOverRsa", num(sz["ML-KEM-512"]["ct"] / sz["RSA-2048"]["ct"], 2))
    put("CtOverX", num(sz["ML-KEM-512"]["ct"] / sz["X25519"]["ct"], 2))
    put("SkOverRsa", num(sz["ML-KEM-512"]["sk"] / sz["RSA-2048"]["sk"], 2))
    delta_b = wire["ML-KEM-512"] - wire["X25519"]
    cpu = lambda a: sum(t[a][op]["mean"] for op in paths.OPERATIONS)
    delta_t = cpu("X25519") - cpu("ML-KEM-512")
    put("DeltaBytes", str(delta_b))
    put("KemCpuSum", num(cpu("ML-KEM-512")))
    put("XCpuSum", num(cpu("X25519")))
    put("DeltaCpu", num(delta_t))
    put("GigabitTime", num(8 * delta_b / 1e9 * 1e6, 2))
    put("TenMbitTime", num(8 * delta_b / 1e7 * 1e3, 2))
    put("BreakEven", num(8 * delta_b / delta_t, 2) if delta_t > 0 else "--")
    put("KemEncPlusDec", num(t["ML-KEM-512"]["encaps"]["mean"] + t["ML-KEM-512"]["decaps"]["mean"]))

    mem = data["memory"]
    put("BaselineKB", "{:,.0f}".format(data["baseline_kb"] or 0).replace(",", "{,}"))
    for a, p in PREFIX.items():
        put(p + "MemAbove", "{:,.0f}".format(mem.get(a) or 0).replace(",", "{,}"))

    # Platform.
    kb = env.get("kembench", {})
    put("CpuModel", tex_escape(clean_cpu(env.get("cpu_model"))))
    put("OsName", tex_escape(env.get("os", "Linux")) + (" under WSL2" if env.get("wsl") else ""))
    put("LiboqsVersion", tex_escape(kb.get("liboqs_version", "?")))
    put("OpensslVersion", tex_escape(kb.get("openssl_version", "?").replace("OpenSSL ", "").split(" ")[0]))
    put("CompilerVersion", tex_escape(kb.get("compiler", "?")))
    put("AvxTwo", "available" if kb.get("cpu_avx2") == "yes" else "not available")
    put("PinnedCore", "pinned to logical CPU %s with taskset" % env["pinned_core"]
        if env.get("pinned_core") is not None else "not pinned to a core")
    put("CrossRsaOps", "encryption and decryption" if _rsa_cross_kind(data) == "encrypt"
        else "signing and verification")
    put("RunDuration", num((env.get("duration_s") or 0) / 60, 2))

    if compare:
        ref = compare["timing"]
        rs = [t[a][op]["mean"] / ref[a][op]["mean"] for a in t for op in paths.OPERATIONS]
        put("CmpCpuModel", tex_escape(clean_cpu(compare["environment"].get("cpu_model"))))
        put("CmpRatioMin", num(min(rs), 2))
        put("CmpRatioMax", num(max(rs), 2))
        put("CmpSoftware", tex_escape(software_note(env, compare["environment"])))
    return m


def clean_cpu(name):
    """'Intel(R) Core(TM) i5-10300H CPU @ 2.50GHz' -> 'Intel Core i5-10300H'."""
    name = re.sub(r"\((R|TM|r|tm)\)", "", name or "unknown")
    name = re.sub(r"\s*@.*$", "", name)
    name = re.sub(r"\b(CPU|Processor)\b", "", name)
    name = re.sub(r"\b\d+(th|st|nd|rd) Gen\b", "", name)
    return re.sub(r"\s+", " ", name).strip() or "unknown"


def _versions(env):
    kb = env.get("kembench", {})
    return (env.get("os", "?"), kb.get("compiler", "?"),
            kb.get("openssl_version", "?").replace("OpenSSL ", "").split(" ")[0],
            kb.get("liboqs_version", "?"))


def software_note(env, other):
    """Describe how the software on the earlier machine compares with this run."""
    mine, theirs = _versions(env), _versions(other)
    wsl = "also under WSL2" if other.get("wsl") and env.get("wsl") else "under %s" % (
        "WSL2" if other.get("wsl") else "Linux")
    if mine == theirs:
        return wsl + ", with the same compiler and library versions"
    return "%s with %s, g++ %s, OpenSSL %s and liboqs %s; the present run used %s, g++ %s, " \
           "OpenSSL %s and liboqs %s" % ((wsl,) + theirs + mine)


def _write(name, text):
    with open(os.path.join(GEN_DIR, name), "w") as f:
        f.write("% Generated by ./qsbench paper - do not edit by hand.\n" + text)


def _timing_table(data):
    t = data["timing"]
    has_ci = t["ML-KEM-512"]["keygen"]["ci_low"] is not None
    rows = []
    for a in paths.SCHEMES:
        names = RSA_OPROW if a == "RSA-2048" else OPROW
        for i, op in enumerate(paths.OPERATIONS):
            x = t[a][op]
            ci = "%s--%s" % (num(x["ci_low"]), num(x["ci_high"])) if has_ci else "--"
            cv = num(x["cv"], 2) if x["cv"] is not None else "--"
            rows.append("%s & %s & %s & %s & %s & %s & %s & %s \\\\" % (
                a if i == 0 else "", names[op], "{:,}".format(x["calls"]).replace(",", "{,}"),
                num(x["mean"]), ci, num(x["median"]), num(x["p95"]), cv))
        if a != paths.SCHEMES[-1]:
            rows.append("\\addlinespace")
    return "\n".join(rows) + "\n"


def _speedup_table(data):
    sp = data["speedups"]
    names = {"keygen": "KeyGen", "encaps": "Encaps / Encrypt", "decaps": "Decaps / Decrypt"}
    rows = []
    for op in paths.OPERATIONS:
        cells = [names[op]]
        for o in ("RSA-2048", "X25519"):
            s = sp[op][o]
            cell = "$%s$" % ratio(s["ratio"])
            if s["ci_low"]:
                cell += r" {\scriptsize($%s$--$%s$)}" % (ratio(s["ci_low"]), ratio(s["ci_high"]))
            cells.append(cell)
        rows.append(" & ".join(cells) + " \\\\")
    return "\n".join(rows) + "\n"


def _sizes_table(data):
    rows = []
    for a in paths.SCHEMES:
        s = data["sizes"][a]
        sk = str(s["sk"]) if s["sk_min"] == s["sk_max"] else "%d--%d" % (s["sk_min"], s["sk_max"])
        rows.append("%s & %d & %s & %d & %d \\\\" % (a, s["pk"], sk, s["ct"], s["pk"] + s["ct"]))
    return "\n".join(rows) + "\n"


def _compare_table(data, compare):
    rows = []
    for a in paths.SCHEMES:
        for i, op in enumerate(paths.OPERATIONS):
            mine, ref = data["timing"][a][op]["mean"], compare["timing"][a][op]["mean"]
            names = RSA_OPROW if a == "RSA-2048" else OPROW
            rows.append("%s & %s & %s & %s & %s \\\\" % (a if i == 0 else "", names[op], num(ref),
                                                       num(mine), num(mine / ref, 3)))
        if a != paths.SCHEMES[-1]:
            rows.append("\\addlinespace")
    return "\n".join(rows) + "\n"


def _rsa_cross_kind(data):
    p = os.path.join(paths.RESULTS, data["name"], "crosscheck.csv")
    if os.path.exists(p):
        for r in results.read_csv(p):
            if "encrypt" in r.get("openssl_speed_operation", ""):
                return "encrypt"
    return "sign"


def _crosscheck_table(run_dir):
    p = os.path.join(run_dir, "crosscheck.csv")
    if not os.path.exists(p):
        return None
    rows = []
    for r in results.read_csv(p):
        if r["algorithm"].startswith("#"):
            continue
        ours = {"encaps": "Encrypt" if r["algorithm"] == "RSA-2048" else "Encaps",
                "decaps": "Decrypt" if r["algorithm"] == "RSA-2048" else "Decaps"}[r["our_operation"]]
        rows.append("%s & %s & %s & %s & %s \\\\" % (
            r["algorithm"], tex_escape(r["openssl_speed_operation"]), num(float(r["openssl_us_per_op"])),
            "%s, %s" % (ours, num(float(r["our_mean_us"]))), num(float(r["ours_over_openssl"]), 3)))
    return "\n".join(rows) + "\n"


def export(run_dir, compare_dir=None):
    os.makedirs(GEN_DIR, exist_ok=True)
    os.makedirs(FIG_DIR, exist_ok=True)
    data = results.load_run(run_dir)
    env = data["environment"]
    compare = None
    if compare_dir and os.path.abspath(compare_dir) != os.path.abspath(run_dir):
        compare = results.load_run(compare_dir)

    macros = _macros(data, env, compare)
    flags = ["\\newif\\ifHaveComparison", "\\newif\\ifHaveCrosscheck", "\\newif\\ifPlaceholderData"]
    body = "\n".join("\\newcommand{\\%s}{%s}" % (k, v) for k, v in sorted(macros.items()))
    _write("results.tex", "\n".join(flags) + "\n" + body + "\n" +
           ("\\HaveComparisontrue\n" if compare else "") +
           ("\\HaveCrosschecktrue\n" if os.path.exists(os.path.join(run_dir, "crosscheck.csv")) else "") +
           ("\\PlaceholderDatatrue\n" if env.get("not_for_publication") else ""))
    if env.get("not_for_publication"):
        print("WARNING: %s is marked not for publication; the PDF will carry a warning banner."
              % data["name"])
    _write("table_timing.tex", _timing_table(data))
    _write("table_speedup.tex", _speedup_table(data))
    _write("table_sizes.tex", _sizes_table(data))
    if compare:
        _write("table_compare.tex", _compare_table(data, compare))
    cc = _crosscheck_table(run_dir)
    if cc:
        _write("table_crosscheck.tex", cc)

    fig_src = os.path.join(run_dir, "figures")
    try:  # redraw, so the paper always uses the current figure style
        figures.make_figures(run_dir)
    except ImportError:
        if not os.path.exists(os.path.join(fig_src, "fig_timing.pdf")):
            raise
    for name in os.listdir(fig_src):
        shutil.copy(os.path.join(fig_src, name), FIG_DIR)
    print("Paper tables and figures now come from %s%s." % (
        data["name"], " (compared with %s)" % compare["name"] if compare else ""))


def build_pdf():
    if not shutil.which("pdflatex"):
        print("pdflatex is not installed, so paper/main.pdf was not rebuilt.\n"
              "Install it with:  sudo apt install texlive-latex-extra texlive-publishers\n"
              "or upload the paper/ folder to Overleaf and compile it there.")
        return
    kpse = shutil.which("kpsewhich")
    if kpse and not subprocess.run([kpse, "IEEEtran.cls"], capture_output=True, text=True).stdout.strip():
        print("The IEEEtran LaTeX class is missing, so paper/main.pdf was not rebuilt.\n"
              "Install it with:  sudo apt install -y texlive-publishers\n"
              "then run ./qsbench paper again.")
        return
    for _ in range(2):  # twice, for references
        proc = subprocess.run(["pdflatex", "-interaction=nonstopmode", "-halt-on-error", "main.tex"],
                              cwd=paths.PAPER, capture_output=True, text=True)
        if proc.returncode != 0:
            print(proc.stdout[-3000:])
            raise SystemExit("pdflatex failed; see paper/main.log")
    print("Built paper/main.pdf")
