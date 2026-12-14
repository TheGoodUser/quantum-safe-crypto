"""Statistics across benchmark rounds.

Each round runs every scheme in a fresh process and reports, per operation,
the mean, median, 95th percentile and standard deviation of thousands of
timed calls. Calls inside one round are not independent (they share the same
process, cache state and CPU frequency), so confidence intervals here are
computed from the round means, with one degree of freedom per round, not
from the individual calls.

Only the standard library is used, so the CLI works without numpy/scipy.
"""
import math
from statistics import mean, median, stdev


# --- Student t distribution ------------------------------------------------

def _betacf(a, b, x):
    """Continued fraction for the incomplete beta function (Lentz's method)."""
    tiny = 1e-300
    qab, qap, qam = a + b, a + 1.0, a - 1.0
    c, d = 1.0, 1.0 - qab * x / qap
    d = 1.0 / (d if abs(d) > tiny else tiny)
    h = d
    for m in range(1, 300):
        m2 = 2 * m
        aa = m * (b - m) * x / ((qam + m2) * (a + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        h *= d * c
        aa = -(a + m) * (qab + m) * x / ((a + m2) * (qap + m2))
        d = 1.0 + aa * d
        d = 1.0 / (d if abs(d) > tiny else tiny)
        c = 1.0 + aa / c
        c = c if abs(c) > tiny else tiny
        delta = d * c
        h *= delta
        if abs(delta - 1.0) < 1e-14:
            break
    return h


def _betainc(a, b, x):
    """Regularized incomplete beta I_x(a, b)."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    ln_front = (math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b)
                + a * math.log(x) + b * math.log1p(-x))
    front = math.exp(ln_front)
    if x < (a + 1.0) / (a + b + 2.0):
        return front * _betacf(a, b, x) / a
    return 1.0 - front * _betacf(b, a, 1.0 - x) / b


def t_cdf(t, df):
    x = df / (df + t * t)
    tail = 0.5 * _betainc(df / 2.0, 0.5, x)
    return 1.0 - tail if t >= 0 else tail


def t_quantile(p, df):
    """Inverse of t_cdf, found by bisection (accurate to ~1e-10)."""
    if not 0.0 < p < 1.0:
        raise ValueError("p must be in (0, 1)")
    if p < 0.5:
        return -t_quantile(1.0 - p, df)
    lo, hi = 0.0, 1.0
    while t_cdf(hi, df) < p:
        hi *= 2.0
    for _ in range(200):
        mid = 0.5 * (lo + hi)
        if t_cdf(mid, df) < p:
            lo = mid
        else:
            hi = mid
        if hi - lo < 1e-12:
            break
    return 0.5 * (lo + hi)


def mean_ci(values, level=0.95):
    """Mean and two-sided t confidence interval. CI is None for n < 2."""
    n = len(values)
    m = mean(values)
    if n < 2:
        return m, None, None
    half = t_quantile(0.5 + level / 2.0, n - 1) * stdev(values) / math.sqrt(n)
    return m, m - half, m + half


# --- Aggregation ------------------------------------------------------------

def summarize_operation(rounds):
    """Combine the per-round records of one (scheme, operation).

    `rounds` is a list of dicts with keys n, mean, median, p95, sd.
    Returns a dict with the combined figures; see the README for definitions.
    """
    k = len(rounds)
    means = [r["mean"] for r in rounds]
    calls = sum(r["n"] for r in rounds)
    grand_mean = sum(r["mean"] * r["n"] for r in rounds) / calls
    _, lo, hi = mean_ci(means)
    between_sd = stdev(means) if k > 1 else None
    # Pooled within-round standard deviation.
    dof = sum(r["n"] - 1 for r in rounds)
    within_sd = (math.sqrt(sum((r["n"] - 1) * r["sd"] ** 2 for r in rounds) / dof)
                 if dof > 0 else 0.0)
    return {
        "rounds": k,
        "calls": calls,
        "mean": grand_mean,
        "ci_low": lo,
        "ci_high": hi,
        "median": median(r["median"] for r in rounds),
        "p95": median(r["p95"] for r in rounds),
        "within_sd": within_sd,
        "between_sd": between_sd,
        "cv_percent": (100.0 * between_sd / grand_mean) if between_sd is not None else None,
        "min_round_mean": min(means),
        "max_round_mean": max(means),
    }


def ratio_ci(numerators, denominators, level=0.95):
    """Speed-up of B over A from paired per-round means.

    Rounds pair up naturally (every round runs every scheme), so we take the
    ratio inside each round and summarize the log-ratios; this gives a
    geometric-mean ratio and an interval that stays positive.
    Returns (ratio, low, high); low/high are None with fewer than 2 pairs.
    """
    logs = [math.log(b / a) for b, a in zip(numerators, denominators) if a > 0 and b > 0]
    if not logs:
        return None, None, None
    m, lo, hi = mean_ci(logs, level)
    if lo is None:
        return math.exp(m), None, None
    return math.exp(m), math.exp(lo), math.exp(hi)
