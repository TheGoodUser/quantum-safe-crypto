"""Running the benchmark for several rounds.

In every round each scheme (and the empty baseline) runs in its own new
process. The order of the four processes is shuffled from round to round so
that slow drifts - the laptop warming up, a background task starting - do not
always hit the same scheme. The shuffle seed is stored with the results.
"""
import datetime
import json
import os
import random
import shutil
import subprocess
import sys
import time

from . import environment, paths, results

BENCH_IDS = ["baseline", "mlkem512", "rsa2048", "x25519"]


def ensure_built(quiet=False):
    """Build build/kembench with make if it is missing or older than a source."""
    src_dir = os.path.join(paths.ROOT, "src")
    newest = max(os.path.getmtime(os.path.join(src_dir, f)) for f in os.listdir(src_dir))
    if os.path.exists(paths.KEMBENCH) and os.path.getmtime(paths.KEMBENCH) >= newest:
        return
    if not quiet:
        print("Building kembench ...")
    proc = subprocess.run(["make", "-C", paths.ROOT, "-j4"],
                          stdout=subprocess.DEVNULL if quiet else None)
    if proc.returncode != 0:
        sys.exit("Build failed. Run ./qsbench doctor to see what is missing.")


def _command(bench_id, scale, pin_core):
    cmd = [paths.KEMBENCH, "bench", bench_id]
    if scale != 1.0:
        cmd += ["--scale", str(scale)]
    if pin_core is not None:
        if not shutil.which("taskset"):
            sys.exit("--pin needs the 'taskset' tool (package util-linux).")
        cmd = ["taskset", "-c", str(pin_core)] + cmd
    return cmd


def default_run_name(env, rounds):
    day = datetime.date.today().isoformat()
    return "%s_%s_%dr" % (day, env["cpu_short"], rounds)


def run(rounds=20, scale=1.0, pin_core=None, name=None, note="", seed=None, pause=0.0,
        progress=None):
    """Run the benchmark and return the path of the new results directory.

    `progress(done, total, message)` is called after every process, if given
    (the web UI uses it)."""
    ensure_built()
    env = environment.collect(note=note, pin_core=pin_core)
    seed = seed if seed is not None else random.SystemRandom().randrange(2**31)
    env.update({"rounds_requested": rounds, "iteration_scale": scale, "shuffle_seed": seed})

    run_dir = os.path.join(paths.RESULTS, name or default_run_name(env, rounds))
    if os.path.exists(run_dir):
        run_dir += time.strftime("_%H%M%S")
    raw_dir = os.path.join(run_dir, "raw")
    os.makedirs(raw_dir)

    rng = random.Random(seed)
    total = rounds * len(BENCH_IDS)
    done = 0
    started = time.time()
    completed = 0
    try:
        for r in range(1, rounds + 1):
            order = BENCH_IDS[:]
            rng.shuffle(order)
            chunks = []
            for bench_id in order:
                proc = subprocess.run(_command(bench_id, scale, pin_core),
                                      capture_output=True, text=True)
                if proc.returncode != 0:
                    raise RuntimeError("kembench %s failed: %s" % (bench_id, proc.stderr.strip()))
                chunks.append("# %s\n%s" % (bench_id, proc.stdout))
                done += 1
                if progress:
                    progress(done, total, "round %d/%d: %s" % (r, rounds, bench_id))
            with open(os.path.join(raw_dir, "round_%03d.txt" % r), "w") as f:
                f.write("".join(chunks))
            completed = r
            elapsed = time.time() - started
            eta = elapsed / r * (rounds - r)
            print("  round %3d/%d done  (order: %s)  elapsed %4.0fs, about %3.0fs left"
                  % (r, rounds, " ".join(order), elapsed, eta), flush=True)
            if pause:
                time.sleep(pause)
    except KeyboardInterrupt:
        print("\nInterrupted - keeping the %d complete round(s)." % completed)
        if completed == 0:
            shutil.rmtree(run_dir)
            sys.exit(1)

    env["rounds_completed"] = completed
    env["duration_s"] = round(time.time() - started, 1)
    with open(os.path.join(run_dir, "environment.json"), "w") as f:
        json.dump(env, f, indent=2)
    results.summarize_run(run_dir)
    return run_dir
