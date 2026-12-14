"""Command-line interface: ./qsbench <command> [options]

Run ./qsbench with no arguments for the list of commands.
"""
import argparse
import importlib.util
import os
import shutil
import subprocess
import sys

from . import __version__, paths, report, results, runner


def cmd_doctor(args):
    """Check that everything needed is installed, and say how to fix what is not."""
    ok = True

    def item(good, label, fix=""):
        nonlocal ok
        print("  [%s] %s" % ("ok" if good else "!!", label))
        if not good and fix:
            print("       fix: %s" % fix)
        ok = ok and good

    print("Checking the tools qsbench needs:\n")
    item(sys.version_info >= (3, 8), "Python %s (3.8 or newer)" % sys.version.split()[0])
    item(bool(shutil.which("g++")), "C++ compiler (g++)", "sudo apt install build-essential")
    item(bool(shutil.which("make")), "make", "sudo apt install build-essential")
    item(os.path.exists("/usr/include/openssl/evp.h"), "OpenSSL development headers",
         "sudo apt install libssl-dev")
    oqs = [p for p in (os.path.join(paths.ROOT, "third_party", "oqs"),
                       os.path.expanduser("~/oqs"))
           if os.path.exists(os.path.join(p, "include", "oqs", "oqs.h"))]
    item(bool(oqs), "liboqs (%s)" % (oqs[0] if oqs else "not found"), "./setup.sh")
    item(os.path.exists(paths.KEMBENCH), "build/kembench", "./qsbench build")
    has_mpl = importlib.util.find_spec("matplotlib") is not None
    print("  [%s] matplotlib (only for figures)" % ("ok" if has_mpl else "--"))
    if not has_mpl:
        print("       fix: ./setup.sh  (or: python3 -m pip install --user matplotlib numpy)")
    print("  [%s] pdflatex (only to rebuild the paper PDF)"
          % ("ok" if shutil.which("pdflatex") else "--"))
    print("  [%s] taskset (only for --pin)" % ("ok" if shutil.which("taskset") else "--"))
    if os.path.exists(paths.KEMBENCH):
        print("\nkembench reports:")
        subprocess.run([paths.KEMBENCH, "info"])
    print("\n" + ("Everything required is in place." if ok else
                  "Something required is missing; see the 'fix' lines above."))
    return 0 if ok else 1


def cmd_build(args):
    runner.ensure_built()
    print("build/kembench is up to date.")
    return 0


def cmd_test(args):
    runner.ensure_built()
    rc = subprocess.run([paths.KEMBENCH, "selftest"]).returncode
    rc |= subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"],
                         cwd=paths.ROOT).returncode
    print("\nAll tests passed." if rc == 0 else "\nSome tests FAILED.")
    return rc


def _finish_run(run_dir, figures=True, crosscheck=True):
    if crosscheck and shutil.which("openssl"):
        try:
            from . import crosscheck as cc
            print("Cross-checking with 'openssl speed' (about 20 s) ...")
            cc.run(run_dir)
        except Exception as e:  # the cross-check is optional
            print("  skipped: %s" % e)
    if figures:
        try:
            from . import figures as fg
            fg.make_figures(run_dir)
        except SystemExit as e:
            print("  figures skipped: %s" % e)
    report.write_markdown(run_dir)
    print("\n" + report.text_summary(run_dir))
    print("\nResults saved in %s" % os.path.relpath(run_dir))


def cmd_run(args):
    rounds = 3 if args.quick else args.rounds
    scale = 0.2 if args.quick else args.scale
    print("Running %d round(s); each round starts every scheme in a fresh process." % rounds)
    if not args.quick:
        print("Tip: close other programs and keep the laptop plugged in. Ctrl+C stops early "
              "and keeps finished rounds.\n")
    run_dir = runner.run(rounds=rounds, scale=scale, pin_core=args.pin, name=args.name,
                         note=args.note, seed=args.seed)
    _finish_run(run_dir, figures=not args.no_figures, crosscheck=not args.no_crosscheck)
    return 0


def cmd_show(args):
    print(report.text_summary(results.resolve_run(args.run)))
    return 0


def cmd_list(args):
    runs = results.list_runs()
    if not runs:
        print("No results yet. Run ./qsbench run")
    for name in runs:
        env = results.load_environment(os.path.join(paths.RESULTS, name))
        print("%-45s %-35s rounds=%s%s" % (name, env.get("cpu_model", "")[:35],
                                           env.get("rounds_completed", "?"),
                                           "  (reference)" if env.get("reference") else ""))
    return 0


def cmd_figures(args):
    from . import figures
    run_dir = results.resolve_run(args.run)
    print("Figures written to %s" % os.path.relpath(figures.make_figures(run_dir)))
    return 0


def cmd_paper(args):
    from . import paper
    run_dir = results.resolve_run(args.run)
    compare = results.resolve_run(args.compare) if args.compare else paper.default_comparison()
    paper.export(run_dir, compare)
    if not args.no_pdf:
        paper.build_pdf()
    return 0


def cmd_demo(args):
    runner.ensure_built(quiet=True)
    os.execv(paths.KEMBENCH, [paths.KEMBENCH, "demo"] + args.rest)


def cmd_ui(args):
    from . import server
    runner.ensure_built()
    server.serve(port=args.port, open_browser=not args.no_browser)
    return 0


def cmd_all(args):
    """The whole pipeline in one go: check, build, test, measure, figures, paper tables."""
    if cmd_doctor(args) != 0:
        return 1
    if cmd_test(args) != 0:
        return 1
    args.quick, args.scale, args.name, args.note, args.seed = False, 1.0, None, args.note, None
    args.no_figures = args.no_crosscheck = False
    cmd_run(args)
    args.run, args.compare, args.no_pdf = None, None, False
    return cmd_paper(args)


def build_parser():
    p = argparse.ArgumentParser(
        prog="qsbench",
        description="Benchmark ML-KEM-512 against RSA-2048 and X25519, with a terminal demo "
                    "and a browser UI.",
        epilog="Typical use:  ./qsbench doctor   ./qsbench run   ./qsbench ui")
    p.add_argument("--version", action="version", version="qsbench " + __version__)
    sub = p.add_subparsers(dest="command", metavar="<command>")

    sub.add_parser("doctor", help="check that the required tools are installed")
    sub.add_parser("build", help="compile build/kembench")
    sub.add_parser("test", help="run the self-test and the unit tests")

    def run_options(sp):
        sp.add_argument("--rounds", type=int, default=20,
                        help="number of rounds (default 20, about 3 minutes)")
        sp.add_argument("--pin", type=int, metavar="CORE",
                        help="pin every process to this CPU core with taskset")
        sp.add_argument("--note", default="",
                        help="free text stored with the results, e.g. 'on AC power'")

    r = sub.add_parser("run", help="run the benchmark for several rounds")
    run_options(r)
    r.add_argument("--quick", action="store_true",
                   help="3 short rounds, to check that everything works (not for the paper)")
    r.add_argument("--scale", type=float, default=1.0,
                   help="multiply the iterations per round (default 1.0)")
    r.add_argument("--name", help="name of the results folder (default: date_cpu_rounds)")
    r.add_argument("--seed", type=int, help="seed for the order shuffle (default: random)")
    r.add_argument("--no-figures", action="store_true")
    r.add_argument("--no-crosscheck", action="store_true", help="skip 'openssl speed'")

    for name, text in (("show", "print the tables of a run (default: the newest)"),
                       ("figures", "redraw the figures of a run")):
        sp = sub.add_parser(name, help=text)
        sp.add_argument("run", nargs="?", help="results folder name or path")
    sub.add_parser("list", help="list the stored runs")

    pp = sub.add_parser("paper", help="write the paper's tables and figures from a run")
    pp.add_argument("run", nargs="?", help="results folder (default: the newest)")
    pp.add_argument("--compare", help="second run for the cross-machine table "
                                      "(default: the shipped reference run)")
    pp.add_argument("--no-pdf", action="store_true", help="do not run pdflatex")

    d = sub.add_parser("demo", help="terminal encrypt/decrypt walkthrough")
    d.add_argument("rest", nargs=argparse.REMAINDER,
                   help="[--pause] [--no-color] [text ...]")

    u = sub.add_parser("ui", help="start the browser interface")
    u.add_argument("--port", type=int, default=8000)
    u.add_argument("--no-browser", action="store_true", help="do not open a browser window")

    a = sub.add_parser("all", help="doctor + test + run + paper, one after the other")
    run_options(a)
    return p


COMMANDS = {"doctor": cmd_doctor, "build": cmd_build, "test": cmd_test, "run": cmd_run,
            "show": cmd_show, "list": cmd_list, "figures": cmd_figures, "paper": cmd_paper,
            "demo": cmd_demo, "ui": cmd_ui, "all": cmd_all}


def main(argv=None):
    parser = build_parser()
    argv = sys.argv[1:] if argv is None else argv
    if argv[:1] == ["help"]:
        parser.print_help()
        return 0
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help()
        return 0
    try:
        return COMMANDS[args.command](args) or 0
    except FileNotFoundError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        return 130
