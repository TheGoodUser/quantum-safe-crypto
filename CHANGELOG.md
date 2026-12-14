# Changelog

## 2.0.0 (December 2026)

Measurement
- The benchmark is now repeated in rounds (20 by default). Each round starts every
  scheme in a fresh process, in shuffled order, and the results report a 95%
  confidence interval of the mean computed from the round means.
- Speed-ups are computed per round and reported as a geometric mean with a
  confidence interval.
- p95 now uses the nearest-rank rule and the standard deviation is the sample
  form (N-1). Version 1 used index floor(0.95 N) and the population form.
- Peak memory is read from VmHWM. getrusage() reported the parent's peak when the
  benchmark was started from Python.
- The RSA secret is now a fresh random value per encapsulation (was fixed).
- New: cross-check against `openssl speed`, machine/software record
  (environment.json), optional core pinning (`--pin`).

Code
- bench.cpp split into modules under src/ behind one `Kem` interface, used by the
  benchmark, the demo and the web back end alike.
- New self-test (`kembench selftest`) and Python unit tests.
- run.sh, demo.sh, ui.sh, plot.py and app.py replaced by one command, `./qsbench`.
- `./setup.sh` installs everything, including liboqs, into the project folder.
- `./qsbench paper` writes every number, table and figure of the paper.

Web UI
- Shows confidence intervals, per-round stability and the platform of the run.
- Choose which stored run to display; start a quick benchmark from the page.
- Tamper with a packet before decrypting to see the attack being detected.

## 1.0.0 (November 2026)

First version: single-run benchmark, terminal demo and browser UI.
