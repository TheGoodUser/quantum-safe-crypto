# quantum-safe-crypto

Benchmarks of the post-quantum key encapsulation mechanism **ML-KEM-512** (FIPS 203,
formerly Kyber-512) against **RSA-2048 (OAEP, SHA-256)** and **X25519**, with a
terminal walkthrough and a browser interface that encrypt and decrypt a message with
all three.

This repository is the artifact for the paper *Measuring the Cost of Quantum-Resistant
Key Establishment: ML-KEM-512 Compared with RSA-2048 and X25519* (Roy, Rao and Massey).
Every number, table and figure in the paper is produced by `./qsbench paper` from the
result files stored under [`results/`](results).

- **Benchmark.** Key generation, encapsulation and decapsulation time, key and ciphertext
  sizes and peak memory. The measurement is repeated in independent rounds (20 by
  default) and reported with 95% confidence intervals.
- **Terminal demo.** Hybrid encryption (KEM + AES-256-GCM) of your own text with each
  scheme, step by step.
- **Web UI.** The same in a browser: see the encrypted packets, tamper with one, decrypt,
  then explore the benchmark results.

These are performance measurements, not a security evaluation. Only ML-KEM-512 is
quantum-resistant; RSA-2048 and X25519 are not.

## Quick start

You need Linux. On Windows use WSL2 with Ubuntu (see
[docs/INSTALL.md](docs/INSTALL.md) for a step-by-step guide that assumes no prior
experience). In an Ubuntu terminal, inside this folder:

```bash
bash setup.sh
```

This installs the compiler and libraries, builds liboqs 0.16.0 into `third_party/`,
creates a Python environment in `.venv/`, compiles the program and runs its self-test.
It takes a few minutes the first time and can be run again safely.

Then:

```bash
./qsbench doctor      # check the installation
./qsbench demo        # encrypt and decrypt a message in the terminal
./qsbench run         # the benchmark: 20 rounds, about 3 minutes
./qsbench ui          # browser interface at http://127.0.0.1:8000
```

## Commands

| Command | What it does |
|---|---|
| `./qsbench doctor` | Checks the tools and libraries and says how to fix anything missing |
| `./qsbench test` | Runs the C++ self-test and the Python unit tests |
| `./qsbench run` | Measures; options: `--rounds N`, `--pin CORE`, `--note TEXT`, `--quick` |
| `./qsbench show [RUN]` | Prints the tables of a run (default: the newest) |
| `./qsbench list` | Lists the stored runs |
| `./qsbench figures [RUN]` | Redraws the figures of a run |
| `./qsbench paper [RUN]` | Writes the paper's numbers, tables and figures from a run, then builds `paper/main.pdf` |
| `./qsbench demo [--pause] [text]` | Terminal walkthrough; `--pause` waits after each scheme |
| `./qsbench ui` | Starts the web interface (`--port`, `--no-browser`) |
| `./qsbench all` | `doctor`, `test`, `run` and `paper`, one after the other |

`./qsbench run --quick` makes three short rounds to check that everything works. Do not
use quick runs for reported results.

## How the measurement works

In every round each scheme, and an empty baseline process, runs in a fresh process; the
order of the four processes is shuffled from round to round. Inside a process, a warm-up
of one tenth of the iterations is discarded and then each call is timed on its own with
`std::chrono::steady_clock`. Per round and per operation the program reports the mean,
median, nearest-rank 95th percentile and sample standard deviation.

Calls within one process are not independent, so the confidence interval of the mean
uses the **round means** as the sample (Student t, R - 1 degrees of freedom). Speed-ups
are the geometric mean of the per-round ratios. The details, with formulas, are in
[docs/METHODOLOGY.md](docs/METHODOLOGY.md).

| Scheme | Iterations per round (keygen / encaps / decaps) |
|---|---|
| ML-KEM-512 | 20,000 / 20,000 / 20,000 |
| RSA-2048 | 20 / 5,000 / 500 |
| X25519 | 5,000 / 5,000 / 5,000 |

RSA and X25519 are not KEMs, so they are wrapped: RSA-2048 encrypts a fresh random
32-byte secret with OAEP; X25519 generates an ephemeral key pair, runs ECDH against the
receiver's key and sends the ephemeral public key as the "ciphertext".

## Results

Each run is a folder under `results/`:

```
results/2026-12-20_i5-13450HX_20r/
  environment.json   CPU, OS, WSL, compiler, library versions, settings
  raw/round_NNN.txt  exactly what the program printed in each round
  rounds.csv         one row per round, scheme and operation
  summary.csv        the rounds combined: mean, 95% CI, median, p95, CV
  speedups.csv       ML-KEM-512 against RSA-2048 and X25519, with CIs
  sizes.csv          key and ciphertext sizes (bytes)
  memory.csv         peak RSS (median over rounds)
  crosscheck.csv     the same machine measured with `openssl speed`
  figures/           PNG and PDF charts
  summary.md         the tables as text
```

`results/reference_i5-13420H_single-run` holds the single run made with version 1 of
the code on an Intel Core i5-13420H laptop under WSL2. It is kept as the second machine
in the paper's reproducibility table. Its mean times were:

| Scheme | KeyGen (µs) | Encaps (µs) | Decaps (µs) | Public key (B) | Secret key (B) | Ciphertext (B) |
|---|---:|---:|---:|---:|---:|---:|
| ML-KEM-512 | 8.41 | 14.3 | 13.7 | 800 | 1,632 | 768 |
| RSA-2048 | 171,251 | 23.3 | 581 | 294 | 1,193 | 256 |
| X25519 | 39.8 | 77.4 | 40.2 | 32 | 32 | 32 |

Timings depend strongly on the processor, its power settings, the compiler and the
library versions; run the benchmark yourself rather than reusing these numbers.

## Getting reliable numbers

- Plug the laptop in and choose the "Best performance" power mode in Windows.
- Close other programs, browsers in particular.
- Use the default 20 rounds or more (`--rounds 30`).
- Optionally pin to one core: `./qsbench run --pin 2`. Under WSL2 the mapping to physical
  cores is not under your control, so the paper reports unpinned runs.
- Record anything unusual with `--note "..."`; it is stored in `environment.json`.

## The demo and the web UI

A KEM only agrees on a 32-byte shared secret. To encrypt text, the demo and the UI use
the usual hybrid construction for all three schemes: the AES-256 key is
`SHA-256("PQC-DEMO-AES256-KEY" || shared secret)` and the text is encrypted with
AES-256-GCM under a random 12-byte nonce. The receiver recomputes the secret, derives the
same key, verifies the tag and decrypts. Hashing the secret directly is a simplification
for the demonstration; a real protocol would use HKDF.

In the web UI the receivers' secret keys stay in the local server process and are never
sent to the page. The server listens on 127.0.0.1 only. Demo timings are single cold
calls and must not be compared with the benchmark.

## Project layout

```
src/           C++17 program (kembench): the three schemes behind one Kem interface,
               benchmark, terminal demo, web back end, self-test
python/qsbench Python command-line tool (standard library; matplotlib for figures),
               web server and page (python/qsbench/web/index.html)
tests/         Python unit tests
paper/         LaTeX source of the paper; generated/ and figures/ are written by qsbench
results/       measurement runs
docs/          installation guide and methodology
setup.sh       one-time set-up
qsbench        command-line entry point
Makefile       builds build/kembench (used by setup.sh and qsbench)
```

The program can also be used directly, e.g. `build/kembench bench mlkem512`,
`build/kembench selftest` or `build/kembench info`.

## Citing

See [CITATION.cff](CITATION.cff). The code is released under the MIT license.

## Contact

Questions and problems: open an issue on
[GitHub](https://github.com/TheGoodUser/quantum-safe-crypto/issues). If you change the
benchmark code, please rerun the benchmark and keep the generated `environment.json`
with any results you report.
