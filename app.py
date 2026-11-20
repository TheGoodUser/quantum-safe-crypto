#!/usr/bin/env python3
"""
Local web UI for the ML-KEM-512 / RSA-2048 / X25519 demo.

    python3 app.py            (or ./ui.sh)

Opens http://127.0.0.1:8000 in your browser. All cryptography is done by the
./bench binary (liboqs + OpenSSL); this file only connects it to the web page
and serves the benchmark CSVs. Standard library only - nothing to install.
"""
import csv
import json
import os
import subprocess
import sys
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE = os.path.dirname(os.path.abspath(__file__))
BENCH = os.path.join(BASE, "bench")
HOST, PORT = "127.0.0.1", 8000
MAX_TEXT_BYTES = 20000
ORDER = ["ML-KEM-512", "RSA-2048", "X25519"]

SESSIONS = {}          # session id -> data from the encrypt step (secret keys stay here)
LOCK = threading.Lock()


def run_bench(args, stdin_text):
    p = subprocess.run([BENCH] + args, input=stdin_text.encode("utf-8"),
                       capture_output=True, timeout=120, cwd=BASE)
    if p.returncode != 0:
        raise RuntimeError("bench failed: " + p.stderr.decode("utf-8", "replace").strip())
    return json.loads(p.stdout.decode("utf-8"))


def api_encrypt(body):
    text = body.get("text", "")
    if not text.strip():
        text = "I AM PLAIN TEXT"
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("Text is too long (limit %d bytes)." % MAX_TEXT_BYTES)
    out = run_bench(["encrypt-json"], text)
    sid = uuid.uuid4().hex
    with LOCK:
        SESSIONS[sid] = out
        while len(SESSIONS) > 20:                      # keep memory bounded
            SESSIONS.pop(next(iter(SESSIONS)))
    public = []
    for s in out["schemes"]:
        s = dict(s)
        s.pop("sk")                                    # secret keys never reach the browser
        s["wire_bytes"] = sum(len(s[k]) // 2 for k in ("kem_ct", "nonce", "ct", "auth_tag"))
        public.append(s)
    return {"session": sid, "plaintext": text, "schemes": public}


def api_decrypt(body):
    with LOCK:
        enc = SESSIONS.get(body.get("session", ""))
    if enc is None:
        raise ValueError("Unknown session - press Encrypt first.")
    lines = "".join("%s %s %s %s %s %s\n" % (s["id"], s["sk"], s["kem_ct"], s["nonce"], s["ct"], s["auth_tag"])
                    for s in enc["schemes"])
    out = run_bench(["decrypt-json"], lines)
    by_id = {s["id"]: s for s in enc["schemes"]}
    original = bytes.fromhex(enc["plaintext_hex"])
    results = []
    for r in out["results"]:
        rec = bytes.fromhex(r["plaintext_hex"])
        results.append({
            "id": r["id"],
            "recovered": rec.decode("utf-8", "replace"),
            "secret": r["secret"],
            "secret_ok": r["secret"] == by_id[r["id"]]["secret"],
            "tag_ok": r["tag_ok"],
            "ok": r["tag_ok"] and rec == original,
            "kem_us": r["kem_us"],
            "aes_us": r["aes_us"],
        })
    return {"results": results}


def read_csv(name):
    with open(os.path.join(BASE, name), newline="") as f:
        return list(csv.DictReader(f))


def api_benchmark():
    try:
        res, siz, mem = read_csv("results.csv"), read_csv("sizes.csv"), read_csv("memory.csv")
    except FileNotFoundError as e:
        raise ValueError("Missing %s - run ./run.sh once to create the benchmark CSV files." % e.filename)
    timing = {a: {} for a in ORDER}
    for r in res:
        timing[r["algorithm"]][r["operation"]] = {
            "mean": float(r["mean_us"]), "median": float(r["median_us"]),
            "p95": float(r["p95_us"]), "std": float(r["stddev_us"]), "n": int(r["iterations"])}
    sizes = {r["algorithm"]: {"pk": int(r["public_key_bytes"]), "sk": int(r["secret_key_bytes"]),
                              "ct": int(r["ciphertext_bytes"])} for r in siz}
    rss = {r["algorithm"]: int(r["peak_rss_kb"]) for r in mem}
    base = rss.get("baseline", 0)
    key = {"ML-KEM-512": "kyber", "RSA-2048": "rsa", "X25519": "x25519"}   # names used in memory.csv
    memory = {a: (rss[key[a]] - base if key[a] in rss else None) for a in ORDER}
    return {"order": ORDER, "timing": timing, "sizes": sizes, "memory": memory, "baseline_kb": base}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):          # keep the terminal quiet
        pass

    def _send(self, code, payload, ctype="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            with open(os.path.join(BASE, "ui.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif self.path == "/api/benchmark":
            try:
                self._send(200, api_benchmark())
            except Exception as e:
                self._send(400, {"error": str(e)})
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            body = json.loads(self.rfile.read(n) or b"{}")
            if self.path == "/api/encrypt":
                self._send(200, api_encrypt(body))
            elif self.path == "/api/decrypt":
                self._send(200, api_decrypt(body))
            else:
                self._send(404, {"error": "not found"})
        except Exception as e:
            self._send(400, {"error": str(e)})


def main():
    if not os.path.exists(BENCH):
        sys.exit("The ./bench program is missing. Build it first with ./run.sh (or ./ui.sh).")
    server = None
    for port in range(PORT, PORT + 10):
        try:
            server = ThreadingHTTPServer((HOST, port), Handler)
            break
        except OSError:
            continue
    if server is None:
        sys.exit("No free port between %d and %d." % (PORT, PORT + 9))
    url = "http://%s:%d" % (HOST, server.server_address[1])
    print("PQC demo UI running at %s   (press Ctrl+C to stop)" % url)
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
