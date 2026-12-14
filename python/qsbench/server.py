"""Local web server behind the browser UI (standard library only).

All cryptography is done by build/kembench; this module passes data between
it and the page, keeps the receivers' secret keys in memory so they never
reach the browser, and serves the stored benchmark results.

It listens on 127.0.0.1 only.
"""
import json
import os
import subprocess
import sys
import threading
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from . import paths, results, runner

DEFAULT_TEXT = "I AM PLAIN TEXT"
MAX_TEXT_BYTES = 20000
MAX_SESSIONS = 20
TAMPER_FIELDS = ("kem_ct", "ct", "auth_tag")

_sessions = {}  # session id -> output of the encrypt step, including secret keys
_lock = threading.Lock()
_job = {"running": False, "done": 0, "total": 0, "message": "", "run": None, "error": None}


def call_kembench(command, stdin_text):
    proc = subprocess.run([paths.KEMBENCH, command], input=stdin_text.encode("utf-8"),
                          capture_output=True, timeout=120, cwd=paths.ROOT)
    if proc.returncode != 0:
        raise RuntimeError("kembench failed: " + proc.stderr.decode("utf-8", "replace").strip())
    return json.loads(proc.stdout.decode("utf-8"))


def api_encrypt(body):
    text = body.get("text", "")
    if not text.strip():
        text = DEFAULT_TEXT
    if len(text.encode("utf-8")) > MAX_TEXT_BYTES:
        raise ValueError("The text is too long (limit %d bytes)." % MAX_TEXT_BYTES)
    out = call_kembench("encrypt-json", text)
    session = uuid.uuid4().hex
    with _lock:
        _sessions[session] = out
        while len(_sessions) > MAX_SESSIONS:
            _sessions.pop(next(iter(_sessions)))
    schemes = []
    for s in out["schemes"]:
        s = {k: v for k, v in s.items() if k != "sk"}  # secret keys stay here
        s["wire_bytes"] = sum(len(s[k]) // 2 for k in ("kem_ct", "nonce", "ct", "auth_tag"))
        schemes.append(s)
    return {"session": session, "plaintext": text, "schemes": schemes}


def _flip_one_bit(hex_str):
    if not hex_str:
        return hex_str
    i = len(hex_str) // 2 & ~1  # a byte in the middle
    return hex_str[:i] + "%02x" % (int(hex_str[i:i + 2], 16) ^ 0x01) + hex_str[i + 2:]


def api_decrypt(body):
    with _lock:
        enc = _sessions.get(body.get("session", ""))
    if enc is None:
        raise ValueError("Unknown or expired session - press Encrypt first.")
    tamper = body.get("tamper") or {}  # {scheme id: field name}, to show what an attack does
    lines = []
    for s in enc["schemes"]:
        fields = {k: s[k] for k in ("sk", "kem_ct", "nonce", "ct", "auth_tag")}
        field = tamper.get(s["id"])
        if field in TAMPER_FIELDS:
            fields[field] = _flip_one_bit(fields[field])
        lines.append(" ".join([s["id"], fields["sk"], fields["kem_ct"], fields["nonce"],
                               fields["ct"] or "-", fields["auth_tag"]]))
    out = call_kembench("decrypt-json", "\n".join(lines) + "\n")
    by_id = {s["id"]: s for s in enc["schemes"]}
    original = bytes.fromhex(enc["plaintext_hex"])
    decoded = []
    for r in out["results"]:
        recovered = bytes.fromhex(r["plaintext_hex"])
        decoded.append({
            "id": r["id"],
            "tampered": tamper.get(r["id"]) if tamper.get(r["id"]) in TAMPER_FIELDS else None,
            "recovered": recovered.decode("utf-8", "replace"),
            "secret": r["secret"],
            "secret_ok": r["secret"] == by_id[r["id"]]["secret"],
            "tag_ok": r["tag_ok"],
            "ok": r["tag_ok"] and recovered == original,
            "kem_us": r["kem_us"],
            "aes_us": r["aes_us"],
        })
    return {"results": decoded}


def api_runs():
    out = []
    for name in results.list_runs():
        env = results.load_environment(os.path.join(paths.RESULTS, name))
        out.append({"name": name, "cpu": env.get("cpu_model", ""),
                    "rounds": env.get("rounds_completed"), "reference": bool(env.get("reference")),
                    "recorded_at": env.get("recorded_at", "")})
    return {"runs": out}


def api_benchmark(query):
    name = (query.get("run") or [None])[0]
    try:
        run_dir = results.resolve_run(name)
    except FileNotFoundError:
        raise ValueError("No benchmark results yet. Press 'Run a quick benchmark' below, "
                         "or run ./qsbench run in the terminal.")
    return results.load_run(run_dir)


def _benchmark_job(rounds, quick):
    def progress(done, total, message):
        with _lock:
            _job.update(done=done, total=total, message=message)
    try:
        run_dir = runner.run(rounds=rounds, scale=0.2 if quick else 1.0, progress=progress,
                             note="started from the web UI" + (" (quick)" if quick else ""))
        try:
            from . import figures
            figures.make_figures(run_dir)
        except SystemExit:
            pass
        with _lock:
            _job.update(running=False, run=os.path.basename(run_dir), message="finished")
    except Exception as e:
        with _lock:
            _job.update(running=False, error=str(e), message="failed")


def api_start_benchmark(body):
    quick = bool(body.get("quick", True))
    rounds = max(1, min(int(body.get("rounds", 3 if quick else 20)), 100))
    with _lock:
        if _job["running"]:
            raise ValueError("A benchmark is already running.")
        _job.update(running=True, done=0, total=rounds * len(runner.BENCH_IDS),
                    message="starting", run=None, error=None)
    threading.Thread(target=_benchmark_job, args=(rounds, quick), daemon=True).start()
    return api_job()


def api_job():
    with _lock:
        return dict(_job)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):  # keep the terminal quiet
        pass

    def _send(self, code, payload, content_type="application/json"):
        data = payload if isinstance(payload, bytes) else json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    def _guard(self, fn, *args):
        try:
            self._send(200, fn(*args))
        except Exception as e:
            self._send(400, {"error": str(e)})

    def do_GET(self):
        url = urlparse(self.path)
        if url.path in ("/", "/index.html"):
            with open(os.path.join(paths.WEB, "index.html"), "rb") as f:
                self._send(200, f.read(), "text/html; charset=utf-8")
        elif url.path == "/api/benchmark":
            self._guard(api_benchmark, parse_qs(url.query))
        elif url.path == "/api/runs":
            self._guard(api_runs)
        elif url.path == "/api/job":
            self._guard(api_job)
        else:
            self._send(404, {"error": "not found"})

    def do_POST(self):
        # Only accept requests from our own page (blocks cross-site form posts).
        if self.headers.get("Content-Type", "").split(";")[0] != "application/json":
            self._send(415, {"error": "expected application/json"})
            return
        try:
            length = min(int(self.headers.get("Content-Length", 0)), 1 << 20)
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            self._send(400, {"error": "bad JSON"})
            return
        routes = {"/api/encrypt": api_encrypt, "/api/decrypt": api_decrypt,
                  "/api/benchmark/run": api_start_benchmark}
        fn = routes.get(urlparse(self.path).path)
        if fn:
            self._guard(fn, body)
        else:
            self._send(404, {"error": "not found"})


def serve(host="127.0.0.1", port=8000, open_browser=True):
    if not os.path.exists(paths.KEMBENCH):
        sys.exit("build/kembench is missing. Run ./qsbench build first.")
    server = None
    for p in range(port, port + 10):
        try:
            server = ThreadingHTTPServer((host, p), Handler)
            break
        except OSError:
            continue
    if server is None:
        sys.exit("No free port between %d and %d." % (port, port + 9))
    url = "http://%s:%d" % (host, server.server_address[1])
    print("Web UI running at %s  (open it in your browser; Ctrl+C stops the server)" % url)
    if open_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        server.server_close()
