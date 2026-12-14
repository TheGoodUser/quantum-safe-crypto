"""Record the machine and software a run was made on.

Everything here is best effort: a missing file or tool just leaves the field
empty. The result is stored as environment.json next to the measurements and
is what the paper's platform table is generated from.
"""
import datetime
import os
import platform
import re
import shutil
import subprocess

from . import paths


def _read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def _run(cmd):
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
        return out.stdout.strip() if out.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def cpu_model():
    m = re.search(r"^model name\s*:\s*(.+)$", _read("/proc/cpuinfo"), re.M)
    return re.sub(r"\s+", " ", m.group(1)).strip() if m else platform.processor()


def short_cpu_name(model):
    """'13th Gen Intel(R) Core(TM) i5-13420H' -> 'i5-13420H'."""
    m = re.search(r"(i[3579]-\w+|Ryzen \d+ \w+|Core Ultra \d+ \w+|Xeon\S* \S+|EPYC \S+)", model)
    if m:
        return m.group(1).replace(" ", "-")
    return re.sub(r"[^A-Za-z0-9]+", "-", model)[:24].strip("-") or "unknown-cpu"


def is_wsl():
    return "microsoft" in _read("/proc/version").lower()


def os_name():
    m = re.search(r'^PRETTY_NAME="?([^"\n]+)"?', _read("/etc/os-release"), re.M)
    return m.group(1) if m else platform.platform()


def memory_gib():
    m = re.search(r"^MemTotal:\s+(\d+) kB", _read("/proc/meminfo"), re.M)
    return round(int(m.group(1)) / 1024 / 1024, 1) if m else None


def gpu_name():
    # Not used by the benchmark (it is CPU-only); recorded so readers know.
    for exe in ("nvidia-smi", "/usr/lib/wsl/lib/nvidia-smi"):
        if shutil.which(exe) or os.path.exists(exe):
            out = _run([exe, "--query-gpu=name", "--format=csv,noheader"])
            if out:
                return out.splitlines()[0].strip()
    return ""


def governor():
    return _read("/sys/devices/system/cpu/cpu0/cpufreq/scaling_governor").strip()


def compiler_version():
    first = _run(["g++", "--version"]).splitlines()
    return first[0] if first else ""


def kembench_info():
    """Versions and CPU features as reported by the built program."""
    info = {}
    out = _run([paths.KEMBENCH, "info"])
    for line in out.splitlines():
        parts = line.split(",", 2)
        if len(parts) == 3 and parts[0] == "I":
            info[parts[1]] = parts[2]
    return info


def git_commit():
    return _run(["git", "-C", paths.ROOT, "rev-parse", "--short", "HEAD"])


def collect(note="", pin_core=None):
    model = cpu_model()
    return {
        "recorded_at": datetime.datetime.now().astimezone().isoformat(timespec="seconds"),
        "cpu_model": model,
        "cpu_short": short_cpu_name(model),
        "logical_cpus": os.cpu_count(),
        "memory_gib": memory_gib(),
        "gpu": gpu_name(),
        "os": os_name(),
        "kernel": platform.release(),
        "wsl": is_wsl(),
        "cpu_governor": governor(),
        "compiler": compiler_version(),
        "python": platform.python_version(),
        "kembench": kembench_info(),
        "git_commit": git_commit(),
        "pinned_core": pin_core,
        "note": note,
    }
