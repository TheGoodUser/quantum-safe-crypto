"""Sanity check against `openssl speed` on the same machine.

openssl speed calls the low-level primitives in a tight loop, so it should
be somewhat faster than our harness, which goes through the general EVP
interface and creates a context for every call. A large gap would point to a
problem in our measurement; a small, consistent one is the EVP overhead.
"""
import os
import re
import subprocess

from . import results


def _speed(seconds):
    cmd = ["openssl", "speed", "-seconds", str(seconds), "-mr", "rsa2048", "ecdhx25519"]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=seconds * 20 + 60)
    rows = []
    for line in out.stdout.splitlines():
        f = line.strip().split(":")
        if f[0] == "+F2" and len(f) >= 5:  # RSA: bits, then ops/s columns
            nums = [float(x) for x in f[3:]]
            if len(nums) >= 4 and nums[2] > 0 and nums[3] > 0:  # 3.5+: sign, verify, encrypt, decrypt
                pub, priv, kind = nums[2], nums[3], ("encrypt", "decrypt")
            elif nums[0] > 0 and nums[1] > 0:  # OpenSSL 3.0-3.4: sign, verify
                pub, priv, kind = nums[1], nums[0], ("verify", "sign")
            else:
                continue
            rows.append(("RSA-2048", "public-key op (%s)" % kind[0], "encaps", pub))
            rows.append(("RSA-2048", "private-key op (%s)" % kind[1], "decaps", priv))
        elif f[0] == "+F5" and len(f) >= 5 and f[2] == "253" and float(f[3]) > 0:  # ECDH over X25519
            rows.append(("X25519", "ECDH derive", "decaps", float(f[3])))
    if not rows:
        raise RuntimeError("could not read the output of: " + " ".join(cmd))
    return rows


def run(run_dir, seconds=3):
    data = results.load_run(run_dir)
    out = []
    for alg, label, our_op, ops in _speed(seconds):
        ours = data["timing"][alg][our_op]["mean"]
        theirs = 1e6 / ops
        out.append({"algorithm": alg, "openssl_speed_operation": label,
                    "openssl_us_per_op": theirs, "our_operation": our_op, "our_mean_us": ours,
                    "ours_over_openssl": ours / theirs})
    version = subprocess.run(["openssl", "version"], capture_output=True, text=True).stdout.strip()
    results.write_csv(os.path.join(run_dir, "crosscheck.csv"),
                      ["algorithm", "openssl_speed_operation", "openssl_us_per_op",
                       "our_operation", "our_mean_us", "ours_over_openssl"], out)
    with open(os.path.join(run_dir, "crosscheck.csv"), "a") as f:
        f.write("# %s, openssl speed -seconds %d\n" % (re.sub(r"\s+", " ", version), seconds))
    return out
