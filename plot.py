import pandas as pd
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

r = pd.read_csv("results.csv")
s = pd.read_csv("sizes.csv")
m = pd.read_csv("memory.csv")

# 1. Timing (log scale, because RSA keygen is orders of magnitude slower)
p = r.pivot(index="operation", columns="algorithm", values="mean_us").loc[["keygen", "encaps", "decaps"]]
ax = p.plot(kind="bar", logy=True, figsize=(7, 4))
ax.set_ylabel("Mean time per operation (µs, log scale)")
ax.set_xlabel("")
ax.set_title("Key generation, encapsulation, decapsulation")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("fig_timing.png", dpi=200)
plt.close()

# 2. Sizes
sz = s.set_index("algorithm")[["public_key_bytes", "secret_key_bytes", "ciphertext_bytes"]]
ax = sz.plot(kind="bar", figsize=(7, 4))
ax.set_ylabel("Bytes")
ax.set_xlabel("")
ax.set_title("Key and ciphertext sizes")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("fig_sizes.png", dpi=200)
plt.close()

# 3. Memory, baseline subtracted
base = m.loc[m.algorithm == "baseline", "peak_rss_kb"].iloc[0]
m2 = m[m.algorithm != "baseline"].copy()
m2["extra_kb"] = m2.peak_rss_kb - base
print(m2)
ax = m2.set_index("algorithm")["extra_kb"].plot(kind="bar", figsize=(6, 4))
ax.set_ylabel("Peak memory above baseline (KB)")
ax.set_xlabel("")
ax.set_title("Memory usage")
plt.xticks(rotation=0)
plt.tight_layout()
plt.savefig("fig_memory.png", dpi=200)
print("Saved fig_timing.png, fig_sizes.png, fig_memory.png")
