"""Locations inside the repository."""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
KEMBENCH = os.path.join(ROOT, "build", "kembench")
RESULTS = os.path.join(ROOT, "results")
PAPER = os.path.join(ROOT, "paper")
WEB = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")

SCHEMES = ["ML-KEM-512", "RSA-2048", "X25519"]
SCHEME_IDS = {"ML-KEM-512": "mlkem512", "RSA-2048": "rsa2048", "X25519": "x25519"}
OPERATIONS = ["keygen", "encaps", "decaps"]
