"""End-to-end test of the web back end. Skipped if kembench is not built."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

from qsbench import paths, server  # noqa: E402


@unittest.skipUnless(os.path.exists(paths.KEMBENCH), "build/kembench not built")
class EncryptDecrypt(unittest.TestCase):
    def test_round_trip(self):
        enc = server.api_encrypt({"text": "héllo, wörld"})
        self.assertEqual([s["id"] for s in enc["schemes"]], ["mlkem512", "rsa2048", "x25519"])
        for s in enc["schemes"]:
            self.assertNotIn("sk", s)  # secret keys must not reach the browser
        dec = server.api_decrypt({"session": enc["session"]})
        for r in dec["results"]:
            self.assertTrue(r["ok"], r["id"])
            self.assertEqual(r["recovered"], "héllo, wörld")

    def test_default_text(self):
        enc = server.api_encrypt({"text": "   "})
        self.assertEqual(enc["plaintext"], server.DEFAULT_TEXT)

    def test_tampering_is_detected(self):
        enc = server.api_encrypt({"text": "attack at dawn"})
        for field in server.TAMPER_FIELDS:
            tamper = {"mlkem512": field, "rsa2048": field, "x25519": field}
            dec = server.api_decrypt({"session": enc["session"], "tamper": tamper})
            for r in dec["results"]:
                self.assertFalse(r["ok"], "%s / %s" % (r["id"], field))
                self.assertEqual(r["tampered"], field)

    def test_unknown_session(self):
        with self.assertRaises(ValueError):
            server.api_decrypt({"session": "nope"})


if __name__ == "__main__":
    unittest.main()
