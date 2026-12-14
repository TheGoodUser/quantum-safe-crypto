import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

from qsbench import results  # noqa: E402

ROUND = """# baseline
M,baseline,5000
# mlkem512
S,ML-KEM-512,800,1632,768,32
T,ML-KEM-512,keygen,100,{k},4.0,6.0,1.0,3.5,40.0
T,ML-KEM-512,encaps,100,5.0,4.8,6.0,1.0,4.5,40.0
T,ML-KEM-512,decaps,100,6.0,5.8,7.0,1.0,5.5,40.0
M,mlkem512,7900
# x25519
S,X25519,32,32,32,32
T,X25519,keygen,100,35.0,34.0,40.0,3.0,32.0,90.0
T,X25519,encaps,100,70.0,68.0,80.0,3.0,65.0,90.0
T,X25519,decaps,100,35.0,34.0,40.0,3.0,32.0,90.0
M,x25519,7800
# rsa2048
S,RSA-2048,294,{sk},256,32
T,RSA-2048,keygen,20,150000.0,140000.0,280000.0,50000.0,90000.0,300000.0
T,RSA-2048,encaps,100,20.0,19.0,24.0,2.0,19.0,60.0
T,RSA-2048,decaps,100,290.0,280.0,300.0,10.0,270.0,500.0
M,rsa2048,7950
"""


class RunFolder(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        os.makedirs(os.path.join(self.dir, "raw"))
        for i, (k, sk) in enumerate(((4.0, 1191), (5.0, 1192), (6.0, 1190)), start=1):
            with open(os.path.join(self.dir, "raw", "round_%03d.txt" % i), "w") as f:
                f.write(ROUND.format(k=k, sk=sk))

    def tearDown(self):
        shutil.rmtree(self.dir)

    def test_parse_old_format(self):
        # Version 1 of the program printed 8 fields per timing line.
        t, s, m = results.parse_output("T,X25519,keygen,5000,39.8,37.9,47.6,11.5\nM,kyber,7936\n")
        self.assertEqual(t[0]["iterations"], 5000)
        self.assertEqual(t[0]["min_us"], "")
        self.assertEqual(m, {"ML-KEM-512": 7936})

    def test_summary(self):
        results.summarize_run(self.dir)
        run = results.load_run(self.dir)
        k = run["timing"]["ML-KEM-512"]["keygen"]
        self.assertEqual(k["rounds"], 3)
        self.assertAlmostEqual(k["mean"], 5.0)
        self.assertEqual(run["rounds"]["ML-KEM-512"]["keygen"], [4.0, 5.0, 6.0])
        self.assertEqual(run["sizes"]["RSA-2048"]["sk_min"], 1190)
        self.assertEqual(run["sizes"]["RSA-2048"]["sk_max"], 1192)
        self.assertEqual(run["sizes"]["RSA-2048"]["sk"], 1191)
        self.assertEqual(run["memory"]["ML-KEM-512"], 2900)
        self.assertGreater(run["speedups"]["keygen"]["X25519"]["ratio"], 1)


if __name__ == "__main__":
    unittest.main()
