import math
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "python"))

from qsbench import stats  # noqa: E402


class StudentT(unittest.TestCase):
    # Reference values from standard t tables.
    def test_quantiles(self):
        for df, expected in ((1, 12.706), (4, 2.776), (9, 2.262), (19, 2.093), (99, 1.984)):
            self.assertAlmostEqual(stats.t_quantile(0.975, df), expected, places=3)

    def test_symmetry(self):
        self.assertAlmostEqual(stats.t_quantile(0.025, 7), -stats.t_quantile(0.975, 7))

    def test_cdf_at_zero(self):
        self.assertAlmostEqual(stats.t_cdf(0.0, 5), 0.5)


class Aggregation(unittest.TestCase):
    def rounds(self, means):
        return [{"n": 100, "mean": m, "median": m - 1, "p95": m + 5, "sd": 2.0} for m in means]

    def test_mean_and_ci(self):
        s = stats.summarize_operation(self.rounds([10.0, 12.0, 11.0, 9.0, 13.0]))
        self.assertAlmostEqual(s["mean"], 11.0)
        # sd of the means = 1.5811, t(0.975, 4) = 2.7764 -> half width 1.9632
        self.assertAlmostEqual(s["ci_high"] - s["mean"], 1.9632, places=3)
        self.assertAlmostEqual(s["within_sd"], 2.0)
        self.assertEqual(s["calls"], 500)
        self.assertEqual(s["median"], 10.0)

    def test_single_round_has_no_ci(self):
        s = stats.summarize_operation(self.rounds([10.0]))
        self.assertIsNone(s["ci_low"])
        self.assertIsNone(s["cv_percent"])

    def test_ratio_is_geometric_mean(self):
        r, lo, hi = stats.ratio_ci([20.0, 40.0], [10.0, 10.0])
        self.assertAlmostEqual(r, math.sqrt(2 * 4))
        self.assertLess(lo, r)
        self.assertGreater(hi, r)


if __name__ == "__main__":
    unittest.main()
