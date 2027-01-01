"""Unit tests for tools/bench_r0.py."""

import unittest

import bench_r0


class BenchR0Tests(unittest.TestCase):
    def test_parse_lines_extracts_metrics_and_prefix(self) -> None:
        log = (
            "boot noise\n"
            "HK-BENCH-R0 r0.monotonic_ns iters=3968 p50_cyc=62.5 p95_cyc=70.0 "
            "mean_cyc=64.1 p50_ns=19.2 p95_ns=21.5 mean_ns=19.8\n"
            "HK-BENCH-R0 r0.hrtimer_asc_256 iters=31 p50_cyc=120000.0 "
            "p95_cyc=135000.0 mean_cyc=122000.0 p50_ns=40000.0 p95_ns=45000.0 "
            "mean_ns=41000.0\n"
        )
        rows = bench_r0.parse_lines(log, prefix="arm64.")
        self.assertEqual(
            set(rows.keys()),
            {"arm64.r0.monotonic_ns", "arm64.r0.hrtimer_asc_256"},
        )
        self.assertEqual(rows["arm64.r0.monotonic_ns"]["iters"], 3968)
        self.assertAlmostEqual(rows["arm64.r0.monotonic_ns"]["p50_ns"], 19.2)
        self.assertAlmostEqual(rows["arm64.r0.hrtimer_asc_256"]["p95_cyc"], 135000.0)

    def test_format_table_standalone_and_compare(self) -> None:
        base = {
            "results": {
                "r0.hrtimer_asc_256": {
                    "iters": 31,
                    "p50_cyc": 100000.0,
                    "p95_cyc": 110000.0,
                    "mean_cyc": 102000.0,
                    "p50_ns": 50000.0,
                    "p95_ns": 55000.0,
                    "mean_ns": 51000.0,
                }
            }
        }
        now = {
            "r0.hrtimer_asc_256": {
                "iters": 31,
                "p50_cyc": 20000.0,
                "p95_cyc": 22000.0,
                "mean_cyc": 20500.0,
                "p50_ns": 10000.0,
                "p95_ns": 11000.0,
                "mean_ns": 10200.0,
            }
        }
        plain = bench_r0.format_table(now, None)
        self.assertIn("r0.hrtimer_asc_256", plain)
        self.assertIn("10000.0", plain)

        cmp = bench_r0.format_table(now, base)
        self.assertIn("-80.0%", cmp)
        self.assertIn("5.00x *", cmp)


if __name__ == "__main__":
    unittest.main()
