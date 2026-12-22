import json
import unittest

from stage13 import compare, parse_bench


class PerformanceReportTests(unittest.TestCase):
    def test_parse_samples_and_ignore_non_results(self):
        def event(out):
            return json.dumps({"Action": "output", "Package": "example/pkg", "Output": out})
        raw = "\n".join([event("BenchmarkStage13Example\n"),
                         event("BenchmarkStage13Example-2   10   100 ns/op  4 B/op  1 allocs/op\n"),
                         event("BenchmarkStage13Example-2   "),
                         event("20   90 ns/op  4 B/op  1 allocs/op\n")])
        got = parse_bench(raw)["example/pkg:BenchmarkStage13Example-2"]
        self.assertEqual([s["ns/op"] for s in got], [100, 90])
        self.assertEqual(got[0]["iterations"], 10)

    def test_compare_medians_and_direction(self):
        baseline = {"environment": {"machine": "fixture"}, "benchmarks": {"work": [
            {"ns/op": 100, "B/op": 0, "MB/s": 10},
            {"ns/op": 101, "B/op": 0, "MB/s": 10},
            {"ns/op": 900, "B/op": 0, "MB/s": 10}]}}
        current = {"environment": baseline["environment"], "benchmarks": {"work": [
            {"ns/op": 120, "B/op": 1, "MB/s": 8},
            {"ns/op": 120, "B/op": 1, "MB/s": 8},
            {"ns/op": 120, "B/op": 1, "MB/s": 8}]}}
        result = compare(baseline, current)["work"]
        self.assertEqual(result["ns/op"]["baseline"], 101)
        self.assertTrue(result["ns/op"]["review"])
        self.assertTrue(result["MB/s"]["review"])
        self.assertIsNone(result["B/op"]["change_percent"])
        self.assertTrue(result["B/op"]["review"])
        with self.assertRaises(ValueError):
            compare(baseline, {**current, "environment": {"machine": "other"}})


if __name__ == "__main__":
    unittest.main()
