import json
import unittest

from audit_summary import go_findings, npm_findings


class SummaryTests(unittest.TestCase):
    def test_stream_deduplicates_and_distinguishes_trace(self):
        raw = "\n".join(json.dumps(v) for v in [
            {"config": {"scan_level": "symbol"}},
            {"finding": {"osv": "GO-1", "trace": [{"module": "m"}]}},
            {"finding": {"osv": "GO-1", "trace": [{"function": "f"}]}},
            {"finding": {"osv": "GO-2", "trace": [{"module": "n"}]}},
        ])
        self.assertEqual(go_findings(raw), (2, 1))

    def test_empty_invalid_and_truncated(self):
        for raw in ("", "[]", '{"config":{}}\n{'):
            with self.assertRaises(ValueError):
                go_findings(raw)

    def test_npm_counts_and_error(self):
        counts = dict(info=0, low=0, moderate=1, high=0, critical=0, total=1)
        self.assertEqual(npm_findings(json.dumps({"metadata": {"vulnerabilities": counts}})), counts)
        with self.assertRaises(ValueError):
            npm_findings('{"error":{"code":"E503"}}')
        counts["total"] = 0
        with self.assertRaises(ValueError):
            npm_findings(json.dumps({"metadata": {"vulnerabilities": counts}}))
