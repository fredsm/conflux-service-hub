import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from audit_summary import go_findings, npm_findings, main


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

    def test_release_gate(self):
        with TemporaryDirectory() as root:
            folder = Path(root)
            counts = dict(info=0, low=0, moderate=0, high=0, critical=0, total=0)
            (folder / "npm.json").write_text(json.dumps({"metadata": {"vulnerabilities": counts}}), encoding="utf-8")
            go = folder / "go.json"
            go.write_text('{"config":{}}', encoding="utf-8")
            self.assertEqual(main([root, "0", "0", "--strict"]), 0)
            go.write_text('{"config":{}}\n{"finding":{"osv":"GO-1"}}', encoding="utf-8")
            self.assertEqual(main([root, "0", "0"]), 0)
            self.assertEqual(main([root, "0", "0", "--strict"]), 1)
            go.write_text('{"config":{}}', encoding="utf-8")
            counts.update(high=1, total=1)
            (folder / "npm.json").write_text(json.dumps({"metadata": {"vulnerabilities": counts}}), encoding="utf-8")
            self.assertEqual(main([root, "0", "1", "--strict"]), 1)
            self.assertEqual(main([root, "2", "1", "--strict"]), 1)
