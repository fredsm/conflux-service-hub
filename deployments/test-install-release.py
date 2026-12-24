#!/usr/bin/env python3
"""Offline validation of the wrapper's exact embedded catalog verifier."""
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile
import unittest

WRAPPER = pathlib.Path(__file__).with_name("conflux-install-release.sh")
VALIDATOR = WRAPPER.read_text().split(
    'python3 -I - "$VERSION" "$ARCH" "$1" <<\'PY\'\n', 1
)[1].split("\nPY\n", 1)[0]


class InstallReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = pathlib.Path(self.temp.name)
        self.core = "conflux-v0.1.0-linux-amd64.tar.gz"
        self.raw = "conflux-updater-v0.0.9-linux-amd64"
        self.manifest = dict(
            format=1, version="v0.1.0", channel="stable",
            assets=[self.asset(self.core, b"core")],
            updater=dict(version="v0.0.9", assets=[self.asset(self.raw, b"updater")])
        )

    def asset(self, name, data):
        (self.directory / name).write_bytes(data)
        return dict(name=name, os="linux", arch="amd64", size=len(data),
                    sha256=hashlib.sha256(data).hexdigest())

    def run_validator(self, mode, version="v0.1.0", arch="amd64"):
        (self.directory / "manifest.json").write_text(json.dumps(self.manifest))
        return subprocess.run(
            [sys.executable, "-I", "-c", VALIDATOR, version, arch, mode],
            cwd=self.directory, text=True, capture_output=True
        )

    def test_independent_versions(self):
        result = self.run_validator("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), [self.core, self.raw])
        result = self.run_validator("verify")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_wrong_size_and_digest(self):
        p = self.directory / self.raw
        p.write_bytes(b"updaterX")
        self.assertNotEqual(self.run_validator("verify").returncode, 0)
        p.write_bytes(b"tamper!")
        self.assertNotEqual(self.run_validator("verify").returncode, 0)

    def test_duplicate_architecture(self):
        self.manifest["assets"].append(self.manifest["assets"][0].copy())
        self.assertNotEqual(self.run_validator("list").returncode, 0)

    def test_wrong_release_channel_architecture_and_name(self):
        self.assertNotEqual(self.run_validator("list", version="v0.2.0").returncode, 0)
        self.assertNotEqual(self.run_validator("list", arch="arm64").returncode, 0)
        self.manifest["channel"] = "development"
        self.assertNotEqual(self.run_validator("list").returncode, 0)
        self.manifest["channel"] = "stable"
        self.manifest["updater"]["assets"][0]["name"] = "../unsafe"
        self.assertNotEqual(self.run_validator("list").returncode, 0)


if __name__ == "__main__":
    unittest.main()
