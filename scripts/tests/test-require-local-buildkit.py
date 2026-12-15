#!/usr/bin/env python3
"""Unit tests for the local BuildKit admission parser."""

import importlib.util
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location(
    "require_local_buildkit", ROOT / "scripts/ci/require-local-buildkit.py"
)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ParseInspectTest(unittest.TestCase):
    def test_accepts_one_ready_local_node(self):
        raw = b"""Name:          buildkit-ci\nDriver:        docker-container\nLast Activity: 2026-12-15 00:00:00 +0000 UTC\n\nNodes:\nName:             buildkit-ci0\nEndpoint:         unix:///var/run/docker.sock\nStatus:           running\nBuildKit version: v0.35.1\nPlatforms:        linux/amd64\n"""
        self.assertEqual(MODULE.parse_inspect(raw, "buildkit-ci"), "0.35.1")

    def test_refuses_wrong_driver(self):
        raw = b"""Name: buildkit-ci\nDriver: remote\nNodes:\nName: buildkit-ci0\nStatus: running\nBuildKit version: v0.35.1\n"""
        with self.assertRaises(ValueError):
            MODULE.parse_inspect(raw, "buildkit-ci")

    def test_refuses_wrong_builder_or_unready_node(self):
        raw = b"""Name: other\nDriver: docker-container\nNodes:\nName: other0\nStatus: inactive\nBuildKit version: v0.35.1\n"""
        with self.assertRaises(ValueError):
            MODULE.parse_inspect(raw, "buildkit-ci")


if __name__ == "__main__":
    unittest.main()
