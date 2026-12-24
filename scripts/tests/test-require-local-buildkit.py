#!/usr/bin/env python3
"""Unit tests for local BuildKit admission."""

from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import subprocess
import unittest
from unittest.mock import call, patch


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


class BuilderAdmissionTest(unittest.TestCase):
    name = "builder-ci"
    inspect = (
        b"Name: builder-ci\nDriver: docker-container\nNodes:\nName: builder-ci0\n"
        b"Status: running\nBuildKit version: v0.35.1+concord.1\n"
    )
    image_id = b"sha256:" + b"a" * 64
    identity = MODULE.EXPECTED_IMAGE.encode("ascii") + b" " + image_id

    def invoke(self, *responses, builder=name, expected=1):
        out, err = StringIO(), StringIO()
        with (patch.dict(MODULE.os.environ, {"BUILDX_BUILDER": builder}),
              patch.object(MODULE, "run", side_effect=responses) as run,
              redirect_stdout(out), redirect_stderr(err)):
            self.assertEqual(MODULE.main(), expected)
        if expected:
            self.assertEqual(out.getvalue(), "")
            self.assertIn("selected BuildKit must be one ready local", err.getvalue())
        else:
            self.assertEqual(err.getvalue(), "")
            self.assertIn("driver docker-container; status running; version 0.35.1+concord.1",
                          out.getvalue())
        return run.call_args_list

    def test_matches_selected_container_to_pinned_image_and_local_id(self):
        calls = self.invoke(self.inspect, self.image_id + b"\n", self.identity + b"\n", expected=0)
        self.assertEqual(calls, [
            call("docker", "buildx", "inspect", "--bootstrap", "--builder", self.name),
            call("docker", "image", "inspect", "--format", "{{.Id}}", MODULE.EXPECTED_IMAGE),
            call("docker", "inspect", "--format", "{{.Config.Image}} {{.Image}}",
                 "buildx_buildkit_builder-ci0"),
        ])

    def test_rejects_invalid_name_before_docker(self):
        for name in ("", "-bad", "two words", "a" * 64):
            with self.subTest(name=name):
                self.assertEqual(self.invoke(builder=name), [])

    def test_rejects_wrong_image_reference_or_id(self):
        for image_id, identity in (
            (self.image_id, b"buildkit:latest " + self.image_id),
            (self.image_id, self.identity[:-1] + b"b"),
            (b"", self.identity),
        ):
            with self.subTest(image_id=image_id, identity=identity):
                self.invoke(self.inspect, image_id, identity)

    def test_fails_when_inspection_cannot_finish(self):
        for responses in (
            (FileNotFoundError(),),
            (self.inspect, subprocess.CalledProcessError(1, "docker")),
            (self.inspect, self.image_id, subprocess.TimeoutExpired("docker", 20)),
        ):
            with self.subTest(error=type(responses[-1]).__name__):
                self.assertEqual(len(self.invoke(*responses)), len(responses))


if __name__ == "__main__":
    unittest.main()
