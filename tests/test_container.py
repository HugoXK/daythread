"""The container image runs unprivileged and writes only to /data (#123)."""

import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class DockerfileTest(unittest.TestCase):
    def setUp(self):
        self.text = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    def test_a_non_root_user_is_the_runtime_identity(self):
        self.assertRegex(self.text, r"(?m)^USER 10001:10001$")
        self.assertNotRegex(self.text, r"(?m)^USER (?:root|0)\b")

    def test_the_data_volume_is_owned_by_that_user(self):
        self.assertIn("ENV DAYTHREAD_HOME=/data", self.text)
        self.assertIn(
            "mkdir -p /data /data/relay", self.text,
            "the compose relay volume mounts below /data and inherits this path",
        )
        self.assertRegex(self.text, r"chown 10001:10001 /data /data/relay")
        self.assertIn('VOLUME ["/data"]', self.text)

    def test_the_compose_relay_volume_is_seeded_for_that_user(self):
        compose = (ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8")
        self.assertIn("relay-data:/data/relay", compose)

    def test_ci_asserts_the_uid_and_a_write(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn('uid="$(docker run', ci)
        self.assertIn('test "$uid" = "10001"', ci)
        self.assertEqual(ci.count('test "$(id -u)" = "10001"'), 3)
        self.assertIn("touch /data/probe", ci)
        self.assertIn("touch /data/relay/probe", ci)
        self.assertIn("--read-only", ci)
        self.assertIn("daythread:latest doctor", ci)

    def test_the_container_step_cannot_be_disabled_or_skipped(self):
        # A substring match is not a gate: continue-on-error or a false `if:`
        # would leave the assertions in the file while the job stops enforcing
        # them. Read the step block, not the whole workflow.
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        marker = "Container is unprivileged and writes only to /data"
        start = ci.index(marker)
        rest = ci[start:]
        following = re.search(r"\n  [a-z][a-z0-9-]*:\n", rest)
        block = rest[: following.start()] if following else rest
        self.assertNotIn("continue-on-error", block)
        self.assertNotIn("if:", block)


if __name__ == "__main__":
    unittest.main()
