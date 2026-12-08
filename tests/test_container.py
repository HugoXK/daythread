"""The container image runs unprivileged and writes only to /data (#123)."""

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
        self.assertRegex(self.text, r"chown 10001:10001 /data")
        self.assertIn('VOLUME ["/data"]', self.text)

    def test_ci_asserts_the_uid_and_a_write(self):
        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn('uid="$(docker run', ci)
        self.assertIn('test "$uid" = "10001"', ci)
        self.assertIn("touch /data/probe", ci)
        self.assertIn("--read-only", ci)


if __name__ == "__main__":
    unittest.main()
