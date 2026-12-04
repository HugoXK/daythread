"""Tests for the sandbox capability manifest (sandbox v2, slice 64a)."""

import json
import unittest

from daythread.errors import ValidationError
from daythread.sandbox_profile import (
    DEFAULT_PROFILE,
    FIELDS,
    SandboxProfile,
    effective,
)
from daythread.tools import TOOLS, get_tool


class SandboxProfileTest(unittest.TestCase):
    def assertRefused(self, data, needle):
        with self.assertRaises(ValidationError) as caught:
            SandboxProfile.from_dict(data)
        self.assertIn(needle, str(caught.exception))

    def test_default_is_deny_by_default(self):
        profile = SandboxProfile()
        # Undeclared, not empty: the legacy ToolSpec.network flag decides, so a
        # tool that exists today keeps the command it has always produced.
        self.assertIsNone(profile.network_hosts)
        self.assertEqual(profile.fs_read, ())
        self.assertEqual(profile.fs_write, ("$HOME", "$TMP"))
        self.assertIsNone(profile.max_memory_mb)
        self.assertIsNone(profile.max_cpu_seconds)
        self.assertIsNone(profile.max_processes)
        self.assertIs(effective(None), DEFAULT_PROFILE)

    def test_default_profile_has_every_field(self):
        self.assertEqual(set(DEFAULT_PROFILE.to_dict()), set(FIELDS))

    def test_json_round_trip(self):
        raw = {
            "fs_read": ["/usr/share/zoneinfo", "$HOME/notes"],
            "fs_write": ["$HOME/out", "$TMP"],
            "network_hosts": ["api.example.com", "*.internal.example.com"],
            "env_allow": ["DAYTHREAD_TOKEN", "LANG"],
            "max_memory_mb": 512,
            "max_cpu_seconds": 30,
            "max_processes": 8,
        }
        profile = SandboxProfile.from_json(json.dumps(raw))
        self.assertEqual(json.loads(profile.to_json()), raw)
        self.assertEqual(profile, SandboxProfile.from_dict(json.loads(profile.to_json())))

    def test_missing_fields_fall_back_to_defaults(self):
        profile = SandboxProfile.from_dict({"network_hosts": ["api.example.com"]})
        self.assertEqual(profile.fs_write, ("$HOME", "$TMP"))
        self.assertEqual(profile.fs_read, ())
        self.assertIsNone(profile.max_processes)

    def test_unknown_field_is_refused_by_name(self):
        self.assertRefused({"network": ["api.example.com"]}, "unknown field(s): network")

    def test_lists_are_coerced_to_tuples(self):
        profile = SandboxProfile.from_dict({"fs_read": ["$HOME/notes"]})
        self.assertIsInstance(profile.fs_read, tuple)

    def test_relative_and_escaping_paths_are_refused(self):
        self.assertRefused({"fs_read": ["notes"]}, "must be absolute")
        self.assertRefused({"fs_write": ["$HOME/../etc"]}, "escapes $HOME")
        self.assertRefused({"fs_read": ["~/.ssh"]}, "must not use '~'")
        self.assertRefused({"fs_read": ["/etc/../shadow"]}, "must not contain '..'")

    def test_hosts_are_explicit_and_normalized(self):
        profile = SandboxProfile.from_dict(
            {"network_hosts": ["API.Example.COM", "*.Example.com"]}
        )
        self.assertEqual(
            profile.network_hosts, ("api.example.com", "*.example.com")
        )
        self.assertRefused({"network_hosts": ["*"]}, "list hosts explicitly")
        self.assertRefused({"network_hosts": ["https://example.com"]}, "scheme, port or path")
        self.assertRefused({"network_hosts": ["example.com:443"]}, "scheme, port or path")
        self.assertRefused({"network_hosts": ["*.com"]}, "wildcard suffix")
        self.assertRefused({"network_hosts": ["a.*.example.com"]}, "not a host")

    def test_env_and_limits_are_validated(self):
        self.assertRefused({"env_allow": ["1BAD"]}, "environment variable name")
        self.assertRefused({"env_allow": ["A-B"]}, "environment variable name")
        self.assertRefused({"max_memory_mb": 0}, "positive integer")
        self.assertRefused({"max_cpu_seconds": -1}, "positive integer")
        self.assertRefused({"max_processes": True}, "positive integer")
        self.assertRefused({"max_memory_mb": 1.5}, "positive integer")

    def test_duplicate_json_keys_are_refused_by_name(self):
        cases = (
            ('{"fs_write": ["$TMP"], "fs_write": ["/"]}', "fs_write"),
            (
                '{"network_hosts": [], "network_hosts": ["evil.example.com"]}',
                "network_hosts",
            ),
            (
                '{"env_allow": [], "env_allow": ["AWS_SECRET_ACCESS_KEY"]}',
                "env_allow",
            ),
        )
        for raw, field in cases:
            with self.assertRaises(ValidationError) as caught:
                SandboxProfile.from_json(raw)
            message = str(caught.exception)
            self.assertIn("duplicate key", message)
            self.assertIn(field, message)

    def test_non_string_key_is_refused_by_type(self):
        with self.assertRaises(ValidationError) as caught:
            SandboxProfile.from_dict({1: "x"})
        self.assertIn("field names must be strings", str(caught.exception))
        self.assertIn("int", str(caught.exception))

    def test_duplicate_entries_are_collapsed(self):
        profile = SandboxProfile.from_dict(
            {"network_hosts": ["a.example.com", "a.example.com"]}
        )
        self.assertEqual(profile.network_hosts, ("a.example.com",))

    def test_registry_profiles_validate(self):
        for spec in TOOLS.values():
            spec.sandbox_profile.validate(tool=spec.name)
            self.assertIsInstance(spec.sandbox_profile, SandboxProfile)

    def test_existing_tools_keep_their_declared_fields(self):
        spec = get_tool("note.write")
        self.assertEqual(spec.capability, "notes.write")
        self.assertTrue(spec.provides_undo)
        self.assertFalse(spec.isolated)
        self.assertIsNone(spec.sandbox_profile.network_hosts)


if __name__ == "__main__":
    unittest.main()
