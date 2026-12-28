"""Deterministic secret/PII scanning (slice a of #54)."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from daythread import cli, dlp

ROOT = Path(__file__).resolve().parent.parent

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_" + "a" * 36
JWT = (
    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0."
    "dBjftJeZ4CVPmB92K27uhbUJU1p1r_wW1gFWFOEjXk"
)
SLACK_TOKEN = "xoxb-1234567890-abcdefghij"
PEM_BLOCK = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA\n"
    "-----END RSA PRIVATE KEY-----"
)
ENTROPY_TOKEN = "9fJ2kLm4Qp7Rs1Tu5Vw8Xy"

# One positive fixture and one near-miss per detector, keyed by finding kind.
DETECTOR_CASES = (
    ("aws_access_key", AWS_KEY, "AKIAABCDEFGHIJKLMNO"),
    ("github_token", GITHUB_TOKEN, "ghp_shorttoken"),
    ("private_key", PEM_BLOCK, "-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----"),
    ("jwt", JWT, "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0"),
    ("slack_token", SLACK_TOKEN, "xoxz-1234567890-abcdefghij"),
    ("url_credentials", "https://user:s3cret@example.com/x", "https://example.com/x"),
    ("high_entropy_string", ENTROPY_TOKEN, "abcdefghijklmnopqrst"),
    ("phone", "+14155552671", "+1415555"),
    ("email", "bob@example.com", "bob@localhost"),
    ("card_number", "4111 1111 1111 1111", "4111 1111 1111 1112"),
)


def kinds(text):
    return {finding["kind"] for finding in dlp.scan(text)["findings"]}


class DetectorTableTest(unittest.TestCase):
    def test_each_detector_has_a_positive_fixture(self):
        for kind, positive, _ in DETECTOR_CASES:
            with self.subTest(kind=kind):
                self.assertIn(kind, kinds("prefix {} suffix".format(positive)))

    def test_each_detector_has_a_near_miss_negative(self):
        for kind, _, near_miss in DETECTOR_CASES:
            with self.subTest(kind=kind):
                self.assertNotIn(kind, kinds("prefix {} suffix".format(near_miss)))

    def test_entropy_needs_two_character_classes(self):
        # 20 distinct lowercase characters reach 4.3 bits/char and are still a word.
        word = "abcdefghijklmnopqrst"
        self.assertGreaterEqual(dlp.shannon_bits(word), dlp.MIN_ENTROPY)
        self.assertNotIn("high_entropy_string", kinds(word))

    def test_luhn_checksum_is_enforced(self):
        self.assertTrue(dlp._luhn_valid("4111 1111 1111 1111"))
        self.assertFalse(dlp._luhn_valid("4111 1111 1111 1112"))


class CardBoundaryTest(unittest.TestCase):
    # #828: the 32-hex UUID "2697b3f9d0464416958422625a98e6eb" contains a
    # Luhn-valid 16-digit run at [9, 25]; none of these tokens is a card.
    UUID_HEX = "2697b3f9d0464416958422625a98e6eb"
    UUID_HYPHENATED = "2697b3f9-d046-4416-9584-22625a98e6eb"
    # UUID v4 shape whose first three groups are all digits and Luhn-valid.
    UUID_HYPHENATED_DIGITS = "41111111-1111-4115-8111-111111111111"
    HASH_WITH_CARD_RUN = "sha256:ab4111111111111111cd"

    def test_luhn_valid_digit_runs_inside_hex_tokens_are_not_cards(self):
        for token in (
            self.UUID_HEX,
            self.UUID_HYPHENATED,
            self.UUID_HYPHENATED_DIGITS,
            self.HASH_WITH_CARD_RUN,
        ):
            with self.subTest(token=token):
                self.assertNotIn("card_number", kinds('id="{}"'.format(token)))
                self.assertNotIn("card_number", kinds(token))

    def test_hyphen_context_still_blocks_uuid_and_hash_runs(self):
        for text in (
            "id-" + self.UUID_HYPHENATED,
            "id-" + self.UUID_HYPHENATED_DIGITS,
            "digest-sha256:ab4111111111111111cd",
            "sha256:ab4111111111111111cd-end",
        ):
            with self.subTest(text=text):
                self.assertNotIn("card_number", kinds(text))

    def test_real_cards_still_match_at_token_boundaries(self):
        for text in (
            "card 4111 1111 1111 1111 end",
            "card=4111111111111111",
            "card-4111111111111111",
            "PAN-4111111111111111",
            "order-4111111111111111",
            "card-4111-1111-1111-1111",
            "4111111111111111-card",
            "4111111111111111-end",
            "4111111111111111-",
            "(4111-1111-1111-1111)",
            "4111111111111111 " + self.UUID_HYPHENATED,
            "4111111111111111-" + self.UUID_HYPHENATED,
            "id-" + self.UUID_HYPHENATED + " 4111111111111111",
        ):
            with self.subTest(text=text):
                self.assertIn("card_number", kinds(text))


FIXTURE = Path(__file__).parent / "fixtures" / "dlp_sample.txt"

FIXTURE_KINDS = [
    "aws_access_key",
    "github_token",
    "jwt",
    "slack_token",
    "private_key",
    "url_credentials",
    "high_entropy_string",
    "phone",
    "email",
    "card_number",
]


class FixtureTest(unittest.TestCase):
    def test_the_committed_fixture_yields_one_finding_per_detector(self):
        result = dlp.scan(FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual([finding["kind"] for finding in result["findings"]], FIXTURE_KINDS)

    def test_the_fixture_near_misses_stay_silent(self):
        text = FIXTURE.read_text(encoding="utf-8")
        self.assertEqual(dlp.scan(text)["count"], len(FIXTURE_KINDS))


class FindingShapeTest(unittest.TestCase):
    def test_span_and_digest_describe_the_match_without_carrying_it(self):
        text = "before {} after".format(GITHUB_TOKEN)
        finding = dlp.scan(text)["findings"][0]
        start, end = finding["span"]
        self.assertEqual(text[start:end], GITHUB_TOKEN)
        self.assertEqual(finding["sha256"], dlp._digest(GITHUB_TOKEN))
        self.assertEqual(len(finding["sha256"]), dlp.DIGEST_CHARS)
        self.assertNotIn(GITHUB_TOKEN, json.dumps(finding))
        self.assertEqual(set(finding), {"kind", "severity", "span", "sha256", "detector"})

    def test_findings_are_sorted_and_do_not_overlap(self):
        text = "{} {} {}".format(AWS_KEY, "bob@example.com", SLACK_TOKEN)
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["span"] for finding in findings],
                         sorted(finding["span"] for finding in findings))
        for earlier, later in zip(findings, findings[1:]):
            self.assertLessEqual(earlier["span"][1], later["span"][0])

    def test_the_same_input_scans_identically_twice(self):
        text = "{} {} {}".format(GITHUB_TOKEN, "bob@example.com", ENTROPY_TOKEN)
        self.assertEqual(dlp.scan(text), dlp.scan(text))
        self.assertEqual(json.dumps(dlp.scan(text), sort_keys=True),
                         json.dumps(dlp.scan(text), sort_keys=True))

    def test_a_marker_is_not_scanned_again(self):
        text = "{} and [REDACTED:github_token]".format(GITHUB_TOKEN)
        self.assertEqual([finding["kind"] for finding in dlp.scan(text)["findings"]],
                         ["github_token"])


class ResolutionTest(unittest.TestCase):
    """Overlapping detector spans resolve by containment, not declaration order."""

    def test_a_pem_block_is_claimed_whole_when_a_key_line_is_inside(self):
        block = (
            "-----BEGIN RSA PRIVATE KEY-----\n"
            "AKIAIOSFODNN7EXAMPLE\n"
            "-----END RSA PRIVATE KEY-----"
        )
        findings = dlp.scan(block)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["private_key"])
        self.assertEqual(findings[0]["span"], [0, len(block)])
        self.assertEqual(dlp.redact(block), "[REDACTED:private_key]")
        self.assertEqual(dlp.scan(dlp.redact(block))["findings"], [])


class RedactionTest(unittest.TestCase):
    def test_redaction_round_trips_and_keeps_the_surrounding_text(self):
        text = "leading {} middle {} trailing".format(GITHUB_TOKEN, "bob@example.com")
        redacted = dlp.redact(text)
        self.assertEqual(redacted,
                         "leading [REDACTED:github_token] middle "
                         "[REDACTED:email] trailing")
        self.assertEqual(dlp.scan(redacted)["findings"], [])

    def test_redaction_leaves_clean_text_alone(self):
        self.assertEqual(dlp.redact("nothing to see"), "nothing to see")

    def test_a_redacted_credential_url_does_not_fire_again(self):
        # `git remote` shape: https://oauth2:<token>@host/repo.git
        url = "https://oauth2:{}@gitlab.example.com/g/r.git".format(GITHUB_TOKEN)
        redacted = dlp.redact(url)
        self.assertNotIn(GITHUB_TOKEN, redacted)
        self.assertEqual(dlp.scan(redacted)["findings"], [])
        self.assertEqual(dlp.redact(redacted), redacted)

    def test_url_credentials_are_never_rendered(self):
        text = "see https://user:s3cret@example.com/x now"
        redacted = dlp.redact(text)
        self.assertNotIn("s3cret", redacted)
        self.assertNotIn("user:", redacted)
        self.assertEqual(redacted, "see [REDACTED:url_credentials] now")


class BoundaryTest(unittest.TestCase):
    """A match stops at a sentence or token boundary; the boundary is not the match."""

    def test_a_sentence_final_address_is_found_without_the_period(self):
        text = "Contact bob@example.com. Thanks."
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["email"])
        start, end = findings[0]["span"]
        self.assertEqual((start, end), (8, 23))
        self.assertEqual(text[start:end], "bob@example.com")

    def test_an_address_followed_by_whitespace_keeps_its_span(self):
        text = "Contact bob@example.com then."
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["email"])
        self.assertEqual(findings[0]["span"], [8, 23])

    def test_a_credential_inside_json_redacts_without_eating_its_quotes(self):
        text = '{"u": "https://user:pw@example.com/x"}'
        redacted = dlp.redact(text)
        self.assertEqual(redacted, '{"u": "[REDACTED:url_credentials]"}')
        self.assertEqual(json.loads(redacted), {"u": "[REDACTED:url_credentials]"})

    def test_a_credential_whose_query_carries_a_marker_still_fires(self):
        # A bracketed literal is not part of the credential; stopping before `[`
        # keeps the span off the marker, so the overlap rule does not drop it.
        text = "https://admin:hunter2!@gitlab.example.com/x?ref=[REDACTED:sec]"
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["url_credentials"])
        self.assertEqual(findings[0]["span"], [0, 48])
        redacted = dlp.redact(text)
        self.assertEqual(redacted, "[REDACTED:url_credentials][REDACTED:sec]")
        self.assertEqual(dlp.scan(redacted)["findings"], [])

    def test_an_ipv6_literal_host_stays_inside_the_credential(self):
        # The tail runs through `[` and `]` so an IPv6 literal stays whole; the
        # masked-marker NUL is what keeps a bracketed marker out of the span.
        text = "curl http://admin:s3cr3t@[::1]:8080/x"
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["url_credentials"])
        self.assertEqual(findings[0]["span"], [5, 37])
        self.assertEqual(dlp.redact(text), "curl [REDACTED:url_credentials]")
        self.assertEqual(dlp.scan("curl [REDACTED:url_credentials]")["findings"], [])

    def test_an_ipv6_host_in_a_database_url_redacts_whole(self):
        text = "postgres://user:pw@[2001:db8::1]:5432/db"
        findings = dlp.scan(text)["findings"]
        self.assertEqual([finding["kind"] for finding in findings], ["url_credentials"])
        self.assertEqual(findings[0]["span"], [0, 40])
        self.assertEqual(dlp.redact(text), "[REDACTED:url_credentials]")
        self.assertEqual(dlp.scan("[REDACTED:url_credentials]")["findings"], [])

    def test_a_parenthesised_credential_keeps_the_closing_punctuation(self):
        text = "(see https://user:pw@example.com/x)."
        finding = dlp.scan(text)["findings"][0]
        start, end = finding["span"]
        self.assertEqual(finding["kind"], "url_credentials")
        self.assertEqual((start, end), (5, 34))
        self.assertEqual(text[start:end], "https://user:pw@example.com/x")
        self.assertEqual(dlp.redact(text), "(see [REDACTED:url_credentials]).")


class CliTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def run_cli(self, *argv, stdin=None):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main([
                "--home", str(self.home),
                "--db", str(self.home / "db.sqlite"),
            ] + list(argv))
        return code, out.getvalue(), err.getvalue()

    def test_no_raw_secret_reaches_stdout_or_stderr_in_text_mode(self):
        code, out, err = self.run_cli("dlp", "scan", "--text",
                                      "token {} here".format(GITHUB_TOKEN))
        self.assertEqual(code, dlp.EXIT_FINDINGS)
        self.assertNotIn(GITHUB_TOKEN, out)
        self.assertNotIn(GITHUB_TOKEN, err)
        self.assertIn(dlp._digest(GITHUB_TOKEN), out)

    def test_no_raw_secret_reaches_stdout_or_stderr_in_json_mode(self):
        code, out, err = self.run_cli("dlp", "scan", "--json", "--text",
                                      "token {} here".format(GITHUB_TOKEN))
        self.assertEqual(code, dlp.EXIT_FINDINGS)
        self.assertNotIn(GITHUB_TOKEN, out + err)
        payload = json.loads(out)
        self.assertEqual(set(payload), {"count", "findings"})
        self.assertEqual(payload["count"], 1)
        self.assertEqual(payload["findings"][0]["kind"], "github_token")

    def test_json_redact_mode_never_carries_the_match(self):
        code, out, err = self.run_cli("dlp", "scan", "--json", "--redact", "--text",
                                      "key {}".format(AWS_KEY))
        self.assertEqual(code, dlp.EXIT_FINDINGS)
        payload = json.loads(out)
        self.assertEqual(payload["redacted"], "key [REDACTED:aws_access_key]")
        self.assertNotIn(AWS_KEY, out + err)

    def test_fail_on_threshold_and_clean_text(self):
        code, out, _ = self.run_cli("dlp", "scan", "--text", "nothing here")
        self.assertEqual((code, out), (dlp.EXIT_CLEAN, "findings: 0\n"))

        pii_only = "mail bob@example.com"
        self.assertEqual(self.run_cli("dlp", "scan", "--text", pii_only)[0],
                         dlp.EXIT_FINDINGS)
        self.assertEqual(self.run_cli("dlp", "scan", "--text", pii_only,
                                      "--fail-on", "any")[0], dlp.EXIT_FINDINGS)
        self.assertEqual(self.run_cli("dlp", "scan", "--text", pii_only,
                                      "--fail-on", "secret")[0], dlp.EXIT_CLEAN)
        self.assertEqual(self.run_cli("dlp", "scan", "--text", pii_only,
                                      "--fail-on", "none")[0], dlp.EXIT_CLEAN)


class EndToEndExitCodeTest(unittest.TestCase):
    """The 0 / 3 / 2 codes through `python -m daythread`, not in-process calls."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)

    def run_module(self, *argv, stdin=None):
        command = [
            sys.executable, "-m", "daythread",
            "--home", str(self.home), "--db", str(self.home / "db.sqlite"),
            "dlp", "scan",
        ]
        return subprocess.run(command + list(argv), cwd=ROOT, capture_output=True,
                              text=True, input=stdin, timeout=120)

    def test_clean_text_exits_0(self):
        result = self.run_module("--text", "nothing here")
        self.assertEqual(result.returncode, 0)
        self.assertIn("findings: 0", result.stdout)

    def test_findings_exit_3_and_stay_redacted(self):
        result = self.run_module("--text", "token {}".format(GITHUB_TOKEN))
        self.assertEqual(result.returncode, 3)
        self.assertNotIn(GITHUB_TOKEN, result.stdout + result.stderr)
        self.assertIn(dlp._digest(GITHUB_TOKEN), result.stdout)

    def test_redacted_stdin_round_trips(self):
        result = self.run_module("--file", "-", "--redact", stdin="key {}\n".format(AWS_KEY))
        self.assertEqual(result.returncode, 3)
        self.assertEqual(result.stdout, "key [REDACTED:aws_access_key]\n")
        self.assertNotIn(AWS_KEY, result.stdout + result.stderr)

    def test_unreadable_file_exits_2(self):
        result = self.run_module("--file", str(self.home / "missing.txt"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("error:", result.stderr)

    def test_no_source_is_a_usage_error(self):
        result = self.run_module()
        self.assertEqual(result.returncode, 2)

    def test_fail_on_secret_ignores_pii_only_input(self):
        result = self.run_module("--text", "mail bob@example.com", "--fail-on", "secret")
        self.assertEqual(result.returncode, 0)
        self.assertIn("findings: 1", result.stdout)


if __name__ == "__main__":
    unittest.main()
