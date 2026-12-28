"""Deterministic secret and PII scanning (slice a of #54).

The scanner reads strings only: no DNS, no sockets, no file-type guessing and no
machine-dependent sampling. Entropy is Shannon entropy over character counts, so
the same input yields the same findings, in the same order, on every host.

A finding never carries the matched text. It carries the character span, a
truncated SHA-256 of the match, and the detector that fired, so a caller can
locate a leak without printing it. `redact()` is the only way to remove a match
from a string, and it substitutes the issue-mandated marker.

This module reports; the runtime consumes what it reports. On the normal step
path, `runtime._decisions()` calls `_dlp_gate()`, which scans and maps findings
through `dlp.mode`; section 8 of `docs/POLICY.md` is the contract. A step is
scanned when its policy rules load and `dlp.mode` is valid: a step whose rules do
not load is denied before the gate, and an unknown `dlp.mode` is denied inside the
gate before `scan()` runs. A policy, outbound or control denial is still scanned.
The webhook, ledger-preview and display paths call `redact()` on their own, and
scanning here changes nothing by itself.
"""

from __future__ import annotations

import bisect
import hashlib
import math
import re
from typing import Any, Callable, Dict, List, Optional, Pattern, Tuple

SEVERITY_SECRET = "secret"
SEVERITY_PII = "pii"

EXIT_CLEAN = 0
EXIT_FINDINGS = 3
EXIT_USAGE = 2

FAIL_ON_CHOICES = ("secret", "any", "none")

DIGEST_CHARS = 16

# Our own marker must not be rescanned: `--redact` output is fed back through
# `scan()` by the round-trip test, and a marker is not a leak. Replaced with NUL
# characters of the same length, so spans still index the original text.
MARKER_RE = re.compile(r"\[REDACTED:[a-z_]+\]")
_MARKER_FILL = "\x00"

_AWS_RE = re.compile(
    r"(?<![A-Z0-9])(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[A-Z0-9]{16}(?![A-Z0-9])"
)
_GITHUB_RE = re.compile(
    r"(?<![A-Za-z0-9_])(?:gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})"
    r"(?![A-Za-z0-9_])"
)
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_JWT_RE = re.compile(
    r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    r"(?![A-Za-z0-9_-])"
)
_SLACK_RE = re.compile(r"(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])")
_URL_CREDENTIALS_RE = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://[^\s/@:]+:[^\s/@]+@[^\s\"'<>{}\x00]+"
)
_ENTROPY_RE = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_=-]{20,}(?![A-Za-z0-9+/_=-])")
_PHONE_RE = re.compile(r"(?<![\d+])\+[1-9]\d{7,14}(?!\d)")
_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+'-])[A-Za-z0-9._%+'-]+@"
    r"(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}\.?"
    r"(?![A-Za-z0-9-]|\.[A-Za-z0-9])"
)
# A card run counts at any non-alphanumeric boundary, including a label
# hyphen (`card-4111...`). Hyphenated UUIDs/hashes are rejected by
# _card_outside_identifier because they cannot be told apart by a boundary
# expression alone (#828).
_CARD_RE = re.compile(
    r"(?<![A-Za-z0-9])(?:\d[ -]?){12,18}\d(?![A-Za-z0-9])"
)

# Identifiers whose digit runs are not cards: a UUID, or a 32+ character hex
# string (compact UUID/hash). The guard is applied to the candidate's local
# token, so it does not reject a card preceded by a label such as `card-`.
_IDENTIFIER_RE = re.compile(
    r"(?<![0-9A-Fa-f])(?:"
    r"[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-"
    r"[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}"
    r"|[0-9A-Fa-f]{32,})"
    r"(?![0-9A-Fa-f])"
)


def _card_outside_identifier(text: str, start: int, end: int) -> bool:
    """False when the candidate digits are inside a UUID or hash."""
    token_start = start
    while token_start and (
        text[token_start - 1].isalnum() or text[token_start - 1] == "-"
    ):
        token_start -= 1
    token_end = end
    while token_end < len(text) and (
        text[token_end].isalnum() or text[token_end] == "-"
    ):
        token_end += 1
    for identifier in _IDENTIFIER_RE.finditer(text, token_start, token_end):
        if identifier.start() < end and start < identifier.end():
            return False
    return True


_URL_TRAILING_PUNCTUATION = ".,;:!?\"'"
_CLOSER_TO_OPENER = {")": "(", "]": "[", "}": "{"}


def _trim_email_tail(text: str, start: int, end: int) -> Tuple[int, int]:
    """Drop the sentence-final period the pattern is allowed to swallow.

    The pattern has to accept a trailing `.`, or an address at the end of a
    sentence is missed entirely. Trimming here, after the match, keeps the period
    out of the span without letting the regex backtrack into a shorter bogus
    address such as `bob@example`.
    """
    while end > start and text[end - 1] == ".":
        end -= 1
    return start, end


def _trim_url_tail(text: str, start: int, end: int) -> Tuple[int, int]:
    """Drop punctuation that brackets the URL rather than belongs to it.

    A URL is followed by a quote, a sentence period or a closing bracket far more
    often than it ends with one, and `redact` replaces exactly the span, so the
    delimiter has to stay outside it. A closing bracket stays only when its
    opener is inside the span, so `.../Foo_(bar)` keeps its `)`.
    """
    while end > start:
        last = text[end - 1]
        if last in _URL_TRAILING_PUNCTUATION:
            end -= 1
            continue
        opener = _CLOSER_TO_OPENER.get(last)
        if opener is not None and text[start:end].count(last) > text[start:end].count(opener):
            end -= 1
            continue
        break
    return start, end


MIN_ENTROPY = 4.0
MIN_ENTROPY_LENGTH = 20


def shannon_bits(text: str) -> float:
    """Shannon entropy in bits per character, over the characters of `text`."""
    if not text:
        return 0.0
    counts: Dict[str, int] = {}
    for character in text:
        counts[character] = counts.get(character, 0) + 1
    total = float(len(text))
    return -sum((count / total) * math.log2(count / total) for count in counts.values())


def _character_classes(text: str) -> int:
    classes = 0
    for predicate in (str.islower, str.isupper, str.isdigit):
        if any(predicate(character) for character in text):
            classes += 1
    if any(not character.isalnum() for character in text):
        classes += 1
    return classes


def _entropy_fires(text: str) -> bool:
    """A token, not a word: enough entropy *and* at least two character classes.

    The class rule is what keeps a 20-character lowercase word out: its entropy
    can exceed 4.0 bits per character while it is still a dictionary word.
    """
    if len(text) < MIN_ENTROPY_LENGTH:
        return False
    if _character_classes(text) < 2:
        return False
    return shannon_bits(text) >= MIN_ENTROPY


def _luhn_valid(text: str) -> bool:
    digits = [int(character) for character in text if character.isdigit()]
    if not 13 <= len(digits) <= 19:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


class Detector:
    """One named rule: a pattern, an optional validator, and a finding kind."""

    def __init__(self, kind: str, detector: str, severity: str,
                 pattern: Pattern[str],
                 validator: Optional[Callable[[str], bool]] = None,
                 trim: Optional[Callable[[str, int, int], Tuple[int, int]]] = None,
                 guard: Optional[Callable[[str, int, int], bool]] = None) -> None:
        self.kind = kind
        self.detector = detector
        self.severity = severity
        self.pattern = pattern
        self.validator = validator
        self.trim = trim
        self.guard = guard

    def matches(self, text: str) -> List[Tuple[int, int]]:
        spans = []
        for match in self.pattern.finditer(text):
            start, end = match.start(), match.end()
            if self.trim is not None:
                start, end = self.trim(text, start, end)
            if end <= start:
                continue
            if self.guard is not None and not self.guard(text, start, end):
                continue
            if self.validator is not None and not self.validator(text[start:end]):
                continue
            spans.append((start, end))
        return spans


# Specific detectors are tried before the generic entropy rule, so a token that
# both rules could claim is reported as its real kind. Order inside each group
# is the deterministic tie-break for two matches with the same span.
DETECTORS: Tuple[Detector, ...] = (
    Detector("aws_access_key", "aws_access_key_id", SEVERITY_SECRET, _AWS_RE),
    Detector("github_token", "github_token_prefix", SEVERITY_SECRET, _GITHUB_RE),
    Detector("private_key", "pem_private_key_block", SEVERITY_SECRET, _PEM_RE),
    Detector("jwt", "jwt_compact", SEVERITY_SECRET, _JWT_RE),
    Detector("slack_token", "slack_bot_token", SEVERITY_SECRET, _SLACK_RE),
    Detector("url_credentials", "url_userinfo", SEVERITY_SECRET, _URL_CREDENTIALS_RE,
             trim=_trim_url_tail),
    Detector("phone", "e164_phone", SEVERITY_PII, _PHONE_RE),
    Detector("email", "email_address", SEVERITY_PII, _EMAIL_RE, trim=_trim_email_tail),
    Detector("card_number", "luhn_card", SEVERITY_PII, _CARD_RE, _luhn_valid,
             guard=_card_outside_identifier),
    Detector("high_entropy_string", "shannon_entropy", SEVERITY_SECRET, _ENTROPY_RE,
             _entropy_fires),
)

ENTROPY_DETECTOR_INDEX = len(DETECTORS) - 1


def _mask_markers(text: str) -> Tuple[str, List[Tuple[int, int]]]:
    """Blank our own markers and return the spans that were blanked.

    The spans matter: a run of NULs is not whitespace, so a detector whose pattern
    has a negated character class (the URL userinfo rule, for one) can match
    straight through a marker. A match that touches a marker is therefore dropped
    as a whole when resolving, which holds for every detector, not just today's.
    """
    spans: List[Tuple[int, int]] = []

    def _blank(match: re.Match[str]) -> str:
        spans.append((match.start(), match.end()))
        return _MARKER_FILL * len(match.group(0))

    return MARKER_RE.sub(_blank, text), spans


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:DIGEST_CHARS]


def _span_priority(span: Tuple[int, int, int]) -> Tuple[bool, int, int, int]:
    """Enclosing/longest span first, earliest start as tie-break, entropy last."""
    start, end, order = span
    return (order == ENTROPY_DETECTOR_INDEX, start - end, start, order)


def _overlaps(start: int, end: int, spans: List[Tuple[int, int]]) -> bool:
    return any(start < other_end and other_start < end
               for other_start, other_end in spans)


def _resolve(candidates: List[Tuple[int, int, int]],
             blocked: List[Tuple[int, int]]) -> List[Tuple[int, int, int]]:
    """Choose non-overlapping spans in one pass, independent of detector order.

    Resolution must not depend on the order detectors are declared in. A PEM
    block that happens to contain an AWS-shaped line has to be claimed whole, or
    `redact` replaces only the line and leaves the rest of the key behind. So
    every detector reports first, then one pass takes the longest enclosing span,
    breaks a tie on the earliest start, and defers the generic entropy rule so a
    token keeps its specific kind. `blocked` spans (our own markers) are never
    claimed and anything touching them is dropped.
    """
    chosen: List[Tuple[int, int, int]] = []
    starts: List[int] = []
    for start, end, order in sorted(candidates, key=_span_priority):
        if _overlaps(start, end, blocked):
            continue
        # Chosen spans are disjoint and kept sorted: only the last start before
        # `end` can reach into this candidate.
        before = bisect.bisect_left(starts, end) - 1
        if before >= 0 and chosen[before][1] > start:
            continue
        position = bisect.bisect_left(starts, start)
        starts.insert(position, start)
        chosen.insert(position, (start, end, order))
    return chosen


def scan(text: str) -> Dict[str, Any]:
    """Scan `text` and return `{"count", "findings"}`; findings carry no match text."""
    if not isinstance(text, str):
        raise ValueError("dlp scan needs text, not {}".format(type(text).__name__))
    masked, marker_spans = _mask_markers(text)
    candidates: List[Tuple[int, int, int]] = []
    for index, detector in enumerate(DETECTORS):
        for start, end in detector.matches(masked):
            candidates.append((start, end, index))
    picks = [(start, end, DETECTORS[order])
             for start, end, order in _resolve(candidates, marker_spans)]
    findings = [
        {
            "kind": detector.kind,
            "severity": detector.severity,
            "span": [start, end],
            "sha256": _digest(text[start:end]),
            "detector": detector.detector,
        }
        for start, end, detector in picks
    ]
    findings.sort(key=lambda finding: (finding["span"][0], finding["span"][1]))
    return {"count": len(findings), "findings": findings}


def redact(text: str, findings: Optional[List[Dict[str, Any]]] = None) -> str:
    """Replace every finding with `[REDACTED:<kind>]`, leaving the rest untouched."""
    if findings is None:
        findings = scan(text)["findings"]
    pieces = []
    cursor = 0
    for finding in sorted(findings, key=lambda item: item["span"][0]):
        start, end = finding["span"]
        pieces.append(text[cursor:start])
        pieces.append("[REDACTED:{}]".format(finding["kind"]))
        cursor = end
    pieces.append(text[cursor:])
    return "".join(pieces)


def exit_code(result: Dict[str, Any], fail_on: str = "any") -> int:
    """`0` clean, `3` findings at the selected threshold."""
    if fail_on not in FAIL_ON_CHOICES:
        raise ValueError("--fail-on must be one of {}".format(", ".join(FAIL_ON_CHOICES)))
    findings = result["findings"]
    if fail_on == "none":
        return EXIT_CLEAN
    if fail_on == "secret":
        return EXIT_FINDINGS if any(
            finding["severity"] == SEVERITY_SECRET for finding in findings
        ) else EXIT_CLEAN
    return EXIT_FINDINGS if findings else EXIT_CLEAN
