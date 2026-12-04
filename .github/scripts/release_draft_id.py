"""Resolve the id of the draft Release a publish run has just created (card #332).

The draft-first publish flow in ``.github/workflows/release.yml`` needs the id of the
draft it created moments earlier: it reconciles that draft's asset count against
``dist/`` and then clears ``draft``. It asked ``GET /releases/tags/<tag>`` for the id,
and that endpoint resolves **published** releases only, so the draft this same step
created is invisible to the very next line. ``gh api … --jq .id`` then exits 404 under
``set -euo pipefail``, the publish step fails, the draft stays behind, and the next run
refuses because a draft already exists -- a ``v*`` tag could never publish (#332).

This module reads the release list instead:

    gh api --paginate "repos/<repo>/releases?per_page=100" \
      --jq '.[] | [.id, .tag_name, .draft] | @tsv'

and returns the id of the single draft whose ``tag_name`` is the tag being published.
Both fields are matched on purpose: ``tag_name`` alone can select the *published*
release of the same tag, and ``draft`` alone can select another tag's draft. Zero
matches and two matches both fail closed and print the number of matches, because
either one means the draft this run should publish is not there and guessing would
publish the wrong tree.

The listing is TSV rather than JSON pages because ``gh api --slurp`` (which would let
this module read ``--paginate`` output as one JSON array) is newer than the ``gh`` the
runner image carries: a flag the runner does not know would fail the publish step with
a usage error, which is the same dead end this card closes.

Usage: ``python3 .github/scripts/release_draft_id.py <releases.tsv> <tag>``
Exit 0 with the id on stdout, or exit 2 with a ``::error::`` line on stderr.
"""
from __future__ import annotations

import sys
from typing import List, Optional, Tuple

USAGE = "usage: release_draft_id.py <releases.tsv> <tag>"
FIELDS = 3


class ResolutionError(RuntimeError):
    """The release listing does not identify exactly one draft for the tag."""

    def __init__(self, message: str, matches: int) -> None:
        super().__init__(message)
        self.matches = matches


def parse_listing(text: str) -> List[Tuple[int, str, bool]]:
    """Parse ``[.id, .tag_name, .draft] | @tsv`` output into releases.

    Blank lines are skipped (``--jq`` ends every page with a newline). Anything else
    that is not exactly ``<id>\\t<tag>\\t<true|false>`` raises: a shape this function
    does not understand must not be read as "no draft here", because that would turn a
    broken listing into "publish nothing" and a wrong listing into "publish that one".
    """
    releases: List[Tuple[int, str, bool]] = []
    for number, line in enumerate(str(text).splitlines(), start=1):
        if not line.strip():
            continue
        fields = line.split("\t")
        if len(fields) != FIELDS:
            raise ResolutionError(
                "release listing line %d has %d field(s), expected %d "
                "(<id>\\t<tag_name>\\t<draft>)" % (number, len(fields), FIELDS),
                0,
            )
        raw_id, tag_name, raw_draft = fields
        try:
            release_id = int(raw_id)
        except ValueError:
            raise ResolutionError(
                "release listing line %d has a non-numeric id %r" % (number, raw_id), 0
            )
        if release_id <= 0:
            raise ResolutionError(
                "release listing line %d has a non-positive id %d" % (number, release_id), 0
            )
        if raw_draft not in ("true", "false"):
            raise ResolutionError(
                "release listing line %d has draft %r, expected true or false"
                % (number, raw_draft),
                0,
            )
        releases.append((release_id, tag_name, raw_draft == "true"))
    return releases


def draft_release_id(listing: str, tag: str) -> int:
    """Return the id of the one draft release whose ``tag_name`` is ``tag``.

    Raises :class:`ResolutionError` on a malformed listing, on zero or two or more
    drafts of that tag, and on an empty tag.
    """
    if not isinstance(tag, str) or not tag.strip():
        raise ResolutionError("tag is empty; refusing to resolve a draft", 0)
    releases = parse_listing(listing)
    drafts = [item for item in releases if item[1] == tag and item[2] is True]
    published = [item for item in releases if item[1] == tag and item[2] is not True]
    if len(drafts) != 1:
        raise ResolutionError(
            "%d draft releases match tag %s (%d published release(s) with that tag, "
            "%d release(s) listed in total); expected exactly the draft this run created"
            % (len(drafts), tag, len(published), len(releases)),
            len(drafts),
        )
    return drafts[0][0]


def main(argv: Optional[List[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 2:
        sys.stderr.write(USAGE + "\n")
        return 2
    path, tag = args
    try:
        with open(path, encoding="utf-8") as handle:
            listing = handle.read()
        release_id = draft_release_id(listing, tag)
    except OSError as error:
        sys.stderr.write("::error::cannot read the release listing %s: %s\n" % (path, error))
        return 2
    except ResolutionError as error:
        sys.stderr.write("::error::%s\n" % (error,))
        return 2
    sys.stdout.write("%d\n" % (release_id,))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
