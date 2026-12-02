"""Deterministic case generation for the property suites in this package.

The repo is stdlib-only on purpose, so there is no Hypothesis here: a run is a
pure function of two numbers, and a failing case names the command that
replays it.

* ``PROPERTY_SEED`` -- base seed of the run (default ``20261202``);
* ``PROPERTY_CASES`` -- cases per family (default ``120``).

A failure reported as ``seed=7 case=41`` is replayed with
``PROPERTY_SEED=7 PROPERTY_CASES=42``.
"""

from __future__ import annotations

import os
import random
from typing import Iterator, Tuple

DEFAULT_SEED = 20261202
DEFAULT_CASES = 120


def base_seed() -> int:
    return int(os.environ.get("PROPERTY_SEED", DEFAULT_SEED))


def case_count() -> int:
    return int(os.environ.get("PROPERTY_CASES", DEFAULT_CASES))


def cases(tag: str) -> Iterator[Tuple[str, random.Random]]:
    """Yield ``(label, rng)``; the label carries the exact replay numbers."""
    seed = base_seed()
    for index in range(case_count()):
        yield "seed={} case={} {}".format(seed, index, tag), random.Random(seed * 1000 + index)
