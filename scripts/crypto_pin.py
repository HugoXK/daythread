"""Pinned signing dependency (#362).

The release job decrypts ``DAYTHREAD_SIGNING_KEY`` and imports ``cryptography``
in the same process, so the version is pinned here, in ``pyproject.toml`` and in
the hash-checked ``requirements-release.txt``.  Bump all three together; run
``python -m unittest tests.test_crypto_pin``; ``docs/RELEASE.md`` has the steps.
"""

from __future__ import annotations

import importlib
from typing import Any

PINNED_CRYPTOGRAPHY = "51.0.1"


class CryptoPinError(RuntimeError):
    """The imported ``cryptography`` is not the pinned release build."""


def require_pinned_cryptography(module: Any = None) -> None:
    """Refuse to sign unless the imported package is the pinned version.

    ``module`` is injectable so the failure path is testable without a second
    install; production callers pass nothing and the real package is imported.
    """

    imported = module if module is not None else importlib.import_module("cryptography")
    found = getattr(imported, "__version__", None)
    if found != PINNED_CRYPTOGRAPHY:
        raise CryptoPinError(
            "cryptography {} is not the pinned signing dependency {}".format(
                found or "<unknown>", PINNED_CRYPTOGRAPHY
            )
        )
