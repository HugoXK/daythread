"""Dependency-free message catalogs and locale-aware formatting (#122).

One local JSON catalog per locale.  A value is a named format string or a
``{"one": ..., "other": ...}`` plural mapping; lookup falls back to ``en`` and
then to the key with a logged warning.  Formatting uses explicit patterns here,
never the process ``LC_TIME``.  Nothing is fetched and no value contains markup.
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import date, datetime
from pathlib import Path
from string import Formatter
from typing import Any, Dict, List, Mapping, Optional, Tuple

LOGGER = logging.getLogger(__name__)

DEFAULT_LOCALE = "en"
SUPPORTED: Tuple[str, ...] = ("en", "zh-CN")
CATALOG_DIR = Path(__file__).resolve().with_name("locales")

# Known tags fold to a shipped catalog; an unlisted tag resolves to `en`.
_ALIASES = {
    "en": "en", "en-us": "en", "en_us": "en", "en-gb": "en",
    "zh": "zh-CN", "zh-cn": "zh-CN", "zh_cn": "zh-CN",
    "zh-hans": "zh-CN", "zh-hans-cn": "zh-CN", "zh_hans_cn": "zh-CN",
}
_MONTHS_EN = ("January", "February", "March", "April", "May", "June", "July",
              "August", "September", "October", "November", "December")
_WEEKDAYS_EN = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_WEEKDAYS_ZH = "一二三四五六日"

_missing_logged: set = set()
_catalog_cache: Dict[str, Optional[Dict[str, Any]]] = {}


def normalize_locale(tag: Any) -> Optional[str]:
    if not isinstance(tag, str):
        return None
    value = tag.strip()
    if not value or value in ("C", "POSIX", "C.UTF-8"):
        return None
    value = value.split(".", 1)[0].split("@", 1)[0]
    return _ALIASES.get(value.lower())


def resolve_locale(
    setting: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    os_locale: Optional[str] = None,
) -> str:
    """Env > setting > OS > ``en``; an unknown level does not mask a lower one."""
    environ = os.environ if env is None else env
    if os_locale is None:
        os_locale = environ.get("LC_ALL") or environ.get("LC_MESSAGES") or environ.get("LANG")
    for candidate in (environ.get("DAYTHREAD_LANG"), setting, os_locale):
        normalized = normalize_locale(candidate)
        if normalized is not None:
            return normalized
    return DEFAULT_LOCALE


def _read_catalog(locale: str) -> Optional[Dict[str, Any]]:
    """The parsed catalog, or ``None`` when it is absent or malformed.

    ``None`` is cached too: one bad read must not be retried on every message,
    and the checker must be able to tell "loaded" from "fell back".
    """
    if locale in _catalog_cache:
        return _catalog_cache[locale]
    try:
        raw = json.loads((CATALOG_DIR / "{}.json".format(locale)).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        LOGGER.warning("catalog %s is unreadable: %s", locale, exc)
        raw = None
    if not isinstance(raw, dict):
        raw = None
    _catalog_cache[locale] = raw
    return raw


def load_catalog(locale: str) -> Dict[str, Any]:
    catalog = _read_catalog(locale)
    if catalog is None and locale != DEFAULT_LOCALE:
        return _read_catalog(DEFAULT_LOCALE) or {}
    return catalog or {}


def _log_missing(key: str, locale: str) -> None:
    marker = (locale, key)
    if marker not in _missing_logged:
        _missing_logged.add(marker)
        LOGGER.warning("missing i18n key %r for %s", key, locale)


def plural_form(locale: str, count: int) -> str:
    return "one" if locale == "en" and int(count) == 1 else "other"


def _fields(value: str) -> List[str]:
    try:
        return [name for _, name, _, _ in Formatter().parse(value) if name]
    except ValueError:
        return []


def translate(key: str, locale: str = DEFAULT_LOCALE, **params: Any) -> str:
    value = load_catalog(locale).get(key)
    if value is None and locale != DEFAULT_LOCALE:
        value = load_catalog(DEFAULT_LOCALE).get(key)
        if value is not None:
            _log_missing(key, locale)
    if value is None:
        _log_missing(key, DEFAULT_LOCALE)
        return key
    if isinstance(value, dict):
        try:
            count = int(params.get("count") or 0)
        except (TypeError, ValueError):
            count = 0
        params = dict(params, count=count)
        value = value.get(plural_form(locale, count)) or value.get("other")
        if value is None:
            _log_missing(key, locale)
            return key
    try:
        return str(value).format_map(params)
    except (KeyError, IndexError, ValueError):
        LOGGER.warning("i18n placeholder mismatch for %r in %s", key, locale)
        return key


def format_date(value: date, locale: str = DEFAULT_LOCALE) -> str:
    if locale == "zh-CN":
        return "{}年{}月{}日".format(value.year, value.month, value.day)
    return "{} {}, {}".format(_MONTHS_EN[value.month - 1], value.day, value.year)


def format_time(value: datetime, locale: str = DEFAULT_LOCALE) -> str:
    return "{:02d}:{:02d}".format(value.hour, value.minute)


def format_weekday_date(value: date, locale: str = DEFAULT_LOCALE) -> str:
    if locale == "zh-CN":
        return "{}月{}日 星期{}".format(value.month, value.day, _WEEKDAYS_ZH[value.weekday()])
    return "{}, {} {}".format(_WEEKDAYS_EN[value.weekday()], _MONTHS_EN[value.month - 1], value.day)


def _value_fields(value: Any) -> List[str]:
    values = value.values() if isinstance(value, dict) else [value]
    return [field for item in values for field in _fields(str(item))]


def _used_keys(root: Path) -> set:
    pattern = re.compile(r"[\"']([a-z][a-z0-9_.-]{2,})[\"']")
    found = set()
    for path in sorted((root / "daythread").rglob("*.py")):
        try:
            found.update(pattern.findall(path.read_text(encoding="utf-8")))
        except OSError:
            continue
    return found


def check_catalogs(root: Optional[Path] = None) -> Dict[str, Any]:
    """Parity, placeholder and unused-key report; ``ok`` is false on any fault."""
    root = Path(root) if root is not None else Path(__file__).resolve().parent.parent
    base = _read_catalog(DEFAULT_LOCALE) or {}
    base_keys = set(base)
    used = _used_keys(root)
    missing: Dict[str, List[str]] = {}
    placeholders: Dict[str, Dict[str, List[str]]] = {}
    extra: Dict[str, List[str]] = {}
    unreadable = [locale for locale in SUPPORTED if _read_catalog(locale) is None]
    for locale in SUPPORTED:
        catalog = _read_catalog(locale)
        if catalog is None:
            continue
        absent = sorted(base_keys - set(catalog))
        if absent:
            missing[locale] = absent
        beyond = sorted(set(catalog) - base_keys)
        if beyond:
            extra[locale] = beyond
        mismatch = {}
        for key in sorted(base_keys & set(catalog)):
            expected, actual = set(_value_fields(base[key])), set(_value_fields(catalog[key]))
            if expected != actual:
                mismatch[key] = sorted(expected ^ actual)
        if mismatch:
            placeholders[locale] = mismatch
    unused = sorted(base_keys - used)
    return {
        "ok": not missing and not placeholders and not unused and not extra and not unreadable,
        "locales": list(SUPPORTED),
        "keys": len(base_keys),
        "missing": missing,
        "placeholders": placeholders,
        "extra": extra,
        "unreadable": unreadable,
        "unused": unused,
    }
