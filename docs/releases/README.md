# Releases

One release a week: **Friday 20:00 Asia/Shanghai (12:00 UTC)**, with a 13:00Z
catch-up delivery. The cadence is the same rule as Fledge's ADR 0030.

The next version is allocated from the highest tag that carries a **GitHub
Release**. A tag whose publish failed still exists, so it still consumes its
number: the planner refuses to advance past it (`unreleased-tag`) until either
the release is published or the tag is recorded in `abandoned.json` here. That
keeps the release feed from silently skipping a version.

`abandoned.json` holds tags that will never be published, with the evidence:

```json
{"abandoned": [{"tag": "v0.1.1", "commit": "<40-hex>", "reason": "why"}]}
```

The planner reports the abandoned tags it carries past as `supersedes`, and the
mechanical release pull request names them. A version that ships after an
abandoned tag is therefore a recorded decision, not a gap.

The first release of a UTC week bumps the minor; a later release in the same
week bumps the patch. A pre-release tag (`v0.2.0-alpha.1`) publishes its core
version (`0.2.0`) and consumes nothing.

The slot is filled at most once. The 13:00Z catch-up (and any manual dispatch
after the slot) refuses with `slot-shipped` when the newest tag was created at
or after the Friday 12:00Z boundary, so a late run cannot ship a second release
in the same week.

## Registers

- [MIGRATIONS.md](MIGRATIONS.md) — per-release schema migration ledger and the
  operator checklist for upgrading a store.
- [DEPRECATIONS.md](DEPRECATIONS.md) — index of open deprecations (surface,
  replacement, removal release) and completed removals.
