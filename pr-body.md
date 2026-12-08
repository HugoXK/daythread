Part of #123.

Base: main@15f0c612786111655f4af832c8be2208643a15b2

## What changed

S3 of #123: the image no longer runs as root, and the read-only-root contract
is asserted instead of documented only.

- `Dockerfile`
  - Creates group/user `10001` and runs the container as `USER 10001:10001`.
  - `/data` is owned by that uid, so the home volume works unprivileged.
  - The only runtime write path is `/data`; `/app` stays read-only.
- `.github/workflows/ci.yml` (`docker-sandbox`)
  - Asserts `id -u` is not `0`.
  - Writes a probe to `/data` in the default image and in a
    `--read-only --tmpfs /tmp` run with a named `/data` volume. The volume is
    seeded from the image, which is what gives uid 10001 ownership.
- `README.md` / `docs/CLI.md`
  - Container section: uid, the only writable path, the read-only-root command
    with a named volume, loopback-only publishing, and no Docker socket.
  - Isolated install with `pipx`/`uv` pinned to a release tag, plus
    upgrade/rollback by reinstalling the target tag.
- `tests/test_container.py`: the `USER` line is not root, `/data` is chowned to
  10001, `DAYTHREAD_HOME=/data` and the volume are present, and CI contains the
  uid/probe/read-only assertions.

## Scope

- This is the container half of S3. A Homebrew formula is **not** shipped here:
  no tap exists yet, and an untested formula would be worse than none. It is
  called out in `README.md` as still tracked on #123, together with the
  pipx/uv install docs that are shipped.
- No image contents changed beyond the runtime user; the existing
  `pip install -e ".[crypto]"` layer is untouched.
- `deploy/docker-compose.yml` already runs the built image and needs no change;
  it mounts named volumes, which inherit the same ownership.

## Security notes

- **Boundary.** Drops root at container start; no new process, socket, or
  capability is introduced.
- **Writes.** Only `/data` is writable in the documented read-only-root run.
  `/app` is not writable by the runtime uid.
- **Secrets.** `DAYTHREAD_HOME=/data` is unchanged, so the master key and
  database keep their existing permissions; uid 10001 owns them.
- **Publishing.** Docs repeat that a server binds loopback and that a public
  listener needs TLS plus authentication in front.
- **Supply chain.** No new package; the base image digest pinning policy is
  unchanged (tracked separately).
- **Failure mode.** A missing `useradd` would fail the build, not start the
  container as root; the CI uid assertion is a second check.

## Security review checklist

- [x] Boundary: non-root runtime; no added capability or socket.
- [x] Taint: no user input in the image build.
- [x] Policy and approval: unchanged.
- [x] Secrets: no key material in a layer; `/data` ownership preserved.
- [x] File and path handling: `/data` is the only writable path.
- [x] Failure mode: build fails closed; CI asserts the uid.
- [x] Logging and audit: unchanged.
- [x] Tests: `tests/test_container.py` plus the existing docs/contracts suites.
- [x] Supply chain: no new dependency; base image policy unchanged.
- [x] Residual risk: the Homebrew install path is still open on #123.

## Ran

```
python3 -m pytest tests/test_container.py tests/test_docs.py tests/test_contracts.py -q
31 passed in 0.60s

python3 -m ruff check tests/test_container.py
All checks passed!

make typecheck
type gate: OK (matches 8 baseline entr(y/ies))
```

The local Docker daemon resolved `python:3.12-slim` metadata but the layer
download ended with `error reading from server: EOF` on this host, so the image
itself is built and exercised by the `docker-sandbox` CI job; the three
assertions above are the ones it runs. The Dockerfile change is the `USER` and
chown lines only.

Undo is `git revert 6b43e8b`; no migration and no change to any command.
