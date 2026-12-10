# Daythread Tauri shell

Cross-platform Tauri v2 shell that drives the local `dt` CLI.

```bash
python3 -m pip install -e ..
cd desktop-tauri/src-tauri
cargo build
```

Bundle a `.app` and `.dmg` (builds the `dt` sidecar first):

```bash
make tauri-bundle
```

This produces `src-tauri/target/release/bundle/macos/Daythread.app` and
`bundle/dmg/Daythread_<version>_aarch64.dmg`. Bundling requires the PyInstaller
sidecar (`externalBin` is enabled): `python3 -m pip install -e ..[sidecar]` before
running `make tauri-bundle`, or `make sidecar` alone to build it into
`src-tauri/binaries/dt-<target-triple>`. Build the sidecar with an interpreter
whose architecture matches the Rust target (an arm64 Python for an arm64
build), and from a clean venv if PyInstaller reports environment conflicts.

The shell resolves `dt` in this order: `DAYTHREAD_BIN` env override, the bundled
`binaries/dt-<triple>` sidecar next to the app executable, then `dt` on `PATH`.

Linux and Windows bundles are built by `.github/workflows/desktop.yml` on
`main` pushes, `v*` tags, and manual dispatch; artifacts are uploaded per
platform. macOS bundles stay local (`make tauri-bundle`).

The macOS-native SwiftUI shell in `desktop/` is an alternative with no Rust
toolchain requirement.
