#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(target_arch = "aarch64")]
const ARCH: &str = "aarch64";
#[cfg(target_arch = "x86_64")]
const ARCH: &str = "x86_64";
#[cfg(not(any(target_arch = "aarch64", target_arch = "x86_64")))]
const ARCH: &str = "unknown";

#[cfg(target_os = "macos")]
const OS: &str = "apple-darwin";
#[cfg(target_os = "linux")]
const OS: &str = "unknown-linux-gnu";
#[cfg(target_os = "windows")]
const OS: &str = "pc-windows-msvc";
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
const OS: &str = "unknown";

const EXE_SUFFIX: &str = if cfg!(target_os = "windows") {
    ".exe"
} else {
    ""
};

// Tauri's bundler (`copy_binaries`) strips the target triple from an
// `externalBin` and copies it next to the executable, so the packaged layout is
// `<exe dir>/dt[.exe]`. The triple-suffixed name is only the build-time input
// layout, kept as a fallback for `cargo run` / unpackaged development.
fn sidecar_candidates_in(dir: &Path) -> Vec<PathBuf> {
    vec![
        dir.join(format!("dt{}", EXE_SUFFIX)),
        dir.join(format!("binaries/dt-{}-{}{}", ARCH, OS, EXE_SUFFIX)),
    ]
}

fn sidecar_candidates() -> Vec<PathBuf> {
    env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(|parent| parent.to_path_buf()))
        .map(|dir| sidecar_candidates_in(&dir))
        .unwrap_or_default()
}

fn sidecar_path() -> Option<PathBuf> {
    sidecar_candidates()
        .into_iter()
        .find(|candidate| candidate.exists())
}

fn dt_binary() -> String {
    if let Ok(binary) = env::var("DAYTHREAD_BIN") {
        return binary;
    }
    if let Some(path) = sidecar_path() {
        return path.to_string_lossy().to_string();
    }
    "dt".to_string()
}

#[tauri::command]
fn run_dt(args: Vec<String>) -> Result<String, String> {
    let binary = dt_binary();
    let mut command = Command::new(&binary);
    if binary.contains("python") {
        command.args(["-m", "daythread"]);
    }
    command.args(args);
    let output = command.output().map_err(|error| error.to_string())?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout).to_string())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).to_string())
    }
}

fn main() {
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![run_dt])
        .run(tauri::generate_context!())
        .expect("error while running Daythread");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sidecar_candidates_prefer_the_bundled_layout() {
        let dir = Path::new("/opt/daythread");
        let candidates = sidecar_candidates_in(dir);
        assert_eq!(candidates.len(), 2);
        assert_eq!(candidates[0], dir.join(format!("dt{}", EXE_SUFFIX)));
        assert_eq!(
            candidates[1],
            dir.join(format!("binaries/dt-{}-{}{}", ARCH, OS, EXE_SUFFIX))
        );
    }

    #[test]
    fn bundled_sidecar_name_drops_the_target_triple() {
        let dir = Path::new("/opt/daythread");
        let bundled = sidecar_candidates_in(dir)[0]
            .file_name()
            .expect("bundled candidate has a file name")
            .to_string_lossy()
            .to_string();
        assert_eq!(bundled, format!("dt{}", EXE_SUFFIX));
        assert!(!bundled.contains(ARCH));
        assert!(!bundled.contains(OS));
    }
}
