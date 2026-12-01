#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::env;
use std::path::PathBuf;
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

fn sidecar_path() -> Option<PathBuf> {
    let dir = env::current_exe().ok()?.parent()?.to_path_buf();
    let suffix = if cfg!(target_os = "windows") { ".exe" } else { "" };
    Some(dir.join(format!("binaries/dt-{}-{}{}", ARCH, OS, suffix)))
}

fn dt_binary() -> String {
    if let Ok(binary) = env::var("DAYTHREAD_BIN") {
        return binary;
    }
    if let Some(path) = sidecar_path() {
        if path.exists() {
            return path.to_string_lossy().to_string();
        }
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
