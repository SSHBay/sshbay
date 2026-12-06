//! Read-only WSL2 distribution discovery from `HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`.
//! Queries the local Windows registry via inbox `reg.exe` with a bounded timeout and short TTL
//! cache without launching the WSL VM, so stopped distributions never hang Commander listings.

use crate::commander_types::LocalRootInfo;
use std::collections::HashSet;

const MAX_WSL_ROOTS: usize = 16;

/// Shared strict validator for WSL distribution names across `commander_wsl`, `commander_types`,
/// and `commander_local_guard`. Rejects traversal, trailing dots, and reserved Windows device names.
pub fn is_valid_wsl_distro(distro: &str) -> bool {
    if distro.is_empty()
        || distro.len() > 64
        || distro == "."
        || distro == ".."
        || distro.ends_with('.')
        || !distro
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    let stem = distro.split('.').next().unwrap_or("").to_ascii_uppercase();
    !matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL"
            | "COM1" | "COM2" | "COM3" | "COM4" | "COM5" | "COM6" | "COM7" | "COM8" | "COM9"
            | "LPT1" | "LPT2" | "LPT3" | "LPT4" | "LPT5" | "LPT6" | "LPT7" | "LPT8" | "LPT9"
    )
}

/// Returns validated `\\wsl.localhost\<distro>` local root entries on Windows (empty on non-Windows).
pub fn enumerate_wsl_roots() -> Vec<LocalRootInfo> {
    #[cfg(not(windows))]
    {
        Vec::new()
    }
    #[cfg(windows)]
    {
        use std::sync::{Mutex, OnceLock};
        use std::time::{Duration, Instant};

        type WslRootsCache = Option<(Instant, Vec<LocalRootInfo>)>;
        static CACHE: OnceLock<Mutex<WslRootsCache>> = OnceLock::new();
        let lock = CACHE.get_or_init(|| Mutex::new(None));
        if let Ok(guard) = lock.lock() {
            if let Some((at, ref cached)) = *guard {
                if at.elapsed() < Duration::from_secs(15) {
                    return cached.clone();
                }
            }
        }
        let fresh = query_wsl_roots_bounded();
        if let Ok(mut guard) = lock.lock() {
            *guard = Some((Instant::now(), fresh.clone()));
        }
        fresh
    }
}

#[cfg(windows)]
fn query_wsl_roots_bounded() -> Vec<LocalRootInfo> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".into());
    let reg = PathBuf::from(root).join("System32").join("reg.exe");
    if !reg.is_file() {
        return Vec::new();
    }
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    let Ok(mut child) = Command::new(&reg)
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss",
            "/s",
            "/v",
            "DistributionName",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
    else {
        return Vec::new();
    };
    crate::job_object::assign_child_to_job(Some(child.id()));

    let mut stdout = child.stdout.take();
    let reader_handle = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut out) = stdout {
            let _ = out.take(256 * 1024).read_to_end(&mut buf);
        }
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(2);
    let exited_ok = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.success(),
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                break false;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(15)),
            Err(_) => break false,
        }
    };
    let bytes = reader_handle.join().unwrap_or_default();
    if !exited_ok {
        return Vec::new();
    }
    parse_wsl_lxss_reg_output(&String::from_utf8_lossy(&bytes))
}

pub fn parse_wsl_lxss_reg_output(raw: &str) -> Vec<LocalRootInfo> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        let Some((name_tok, rest)) = trimmed.split_once(char::is_whitespace) else {
            continue;
        };
        if name_tok != "DistributionName" {
            continue;
        }
        let rest = rest.trim_start();
        let Some((type_tok, after_type)) = rest.split_once(char::is_whitespace) else {
            continue;
        };
        if type_tok != "REG_SZ" {
            continue;
        }
        let distro = after_type.trim();
        if distro.is_empty() || distro.eq_ignore_ascii_case("docker-desktop-data") {
            continue;
        }
        if !is_valid_wsl_distro(distro) {
            continue;
        }
        let key = distro.to_ascii_lowercase();
        if !seen.insert(key) {
            continue;
        }
        out.push(LocalRootInfo {
            label: format!("WSL: {distro}"),
            path: format!(r"\\wsl.localhost\{distro}"),
            kind: "wsl".into(),
        });
        if out.len() >= MAX_WSL_ROOTS {
            break;
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_wsl_distros_and_skips_docker_data_prefix_fakes_and_invalid_names() {
        let sample = "\
HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{1111}
    DistributionName    REG_SZ    Ubuntu-24.04
    DistributionNameExtra    REG_SZ    FakeDistro

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{2222}
    DistributionName    REG_SZ    docker-desktop-data

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{3333}
    DistributionName    REG_SZ    ../evil

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{3334}
    DistributionName    REG_SZ    CON

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{3335}
    DistributionName    REG_SZ    trailing.

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{4444}
    DistributionName    REG_SZ    Debian

HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Lxss\\{5555}
    DistributionName    REG_SZ    ubuntu-24.04
";
        let roots = parse_wsl_lxss_reg_output(sample);
        assert_eq!(roots.len(), 2);
        assert_eq!(roots[0].label, "WSL: Ubuntu-24.04");
        assert_eq!(roots[0].path, r"\\wsl.localhost\Ubuntu-24.04");
        assert_eq!(roots[0].kind, "wsl");
        assert_eq!(roots[1].label, "WSL: Debian");
        assert_eq!(roots[1].path, r"\\wsl.localhost\Debian");
    }
}
