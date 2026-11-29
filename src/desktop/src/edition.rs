//! Centralized edition metadata, website placeholder config, and allowlisted external link opener.

use crate::error::{AppError, AppResult};
use serde::{Deserialize, Serialize};

pub const EDITION_ID: &str = "open-source";
pub const EDITION_NAME: &str = "SSHBay Open Source";
pub const LICENSE_NAME: &str = "Apache-2.0";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Single central configuration point for the official SSHBay Pro URL.
pub const PRO_WEBSITE_URL: &str = "https://sshbay.com/pro";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EditionInfo {
    pub edition: &'static str,
    pub edition_name: &'static str,
    pub license: &'static str,
    pub version: &'static str,
    pub pro_url: &'static str,
    pub is_placeholder_url: bool,
}

pub fn edition_info() -> EditionInfo {
    EditionInfo {
        edition: EDITION_ID,
        edition_name: EDITION_NAME,
        license: LICENSE_NAME,
        version: APP_VERSION,
        pro_url: PRO_WEBSITE_URL,
        is_placeholder_url: is_placeholder_url(PRO_WEBSITE_URL),
    }
}

pub fn is_placeholder_url(url: &str) -> bool {
    let trimmed = url.trim();
    let without_scheme = trimmed
        .strip_prefix("https://")
        .or_else(|| trimmed.strip_prefix("http://"))
        .unwrap_or(trimmed);
    let authority = without_scheme.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("").to_ascii_lowercase();
    host.ends_with(".example")
        || matches!(host.as_str(), "example.com" | "example.org" | "example.net")
}

pub fn validate_release_url(url: &str) -> AppResult<()> {
    if is_placeholder_url(url) {
        return Err(AppError::conflict(
            "placeholderUrl",
            "Replace the placeholder .example URL in edition.rs before a public release.",
        ));
    }
    Ok(())
}

pub fn assert_release_url_ready() -> AppResult<()> {
    validate_release_url(PRO_WEBSITE_URL)
}

pub fn resolve_external_link(key: &str) -> AppResult<&'static str> {
    match key {
        "pro" => validate_https_url(PRO_WEBSITE_URL),
        _ => Err(AppError::bad_request("unknownLinkKey", "Unknown external link key.")),
    }
}

fn validate_https_url(url: &'static str) -> AppResult<&'static str> {
    if !url.starts_with("https://") || url.len() <= 8 {
        return Err(AppError::forbidden("unsafeUrl", "External links must use HTTPS."));
    }
    if url.chars().any(|c| {
        c.is_whitespace()
            || c.is_control()
            || matches!(c, '&' | '|' | '<' | '>' | '^' | '%' | '"' | '\'' | '\\')
    }) {
        return Err(AppError::forbidden("unsafeUrl", "External link contains disallowed characters."));
    }
    Ok(url)
}

pub fn open_external_link(key: &str) -> AppResult<&'static str> {
    let url = resolve_external_link(key)?;
    launch_browser_url(url)?;
    Ok(url)
}

pub(crate) fn launch_browser_url(url: &str) -> AppResult<()> {
    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt;
        use windows_sys::Win32::UI::Shell::ShellExecuteW;
        use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;
        let op: Vec<u16> = std::ffi::OsStr::new("open").encode_wide().chain(Some(0)).collect();
        let target: Vec<u16> = std::ffi::OsStr::new(url).encode_wide().chain(Some(0)).collect();
        let res = unsafe {
            ShellExecuteW(
                std::ptr::null_mut(),
                op.as_ptr(),
                target.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                SW_SHOWNORMAL,
            )
        } as isize;
        if res <= 32 {
            return Err(AppError::internal(format!("Could not open browser (ShellExecuteW code {res}).")));
        }
    }
    #[cfg(not(windows))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn edition_info_exposes_open_source_and_central_pro_url() {
        let info = edition_info();
        assert_eq!(info.edition, "open-source");
        assert_eq!(info.edition_name, "SSHBay Open Source");
        assert_eq!(info.license, "Apache-2.0");
        assert_eq!(info.pro_url, PRO_WEBSITE_URL);
        assert!(info.pro_url.starts_with("https://"));
        assert!(!info.is_placeholder_url);
    }

    #[test]
    fn resolve_external_link_allows_only_known_keys_and_rejects_arbitrary_urls() {
        assert_eq!(resolve_external_link("pro").unwrap(), PRO_WEBSITE_URL);
        for bad in ["https://evil.example", "http://127.0.0.1:8080", "", "unknown", "pro "] {
            let err = resolve_external_link(bad).unwrap_err();
            assert_eq!(err.code, "unknownLinkKey");
        }
    }

    #[test]
    fn validate_https_url_rejects_non_https_and_metacharacters() {
        for bad in [
            "http://sshbay.com/pro",
            "https://",
            "https://sshbay.com/pro&calc",
            "https://sshbay.com/pro|whoami",
            "https://sshbay.com/pro with-space",
            "https://sshbay.com/pro\"quote",
        ] {
            let err = validate_https_url(bad).unwrap_err();
            assert_eq!(err.code, "unsafeUrl");
        }
        assert!(validate_https_url("https://sshbay.com/pro").is_ok());
    }

    #[test]
    fn placeholder_url_detection_works() {
        assert!(is_placeholder_url("https://sshbay.example/pro"));
        assert!(is_placeholder_url("https://SSHBAY.EXAMPLE:443/pro"));
        assert!(is_placeholder_url("https://example.com/pro"));
        assert!(!is_placeholder_url("https://sshbay.com/pro"));
        assert!(!is_placeholder_url("https://sshbay.dev/pro"));
    }

    #[test]
    fn release_url_guard_checks_placeholder_and_env_override() {
        let err = validate_release_url("https://sshbay.example/pro").unwrap_err();
        assert_eq!(err.code, "placeholderUrl");
        assert!(validate_release_url("https://sshbay.com/pro").is_ok());
        if std::env::var("SSHBAY_RELEASE_CHECK").as_deref() == Ok("1") {
            assert!(assert_release_url_ready().is_ok());
        }
    }
}
