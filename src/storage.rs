//! Cookies and browser `storage_state` export/import with strict secret redaction (`CS-54`,
//! `CS-56`, `R19`) and bounded sizes (`CS-37`).
//!
//! Raw cookie and web-storage values NEVER appear in [`fmt::Debug`], [`fmt::Display`], error
//! messages, or log summaries.

use std::fmt;

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};

use crate::{error::BrowserError, policy::BrowserSecurityPolicy, telemetry::REDACTED_VALUE};

/// Maximum cookies accepted in a single set/import call (`CS-37`).
pub const MAX_COOKIES_PER_CALL: usize = 512;

/// Maximum storage entries exported or imported per storage area (`CS-37`).
pub const MAX_STORAGE_ENTRIES_PER_AREA: usize = 1_000;

/// Maximum storage origins imported in a single `storage_state` payload (`CS-37`).
pub const MAX_STORAGE_ORIGINS: usize = 64;

/// Maximum bytes for a single cookie or storage entry value (`CS-37`).
pub const MAX_STORAGE_VALUE_BYTES: usize = 64 * 1024;

/// Sensitive cookie name patterns always flagged as high-sensitivity credentials.
const SENSITIVE_COOKIE_FRAGMENTS: &[&str] = &[
    "session", "sess", "token", "auth", "jwt", "sid", "csrf", "xsrf", "secret", "key", "pass",
    "cred", "oauth", "id_token", "refresh",
];

/// Returns `true` when `name` matches common authentication/session cookie patterns.
pub fn is_sensitive_cookie_name(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    SENSITIVE_COOKIE_FRAGMENTS
        .iter()
        .any(|frag| lower.contains(frag))
}

/// Cookie record returned by CDP `Network.getCookies` or supplied to `Network.setCookies`.
///
/// [`fmt::Debug`] and [`fmt::Display`] unconditionally redact `value` (`CS-54`, `CS-56`).
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserCookie {
    pub name: String,
    pub value: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    #[serde(default)]
    pub http_only: bool,
    #[serde(default)]
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

impl fmt::Debug for BrowserCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserCookie")
            .field("name", &self.name)
            .field("value", &REDACTED_VALUE)
            .field("value_len", &self.value.len())
            .field("domain", &self.domain)
            .field("path", &self.path)
            .field("url", &self.url)
            .field("expires", &self.expires)
            .field("http_only", &self.http_only)
            .field("secure", &self.secure)
            .field("same_site", &self.same_site)
            .finish()
    }
}

impl fmt::Display for BrowserCookie {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let scope = self
            .domain
            .as_deref()
            .or(self.url.as_deref())
            .unwrap_or("(page)");
        write!(
            f,
            "{}={REDACTED_VALUE} (domain={}, path={}, http_only={}, secure={})",
            self.name,
            scope,
            self.path.as_deref().unwrap_or("/"),
            self.http_only,
            self.secure
        )
    }
}

/// Safe log/display projection of [`BrowserCookie`] that never contains the raw cookie value.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedBrowserCookie {
    pub name: String,
    pub value: String,
    pub value_len: usize,
    pub sensitive: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires: Option<f64>,
    pub http_only: bool,
    pub secure: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_site: Option<String>,
}

impl BrowserCookie {
    /// Produce a log-safe redacted projection (`CS-56`).
    pub fn redacted(&self) -> RedactedBrowserCookie {
        RedactedBrowserCookie {
            name: self.name.clone(),
            value: REDACTED_VALUE.to_owned(),
            value_len: self.value.len(),
            sensitive: self.http_only || self.secure || is_sensitive_cookie_name(&self.name),
            domain: self.domain.clone(),
            path: self.path.clone(),
            expires: self.expires,
            http_only: self.http_only,
            secure: self.secure,
            same_site: self.same_site.clone(),
        }
    }
}

/// Redact a slice of cookies for logs, summaries, and audit output (`CS-56`).
pub fn redact_cookies_for_log(cookies: &[BrowserCookie]) -> Vec<RedactedBrowserCookie> {
    cookies.iter().map(BrowserCookie::redacted).collect()
}

/// Single Web Storage (`localStorage` / `sessionStorage`) key-value entry with redacted `Debug`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageEntry {
    pub name: String,
    pub value: String,
}

impl fmt::Debug for StorageEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageEntry")
            .field("name", &self.name)
            .field("value", &REDACTED_VALUE)
            .field("value_len", &self.value.len())
            .finish()
    }
}

/// Per-origin `localStorage` and `sessionStorage` snapshot.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OriginStorageState {
    pub origin: String,
    #[serde(default)]
    pub local_storage: Vec<StorageEntry>,
    #[serde(default)]
    pub session_storage: Vec<StorageEntry>,
}

impl fmt::Debug for OriginStorageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OriginStorageState")
            .field("origin", &self.origin)
            .field("local_storage_count", &self.local_storage.len())
            .field("session_storage_count", &self.session_storage.len())
            .finish()
    }
}

/// Playwright-compatible browser storage state (`cookies` + per-origin Web Storage).
///
/// [`fmt::Debug`] redacts all cookie and storage values (`CS-54`, `CS-56`).
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct BrowserStorageState {
    #[serde(default)]
    pub cookies: Vec<BrowserCookie>,
    #[serde(default)]
    pub origins: Vec<OriginStorageState>,
}

impl fmt::Debug for BrowserStorageState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BrowserStorageState")
            .field("cookie_count", &self.cookies.len())
            .field("origins", &self.origins)
            .finish()
    }
}

impl BrowserStorageState {
    /// Return a redacted copy suitable for tool summaries and logs (`CS-56`).
    pub fn redacted_summary(&self) -> serde_json::Value {
        serde_json::json!({
            "cookies": redact_cookies_for_log(&self.cookies),
            "origins": self.origins.iter().map(|origin| {
                serde_json::json!({
                    "origin": origin.origin,
                    "local_storage_keys": origin.local_storage.iter().map(|entry| &entry.name).collect::<Vec<_>>(),
                    "session_storage_keys": origin.session_storage.iter().map(|entry| &entry.name).collect::<Vec<_>>(),
                })
            }).collect::<Vec<_>>(),
        })
    }
}

/// Validate a batch of cookies before sending them to CDP `Network.setCookies`, checking bounds
/// and origin authorization without ever echoing cookie values in errors (`CS-34`, `CS-56`).
pub fn validate_cookies_for_policy(
    cookies: &[BrowserCookie],
    fallback_url: Option<&str>,
    policy: &BrowserSecurityPolicy,
    granted_caps: &[CapabilitySpec],
) -> Result<(), BrowserError> {
    if cookies.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "cookie list must not be empty".to_owned(),
        ));
    }
    if cookies.len() > MAX_COOKIES_PER_CALL {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie batch ({}) exceeds maximum of {MAX_COOKIES_PER_CALL}",
            cookies.len()
        )));
    }
    for (idx, cookie) in cookies.iter().enumerate() {
        if cookie.name.trim().is_empty()
            || cookie.name.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
        {
            return Err(BrowserError::InvalidArgument(format!(
                "cookie at index {idx} has an invalid name"
            )));
        }
        if cookie.value.len() > MAX_STORAGE_VALUE_BYTES {
            return Err(BrowserError::InvalidArgument(format!(
                "cookie `{}` value exceeds maximum of {MAX_STORAGE_VALUE_BYTES} bytes",
                cookie.name
            )));
        }
        if let Some(same_site) = cookie.same_site.as_deref() {
            if !matches!(same_site, "Strict" | "Lax" | "None") {
                return Err(BrowserError::InvalidArgument(format!(
                    "cookie `{}` has unsupported same_site `{same_site}`",
                    cookie.name
                )));
            }
        }
        let target_url = if let Some(url) = cookie.url.as_deref() {
            url.to_owned()
        } else if let Some(domain) = cookie.domain.as_deref() {
            let host = domain.trim().trim_start_matches('.');
            let scheme = if cookie.secure { "https" } else { "http" };
            format!("{scheme}://{host}/")
        } else if let Some(page_url) = fallback_url {
            page_url.to_owned()
        } else {
            return Err(BrowserError::InvalidArgument(format!(
                "cookie `{}` requires `url` or `domain` when no page URL is loaded",
                cookie.name
            )));
        };
        policy.authorize_initial_navigation(&target_url, granted_caps)?;
    }
    Ok(())
}

/// Static isolated-world JS helper reading current origin's `localStorage` and `sessionStorage`.
pub(crate) const ISOLATED_READ_STORAGE_FN: &str = r#"function (maxEntries) {
  const origin = window.location?.origin;
  if (!origin || origin === "null") return null;
  const readArea = (store) => {
    const out = [];
    if (!store) return out;
    const count = Math.min(store.length, maxEntries);
    for (let idx = 0; idx < count; idx += 1) {
      const key = store.key(idx);
      if (key !== null) out.push({ name: key, value: store.getItem(key) ?? "" });
    }
    return out;
  };
  return {
    origin,
    local_storage: readArea(window.localStorage),
    session_storage: readArea(window.sessionStorage),
  };
}"#;

/// Static isolated-world JS helper writing entries into `localStorage` and `sessionStorage`.
pub(crate) const ISOLATED_WRITE_STORAGE_FN: &str = r#"function (payload) {
  const origin = window.location?.origin;
  if (!origin || origin === "null") return { ok: false, error: "opaque origin" };
  if (payload.clear) {
    window.localStorage.clear();
    window.sessionStorage.clear();
  }
  let localWritten = 0;
  for (const item of payload.local_storage || []) {
    window.localStorage.setItem(String(item.name), String(item.value));
    localWritten += 1;
  }
  let sessionWritten = 0;
  for (const item of payload.session_storage || []) {
    window.sessionStorage.setItem(String(item.name), String(item.value));
    sessionWritten += 1;
  }
  return { ok: true, origin, localWritten, sessionWritten };
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookie_and_storage_debug_display_and_redaction_never_leak_values() {
        let cookie = BrowserCookie {
            name: "session_token".to_owned(),
            value: "eyJhbGciOiJIUzI1NiJ9.super-secret-payload".to_owned(),
            domain: Some("portal.example.com".to_owned()),
            path: Some("/".to_owned()),
            url: None,
            expires: None,
            http_only: true,
            secure: true,
            same_site: Some("Strict".to_owned()),
        };

        let debug_str = format!("{cookie:?}");
        let display_str = format!("{cookie}");
        assert!(debug_str.contains(REDACTED_VALUE));
        assert!(display_str.contains(REDACTED_VALUE));
        assert!(!debug_str.contains("super-secret-payload"));
        assert!(!display_str.contains("super-secret-payload"));

        let state = BrowserStorageState {
            cookies: vec![cookie],
            origins: vec![OriginStorageState {
                origin: "https://portal.example.com".to_owned(),
                local_storage: vec![StorageEntry {
                    name: "auth_jwt".to_owned(),
                    value: "raw-jwt-value".to_owned(),
                }],
                session_storage: Vec::new(),
            }],
        };
        let state_debug = format!("{state:?}");
        let summary_json = state.redacted_summary().to_string();
        assert!(!state_debug.contains("super-secret-payload"));
        assert!(!state_debug.contains("raw-jwt-value"));
        assert!(!summary_json.contains("super-secret-payload"));
        assert!(!summary_json.contains("raw-jwt-value"));
        assert!(summary_json.contains(REDACTED_VALUE));
    }
}
