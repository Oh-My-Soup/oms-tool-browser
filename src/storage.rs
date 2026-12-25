//! Cookies and browser `storage_state` export/import with strict secret redaction (`CS-54`,
//! `CS-56`, `R19`) and bounded sizes (`CS-37`).
//!
//! Raw cookie and web-storage values NEVER appear in [`fmt::Debug`], [`fmt::Display`], error
//! messages, or log summaries.

use std::{fmt, net::Ipv6Addr};

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use url::Url;

use crate::{
    error::BrowserError,
    policy::{BrowserSecurityPolicy, NormalizedOrigin},
    telemetry::REDACTED_VALUE,
};

/// Maximum cookies accepted in a single set/import call (`CS-37`).
pub const MAX_COOKIES_PER_CALL: usize = 512;

/// Maximum storage entries exported or imported per storage area (`CS-37`).
pub const MAX_STORAGE_ENTRIES_PER_AREA: usize = 1_000;

/// Maximum storage origins imported in a single `storage_state` payload (`CS-37`).
pub const MAX_STORAGE_ORIGINS: usize = 64;

/// Maximum bytes for a single cookie or storage entry name or value (`CS-37`).
pub const MAX_STORAGE_VALUE_BYTES: usize = 64 * 1024;

/// Maximum file size in bytes accepted when importing `storage_state` from disk (`CS-37`).
pub const MAX_STORAGE_STATE_FILE_BYTES: usize = 8 * 1024 * 1024;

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

fn format_host_for_url(host: &str) -> String {
    if host.contains(':') && !(host.starts_with('[') && host.ends_with(']')) {
        format!("[{host}]")
    } else {
        host.to_owned()
    }
}

/// Resolve a cookie to a concrete host-only URL for CDP `Network.setCookies` so Chromium creates
/// a host-only cookie (never passing `domain`, which Chromium stores as a wildcard `.domain`
/// cookie) and populates `fallback_url` when both `url` and `domain` are omitted.
pub(crate) fn resolve_host_only_cookie_url(
    cookie: &BrowserCookie,
    fallback_url: Option<&str>,
) -> Result<String, BrowserError> {
    if let Some(raw_url) = cookie
        .url
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        return Ok(raw_url.to_owned());
    }
    if let Some(raw_domain) = cookie
        .domain
        .as_deref()
        .map(str::trim)
        .filter(|val| !val.is_empty())
    {
        if raw_domain.starts_with('.') {
            return Err(BrowserError::OriginNotGranted {
                origin: format!("*.{}", raw_domain.trim_start_matches('.')),
                url: raw_domain.to_owned(),
            });
        }
        let scheme = if cookie.secure { "https" } else { "http" };
        let host = format_host_for_url(raw_domain);
        return Ok(format!("{scheme}://{host}/"));
    }
    if let Some(page_url) = fallback_url.map(str::trim).filter(|val| !val.is_empty()) {
        return Ok(page_url.to_owned());
    }
    Err(BrowserError::InvalidArgument(format!(
        "cookie `{}` requires `url`, `domain`, or an active page URL",
        cookie.name
    )))
}

/// Authorize a cookie target URL and enforce scheme / `secure` flag alignment (`R13`, `B5`, `CS-34`).
///
/// - Rejects opaque (`data:`) URLs for cookies.
/// - Rejects `http://` URLs combined with `secure: true`.
/// - When `secure: false`, browsers transmit that cookie over BOTH `http://` and `https://` for
///   that host, so BOTH schemes MUST be authorized.
fn authorize_cookie_url(
    cookie_name: &str,
    raw_url: &str,
    secure: bool,
    policy: &BrowserSecurityPolicy,
    granted_caps: &[CapabilitySpec],
) -> Result<NormalizedOrigin, BrowserError> {
    if raw_url.trim().is_empty() {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` has an empty `url`"
        )));
    }
    let (Some(origin), _) = policy.authorize_initial_navigation(raw_url, granted_caps)? else {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` cannot target an opaque `data:` URL"
        )));
    };
    if origin.scheme() == "http" && secure {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` cannot set `secure: true` for non-HTTPS URL `{}`",
            origin.as_str()
        )));
    }
    if !secure {
        let counterpart_scheme = if origin.scheme() == "https" {
            "http"
        } else {
            "https"
        };
        let counterpart = format!(
            "{counterpart_scheme}://{}/",
            format_host_for_url(origin.host())
        );
        policy.authorize_initial_navigation(&counterpart, granted_caps)?;
    }
    Ok(origin)
}

/// Authorize a cookie `domain` independently, rejecting leading-dot wildcard subdomain cookies
/// (since `BrowserSecurityPolicy` grants exact origins only) and host/port/path smuggling
/// (`R13`, `B5`, `CS-34`).
fn authorize_cookie_domain(
    cookie_name: &str,
    raw_domain: &str,
    secure: bool,
    policy: &BrowserSecurityPolicy,
    granted_caps: &[CapabilitySpec],
) -> Result<NormalizedOrigin, BrowserError> {
    if raw_domain.is_empty() || raw_domain != raw_domain.trim() {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` has an empty or untrimmed `domain`"
        )));
    }
    if raw_domain
        .bytes()
        .any(|byte| byte < 0x20 || byte == 0x7F || byte.is_ascii_whitespace())
        || raw_domain.contains(['/', '\\', '?', '#', '@'])
    {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` has an invalid `domain`"
        )));
    }
    if let Some(stripped) = raw_domain.strip_prefix('.') {
        let base = stripped.trim_start_matches('.');
        if base.is_empty() {
            return Err(BrowserError::InvalidArgument(format!(
                "cookie `{cookie_name}` has an invalid wildcard `domain`"
            )));
        }
        return Err(BrowserError::OriginNotGranted {
            origin: format!("*.{base}"),
            url: raw_domain.to_owned(),
        });
    }
    if raw_domain.ends_with('.') || raw_domain.contains("..") {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` has a malformed `domain` `{raw_domain}`"
        )));
    }

    let host_for_url = if raw_domain.contains(':') {
        let bare = raw_domain
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .unwrap_or(raw_domain);
        let parsed_v6 = bare.parse::<Ipv6Addr>().map_err(|_| {
            BrowserError::InvalidArgument(format!(
                "cookie `{cookie_name}` `domain` must not include a port or invalid IPv6 literal"
            ))
        })?;
        format!("[{parsed_v6}]")
    } else {
        raw_domain.to_owned()
    };

    let scheme = if secure { "https" } else { "http" };
    let synthetic_url = format!("{scheme}://{host_for_url}/");
    let parsed = Url::parse(&synthetic_url).map_err(|_| {
        BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` has a malformed `domain` `{raw_domain}`"
        ))
    })?;
    if parsed.port().is_some()
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.path() != "/"
        || parsed.query().is_some()
        || parsed.fragment().is_some()
    {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` `domain` must be a bare host without port, path, or credentials"
        )));
    }

    let (Some(origin), _) = policy.authorize_initial_navigation(&synthetic_url, granted_caps)?
    else {
        return Err(BrowserError::InvalidArgument(format!(
            "cookie `{cookie_name}` `domain` could not be resolved to an HTTP(S) origin"
        )));
    };
    if !secure {
        // Non-`Secure` cookies are transmitted over both `http://` and `https://` for this host.
        let https_counterpart = format!("https://{host_for_url}/");
        policy.authorize_initial_navigation(&https_counterpart, granted_caps)?;
    }
    Ok(origin)
}

/// Validate a batch of cookies before sending them to CDP `Network.setCookies`, checking bounds,
/// independent `url` and `domain` authorization, exact-host alignment (no wildcard parent domains),
/// and scheme/`secure` alignment without ever echoing cookie values in errors (`R13`, `B5`,
/// `CS-34`, `CS-56`).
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
            || cookie.name.len() > MAX_STORAGE_VALUE_BYTES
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
        if let Some(path) = cookie.path.as_deref() {
            if path.len() > MAX_STORAGE_VALUE_BYTES
                || path.bytes().any(|byte| byte < 0x20 || byte == 0x7F)
            {
                return Err(BrowserError::InvalidArgument(format!(
                    "cookie `{}` has an invalid path",
                    cookie.name
                )));
            }
        }
        if let Some(expires) = cookie.expires {
            if !expires.is_finite() {
                return Err(BrowserError::InvalidArgument(format!(
                    "cookie `{}` has a non-finite expiration timestamp",
                    cookie.name
                )));
            }
        }
        if let Some(same_site) = cookie.same_site.as_deref() {
            if !matches!(same_site, "Strict" | "Lax" | "None") {
                return Err(BrowserError::InvalidArgument(format!(
                    "cookie `{}` has unsupported same_site `{same_site}`",
                    cookie.name
                )));
            }
        }

        let url_origin = if let Some(raw_url) = cookie.url.as_deref() {
            Some(authorize_cookie_url(
                &cookie.name,
                raw_url,
                cookie.secure,
                policy,
                granted_caps,
            )?)
        } else {
            None
        };
        let domain_origin = if let Some(raw_domain) = cookie.domain.as_deref() {
            Some(authorize_cookie_domain(
                &cookie.name,
                raw_domain,
                cookie.secure,
                policy,
                granted_caps,
            )?)
        } else {
            None
        };

        match (url_origin, domain_origin) {
            (Some(url_orig), Some(dom_orig)) => {
                if dom_orig.host() != url_orig.host() {
                    return Err(BrowserError::InvalidArgument(format!(
                        "cookie `{}` domain `{}` does not match URL host `{}`",
                        cookie.name,
                        dom_orig.host(),
                        url_orig.host()
                    )));
                }
            }
            (None, None) => {
                let page_url = fallback_url.ok_or_else(|| {
                    BrowserError::InvalidArgument(format!(
                        "cookie `{}` requires `url` or `domain` when no page URL is loaded",
                        cookie.name
                    ))
                })?;
                authorize_cookie_url(&cookie.name, page_url, cookie.secure, policy, granted_caps)?;
            }
            (Some(_), None) | (None, Some(_)) => {}
        }
    }
    Ok(())
}

/// Validate a [`BrowserStorageState`] batch before importing cookies or Web Storage entries,
/// enforcing origin/entry count caps, [`MAX_STORAGE_VALUE_BYTES`] on every key and value, and
/// origin authorization without echoing secret values in errors (`CS-34`, `CS-37`, `CS-56`).
pub fn validate_storage_state_for_policy(
    state: &BrowserStorageState,
    fallback_url: Option<&str>,
    policy: &BrowserSecurityPolicy,
    granted_caps: &[CapabilitySpec],
) -> Result<(), BrowserError> {
    if state.origins.len() > MAX_STORAGE_ORIGINS {
        return Err(BrowserError::InvalidArgument(format!(
            "storage_state origin count ({}) exceeds maximum {MAX_STORAGE_ORIGINS}",
            state.origins.len()
        )));
    }
    if !state.cookies.is_empty() {
        validate_cookies_for_policy(&state.cookies, fallback_url, policy, granted_caps)?;
    }
    for origin_block in &state.origins {
        if origin_block.local_storage.len() > MAX_STORAGE_ENTRIES_PER_AREA
            || origin_block.session_storage.len() > MAX_STORAGE_ENTRIES_PER_AREA
        {
            return Err(BrowserError::InvalidArgument(format!(
                "storage_state entries exceed maximum of {MAX_STORAGE_ENTRIES_PER_AREA}"
            )));
        }
        for (area, entries) in [
            ("local_storage", &origin_block.local_storage),
            ("session_storage", &origin_block.session_storage),
        ] {
            for (idx, entry) in entries.iter().enumerate() {
                if entry.name.len() > MAX_STORAGE_VALUE_BYTES {
                    return Err(BrowserError::InvalidArgument(format!(
                        "storage_state {area} entry name at index {idx} exceeds maximum of {MAX_STORAGE_VALUE_BYTES} bytes"
                    )));
                }
                if entry.value.len() > MAX_STORAGE_VALUE_BYTES {
                    return Err(BrowserError::InvalidArgument(format!(
                        "storage_state {area} entry value at index {idx} exceeds maximum of {MAX_STORAGE_VALUE_BYTES} bytes"
                    )));
                }
            }
        }
        let (Some(_), _) =
            policy.authorize_initial_navigation(&origin_block.origin, granted_caps)?
        else {
            return Err(BrowserError::InvalidArgument(format!(
                "storage_state origin `{}` must be an HTTP(S) origin",
                origin_block.origin
            )));
        };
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

/// Static isolated-world JS helper writing entries into `localStorage` and `sessionStorage`
/// only when the live document origin strictly matches `payload.expected_origin`.
pub(crate) const ISOLATED_WRITE_STORAGE_FN: &str = r#"function (payload) {
  const origin = window.location?.origin;
  if (!origin || origin === "null") return { ok: false, error: "opaque origin" };
  if (!payload || typeof payload.expected_origin !== "string" || !payload.expected_origin) {
    return { ok: false, error: "missing expected_origin" };
  }
  let expectedOrigin;
  try {
    expectedOrigin = new URL(payload.expected_origin).origin;
  } catch {
    return { ok: false, error: "invalid expected_origin" };
  }
  if (origin !== expectedOrigin) {
    return {
      ok: false,
      mismatch: true,
      origin,
      expected_origin: expectedOrigin,
      error: "live document origin does not match expected_origin",
    };
  }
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

    fn portal_https_policy() -> BrowserSecurityPolicy {
        BrowserSecurityPolicy::new()
            .with_allowed_origin("https://portal.example.com")
            .expect("valid origin")
    }

    fn base_cookie() -> BrowserCookie {
        BrowserCookie {
            name: "session_token".to_owned(),
            value: "secret-value".to_owned(),
            domain: None,
            path: Some("/".to_owned()),
            url: None,
            expires: None,
            http_only: true,
            secure: true,
            same_site: Some("Strict".to_owned()),
        }
    }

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

    #[test]
    fn cookie_policy_validates_url_and_domain_independently_rejects_wildcards_and_enforces_secure()
    {
        let policy = portal_https_policy();

        // Exact authorized HTTPS URL + matching exact domain + secure=true succeeds.
        let mut valid_both = base_cookie();
        valid_both.url = Some("https://portal.example.com/dashboard".to_owned());
        valid_both.domain = Some("portal.example.com".to_owned());
        validate_cookies_for_policy(&[valid_both], None, &policy, &[])
            .expect("matching exact url and domain must succeed");

        // Exact authorized domain alone + secure=true succeeds.
        let mut valid_domain = base_cookie();
        valid_domain.domain = Some("portal.example.com".to_owned());
        validate_cookies_for_policy(&[valid_domain], None, &policy, &[])
            .expect("exact authorized domain must succeed");

        // Bypass 1: authorized url + ungranted or wildcard parent domain MUST fail closed!
        for bad_domain in [".example.com", ".evil.example.net", ".portal.example.com"] {
            let mut cookie = base_cookie();
            cookie.url = Some("https://portal.example.com/".to_owned());
            cookie.domain = Some(bad_domain.to_owned());
            let err = validate_cookies_for_policy(&[cookie], None, &policy, &[])
                .expect_err("wildcard domain with authorized url must be denied");
            assert!(
                matches!(err, BrowserError::OriginNotGranted { .. }),
                "expected OriginNotGranted for `{bad_domain}`, got {err:?}"
            );
        }

        // Bypass 2: authorized url + ungranted bare domain MUST fail closed!
        let mut mismatched_ungranted = base_cookie();
        mismatched_ungranted.url = Some("https://portal.example.com/".to_owned());
        mismatched_ungranted.domain = Some("evil.example.net".to_owned());
        assert!(matches!(
            validate_cookies_for_policy(&[mismatched_ungranted], None, &policy, &[]),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        // Bypass 3: parent domain mismatch even when both origins are granted MUST fail closed!
        let dual_policy = portal_https_policy()
            .with_allowed_origin("https://example.com")
            .expect("parent origin");
        let mut parent_mismatch = base_cookie();
        parent_mismatch.url = Some("https://portal.example.com/".to_owned());
        parent_mismatch.domain = Some("example.com".to_owned());
        assert!(matches!(
            validate_cookies_for_policy(&[parent_mismatch], None, &dual_policy, &[]),
            Err(BrowserError::InvalidArgument(_))
        ));

        // Bypass 4: wildcard leading-dot domain alone MUST fail closed even when apex is granted!
        let mut wildcard_only = base_cookie();
        wildcard_only.domain = Some(".example.com".to_owned());
        assert!(matches!(
            validate_cookies_for_policy(&[wildcard_only], None, &dual_policy, &[]),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        // Bypass 5: https:// URL with secure=false requires http:// origin authorization!
        let mut insecure_on_https = base_cookie();
        insecure_on_https.url = Some("https://portal.example.com/".to_owned());
        insecure_on_https.secure = false;
        assert!(matches!(
            validate_cookies_for_policy(&[insecure_on_https.clone()], None, &policy, &[]),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        // When http:// IS also explicitly granted, non-secure cookie is permitted.
        let both_schemes = portal_https_policy()
            .with_allowed_origin("http://portal.example.com")
            .expect("http origin");
        validate_cookies_for_policy(&[insecure_on_https], None, &both_schemes, &[])
            .expect("https + secure=false allowed when http origin is also granted");

        // Bypass 6: http:// URL with secure=true MUST fail closed!
        let mut secure_on_http = base_cookie();
        secure_on_http.url = Some("http://portal.example.com/".to_owned());
        secure_on_http.secure = true;
        assert!(matches!(
            validate_cookies_for_policy(&[secure_on_http], None, &both_schemes, &[]),
            Err(BrowserError::InvalidArgument(_))
        ));
    }

    #[test]
    fn storage_state_validation_enforces_entry_name_and_value_byte_bounds_without_leaking_values() {
        let policy = portal_https_policy();
        let oversized_secret = format!("SECRET-{}", "x".repeat(MAX_STORAGE_VALUE_BYTES));

        let big_val_state = BrowserStorageState {
            cookies: Vec::new(),
            origins: vec![OriginStorageState {
                origin: "https://portal.example.com".to_owned(),
                local_storage: vec![StorageEntry {
                    name: "token".to_owned(),
                    value: oversized_secret.clone(),
                }],
                session_storage: Vec::new(),
            }],
        };
        let err = validate_storage_state_for_policy(&big_val_state, None, &policy, &[])
            .expect_err("oversized local_storage value must be rejected");
        assert!(matches!(err, BrowserError::InvalidArgument(_)));
        assert!(!err.to_string().contains("SECRET-"));

        let big_name_state = BrowserStorageState {
            cookies: Vec::new(),
            origins: vec![OriginStorageState {
                origin: "https://portal.example.com".to_owned(),
                local_storage: Vec::new(),
                session_storage: vec![StorageEntry {
                    name: "k".repeat(MAX_STORAGE_VALUE_BYTES + 1),
                    value: "ok".to_owned(),
                }],
            }],
        };
        let name_err = validate_storage_state_for_policy(&big_name_state, None, &policy, &[])
            .expect_err("oversized session_storage key must be rejected");
        assert!(matches!(name_err, BrowserError::InvalidArgument(_)));
    }

    #[test]
    fn non_secure_cookie_domain_and_url_require_both_http_and_https_authorization() {
        let http_only_policy = BrowserSecurityPolicy::new()
            .with_allowed_origin("http://portal.example.com")
            .expect("http origin");

        let mut domain_cookie = base_cookie();
        domain_cookie.domain = Some("portal.example.com".to_owned());
        domain_cookie.secure = false;
        assert!(matches!(
            validate_cookies_for_policy(&[domain_cookie.clone()], None, &http_only_policy, &[]),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        let mut url_cookie = base_cookie();
        url_cookie.url = Some("http://portal.example.com/app".to_owned());
        url_cookie.secure = false;
        assert!(matches!(
            validate_cookies_for_policy(&[url_cookie.clone()], None, &http_only_policy, &[]),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        let both_schemes = http_only_policy
            .with_allowed_origin("https://portal.example.com")
            .expect("https origin");
        validate_cookies_for_policy(&[domain_cookie], None, &both_schemes, &[])
            .expect("non-secure domain cookie allowed when both http and https are granted");
        validate_cookies_for_policy(&[url_cookie], None, &both_schemes, &[])
            .expect("non-secure http url cookie allowed when both http and https are granted");
    }

    #[test]
    fn host_only_cookie_url_resolution_synthesizes_url_from_domain_or_fallback() {
        let mut from_domain = base_cookie();
        from_domain.domain = Some("portal.example.com".to_owned());
        from_domain.secure = true;
        assert_eq!(
            resolve_host_only_cookie_url(&from_domain, None).expect("from secure domain"),
            "https://portal.example.com/"
        );

        from_domain.secure = false;
        assert_eq!(
            resolve_host_only_cookie_url(&from_domain, None).expect("from non-secure domain"),
            "http://portal.example.com/"
        );

        let fallback_only = base_cookie();
        assert_eq!(
            resolve_host_only_cookie_url(&fallback_only, Some("https://portal.example.com/home"))
                .expect("from fallback"),
            "https://portal.example.com/home"
        );
        assert!(resolve_host_only_cookie_url(&fallback_only, None).is_err());

        let mut leading_dot = base_cookie();
        leading_dot.domain = Some(".portal.example.com".to_owned());
        assert!(matches!(
            resolve_host_only_cookie_url(&leading_dot, None),
            Err(BrowserError::OriginNotGranted { .. })
        ));

        assert!(ISOLATED_WRITE_STORAGE_FN.contains("payload.expected_origin"));
        assert!(ISOLATED_WRITE_STORAGE_FN.contains("origin !== expectedOrigin"));
    }
}
