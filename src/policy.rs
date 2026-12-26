//! Fail-closed SSRF defense, `NetworkConnect` origin authorization, mid-navigation
//! redirect reauthorization (RFC-0001 v5 §4.3, `B5`), and `BrowserEval` capability gating.

mod actions;
mod ssrf;
mod subresource;

use std::collections::BTreeSet;

use oms_contracts::{CapabilitySpec, NetworkProtocol, RedirectPolicy};
use serde::{Deserialize, Serialize};
use url::Url;

use self::ssrf::normalize_host_str;
pub use self::{
    actions::{
        BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_NAV_CAPABILITY_HANDLE,
        BROWSER_STORAGE_STATE_EXPORT_OPERATION, BROWSER_STORAGE_STATE_IMPORT_OPERATION,
        BROWSER_STORAGE_STATE_SECRET_HANDLE, BrowserActionAuthority, BrowserActionKind,
        BrowserCapability, classify_browser_action,
    },
    ssrf::{is_loopback_relay_url, validate_navigation_url, validate_navigation_url_with_options},
    subresource::SubresourceRule,
};
use crate::error::BrowserError;

/// Validated, normalized `<scheme>://<host>[:<non-default-port>]` origin.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct NormalizedOrigin {
    scheme: String,
    host: String,
    port: u16,
    canonical: String,
}

impl NormalizedOrigin {
    /// Parse and normalize an origin or URL into canonical `<scheme>://<host>[:<port>]` form.
    /// Does NOT perform SSRF filtering by itself; use [`validate_navigation_url`] for untrusted URLs.
    pub fn parse(raw: &str) -> Result<Self, BrowserError> {
        let parsed = Url::parse(raw.trim()).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid URL or origin `{raw}`: {error}"))
        })?;
        Self::from_url(&parsed)
    }

    /// Extract canonical origin from an already-parsed [`Url`].
    pub fn from_url(url: &Url) -> Result<Self, BrowserError> {
        let scheme = url.scheme().to_ascii_lowercase();
        let raw_host = url.host_str().ok_or_else(|| {
            BrowserError::InvalidArgument(format!("URL `{url}` is missing a host"))
        })?;
        let host = normalize_host_str(raw_host);
        let default_port = match scheme.as_str() {
            "http" | "ws" => Some(80),
            "https" | "wss" => Some(443),
            _ => None,
        };
        let port = match (url.port(), default_port) {
            (Some(explicit), _) => explicit,
            (None, Some(fallback)) => fallback,
            (None, None) => {
                return Err(BrowserError::InvalidArgument(format!(
                    "URL `{url}` has no default or explicit port"
                )));
            }
        };
        let formatted_host = if host.contains(':') {
            format!("[{host}]")
        } else {
            host.clone()
        };
        let canonical = if Some(port) == default_port {
            format!("{scheme}://{formatted_host}")
        } else {
            format!("{scheme}://{formatted_host}:{port}")
        };
        Ok(Self {
            scheme,
            host,
            port,
            canonical,
        })
    }

    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    pub fn host(&self) -> &str {
        &self.host
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    pub fn as_str(&self) -> &str {
        &self.canonical
    }
}

/// Which origins the capabilities of a call can grant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GrantRule {
    /// Any origin that is not blocked.
    #[default]
    AnyOrigin,
    /// Only those in `allowed_origins`, whatever the call is granted.
    AllowedOrigins,
}

/// Configured origin allowlist, redirect policy, and capability rules for [`crate::BrowserSupervisor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserSecurityPolicy {
    /// Static origin grants configured on the browser supervisor (combined with per-call `ToolInvocation.granted_capabilities`).
    pub allowed_origins: BTreeSet<NormalizedOrigin>,
    /// Default redirect policy applied to statically configured `allowed_origins`.
    pub default_redirect_policy: RedirectPolicy,
    /// Which origins a call may be granted (defaults to any).
    #[serde(default)]
    pub grant_rule: GrantRule,
    /// Whether `data:` URLs are explicitly approved (defaults to `false` — fail-closed).
    pub allow_data_urls: bool,
    /// Whether loopback navigation targets (`127.0.0.0/8`, `::1`, `localhost`) are permitted (defaults to `false`).
    #[serde(default)]
    pub allow_loopback: bool,
    /// Whether RFC1918 / ULA / `.internal` private-network navigation targets are permitted (defaults to `false`).
    #[serde(default)]
    pub allow_private_networks: bool,
    /// Which subresources a page may load (defaults to granted origins only).
    #[serde(default)]
    pub subresource_rule: SubresourceRule,
    /// Static capabilities held by direct Rust library callers when no `ToolInvocation` envelope is used.
    pub static_capabilities: BTreeSet<BrowserCapability>,
}

impl Default for BrowserSecurityPolicy {
    fn default() -> Self {
        let mut static_capabilities = BTreeSet::new();
        static_capabilities.insert(BrowserCapability::BrowserNavigate);
        Self {
            allowed_origins: BTreeSet::new(),
            default_redirect_policy: RedirectPolicy::SameOriginOnly,
            grant_rule: GrantRule::default(),
            allow_data_urls: false,
            allow_loopback: false,
            allow_private_networks: false,
            subresource_rule: SubresourceRule::default(),
            static_capabilities,
        }
    }
}

impl BrowserSecurityPolicy {
    /// Create a fail-closed default policy (no origins allowed, `data:` denied, loopback/private denied, `BrowserEval` denied).
    pub fn new() -> Self {
        Self::default()
    }

    /// Explicitly permit or forbid loopback page navigation targets (`127.0.0.0/8`, `::1`, `localhost`; default `false`).
    pub fn with_allow_loopback(mut self, allow: bool) -> Self {
        self.allow_loopback = allow;
        self
    }

    /// Explicitly permit or forbid private-network page navigation targets (RFC1918, ULA, `*.internal`; default `false`).
    pub fn with_allow_private_networks(mut self, allow: bool) -> Self {
        self.allow_private_networks = allow;
        self
    }

    /// The origin of a page URL, or `None` if it has none (`about:blank`, permitted `data:` URLs).
    pub(crate) fn page_origin(
        &self,
        raw_url: &str,
    ) -> Result<Option<NormalizedOrigin>, BrowserError> {
        self.validate_url(raw_url, self.allow_data_urls)
    }

    fn validate_url(
        &self,
        raw_url: &str,
        allow_data_urls: bool,
    ) -> Result<Option<NormalizedOrigin>, BrowserError> {
        validate_navigation_url_with_options(
            raw_url,
            allow_data_urls,
            self.allow_loopback,
            self.allow_private_networks,
        )
    }

    /// Authorize an `http://` or `https://` origin in the static policy allowlist.
    pub fn with_allowed_origin(mut self, origin: &str) -> Result<Self, BrowserError> {
        let Some(norm) = self.validate_url(origin, false)? else {
            return Err(BrowserError::InvalidArgument(format!(
                "expected http/https origin, got `{origin}`"
            )));
        };
        self.allowed_origins.insert(norm);
        Ok(self)
    }

    /// Choose which origins a call may be granted.
    pub fn with_grant_rule(mut self, rule: GrantRule) -> Self {
        self.grant_rule = rule;
        self
    }

    /// Whether a call may ask for `origin`.
    pub(crate) fn may_be_granted(&self, origin: &NormalizedOrigin) -> bool {
        self.grant_rule == GrantRule::AnyOrigin || self.allowed_origins.contains(origin)
    }

    /// Configure the default [`RedirectPolicy`] for statically allowed origins.
    pub fn with_redirect_policy(mut self, policy: RedirectPolicy) -> Self {
        self.default_redirect_policy = policy;
        self
    }

    /// Explicitly permit or forbid `data:` URLs (default `false`).
    pub fn with_allow_data_urls(mut self, allow: bool) -> Self {
        self.allow_data_urls = allow;
        self
    }

    /// Explicitly grant `BrowserEval` on the static policy (used only when `ToolInvocation` does not carry its own capability set).
    pub fn with_browser_eval(mut self, enabled: bool) -> Self {
        if enabled {
            self.static_capabilities
                .insert(BrowserCapability::BrowserEval);
        } else {
            self.static_capabilities
                .remove(&BrowserCapability::BrowserEval);
        }
        self
    }

    /// Explicitly grant raw `storage_state` credential export on the static policy (used only when
    /// `ToolInvocation` does not carry its own capability set; defaults to `false`).
    pub fn with_browser_storage_state_export(mut self, enabled: bool) -> Self {
        if enabled {
            self.static_capabilities
                .insert(BrowserCapability::BrowserStorageStateExport);
        } else {
            self.static_capabilities
                .remove(&BrowserCapability::BrowserStorageStateExport);
        }
        self
    }

    /// Explicitly grant raw `storage_state` credential import on the static policy (used only when
    /// `ToolInvocation` does not carry its own capability set; defaults to `false`).
    pub fn with_browser_storage_state_import(mut self, enabled: bool) -> Self {
        if enabled {
            self.static_capabilities
                .insert(BrowserCapability::BrowserStorageStateImport);
        } else {
            self.static_capabilities
                .remove(&BrowserCapability::BrowserStorageStateImport);
        }
        self
    }

    /// Collect all effective `(NormalizedOrigin, RedirectPolicy)` grants from static policy + OMS `CapabilitySpec`s.
    fn collect_origin_grants(
        &self,
        granted_caps: &[CapabilitySpec],
    ) -> Vec<(NormalizedOrigin, RedirectPolicy)> {
        let mut out = Vec::new();

        for cap in granted_caps {
            if let CapabilitySpec::NetworkConnect {
                origin,
                protocol,
                redirect_policy,
            } = cap
            {
                if matches!(protocol, NetworkProtocol::Http | NetworkProtocol::Https) {
                    if let Ok(Some(norm)) = self.validate_url(origin, false) {
                        let proto_matches = (norm.scheme() == "http"
                            && *protocol == NetworkProtocol::Http)
                            || (norm.scheme() == "https" && *protocol == NetworkProtocol::Https);
                        if proto_matches && self.may_be_granted(&norm) {
                            out.push((norm, redirect_policy.clone()));
                        }
                    }
                }
            }
        }

        // Only fall back to the supervisor's statically configured `allowed_origins` when no
        // per-invocation capability set was passed (`granted_caps.is_empty()`). Never override an
        // attenuated non-empty invocation grant list!
        if granted_caps.is_empty() {
            for norm in &self.allowed_origins {
                out.push((norm.clone(), self.default_redirect_policy.clone()));
            }
        }

        out
    }

    /// Pre-flight check BEFORE sending `Page.navigate`:
    /// 1. Rejects forbidden schemes & SSRF/cloud-metadata endpoints fail-closed.
    /// 2. Checks that the target origin is explicitly authorized by `NetworkConnect`.
    ///
    /// Returns the authorized `(Option<NormalizedOrigin>, RedirectPolicy)` bound to this navigation.
    pub fn authorize_initial_navigation(
        &self,
        raw_url: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(Option<NormalizedOrigin>, RedirectPolicy), BrowserError> {
        let Some(target_origin) = self.validate_url(raw_url, self.allow_data_urls)? else {
            // Approved `data:` URL has no network origin.
            return Ok((None, RedirectPolicy::DenyAll));
        };

        let grants = self.collect_origin_grants(granted_caps);
        if let Some((_, redirect_policy)) =
            grants.iter().find(|(origin, _)| *origin == target_origin)
        {
            return Ok((Some(target_origin), redirect_policy.clone()));
        }

        Err(BrowserError::OriginNotGranted {
            origin: target_origin.as_str().to_owned(),
            url: raw_url.trim().to_owned(),
        })
    }

    /// Verify each redirect of a navigation before it is requested (RFC-0001 `B5`), every
    /// `Page.frameNavigated` event URL of the main frame during navigation, and the document a tab
    /// shows before and after each later page operation.
    ///
    /// If the page redirects to an SSRF endpoint, a forbidden scheme (`file://`, etc.), or
    /// cross-origin to an ungranted domain (including transitioning from `http(s)` to `data:`),
    /// this returns `Err(BrowserError::RedirectOriginDenied)` so the caller immediately closes/aborts
    /// the CDP target!
    pub fn reauthorize_frame_navigated(
        &self,
        initial_origin: Option<&NormalizedOrigin>,
        active_redirect_policy: &RedirectPolicy,
        navigated_url: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Option<NormalizedOrigin>, BrowserError> {
        let from_label = initial_origin
            .map_or("data:", NormalizedOrigin::as_str)
            .to_owned();

        // Allow harmless empty `about:blank` only when no initial origin existed.
        if navigated_url.trim() == "about:blank" && initial_origin.is_none() {
            return Ok(None);
        }

        let navigated_origin = match self.validate_url(navigated_url, self.allow_data_urls) {
            Ok(Some(origin)) => origin,
            Ok(None) => {
                // Reject transitions from `http(s)` (`initial_origin.is_some()`) to opaque `data:`
                // under `DenyAll` / `SameOriginOnly` (and `AllowListedOrigins`, since `data:` has no origin).
                if let Some(init_origin) = initial_origin {
                    return Err(BrowserError::RedirectOriginDenied {
                        from_origin: from_label,
                        to_url: navigated_url.trim().to_owned(),
                        reason: format!(
                            "redirect from `{}` to opaque `data:` URL denied under redirect policy `{active_redirect_policy:?}`",
                            init_origin.as_str()
                        ),
                    });
                }
                return Ok(None);
            }
            Err(err) => {
                return Err(BrowserError::RedirectOriginDenied {
                    from_origin: from_label,
                    to_url: navigated_url.trim().to_owned(),
                    reason: err.to_string(),
                });
            }
        };

        let Some(init_origin) = initial_origin else {
            return Err(BrowserError::RedirectOriginDenied {
                from_origin: from_label,
                to_url: navigated_url.trim().to_owned(),
                reason: "data:/blank document attempted cross-origin network navigation".to_owned(),
            });
        };

        // Same-origin frame commit (`https://example.com/a` -> `https://example.com/b`).
        if &navigated_origin == init_origin {
            return Ok(Some(navigated_origin));
        }

        // Cross-origin redirect detected (`navigated_origin != init_origin`) — enforce RFC-0001 B5!
        match active_redirect_policy {
            RedirectPolicy::DenyAll => Err(BrowserError::RedirectOriginDenied {
                from_origin: from_label,
                to_url: navigated_url.trim().to_owned(),
                reason: format!(
                    "cross-origin redirect to `{}` denied by RedirectPolicy::DenyAll",
                    navigated_origin.as_str()
                ),
            }),
            RedirectPolicy::SameOriginOnly => {
                // Under SameOriginOnly, check if the caller explicitly holds a separate NetworkConnect
                // grant ONLY if static/invocation policy uses AllowListedOrigins; otherwise SameOriginOnly
                // strictly refuses cross-origin hops!
                Err(BrowserError::RedirectOriginDenied {
                    from_origin: from_label,
                    to_url: navigated_url.trim().to_owned(),
                    reason: format!(
                        "cross-origin redirect from `{}` to `{}` denied by RedirectPolicy::SameOriginOnly",
                        init_origin.as_str(),
                        navigated_origin.as_str()
                    ),
                })
            }
            RedirectPolicy::AllowListedOrigins { origins } => {
                let explicitly_listed = origins.iter().any(|allowed| {
                    NormalizedOrigin::parse(allowed).is_ok_and(|origin| origin == navigated_origin)
                });
                let grants = self.collect_origin_grants(granted_caps);
                let granted_in_caps = grants.iter().any(|(origin, _)| *origin == navigated_origin);

                if explicitly_listed && granted_in_caps {
                    Ok(Some(navigated_origin))
                } else {
                    Err(BrowserError::RedirectOriginDenied {
                        from_origin: from_label,
                        to_url: navigated_url.trim().to_owned(),
                        reason: format!(
                            "cross-origin redirect target `{}` is not in AllowListedOrigins and NetworkConnect grants",
                            navigated_origin.as_str()
                        ),
                    })
                }
            }
        }
    }

    /// Enforce that `evaluate` (`Runtime.evaluate`) is explicitly authorized via `BrowserEval`.
    ///
    /// - When `granted_caps` is non-empty (standard OMS `ToolInvocation`), `granted_caps` MUST
    ///   contain `CapabilitySpec::ProcessSpawn` including [`BROWSER_EVAL_CAPABILITY_HANDLE`] (`"browser-eval"`).
    ///   Holding only `NetworkConnect` or `browser-navigate` fails closed!
    /// - When `granted_caps` is empty, checks `self.static_capabilities.contains(&BrowserCapability::BrowserEval)`.
    pub fn authorize_evaluate(&self, granted_caps: &[CapabilitySpec]) -> Result<(), BrowserError> {
        let has_invocation_eval = granted_caps.iter().any(|cap| match cap {
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles,
                ..
            } => allowed_program_handles
                .iter()
                .any(|handle| handle.as_str() == BROWSER_EVAL_CAPABILITY_HANDLE),
            CapabilitySpec::Delegate { delegatable, .. } => delegatable.iter().any(|inner| {
                matches!(
                    inner,
                    CapabilitySpec::ProcessSpawn {
                        allowed_program_handles,
                        ..
                    } if allowed_program_handles
                        .iter()
                        .any(|handle| handle.as_str() == BROWSER_EVAL_CAPABILITY_HANDLE)
                )
            }),
            _ => false,
        });

        if has_invocation_eval {
            return Ok(());
        }

        if granted_caps.is_empty()
            && self
                .static_capabilities
                .contains(&BrowserCapability::BrowserEval)
        {
            return Ok(());
        }

        Err(BrowserError::EvalCapabilityDenied {
            reason: format!(
                "`evaluate` requires explicit `{BROWSER_EVAL_CAPABILITY_HANDLE}` (`BrowserEval`) capability grant (`SchedulingClass::Exec`, `ApprovalSeverity::High`); caller only holds read/navigation authority"
            ),
        })
    }

    /// Quick pre-flight check whether the caller holds any raw `storage_state` export grant at all,
    /// failing closed before touching CDP.
    pub(crate) fn has_any_storage_state_export_grant(
        &self,
        granted_caps: &[CapabilitySpec],
    ) -> bool {
        if granted_caps.is_empty() {
            return self
                .static_capabilities
                .contains(&BrowserCapability::BrowserStorageStateExport);
        }
        has_secret_use_grant(
            granted_caps,
            BROWSER_STORAGE_STATE_EXPORT_OPERATION,
            SecretOriginMatch::Any,
            64,
        )
    }

    /// Quick pre-flight check whether the caller holds any raw `storage_state` import grant at all,
    /// failing closed before touching private credential files or CDP.
    pub(crate) fn has_any_storage_state_import_grant(
        &self,
        granted_caps: &[CapabilitySpec],
    ) -> bool {
        if granted_caps.is_empty() {
            return self
                .static_capabilities
                .contains(&BrowserCapability::BrowserStorageStateImport);
        }
        has_secret_use_grant(
            granted_caps,
            BROWSER_STORAGE_STATE_IMPORT_OPERATION,
            SecretOriginMatch::Any,
            64,
        )
    }

    /// Enforce that raw `storage_state` credential export is explicitly authorized via a distinct
    /// high-risk `SecretUse` capability bound to the tab's live origin (or static
    /// [`BrowserCapability::BrowserStorageStateExport`] when `granted_caps` is empty).
    pub fn authorize_storage_state_export(
        &self,
        tab_origin: Option<&NormalizedOrigin>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        if granted_caps.is_empty() {
            if self
                .static_capabilities
                .contains(&BrowserCapability::BrowserStorageStateExport)
            {
                return Ok(());
            }
        } else if has_secret_use_grant(
            granted_caps,
            BROWSER_STORAGE_STATE_EXPORT_OPERATION,
            SecretOriginMatch::Exact(tab_origin),
            64,
        ) {
            return Ok(());
        }

        let origin_label = tab_origin.map_or("about:blank", NormalizedOrigin::as_str);
        Err(BrowserError::StorageStateCapabilityDenied {
            reason: format!(
                "`storage_state` export requires explicit `SecretUse` grant (`secret_handle={BROWSER_STORAGE_STATE_SECRET_HANDLE}`, `operation={BROWSER_STORAGE_STATE_EXPORT_OPERATION}`, `destination_origin={origin_label}`, `ApprovalSeverity::High`)"
            ),
        })
    }

    /// Enforce that raw `storage_state` credential import is explicitly authorized via a distinct
    /// high-risk `SecretUse` capability bound to `target_origin` (or static
    /// [`BrowserCapability::BrowserStorageStateImport`] when `granted_caps` is empty).
    pub fn authorize_storage_state_import(
        &self,
        target_origin: Option<&NormalizedOrigin>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        if granted_caps.is_empty() {
            if self
                .static_capabilities
                .contains(&BrowserCapability::BrowserStorageStateImport)
            {
                return Ok(());
            }
        } else if has_secret_use_grant(
            granted_caps,
            BROWSER_STORAGE_STATE_IMPORT_OPERATION,
            SecretOriginMatch::Exact(target_origin),
            64,
        ) {
            return Ok(());
        }

        let origin_label = target_origin.map_or("about:blank", NormalizedOrigin::as_str);
        Err(BrowserError::StorageStateCapabilityDenied {
            reason: format!(
                "`storage_state` import requires explicit `SecretUse` grant (`secret_handle={BROWSER_STORAGE_STATE_SECRET_HANDLE}`, `operation={BROWSER_STORAGE_STATE_IMPORT_OPERATION}`, `destination_origin={origin_label}`, `ApprovalSeverity::High`)"
            ),
        })
    }
}

#[derive(Clone, Copy)]
enum SecretOriginMatch<'a> {
    Any,
    Exact(Option<&'a NormalizedOrigin>),
}

fn has_secret_use_grant(
    caps: &[CapabilitySpec],
    expected_operation: &str,
    expected_origin: SecretOriginMatch<'_>,
    depth_left: usize,
) -> bool {
    caps.iter().any(|cap| match cap {
        CapabilitySpec::SecretUse {
            secret_handle,
            destination_origin,
            operation,
        } => {
            if secret_handle.as_str() != BROWSER_STORAGE_STATE_SECRET_HANDLE
                || operation != expected_operation
            {
                return false;
            }
            match expected_origin {
                SecretOriginMatch::Any => true,
                SecretOriginMatch::Exact(Some(origin)) => {
                    NormalizedOrigin::parse(destination_origin).ok().as_ref() == Some(origin)
                }
                SecretOriginMatch::Exact(None) => destination_origin
                    .trim()
                    .eq_ignore_ascii_case("about:blank"),
            }
        }
        CapabilitySpec::Delegate { delegatable, .. } => {
            depth_left.checked_sub(1).is_some_and(|next| {
                has_secret_use_grant(delegatable, expected_operation, expected_origin, next)
            })
        }
        _ => false,
    })
}
