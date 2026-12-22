//! Fail-closed SSRF defense, `NetworkConnect` origin authorization, mid-navigation
//! redirect reauthorization (RFC-0001 v5 §4.3, `B5`), and `BrowserEval` capability gating.

mod subresource;

use std::{
    collections::BTreeSet,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
};

use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, NetworkProtocol, RedirectPolicy, SchedulingClass,
};
use serde::{Deserialize, Serialize};
use url::Url;

pub use self::subresource::SubresourceRule;
use crate::error::BrowserError;

/// Opaque resource handle required in `CapabilitySpec::ProcessSpawn` to unlock `evaluate`.
pub const BROWSER_EVAL_CAPABILITY_HANDLE: &str = "browser-eval";

/// Opaque resource handle representing standard browser navigation/interaction (`open`, `navigate`, `snapshot`, `click`, etc.).
pub const BROWSER_NAV_CAPABILITY_HANDLE: &str = "browser-navigate";

/// High-level browser action discriminator used for scheduling and approval classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserActionKind {
    Open,
    Navigate,
    Snapshot,
    Click,
    Type,
    Fill,
    Press,
    Evaluate,
    Screenshot,
    Tabs,
    Mode,
    Close,
}

/// Authority classification for a single browser action (RFC-0001 §4.3, R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrowserActionAuthority {
    pub scheduling_class: SchedulingClass,
    pub approval_severity: ApprovalSeverity,
    pub requires_browser_eval: bool,
}

/// Classify a [`BrowserActionKind`] into its OMS [`SchedulingClass`], [`ApprovalSeverity`],
/// and whether it requires explicit `BrowserEval` authorization.
pub fn classify_browser_action(action: BrowserActionKind) -> BrowserActionAuthority {
    match action {
        BrowserActionKind::Snapshot | BrowserActionKind::Screenshot | BrowserActionKind::Tabs => {
            BrowserActionAuthority {
                scheduling_class: SchedulingClass::Read,
                approval_severity: ApprovalSeverity::Low,
                requires_browser_eval: false,
            }
        }
        BrowserActionKind::Open
        | BrowserActionKind::Navigate
        | BrowserActionKind::Click
        | BrowserActionKind::Type
        | BrowserActionKind::Fill
        | BrowserActionKind::Press
        | BrowserActionKind::Mode
        | BrowserActionKind::Close => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Write,
            approval_severity: ApprovalSeverity::Medium,
            requires_browser_eval: false,
        },
        BrowserActionKind::Evaluate => BrowserActionAuthority {
            scheduling_class: SchedulingClass::Exec,
            approval_severity: ApprovalSeverity::High,
            requires_browser_eval: true,
        },
    }
}

/// Explicit browser capability flags for in-process callers and policy evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserCapability {
    /// Read/navigation/DOM-interaction without arbitrary page script evaluation.
    BrowserNavigate,
    /// Arbitrary page JavaScript evaluation (`Runtime.evaluate`), gated behind `SchedulingClass::Exec` + `ApprovalSeverity::High`.
    BrowserEval,
}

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

fn normalize_host_str(raw: &str) -> String {
    let stripped = raw
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(raw);
    stripped.trim_end_matches('.').to_ascii_lowercase()
}

/// Check whether `cdp_url` targets a local loopback relay endpoint (parity with upstream `isLoopbackRelayUrl`).
pub fn is_loopback_relay_url(cdp_url: &str) -> bool {
    let Ok(parsed) = Url::parse(cdp_url.trim()) else {
        return false;
    };
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let norm = normalize_host_str(host);
    matches!(norm.as_str(), "127.0.0.1" | "localhost" | "::1")
}

/// Unconditionally blocked cloud-metadata and internal hostnames.
const BLOCKED_METADATA_HOSTS: &[&str] = &[
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
    "metadata.azure.internal",
    "metadata.packet.net",
];

/// Names that the hosts file of common systems gives to this computer.
const LOOPBACK_HOSTS: &[&str] = &[
    "ip6-localhost",
    "ip6-loopback",
    "localhost",
    "localhost.localdomain",
    "localhost4",
    "localhost4.localdomain4",
    "localhost6",
    "localhost6.localdomain6",
];

/// Domains reserved for private networks (RFC 6762, RFC 8375 and `.internal`).
const PRIVATE_DOMAINS: &[&str] = &["home.arpa", "internal", "local"];

fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
    let [first, second] = hi.to_be_bytes();
    let [third, fourth] = lo.to_be_bytes();
    Ipv4Addr::new(first, second, third, fourth)
}

fn check_ipv4_ssrf(
    ip: Ipv4Addr,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), BrowserError> {
    let octets = ip.octets();

    // 0.0.0.0/8 ("this network" / unspecified bind wildcard)
    if octets[0] == 0 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("unspecified/zero IPv4 address `{ip}` (0.0.0.0/8) is forbidden"),
        });
    }

    // 127.0.0.0/8 loopback (blocked unless explicitly enabled via `allow_loopback`)
    if ip.is_loopback() && !allow_loopback {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv4 loopback address `{ip}` (127.0.0.0/8) is forbidden"),
        });
    }

    // RFC1918 private networks: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16
    if ip.is_private() && !allow_private_networks {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("RFC1918 private IPv4 address `{ip}` is forbidden"),
        });
    }

    // 169.254.0.0/16 link-local & AWS/GCP/Azure IMDS (169.254.169.254)
    if octets[0] == 169 && octets[1] == 254 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!(
                "IPv4 link-local / cloud metadata endpoint `{ip}` (169.254.0.0/16) is forbidden"
            ),
        });
    }

    // Alibaba Cloud IMDS (100.100.100.200)
    if octets == [100, 100, 100, 200] {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "Alibaba Cloud metadata endpoint `100.100.100.200` is forbidden".to_owned(),
        });
    }

    // CGNAT / Shared Address Space 100.64.0.0/10 (RFC 6598)
    if octets[0] == 100 && (octets[1] & 0xc0) == 64 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("CGNAT IPv4 address `{ip}` (100.64.0.0/10) is forbidden"),
        });
    }

    // Oracle Cloud IMDS (192.0.0.192)
    if octets == [192, 0, 0, 192] {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "cloud metadata endpoint `192.0.0.192` is forbidden".to_owned(),
        });
    }

    // IETF Protocol Assignments 192.0.0.0/24
    if octets[0] == 192 && octets[1] == 0 && octets[2] == 0 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("reserved IPv4 address `{ip}` (192.0.0.0/24) is forbidden"),
        });
    }

    // Network Interconnect Device Benchmarking 198.18.0.0/15 (RFC 2544)
    if octets[0] == 198 && (octets[1] & 0xfe) == 18 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("benchmarking IPv4 address `{ip}` (198.18.0.0/15) is forbidden"),
        });
    }

    // Reserved for future use / broadcast 240.0.0.0/4 (RFC 1112)
    if (octets[0] & 0xf0) == 240 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("reserved/broadcast IPv4 address `{ip}` (240.0.0.0/4) is forbidden"),
        });
    }

    // Broadcast / multicast
    if ip.is_broadcast() || ip.is_multicast() {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("broadcast/multicast IPv4 `{ip}` is forbidden"),
        });
    }

    Ok(())
}

fn check_ipv6_ssrf(
    ip: Ipv6Addr,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), BrowserError> {
    if ip.is_unspecified() {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "unspecified IPv6 address `::` is forbidden".to_owned(),
        });
    }

    if ip.is_multicast() {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("multicast IPv6 `{ip}` is forbidden"),
        });
    }

    // Loopback `::1` (handle BEFORE deprecated IPv4-compatible `to_ipv4()`, which would map `::1` to `0.0.0.1`!)
    if ip.is_loopback() {
        if !allow_loopback {
            return Err(BrowserError::SsrfBlocked {
                url: raw_url.to_owned(),
                reason: "IPv6 loopback address `::1` is forbidden".to_owned(),
            });
        }
        return Ok(());
    }

    let segs = ip.segments();

    // AWS EC2 IPv6 IMDS (`fd00:ec2::254`) — ALWAYS forbidden regardless of private-network policy.
    if segs == [0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254] {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: "AWS EC2 IPv6 metadata endpoint `fd00:ec2::254` is forbidden".to_owned(),
        });
    }

    // IPv6 Unique Local Address (ULA) `fc00::/7`
    if (segs[0] & 0xfe00) == 0xfc00 && !allow_private_networks {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 unique-local address `{ip}` ([fc00::]/7) is forbidden"),
        });
    }

    // IPv6 link-local `fe80::/10`
    if (segs[0] & 0xffc0) == 0xfe80 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 link-local address `{ip}` ([fe80::]/10) is forbidden"),
        });
    }

    // Deprecated IPv6 site-local `fec0::/10` (RFC 3879)
    if (segs[0] & 0xffc0) == 0xfec0 {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("IPv6 site-local address `{ip}` ([fec0::]/10) is forbidden"),
        });
    }

    // 1. IPv4-mapped IPv6 `::ffff:0:0/96` (e.g. `[::ffff:169.254.169.254]`, `[::ffff:127.0.0.1]`)
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        check_ipv4_ssrf(mapped_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // 2. Deprecated IPv4-compatible IPv6 `::/96` (e.g. `[::169.254.169.254]`, `[::127.0.0.1]`)
    if let Some(compat_v4) = ip.to_ipv4() {
        check_ipv4_ssrf(compat_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // 3. NAT64 Well-Known Prefix `64:ff9b::/96` (RFC 6052) and Local-Use `64:ff9b:1::/48` (RFC 8215)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 0x0001)
    {
        let embedded = ipv4_from_u16_pair(segs[6], segs[7]);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // 4. IPv4-translated IPv6 `::ffff:0:0:0/96` (RFC 2765 SIIT)
    if segs[0] == 0
        && segs[1] == 0
        && segs[2] == 0
        && segs[3] == 0
        && segs[4] == 0xffff
        && segs[5] == 0
    {
        let embedded = ipv4_from_u16_pair(segs[6], segs[7]);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // 5. 6to4 `2002::/16` (RFC 3056) — embedded IPv4 occupies `(segs[1], segs[2])`
    if segs[0] == 0x2002 {
        let embedded = ipv4_from_u16_pair(segs[1], segs[2]);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    Ok(())
}

fn check_hostname_ssrf(
    raw_host: &str,
    raw_url: &str,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<(), BrowserError> {
    let host = normalize_host_str(raw_host);
    if host.is_empty() {
        return Err(BrowserError::InvalidArgument(format!(
            "navigation URL `{raw_url}` has an empty host"
        )));
    }

    if BLOCKED_METADATA_HOSTS.contains(&host.as_str())
        || host.ends_with(".metadata.google.internal")
    {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("cloud metadata hostname `{host}` is forbidden"),
        });
    }

    if !allow_loopback && (LOOPBACK_HOSTS.contains(&host.as_str()) || host.ends_with(".localhost"))
    {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("loopback hostname `{host}` is forbidden"),
        });
    }

    let is_in_private_domain = PRIVATE_DOMAINS.iter().any(|domain| {
        host.strip_suffix(domain)
            .is_some_and(|name| name.is_empty() || name.ends_with('.'))
    });
    // A name without a dot is looked up in the search domains of the local network.
    let is_single_label = !host.contains(['.', ':']) && !LOOPBACK_HOSTS.contains(&host.as_str());
    if !allow_private_networks && (is_in_private_domain || is_single_label) {
        return Err(BrowserError::SsrfBlocked {
            url: raw_url.to_owned(),
            reason: format!("internal/private hostname `{host}` is forbidden"),
        });
    }

    Ok(())
}

/// Validate a candidate URL against forbidden schemes (`file://`, `chrome://`, `devtools://`,
/// `javascript:`, unapproved `data:`) and fail-closed SSRF endpoints (cloud metadata, loopback,
/// RFC1918 private, CGNAT, link-local, ULA, site-local, and embedded-IPv4 IPv6 transitions).
///
/// Returns `Ok(Some(NormalizedOrigin))` for valid `http`/`https` URLs, or `Ok(None)` only for
/// explicitly approved `data:` URLs when `allow_data_urls` is `true`.
pub fn validate_navigation_url(
    raw_url: &str,
    allow_data_urls: bool,
) -> Result<Option<NormalizedOrigin>, BrowserError> {
    validate_navigation_url_with_options(raw_url, allow_data_urls, false, false)
}

/// Validate a candidate URL with explicit loopback and private-network opt-in flags.
pub fn validate_navigation_url_with_options(
    raw_url: &str,
    allow_data_urls: bool,
    allow_loopback: bool,
    allow_private_networks: bool,
) -> Result<Option<NormalizedOrigin>, BrowserError> {
    let trimmed = raw_url.trim();
    if trimmed.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "navigation URL must not be empty".to_owned(),
        ));
    }

    // Reject control characters (NUL/CR/LF) before parsing.
    if trimmed.chars().any(char::is_control) {
        return Err(BrowserError::InvalidArgument(
            "navigation URL contains forbidden control characters".to_owned(),
        ));
    }

    let parsed = Url::parse(trimmed).map_err(|error| {
        BrowserError::InvalidArgument(format!("malformed navigation URL `{trimmed}`: {error}"))
    })?;

    let scheme = parsed.scheme().to_ascii_lowercase();
    match scheme.as_str() {
        "file" | "chrome" | "chrome-extension" | "chrome-untrusted" | "devtools" | "javascript"
        | "vbscript" | "view-source" | "about" | "blob" | "ftp" | "ws" | "wss" => {
            return Err(BrowserError::SchemeDenied {
                scheme,
                url: trimmed.to_owned(),
            });
        }
        "data" => {
            if allow_data_urls {
                return Ok(None);
            }
            return Err(BrowserError::SchemeDenied {
                scheme,
                url: trimmed.to_owned(),
            });
        }
        "http" | "https" => {}
        other => {
            return Err(BrowserError::SchemeDenied {
                scheme: other.to_owned(),
                url: trimmed.to_owned(),
            });
        }
    }

    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(BrowserError::SsrfBlocked {
            url: trimmed.to_owned(),
            reason: "URL userinfo credentials (`user:pass@host`) are forbidden".to_owned(),
        });
    }

    let raw_host = parsed.host_str().ok_or_else(|| {
        BrowserError::InvalidArgument(format!("navigation URL `{trimmed}` is missing a host"))
    })?;
    check_hostname_ssrf(raw_host, trimmed, allow_loopback, allow_private_networks)?;

    // Check IP literals (both `url::Host` parsed IPv4/IPv6 and standard `IpAddr` parsing).
    match parsed.host() {
        Some(url::Host::Ipv4(v4)) => {
            check_ipv4_ssrf(v4, trimmed, allow_loopback, allow_private_networks)?;
        }
        Some(url::Host::Ipv6(v6)) => {
            check_ipv6_ssrf(v6, trimmed, allow_loopback, allow_private_networks)?;
        }
        Some(url::Host::Domain(dom)) => {
            let norm_dom = normalize_host_str(dom);
            if let Ok(ip) = norm_dom.parse::<IpAddr>() {
                match ip {
                    IpAddr::V4(v4) => {
                        check_ipv4_ssrf(v4, trimmed, allow_loopback, allow_private_networks)?;
                    }
                    IpAddr::V6(v6) => {
                        check_ipv6_ssrf(v6, trimmed, allow_loopback, allow_private_networks)?;
                    }
                }
            }
            // Block octal/hex/decimal single-integer IPv4 encodings that url crate might leave as domain if malformed,
            // e.g. pure numeric domain label `2852039166` or `0x0`.
            if norm_dom.chars().all(|ch| ch.is_ascii_digit())
                || norm_dom
                    .strip_prefix("0x")
                    .is_some_and(|hex| hex.chars().all(|ch| ch.is_ascii_hexdigit()))
            {
                return Err(BrowserError::SsrfBlocked {
                    url: trimmed.to_owned(),
                    reason: format!("ambiguous integer IP encoding `{norm_dom}` is forbidden"),
                });
            }
        }
        None => {
            return Err(BrowserError::InvalidArgument(format!(
                "navigation URL `{trimmed}` has no host"
            )));
        }
    }

    NormalizedOrigin::from_url(&parsed).map(Some)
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
}
