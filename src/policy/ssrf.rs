//! Fail-closed SSRF and URI scheme filtering for browser navigation URLs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use url::Url;

use super::NormalizedOrigin;
use crate::error::BrowserError;

pub(super) fn normalize_host_str(raw: &str) -> String {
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

    // IPv4-mapped IPv6 `::ffff:0:0/96`
    if let Some(mapped_v4) = ip.to_ipv4_mapped() {
        check_ipv4_ssrf(mapped_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // Deprecated IPv4-compatible IPv6 `::/96`
    if let Some(compat_v4) = ip.to_ipv4() {
        check_ipv4_ssrf(compat_v4, raw_url, allow_loopback, allow_private_networks)?;
    }

    // NAT64 Well-Known Prefix `64:ff9b::/96` (RFC 6052) and Local-Use `64:ff9b:1::/48` (RFC 8215)
    if segs[0] == 0x0064
        && segs[1] == 0xff9b
        && ((segs[2] == 0 && segs[3] == 0 && segs[4] == 0 && segs[5] == 0) || segs[2] == 0x0001)
    {
        let embedded = ipv4_from_u16_pair(segs[6], segs[7]);
        check_ipv4_ssrf(embedded, raw_url, allow_loopback, allow_private_networks)?;
    }

    // IPv4-translated IPv6 `::ffff:0:0:0/96` (RFC 2765 SIIT)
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

    // 6to4 `2002::/16` (RFC 3056) — embedded IPv4 occupies `(segs[1], segs[2])`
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
