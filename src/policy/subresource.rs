//! Which requests a page may send besides those for its main document.

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};

use super::{BrowserSecurityPolicy, NormalizedOrigin, validate_navigation_url};
use crate::error::BrowserError;

/// Rule for subresources: scripts, styles, images, embedded frames, `fetch` calls and every other
/// request that is not for the main document of a tab.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SubresourceRule {
    /// Only from granted origins and the origin that the tab shows.
    #[default]
    GrantedOrigins,
    /// From granted origins, the origin that the tab shows, and every public `http` or `https`
    /// address. Ungranted loopback, private-network, and cloud metadata addresses stay blocked
    /// even when `allow_loopback` or `allow_private_networks` is enabled for explicit origins.
    PublicOrigins,
}

impl BrowserSecurityPolicy {
    /// Choose which subresources a page may load (default [`SubresourceRule::GrantedOrigins`]).
    pub fn with_subresource_rule(mut self, rule: SubresourceRule) -> Self {
        self.subresource_rule = rule;
        self
    }

    /// Check a subresource request of a page before it is sent.
    ///
    /// Each redirect of a subresource is checked as a request of its own. `document_origin` is the
    /// origin that the tab shows. `data:`, `blob:` and `about:` URLs are allowed, because they
    /// never leave the browser.
    pub fn authorize_subresource(
        &self,
        raw_url: &str,
        document_origin: Option<&NormalizedOrigin>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        let is_local = raw_url.split_once(':').is_some_and(|(scheme, _)| {
            ["data", "blob", "about"]
                .iter()
                .any(|local| scheme.eq_ignore_ascii_case(local))
        });
        if is_local {
            return Ok(());
        }
        let Some(origin) = self.validate_url(raw_url, false)? else {
            return Ok(());
        };
        let allowed = document_origin == Some(&origin)
            || self
                .collect_origin_grants(granted_caps)
                .iter()
                .any(|(granted, _)| *granted == origin)
            || (self.subresource_rule == SubresourceRule::PublicOrigins
                && matches!(validate_navigation_url(raw_url, false), Ok(Some(_))));
        if allowed {
            return Ok(());
        }
        Err(BrowserError::OriginNotGranted {
            origin: origin.as_str().to_owned(),
            url: raw_url.to_owned(),
        })
    }
}
