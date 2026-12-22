//! The supervisor: connection, tabs, page actions and origin checks.

use std::{collections::BTreeMap, time::Duration};

use base64::Engine as _;
use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::{
    aria::{
        AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, compile_aria_snapshot,
        parse_aria_ref_selector,
    },
    browser::{
        config::{BrowserMode, BrowserToolConfig},
        key_input::{dispatch_named_key, dispatch_text_keys},
        request_guard::RequestGuard,
        tab::{ManagedTab, ManagedTabSummary, PageAccess, normalize_tab_name},
        viewport::{
            BrowserViewport, COORDINATE_SAFE_VIEWPORT_HEIGHT, COORDINATE_SAFE_VIEWPORT_WIDTH,
            validate_viewport_point,
        },
    },
    cdp::{CdpClient, CdpTargetInfo, ViewportClip},
    error::BrowserError,
    policy::{
        BrowserActionKind, BrowserSecurityPolicy, NormalizedOrigin, classify_browser_action,
        is_loopback_relay_url,
    },
};

/// Result returned by [`BrowserSupervisor::capture_screenshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserScreenshot {
    pub tab_name: String,
    pub width: u32,
    pub height: u32,
    pub coordinate_safe: bool,
    pub media_type: String,
    pub byte_size: usize,
    pub sha256_hex: String,
    pub data_base64: String,
}

/// Result returned by [`BrowserSupervisor::apply_mode_change`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModeChangeOutcome {
    pub previous_mode: BrowserMode,
    pub current_mode: BrowserMode,
    pub dropped_tabs: Vec<String>,
    /// Tabs of the previous mode that may still be open. They stay managed so they can be closed.
    #[serde(default)]
    pub tabs_not_closed: Vec<String>,
}

/// Instance-scoped pure-Rust browser supervisor managing CDP connections, tab sessions,
/// ARIA snapshot ref tables, display modes, and SSRF/`B5` security invariants.
///
/// Contains ZERO process-global statics (RFC-0001 §6.2).
pub struct BrowserSupervisor {
    config: BrowserToolConfig,
    mode: BrowserMode,
    client: Option<CdpClient>,
    tabs: BTreeMap<String, ManagedTab>,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "Debug shows a summary; config and client internals are left out on purpose"
)]
impl std::fmt::Debug for BrowserSupervisor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BrowserSupervisor")
            .field("cdp_ws_url", &self.config.cdp_ws_url)
            .field("mode", &self.mode)
            .field("open_tabs", &self.tabs.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl BrowserSupervisor {
    /// Construct a new instance-scoped [`BrowserSupervisor`].
    pub fn new(config: BrowserToolConfig) -> Self {
        let mode = config.initial_mode;
        Self {
            config,
            mode,
            client: None,
            tabs: BTreeMap::new(),
        }
    }

    pub fn config(&self) -> &BrowserToolConfig {
        &self.config
    }

    pub fn mode(&self) -> BrowserMode {
        self.mode
    }

    pub fn policy(&self) -> &BrowserSecurityPolicy {
        &self.config.policy
    }

    /// Origin of the page that a tab shows. `None` for an empty page.
    pub(super) fn shown_origin(
        &self,
        tab: Option<&str>,
    ) -> Result<Option<&NormalizedOrigin>, BrowserError> {
        let tab_name = normalize_tab_name(tab);
        match self.tabs.get(&tab_name) {
            Some(tab) => Ok(tab.document_origin.as_ref()),
            None => Err(BrowserError::TabNotFound { tab_name }),
        }
    }

    async fn ensure_client(
        &mut self,
        override_ws_url: Option<&str>,
    ) -> Result<CdpClient, BrowserError> {
        let target_ws = match override_ws_url {
            Some(custom) if custom != self.config.cdp_ws_url => {
                if !self.config.allow_loopback_relay_override || !is_loopback_relay_url(custom) {
                    return Err(BrowserError::SsrfBlocked {
                        url: custom.to_owned(),
                        reason: "CDP relay override URL must be an explicitly permitted loopback endpoint"
                            .to_owned(),
                    });
                }
                self.client = None;
                custom.clone_into(&mut self.config.cdp_ws_url);
                custom
            }
            _ => self.config.cdp_ws_url.as_str(),
        };

        if let Some(existing) = self.client.as_ref().filter(|client| !client.is_closed()) {
            return Ok(existing.clone());
        }

        let client = CdpClient::connect(
            target_ws,
            Duration::from_millis(self.config.command_timeout_ms),
        )
        .await?;
        self.client = Some(client.clone());
        Ok(client)
    }

    /// Open (or re-open) a managed browser tab with coordinate-safe viewport sizing and
    /// optional initial URL navigation (SSRF + `NetworkConnect` checked BEFORE CDP target navigation!).
    pub async fn open_tab(
        &mut self,
        name: Option<&str>,
        url: Option<&str>,
        viewport: Option<BrowserViewport>,
        cdp_ws_url: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<ManagedTabSummary, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let safe_viewport = viewport
            .unwrap_or(self.config.default_viewport)
            .clamp_coordinate_safe();

        // Pre-authorize initial URL BEFORE opening any CDP target!
        let initial_url = url
            .map(str::trim)
            .filter(|candidate| !candidate.is_empty() && *candidate != "about:blank");
        if let Some(target_url) = initial_url {
            self.config
                .policy
                .authorize_initial_navigation(target_url, granted_caps)?;
        }

        let client = self.ensure_client(cdp_ws_url).await?;

        // Close any previous tab under the same name first.
        if self.tabs.contains_key(&tab_name) {
            self.close_managed_tab(&tab_name).await.map_err(|error| {
                BrowserError::TabNotClosed {
                    tab_names: vec![tab_name.clone()],
                    reason: error.to_string(),
                }
            })?;
        }

        let target_id = client.target_create_target("about:blank").await?;
        let prepared = prepare_target(
            &client,
            &target_id,
            safe_viewport,
            &self.config.policy,
            granted_caps,
        )
        .await;
        let (session_id, requests) = match prepared {
            Ok(prepared) => prepared,
            Err(error) => {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "best-effort cleanup of an empty tab; the error above is the one to report"
                )]
                let _ = client.target_post_close(&target_id).await;
                return Err(error);
            }
        };

        let tab = ManagedTab {
            name: tab_name.clone(),
            cdp_ws_url: self.config.cdp_ws_url.clone(),
            target_id,
            session_id,
            url: "about:blank".to_owned(),
            origin: None,
            document_origin: None,
            navigation_origin: None,
            redirect_policy: self.config.policy.default_redirect_policy.clone(),
            mode: self.mode,
            viewport: safe_viewport,
            aria_refs: BTreeMap::new(),
            requests,
        };

        // Track the tab before navigating, so that a failed navigation cannot leave it forgotten.
        let summary = tab.summary();
        self.tabs.insert(tab_name.clone(), tab);
        match initial_url {
            Some(target_url) => {
                self.navigate_tab(Some(&tab_name), target_url, granted_caps)
                    .await
            }
            None => Ok(summary),
        }
    }

    /// Navigate an existing managed tab to `url`, enforcing pre-flight SSRF & `NetworkConnect`
    /// verification AND reauthorization of every redirect before it is requested (`B5`).
    pub async fn navigate_tab(
        &mut self,
        name: Option<&str>,
        url: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<ManagedTabSummary, BrowserError> {
        let tab_name = normalize_tab_name(name);

        // 1. Pre-flight SSRF + scheme + NetworkConnect check BEFORE touching CDP!
        let (init_origin, redir_policy) = self
            .config
            .policy
            .authorize_initial_navigation(url, granted_caps)?;

        if !self.tabs.contains_key(&tab_name) {
            return Err(BrowserError::TabNotFound { tab_name });
        }
        let client = self.ensure_client(None).await?;
        let (target_id, session_id) = {
            let tab = self
                .tabs
                .get_mut(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            // Set before navigating: the page can still arrive after the wait below gave up.
            tab.navigation_origin.clone_from(&init_origin);
            tab.redirect_policy.clone_from(&redir_policy);
            tab.requests
                .update(tab.document_origin.as_ref(), granted_caps);
            // This navigation replaces whatever the page tried before.
            tab.requests.take_denied_navigation();
            (tab.target_id.clone(), tab.session_id.clone())
        };

        // 2. Navigate. The request guard of the tab stops a denied redirect before it is sent, and
        // `navigate_verified` checks again what the main frame shows.
        let outcome = client
            .navigate_verified(
                &target_id,
                session_id.as_deref(),
                url.trim(),
                init_origin.as_ref(),
                &redir_policy,
                &self.config.policy,
                granted_caps,
                Duration::from_millis(self.config.navigation_wait_ms),
            )
            .await;
        let denied = self
            .tabs
            .get(&tab_name)
            .and_then(|tab| tab.requests.take_denied_navigation());
        if let Some(denial) = denied {
            return Err(self.close_denied_tab(&tab_name, denial).await);
        }
        // `navigate_verified` tries to close `target_id` before it returns `RedirectOriginDenied`,
        // but does not report whether that worked, so the tab is dropped only once that is known.
        match outcome {
            Ok(verified) => {
                let tab =
                    self.tabs
                        .get_mut(&tab_name)
                        .ok_or_else(|| BrowserError::TabNotFound {
                            tab_name: tab_name.clone(),
                        })?;
                tab.url = verified.final_url;
                tab.origin = verified
                    .final_origin
                    .as_deref()
                    .and_then(|origin| NormalizedOrigin::parse(origin).ok())
                    .or(init_origin);
                if verified.frame_navigations_verified > 0 {
                    tab.document_origin.clone_from(&tab.origin);
                }
                tab.requests
                    .update(tab.document_origin.as_ref(), granted_caps);
                // Invalidate stale ARIA refs from prior document!
                tab.aria_refs.clear();
                Ok(tab.summary())
            }
            Err(err @ BrowserError::RedirectOriginDenied { .. }) => {
                Err(self.close_denied_tab(&tab_name, err).await)
            }
            Err(other) => Err(other),
        }
    }

    /// Start an operation on a page, after checking that its current document is allowed.
    ///
    /// Before returning anything read from the page, call [`Self::check_page_origin`] again: the
    /// page can navigate at any time, and it did not have to be the checked document that answered.
    async fn begin_page_access(
        &mut self,
        tab_name: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<PageAccess, BrowserError> {
        let session_id = self
            .tabs
            .get(tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.to_owned(),
            })?
            .session_id
            .clone();
        let client = self.ensure_client(None).await?;
        let mut access = PageAccess {
            events: client.subscribe_events(),
            client,
            session_id,
        };
        self.check_page_origin(tab_name, granted_caps, &mut access)
            .await?;
        Ok(access)
    }

    /// Check every document the tab has shown since the last check, including the current one.
    /// Closes the tab if any of them is on an origin that is not allowed, or if the page was kept
    /// from going to one.
    async fn check_page_origin(
        &mut self,
        tab_name: &str,
        granted_caps: &[CapabilitySpec],
        access: &mut PageAccess,
    ) -> Result<(), BrowserError> {
        let current_url = access
            .client
            .page_main_frame_url(access.session_id.as_deref())
            .await?;
        let mut shown_urls = access.take_navigations()?;
        shown_urls.push(current_url);

        let tab = self
            .tabs
            .get_mut(tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.to_owned(),
            })?;
        let verdict = match tab.requests.take_denied_navigation() {
            Some(denial) => Err(denial),
            None => shown_urls
                .iter()
                .try_for_each(|url| tab.admit_document(&self.config.policy, url, granted_caps)),
        };
        match verdict {
            Ok(()) => {
                tab.requests
                    .update(tab.document_origin.as_ref(), granted_caps);
                Ok(())
            }
            Err(denial) => Err(self.close_denied_tab(tab_name, denial).await),
        }
    }

    /// Close a tab whose page is not allowed, and return `denial` for the caller to report.
    async fn close_denied_tab(&mut self, tab_name: &str, denial: BrowserError) -> BrowserError {
        let Err(close_error) = self.close_managed_tab(tab_name).await else {
            return denial;
        };
        match denial {
            BrowserError::RedirectOriginDenied {
                from_origin,
                to_url,
                reason,
            } => BrowserError::RedirectOriginDenied {
                from_origin,
                to_url,
                reason: format!(
                    "{reason}; the tab may still be open, because closing it could not be confirmed: {close_error}"
                ),
            },
            other => other,
        }
    }

    /// Close a tab in the browser, and forget it only once its target is known to be gone.
    async fn close_managed_tab(&mut self, tab_name: &str) -> Result<(), BrowserError> {
        let (target_id, cdp_ws_url, popups) = {
            let tab = self
                .tabs
                .get(tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.to_owned(),
                })?;
            (
                tab.target_id.clone(),
                tab.cdp_ws_url.clone(),
                tab.requests.popups(),
            )
        };
        let client = if cdp_ws_url == self.config.cdp_ws_url {
            self.ensure_client(None).await?
        } else {
            let connected = CdpClient::connect(
                &cdp_ws_url,
                Duration::from_millis(self.config.command_timeout_ms),
            )
            .await;
            match connected {
                Ok(client) => client,
                // The supervisor has moved on to another browser and nothing answers at the old
                // address any more, so that browser and its tabs are gone.
                Err(BrowserError::CdpTransport(_)) => {
                    self.tabs.remove(tab_name);
                    return Ok(());
                }
                Err(error) => return Err(error),
            }
        };

        // Windows that the page opened go first: without the tab their requests are not checked.
        for popup in &popups {
            client.target_post_close(popup).await?;
        }
        let refusal = match client.target_close_target(&target_id).await {
            Ok(true) => None,
            Ok(false) => Some(BrowserError::CdpProtocol {
                code: None,
                message: "the browser refused to close the tab".to_owned(),
            }),
            Err(error @ BrowserError::CdpProtocol { .. }) => Some(error),
            Err(error) => return Err(error),
        };
        if let Some(error) = refusal {
            // The browser also refuses when the target is already gone, for example because the
            // user closed the tab.
            let targets = client.target_get_targets().await?;
            if targets.iter().any(|target| target.target_id == target_id) {
                return Err(error);
            }
        }
        self.tabs.remove(tab_name);
        Ok(())
    }

    /// Try to close every managed tab. Returns the names of the closed tabs, and the names of the
    /// others with the reason.
    async fn close_all_tabs(&mut self) -> (Vec<String>, Vec<(String, BrowserError)>) {
        let mut closed = Vec::new();
        let mut not_closed = Vec::new();
        let tab_names: Vec<String> = self.tabs.keys().cloned().collect();
        for tab_name in tab_names {
            match self.close_managed_tab(&tab_name).await {
                Ok(()) => closed.push(tab_name),
                Err(error) => not_closed.push((tab_name, error)),
            }
        }
        (closed, not_closed)
    }

    /// Capture an ARIA accessibility tree snapshot (`Accessibility.getFullAXTree`), compiling
    /// deterministic `[ref=e1]`, `[ref=e2]` handles + readable text summary and updating the tab's ref map.
    pub async fn snapshot_tab(
        &mut self,
        name: Option<&str>,
        options: AriaSnapshotOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<CompiledAriaSnapshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let raw_nodes = access
            .client
            .accessibility_get_full_ax_tree(access.session_id.as_deref())
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let compiled = compile_aria_snapshot(&raw_nodes, options);

        if let Some(tab) = self.tabs.get_mut(&tab_name) {
            tab.aria_refs = compiled.refs.clone();
        }
        Ok(compiled)
    }

    /// Resolve a `[ref=eN]` handle on `tab_name` via the latest snapshot + `DOM.resolveNode` / `DOM.getBoxModel`,
    /// returning `(AriaRefTarget, click_x, click_y)`.
    async fn resolve_ref_click_point(
        &mut self,
        tab_name: &str,
        raw_ref: &str,
    ) -> Result<(AriaRefTarget, f64, f64), BrowserError> {
        let canonical_ref = parse_aria_ref_selector(raw_ref).ok_or_else(|| {
            BrowserError::InvalidArgument(format!(
                "invalid ARIA ref `{raw_ref}`; expected `e1`, `@e1`, `aria-ref=e1`, or `[ref=e1]`"
            ))
        })?;

        let (target, session_id, viewport) = {
            let tab = self
                .tabs
                .get(tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.to_owned(),
                })?;
            let entry = tab.aria_refs.get(&canonical_ref).cloned().ok_or_else(|| {
                BrowserError::StaleAriaRef {
                    aria_ref: canonical_ref.clone(),
                }
            })?;
            (entry, tab.session_id.clone(), tab.viewport)
        };

        let client = self.ensure_client(None).await?;

        // Resolve the live DOM node when backendNodeId is present (`DOM.resolveNode`).
        if let Some(backend_id) = target.backend_node_id {
            let _ = client
                .dom_resolve_node(session_id.as_deref(), backend_id)
                .await?;
        }

        // Determine click center point from cached bounds or `DOM.getBoxModel`.
        let resolved_box = match target.bounds {
            Some(bounds) => Some(bounds),
            None => match target.backend_node_id {
                Some(backend_id) => {
                    client
                        .dom_get_box_model(session_id.as_deref(), backend_id)
                        .await?
                }
                None => None,
            },
        };

        let (cx, cy) = match resolved_box {
            Some(bounds) => bounds.center(),
            // Deterministic fallback within viewport when a headless/mock server omits layout quads.
            None => (
                (f64::from(viewport.width) * 0.5).floor(),
                (f64::from(viewport.height) * 0.5).floor(),
            ),
        };

        let clamped_x = cx.clamp(0.0, f64::from(viewport.width.saturating_sub(1)));
        let clamped_y = cy.clamp(0.0, f64::from(viewport.height.saturating_sub(1)));
        Ok((target, clamped_x, clamped_y))
    }

    /// Click an element by `[ref=eN]` handle OR explicit `(x, y)` viewport coordinates.
    pub async fn click(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        coords: Option<(f64, f64)>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);

        match (aria_ref, coords) {
            (Some(raw_ref), _) => {
                let access = self.begin_page_access(&tab_name, granted_caps).await?;
                let (target, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
                access
                    .client
                    .dispatch_left_click(access.session_id.as_deref(), x, y)
                    .await?;
                Ok(json!({
                    "tab": tab_name,
                    "ref": target.aria_ref,
                    "role": target.role,
                    "name": target.name,
                    "backend_node_id": target.backend_node_id,
                    "x": x,
                    "y": y,
                }))
            }
            (None, Some((x, y))) => {
                let viewport = self
                    .tabs
                    .get(&tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.clone(),
                    })?
                    .viewport;
                validate_viewport_point(x, y, viewport)?;
                let access = self.begin_page_access(&tab_name, granted_caps).await?;
                access
                    .client
                    .dispatch_left_click(access.session_id.as_deref(), x, y)
                    .await?;
                Ok(json!({
                    "tab": tab_name,
                    "x": x,
                    "y": y,
                }))
            }
            (None, None) => Err(BrowserError::InvalidArgument(
                "`click` requires either `ref` (e.g. `\"e1\"`) or `x` and `y` coordinates"
                    .to_owned(),
            )),
        }
    }

    /// Type text into the active element (or click `aria_ref` first to focus it).
    pub async fn type_text(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        text: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let focused_ref = if let Some(raw_ref) = aria_ref {
            let (target, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
            access
                .client
                .dispatch_left_click(access.session_id.as_deref(), x, y)
                .await?;
            // The click itself can make the page navigate.
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
            Some(target.aria_ref)
        } else {
            None
        };

        dispatch_text_keys(&access.client, access.session_id.as_deref(), text).await?;

        Ok(json!({
            "tab": tab_name,
            "ref": focused_ref,
            "typed_chars": text.chars().count(),
        }))
    }

    /// Clear and fill an interactive `[ref=eN]` textbox/input with `value`.
    pub async fn fill(
        &mut self,
        name: Option<&str>,
        aria_ref: &str,
        value: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (target, x, y) = self.resolve_ref_click_point(&tab_name, aria_ref).await?;

        // Focus element via left click, clear existing text via Backspace key events, then type `value`.
        access
            .client
            .dispatch_left_click(access.session_id.as_deref(), x, y)
            .await?;
        // The click itself can make the page navigate.
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        let clear_len = target
            .value
            .as_ref()
            .map_or(1, |text| text.chars().count())
            .max(1);
        for _ in 0..clear_len {
            dispatch_named_key(&access.client, access.session_id.as_deref(), "Backspace").await?;
        }
        dispatch_text_keys(&access.client, access.session_id.as_deref(), value).await?;

        if let Some(tab) = self.tabs.get_mut(&tab_name) {
            if let Some(entry) = tab.aria_refs.get_mut(&target.aria_ref) {
                entry.value = Some(value.to_owned());
            }
        }

        Ok(json!({
            "tab": tab_name,
            "ref": target.aria_ref,
            "filled_chars": value.chars().count(),
        }))
    }

    /// Press a named keyboard key (`Enter`, `Tab`, `Escape`, `ArrowDown`, etc.) on `tab_name`.
    pub async fn press_key(
        &mut self,
        name: Option<&str>,
        aria_ref: Option<&str>,
        key: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if key.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`press` requires a non-empty `key` name".to_owned(),
            ));
        }
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        if let Some(raw_ref) = aria_ref {
            let (_, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
            access
                .client
                .dispatch_left_click(access.session_id.as_deref(), x, y)
                .await?;
            // The click itself can make the page navigate.
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
        }

        let canonical_key =
            dispatch_named_key(&access.client, access.session_id.as_deref(), key.trim()).await?;

        Ok(json!({
            "tab": tab_name,
            "key": canonical_key,
        }))
    }

    /// Evaluate JavaScript in the page (`Runtime.evaluate`) — STRICTLY GATED behind explicit
    /// `BrowserEval` (`SchedulingClass::Exec` + `ApprovalSeverity::High`)!
    pub async fn evaluate_js(
        &mut self,
        name: Option<&str>,
        expression: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        // Mandatory security check BEFORE touching CDP!
        self.config.policy.authorize_evaluate(granted_caps)?;

        if expression.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`evaluate` requires a non-empty JavaScript `expression` / `code`".to_owned(),
            ));
        }

        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let eval_res = access
            .client
            .runtime_evaluate(access.session_id.as_deref(), expression, true, true)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        if let Some(exc) = eval_res.exception_text {
            return Err(BrowserError::CdpProtocol {
                code: None,
                message: format!("Runtime.evaluate threw exception: {exc}"),
            });
        }

        let authority = classify_browser_action(BrowserActionKind::Evaluate);
        Ok(json!({
            "tab": tab_name,
            "type": eval_res.result.object_type,
            "value": eval_res.result.value,
            "description": eval_res.result.description,
            "scheduling_class": authority.scheduling_class,
            "approval_severity": authority.approval_severity,
        }))
    }

    /// Capture a coordinate-safe (`<= 1280x896`) viewport screenshot via `Page.captureScreenshot`.
    pub async fn capture_screenshot(
        &mut self,
        name: Option<&str>,
        format: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<BrowserScreenshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let img_format = match format.unwrap_or("png").trim().to_ascii_lowercase().as_str() {
            "png" => "png",
            "jpeg" | "jpg" => "jpeg",
            "webp" => "webp",
            other => {
                return Err(BrowserError::InvalidArgument(format!(
                    "unsupported screenshot format `{other}`; expected `png`, `jpeg`, or `webp`"
                )));
            }
        };

        let safe_viewport = {
            let tab = self
                .tabs
                .get_mut(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.viewport = tab.viewport.clamp_coordinate_safe();
            tab.viewport
        };

        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .set_viewport_metrics(
                access.session_id.as_deref(),
                safe_viewport.width,
                safe_viewport.height,
                safe_viewport.scale,
                safe_viewport.is_mobile,
            )
            .await?;

        let clip = ViewportClip {
            x: 0.0,
            y: 0.0,
            width: f64::from(safe_viewport.width),
            height: f64::from(safe_viewport.height),
            scale: 1.0,
        };
        let b64 = access
            .client
            .page_capture_screenshot(access.session_id.as_deref(), img_format, Some(clip))
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let raw_bytes = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|error| BrowserError::CdpProtocol {
                code: None,
                message: format!("Page.captureScreenshot returned invalid base64 payload: {error}"),
            })?;

        let mut hasher = Sha256::new();
        hasher.update(&raw_bytes);
        let digest_bytes = hasher.finalize();
        let sha256_hex = hex_encode(&digest_bytes);

        let media_type = match img_format {
            "jpeg" => "image/jpeg",
            "webp" => "image/webp",
            _ => "image/png",
        }
        .to_owned();

        Ok(BrowserScreenshot {
            tab_name,
            width: safe_viewport.width,
            height: safe_viewport.height,
            coordinate_safe: safe_viewport.width <= COORDINATE_SAFE_VIEWPORT_WIDTH
                && safe_viewport.height <= COORDINATE_SAFE_VIEWPORT_HEIGHT,
            media_type,
            byte_size: raw_bytes.len(),
            sha256_hex,
            data_base64: b64,
        })
    }

    /// List managed session tabs and live CDP `Target.getTargets` entries when connected.
    pub async fn list_tabs(
        &mut self,
    ) -> Result<(Vec<ManagedTabSummary>, Vec<CdpTargetInfo>), BrowserError> {
        let managed: Vec<ManagedTabSummary> = self.tabs.values().map(ManagedTab::summary).collect();
        let cdp_targets = if let Some(client) = &self.client {
            client.target_get_targets().await.unwrap_or_default()
        } else {
            Vec::new()
        };
        Ok((managed, cdp_targets))
    }

    /// Switch display mode (`headless | visible`, matching upstream `applyBrowserModeChange`).
    ///
    /// Chromium/CDP browser instances cannot toggle display mode in-place on live targets,
    /// so transitioning between `headless` and `visible` drops/closes existing managed tabs
    /// and configures subsequent `open` calls to run in `new_mode`. Tabs that could not be closed
    /// stay managed and are listed in [`ModeChangeOutcome::tabs_not_closed`].
    pub async fn apply_mode_change(
        &mut self,
        new_mode: BrowserMode,
    ) -> Result<ModeChangeOutcome, BrowserError> {
        let previous_mode = self.mode;
        let mut dropped_tabs = Vec::new();
        let mut tabs_not_closed = Vec::new();

        if previous_mode != new_mode {
            let (closed, not_closed) = self.close_all_tabs().await;
            dropped_tabs = closed;
            tabs_not_closed.extend(not_closed.into_iter().map(|(tab_name, _)| tab_name));
            self.mode = new_mode;
        }

        Ok(ModeChangeOutcome {
            previous_mode,
            current_mode: self.mode,
            dropped_tabs,
            tabs_not_closed,
        })
    }

    /// Close a named managed tab (`all = false`) or every managed tab (`all = true`).
    ///
    /// Returns [`BrowserError::TabNotClosed`] if the browser did not confirm that a tab is gone.
    /// Such a tab stays managed. With `all = true` the other tabs are still closed.
    pub async fn close_tab(
        &mut self,
        name: Option<&str>,
        all: bool,
    ) -> Result<Vec<String>, BrowserError> {
        if all {
            let (closed, not_closed) = self.close_all_tabs().await;
            if not_closed.is_empty() {
                return Ok(closed);
            }
            let reason = not_closed
                .iter()
                .map(|(tab_name, error)| format!("`{tab_name}`: {error}"))
                .collect::<Vec<_>>()
                .join("; ");
            return Err(BrowserError::TabNotClosed {
                tab_names: not_closed
                    .into_iter()
                    .map(|(tab_name, _)| tab_name)
                    .collect(),
                reason,
            });
        }

        let tab_name = normalize_tab_name(name);
        if !self.tabs.contains_key(&tab_name) {
            return Err(BrowserError::TabNotFound { tab_name });
        }
        match self.close_managed_tab(&tab_name).await {
            Ok(()) => Ok(vec![tab_name]),
            Err(error) => Err(BrowserError::TabNotClosed {
                tab_names: vec![tab_name],
                reason: error.to_string(),
            }),
        }
    }
}

/// Attach to a new empty target, hold back its requests and set its size.
async fn prepare_target(
    client: &CdpClient,
    target_id: &str,
    viewport: BrowserViewport,
    policy: &BrowserSecurityPolicy,
    granted_caps: &[CapabilitySpec],
) -> Result<(Option<String>, RequestGuard), BrowserError> {
    let session_id = client.target_attach_to_target(target_id).await?;
    client.page_enable(session_id.as_deref()).await?;
    let requests = RequestGuard::install(
        client,
        target_id,
        session_id.as_deref(),
        policy,
        granted_caps,
    )
    .await?;
    client
        .set_viewport_metrics(
            session_id.as_deref(),
            viewport.width,
            viewport.height,
            viewport.scale,
            viewport.is_mobile,
        )
        .await?;
    Ok((session_id, requests))
}

#[expect(
    clippy::indexing_slicing,
    reason = "both indices are nibbles below 16 and HEX has 16 entries"
)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[usize::from(byte >> 4)] as char);
        out.push(HEX[usize::from(byte & 0x0f)] as char);
    }
    out
}
