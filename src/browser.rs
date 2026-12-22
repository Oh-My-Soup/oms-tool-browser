//! Instance-scoped `BrowserSupervisor` and `BrowserTool` / `BrowserEvaluateTool` (`oms_sdk::Tool`)
//! implementing pure-Rust CDP browser automation, ARIA snapshot ref compilation, coordinate-safe
//! `1280x896` screenshots, `applyBrowserModeChange`, SSRF + `B5` redirect fencing, and
//! `BrowserEval` capability gating (RFC-0001 v5 §4.2, §4.3, §4.4 Slot 3, §6.2, B5).

use std::{collections::BTreeMap, sync::Arc, time::Duration};

use async_trait::async_trait;
use base64::Engine as _;
use oms_contracts::{
    ApprovalSeverity, CapabilitySpec, ContentBlock, MountMode, NetworkProtocol, RedirectPolicy,
    ResourceHandleId, SchedulingClass, SpeculationClass, ToolDescriptor, ToolInvocation,
    ToolOutput,
};
use oms_sdk::{SdkError, Tool, ToolExecutionContext};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::{
    Mutex,
    broadcast::{Receiver, error::TryRecvError},
};

use crate::{
    aria::{
        AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, compile_aria_snapshot,
        parse_aria_ref_selector,
    },
    cdp::{
        CdpClient, CdpEvent, CdpTargetInfo, DispatchKeyEventParams, ViewportClip,
        main_frame_navigation_url,
    },
    error::BrowserError,
    policy::{
        BROWSER_EVAL_CAPABILITY_HANDLE, BROWSER_NAV_CAPABILITY_HANDLE, BrowserActionKind,
        BrowserSecurityPolicy, NormalizedOrigin, classify_browser_action, is_loopback_relay_url,
    },
};

/// Canonical tool identifier advertised by [`BrowserTool`].
pub const BROWSER_TOOL_ID: &str = "browser";

/// Dedicated high-privilege evaluation tool identifier advertised by [`BrowserEvaluateTool`].
pub const BROWSER_EVALUATE_TOOL_ID: &str = "browser_evaluate";

/// Default tab name matching upstream `DEFAULT_TAB_NAME = "main"`.
pub const DEFAULT_TAB_NAME: &str = "main";

/// Coordinate-safe viewport width matching upstream `COORDINATE_SAFE_MAX_CAPTURE_WIDTH = 1280`.
pub const COORDINATE_SAFE_VIEWPORT_WIDTH: u32 = 1280;

/// Coordinate-safe viewport height matching upstream `COORDINATE_SAFE_MAX_CAPTURE_HEIGHT = 896`.
pub const COORDINATE_SAFE_VIEWPORT_HEIGHT: u32 = 896;

/// Default CDP JSON-RPC command timeout (10 seconds).
pub const DEFAULT_CDP_TIMEOUT_MS: u64 = 10_000;

/// Default wait window for `Page.frameNavigated` / `Page.loadEventFired` events during navigation.
pub const DEFAULT_NAVIGATION_WAIT_MS: u64 = 2_000;

/// Browser display mode (`headless | visible`, matching upstream `applyBrowserModeChange`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BrowserMode {
    #[default]
    Headless,
    Visible,
}

impl BrowserMode {
    pub fn is_headless(self) -> bool {
        matches!(self, Self::Headless)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Headless => "headless",
            Self::Visible => "visible",
        }
    }
}

/// Viewport geometry configured on a managed browser tab.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct BrowserViewport {
    pub width: u32,
    pub height: u32,
    #[serde(default = "default_scale")]
    pub scale: f64,
    #[serde(default)]
    pub is_mobile: bool,
}

const fn default_scale() -> f64 {
    1.0
}

impl Default for BrowserViewport {
    fn default() -> Self {
        Self::coordinate_safe()
    }
}

impl BrowserViewport {
    /// Coordinate-safe `1280x896` viewport at `scale = 1.0`.
    pub const fn coordinate_safe() -> Self {
        Self {
            width: COORDINATE_SAFE_VIEWPORT_WIDTH,
            height: COORDINATE_SAFE_VIEWPORT_HEIGHT,
            scale: 1.0,
            is_mobile: false,
        }
    }

    /// Clamp an arbitrary viewport into the coordinate-safe `<= 1280x896` bounding box
    /// while preserving aspect ratio (matching upstream coordinate-safe sizing).
    pub fn clamp_coordinate_safe(self) -> Self {
        let width = self.width.max(1);
        let height = self.height.max(1);
        let ratio_w = f64::from(COORDINATE_SAFE_VIEWPORT_WIDTH) / f64::from(width);
        let ratio_h = f64::from(COORDINATE_SAFE_VIEWPORT_HEIGHT) / f64::from(height);
        let ratio = 1.0_f64.min(ratio_w).min(ratio_h);
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 1..=COORDINATE_SAFE_VIEWPORT_WIDTH"
        )]
        let safe_w = (f64::from(width) * ratio)
            .round()
            .clamp(1.0, f64::from(COORDINATE_SAFE_VIEWPORT_WIDTH)) as u32;
        #[expect(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            reason = "rounded and clamped to 1..=COORDINATE_SAFE_VIEWPORT_HEIGHT"
        )]
        let safe_h = (f64::from(height) * ratio)
            .round()
            .clamp(1.0, f64::from(COORDINATE_SAFE_VIEWPORT_HEIGHT)) as u32;
        Self {
            width: safe_w,
            height: safe_h,
            scale: if self.scale.is_finite() && self.scale > 0.0 {
                self.scale
            } else {
                1.0
            },
            is_mobile: self.is_mobile,
        }
    }
}

/// Configuration for [`BrowserSupervisor`] and [`BrowserTool`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct BrowserToolConfig {
    /// Default CDP WebSocket endpoint (e.g., `ws://127.0.0.1:9222/devtools/browser` or local relay).
    pub cdp_ws_url: String,
    /// Initial browser display mode (`headless` or `visible`).
    pub initial_mode: BrowserMode,
    /// Default coordinate-safe viewport (`1280x896`).
    pub default_viewport: BrowserViewport,
    /// Per-command CDP JSON-RPC timeout in milliseconds.
    pub command_timeout_ms: u64,
    /// Navigation lifecycle wait window in milliseconds.
    pub navigation_wait_ms: u64,
    /// SSRF, origin allowlist, redirect policy, and `BrowserEval` capability rules.
    pub policy: BrowserSecurityPolicy,
    /// Whether callers may connect to loopback CDP relay URLs supplied at `open` time.
    pub allow_loopback_relay_override: bool,
}

impl Default for BrowserToolConfig {
    fn default() -> Self {
        Self {
            cdp_ws_url: "ws://127.0.0.1:9222/devtools/browser".to_owned(),
            initial_mode: BrowserMode::Headless,
            default_viewport: BrowserViewport::coordinate_safe(),
            command_timeout_ms: DEFAULT_CDP_TIMEOUT_MS,
            navigation_wait_ms: DEFAULT_NAVIGATION_WAIT_MS,
            policy: BrowserSecurityPolicy::default(),
            allow_loopback_relay_override: true,
        }
    }
}

impl BrowserToolConfig {
    /// Create a configuration bound to `cdp_ws_url`.
    pub fn new(cdp_ws_url: impl Into<String>) -> Self {
        Self {
            cdp_ws_url: cdp_ws_url.into(),
            ..Self::default()
        }
    }

    pub fn with_mode(mut self, mode: BrowserMode) -> Self {
        self.initial_mode = mode;
        self
    }

    pub fn with_policy(mut self, policy: BrowserSecurityPolicy) -> Self {
        self.policy = policy;
        self
    }

    pub fn with_command_timeout_ms(mut self, ms: u64) -> Self {
        self.command_timeout_ms = ms.max(50);
        self
    }

    pub fn with_navigation_wait_ms(mut self, ms: u64) -> Self {
        self.navigation_wait_ms = ms.max(20);
        self
    }
}

/// Summary of an open managed browser tab.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ManagedTabSummary {
    pub name: String,
    pub target_id: String,
    pub session_id: Option<String>,
    pub url: String,
    pub origin: Option<String>,
    pub mode: BrowserMode,
    pub viewport: BrowserViewport,
    pub snapshot_ref_count: usize,
}

struct ManagedTab {
    name: String,
    /// Endpoint of the browser that owns the target. `open` can switch the supervisor to another.
    cdp_ws_url: String,
    target_id: String,
    session_id: Option<String>,
    url: String,
    origin: Option<NormalizedOrigin>,
    /// Origin of the last document that was verified in this tab. A slow navigation leaves the
    /// old document in place, so this can differ from `navigation_origin`.
    document_origin: Option<NormalizedOrigin>,
    /// Origin that the latest navigation was authorized for. `redirect_policy` applies to it.
    navigation_origin: Option<NormalizedOrigin>,
    redirect_policy: RedirectPolicy,
    mode: BrowserMode,
    viewport: BrowserViewport,
    aria_refs: BTreeMap<String, AriaRefTarget>,
}

impl ManagedTab {
    fn summary(&self) -> ManagedTabSummary {
        ManagedTabSummary {
            name: self.name.clone(),
            target_id: self.target_id.clone(),
            session_id: self.session_id.clone(),
            url: self.url.clone(),
            origin: self
                .origin
                .as_ref()
                .map(|origin| origin.as_str().to_owned()),
            mode: self.mode,
            viewport: self.viewport,
            snapshot_ref_count: self.aria_refs.len(),
        }
    }

    /// Accept `url` as the document shown in this tab, or explain why it is not allowed.
    ///
    /// The tab may stay on the origin it already shows. Any other origin must be one that the
    /// latest navigation could have reached, or one that `navigate` would accept now.
    fn admit_document(
        &mut self,
        policy: &BrowserSecurityPolicy,
        url: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        if url.split('#').next() == Some("about:blank") {
            // An empty page has no origin of its own, so the origins above stay as they are.
            url.clone_into(&mut self.url);
            self.origin = None;
            return Ok(());
        }
        let origin = policy
            .reauthorize_frame_navigated(
                self.document_origin.as_ref(),
                &RedirectPolicy::DenyAll,
                url,
                granted_caps,
            )
            .or_else(|_| {
                policy.reauthorize_frame_navigated(
                    self.navigation_origin.as_ref(),
                    &self.redirect_policy,
                    url,
                    granted_caps,
                )
            })
            .or_else(
                |denial| match policy.authorize_initial_navigation(url, granted_caps) {
                    Ok((Some(origin), _)) => Ok(Some(origin)),
                    // A `data:` URL has no origin. A web page must not lead to one.
                    Ok((None, _)) | Err(_) => Err(denial),
                },
            )?;
        url.clone_into(&mut self.url);
        self.origin.clone_from(&origin);
        self.document_origin = origin;
        Ok(())
    }
}

/// Connection state of one page operation, from its first origin check to its last.
struct PageAccess {
    client: CdpClient,
    session_id: Option<String>,
    events: Receiver<CdpEvent>,
}

impl PageAccess {
    /// Main-frame navigations that committed since the last call.
    fn take_navigations(&mut self) -> Result<Vec<String>, BrowserError> {
        let mut urls = Vec::new();
        loop {
            match self.events.try_recv() {
                Ok(event) => {
                    let other_tab = matches!(
                        (self.session_id.as_deref(), event.session_id.as_deref()),
                        (Some(ours), Some(theirs)) if ours != theirs
                    );
                    if !other_tab {
                        urls.extend(main_frame_navigation_url(&event));
                    }
                }
                Err(TryRecvError::Empty | TryRecvError::Closed) => return Ok(urls),
                Err(TryRecvError::Lagged(skipped)) => {
                    return Err(BrowserError::CdpProtocol {
                        code: None,
                        message: format!(
                            "missed {skipped} browser event(s), so the page origin could not be checked; try again"
                        ),
                    });
                }
            }
        }
    }
}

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
        let session_id = client.target_attach_to_target(&target_id).await?;
        client.page_enable(session_id.as_deref()).await?;
        client
            .set_viewport_metrics(
                session_id.as_deref(),
                safe_viewport.width,
                safe_viewport.height,
                safe_viewport.scale,
                safe_viewport.is_mobile,
            )
            .await?;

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
    /// verification AND live `Page.frameNavigated` cross-origin redirect reauthorization (`B5`).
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
            (tab.target_id.clone(), tab.session_id.clone())
        };

        // 2. Navigate with live `Page.frameNavigated` re-verification.
        // `navigate_verified` tries to close `target_id` before it returns `RedirectOriginDenied`,
        // but does not report whether that worked, so the tab is dropped only once that is known.
        match client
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
            .await
        {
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
    /// Closes the tab if any of them is on an origin that is not allowed.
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
        let verdict = shown_urls
            .iter()
            .try_for_each(|url| tab.admit_document(&self.config.policy, url, granted_caps));
        match verdict {
            Ok(()) => Ok(()),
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
        let (target_id, cdp_ws_url) = {
            let tab = self
                .tabs
                .get(tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.to_owned(),
                })?;
            (tab.target_id.clone(), tab.cdp_ws_url.clone())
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

fn normalize_tab_name(name: Option<&str>) -> String {
    match name.map(str::trim) {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => DEFAULT_TAB_NAME.to_owned(),
    }
}

fn validate_viewport_point(x: f64, y: f64, viewport: BrowserViewport) -> Result<(), BrowserError> {
    if !x.is_finite()
        || !y.is_finite()
        || x < 0.0
        || y < 0.0
        || x >= f64::from(viewport.width)
        || y >= f64::from(viewport.height)
    {
        return Err(BrowserError::InvalidArgument(format!(
            "click coordinates ({x}, {y}) are outside active coordinate-safe viewport ({}x{} px)",
            viewport.width, viewport.height
        )));
    }
    Ok(())
}

async fn dispatch_text_keys(
    client: &CdpClient,
    session_id: Option<&str>,
    text: &str,
) -> Result<(), BrowserError> {
    for ch in text.chars() {
        let key_text = ch.to_string();
        client
            .input_dispatch_key_event(
                session_id,
                &DispatchKeyEventParams {
                    event_type: "keyDown".to_owned(),
                    key: Some(key_text.clone()),
                    code: None,
                    text: Some(key_text.clone()),
                    windows_virtual_key_code: Some(ch as u32),
                },
            )
            .await?;
        client
            .input_dispatch_key_event(
                session_id,
                &DispatchKeyEventParams {
                    event_type: "keyUp".to_owned(),
                    key: Some(key_text),
                    code: None,
                    text: None,
                    windows_virtual_key_code: Some(ch as u32),
                },
            )
            .await?;
    }
    Ok(())
}

async fn dispatch_named_key(
    client: &CdpClient,
    session_id: Option<&str>,
    raw_key: &str,
) -> Result<String, BrowserError> {
    let (key, code, vk, text) = match raw_key.to_ascii_lowercase().as_str() {
        "enter" | "return" => ("Enter", "Enter", 13u32, Some("\r")),
        "tab" => ("Tab", "Tab", 9u32, None),
        "escape" | "esc" => ("Escape", "Escape", 27u32, None),
        "backspace" => ("Backspace", "Backspace", 8u32, None),
        "delete" | "del" => ("Delete", "Delete", 46u32, None),
        "space" | " " => (" ", "Space", 32u32, Some(" ")),
        "arrowup" | "up" => ("ArrowUp", "ArrowUp", 38u32, None),
        "arrowdown" | "down" => ("ArrowDown", "ArrowDown", 40u32, None),
        "arrowleft" | "left" => ("ArrowLeft", "ArrowLeft", 37u32, None),
        "arrowright" | "right" => ("ArrowRight", "ArrowRight", 39u32, None),
        "home" => ("Home", "Home", 36u32, None),
        "end" => ("End", "End", 35u32, None),
        "pageup" => ("PageUp", "PageUp", 33u32, None),
        "pagedown" => ("PageDown", "PageDown", 34u32, None),
        _ => {
            let mut chars = raw_key.chars();
            if let (Some(ch), None) = (chars.next(), chars.next()) {
                let key_text = ch.to_string();
                client
                    .input_dispatch_key_event(
                        session_id,
                        &DispatchKeyEventParams {
                            event_type: "keyDown".to_owned(),
                            key: Some(key_text.clone()),
                            code: None,
                            text: Some(key_text.clone()),
                            windows_virtual_key_code: Some(ch as u32),
                        },
                    )
                    .await?;
                client
                    .input_dispatch_key_event(
                        session_id,
                        &DispatchKeyEventParams {
                            event_type: "keyUp".to_owned(),
                            key: Some(key_text.clone()),
                            code: None,
                            text: None,
                            windows_virtual_key_code: Some(ch as u32),
                        },
                    )
                    .await?;
                return Ok(key_text);
            }
            return Err(BrowserError::InvalidArgument(format!(
                "unsupported browser key `{raw_key}`"
            )));
        }
    };

    client
        .input_dispatch_key_event(
            session_id,
            &DispatchKeyEventParams {
                event_type: "keyDown".to_owned(),
                key: Some(key.to_owned()),
                code: Some(code.to_owned()),
                text: text.map(str::to_owned),
                windows_virtual_key_code: Some(vk),
            },
        )
        .await?;
    client
        .input_dispatch_key_event(
            session_id,
            &DispatchKeyEventParams {
                event_type: "keyUp".to_owned(),
                key: Some(key.to_owned()),
                code: Some(code.to_owned()),
                text: None,
                windows_virtual_key_code: Some(vk),
            },
        )
        .await?;
    Ok(key.to_owned())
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

// ============================================================================
// Slot 3 (`oms_sdk::Tool`) Implementations: BrowserTool & BrowserEvaluateTool
// ============================================================================

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserToolInput {
    action: BrowserActionKind,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    cdp_ws_url: Option<String>,
    #[serde(default)]
    viewport: Option<BrowserViewport>,
    #[serde(rename = "ref", default)]
    aria_ref: Option<String>,
    #[serde(default)]
    x: Option<f64>,
    #[serde(default)]
    y: Option<f64>,
    #[serde(default)]
    text: Option<String>,
    #[serde(default)]
    value: Option<String>,
    #[serde(default)]
    key: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    format: Option<String>,
    #[serde(default)]
    mode: Option<BrowserMode>,
    #[serde(default)]
    all: Option<bool>,
    #[serde(default)]
    interactive_only: Option<bool>,
    #[serde(default)]
    compact: Option<bool>,
    #[serde(default)]
    max_depth: Option<usize>,
}

/// Primary OMS Slot 3 Browser Tool (`tool_id = "browser"`).
#[derive(Clone, Debug)]
pub struct BrowserTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
    default_cdp_ws_url: String,
}

impl BrowserTool {
    /// Construct a [`BrowserTool`] owning a fresh instance-scoped [`BrowserSupervisor`].
    pub fn new(config: BrowserToolConfig) -> Self {
        let default_cdp_ws_url = config.cdp_ws_url.clone();
        Self {
            supervisor: Arc::new(Mutex::new(BrowserSupervisor::new(config))),
            default_cdp_ws_url,
        }
    }

    /// Construct a [`BrowserTool`] backed by a shared [`BrowserSupervisor`].
    pub fn from_supervisor(
        supervisor: Arc<Mutex<BrowserSupervisor>>,
        default_cdp_ws_url: impl Into<String>,
    ) -> Self {
        Self {
            supervisor,
            default_cdp_ws_url: default_cdp_ws_url.into(),
        }
    }

    /// Borrow the underlying instance-scoped [`BrowserSupervisor`].
    pub fn supervisor(&self) -> &Arc<Mutex<BrowserSupervisor>> {
        &self.supervisor
    }
}

#[async_trait]
impl Tool for BrowserTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a non-empty string constant that always validates"
        )]
        let nav_handle = ResourceHandleId::new(BROWSER_NAV_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        let cdp_origin = NormalizedOrigin::parse(&self.default_cdp_ws_url).map_or_else(
            |_| "http://127.0.0.1:9222".to_owned(),
            |origin| format!("http://{}:{}", origin.host(), origin.port()),
        );

        ToolDescriptor {
            tool_id: BROWSER_TOOL_ID.to_owned(),
            description: "Pure-Rust CDP browser automation with ARIA accessibility snapshots (`[ref=e1]`), coordinate-safe `1280x896` screenshots, SSRF + redirect origin fencing (`B5`), and explicit `BrowserEval` gating."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "action": {
                        "type": "string",
                        "enum": [
                            "open", "navigate", "snapshot", "click", "type", "fill",
                            "press", "evaluate", "screenshot", "tabs", "mode", "close"
                        ]
                    },
                    "name": { "type": "string", "description": "Managed tab identifier (default 'main')." },
                    "url": { "type": "string", "description": "Target HTTP(S) URL for `open` or `navigate`." },
                    "cdp_ws_url": { "type": "string", "description": "Optional loopback CDP relay WebSocket URL." },
                    "viewport": {
                        "type": "object",
                        "properties": {
                            "width": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_WIDTH },
                            "height": { "type": "integer", "minimum": 1, "maximum": COORDINATE_SAFE_VIEWPORT_HEIGHT },
                            "scale": { "type": "number" },
                            "is_mobile": { "type": "boolean" }
                        },
                        "required": ["width", "height"]
                    },
                    "ref": { "type": "string", "description": "Deterministic ARIA element handle from `snapshot` (e.g. 'e1')." },
                    "x": { "type": "number", "description": "Viewport X coordinate for `click`." },
                    "y": { "type": "number", "description": "Viewport Y coordinate for `click`." },
                    "text": { "type": "string", "description": "Text payload for `type` or `fill`." },
                    "value": { "type": "string", "description": "Replacement field value for `fill`." },
                    "key": { "type": "string", "description": "Key name for `press` (e.g. 'Enter', 'Tab', 'Escape')." },
                    "expression": { "type": "string", "description": "JavaScript expression for `evaluate` (requires `browser-eval` capability)." },
                    "code": { "type": "string", "description": "Alias of `expression` for `evaluate`." },
                    "format": { "type": "string", "enum": ["png", "jpeg", "webp"] },
                    "mode": { "type": "string", "enum": ["headless", "visible"] },
                    "all": { "type": "boolean" },
                    "interactive_only": { "type": "boolean" },
                    "compact": { "type": "boolean" },
                    "max_depth": { "type": "integer", "minimum": 0 }
                },
                "required": ["action"]
            }),
            scheduling_class: SchedulingClass::Write,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::Medium,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::TopLevel,
            required_capabilities: vec![
                CapabilitySpec::NetworkConnect {
                    origin: cdp_origin,
                    protocol: NetworkProtocol::Tcp,
                    redirect_policy: RedirectPolicy::SameOriginOnly,
                },
                CapabilitySpec::ProcessSpawn {
                    allowed_program_handles: vec![nav_handle],
                    allow_network: true,
                },
            ],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "browser tool invocation cancelled before execution".to_owned(),
            ));
        }

        let input: BrowserToolInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid browser tool arguments: {error}"))
            })?;

        let authority = classify_browser_action(input.action);
        ctx.progress
            .emit(
                format!(
                    "browser.{:?} (class={:?}, severity={:?})",
                    input.action, authority.scheduling_class, authority.approval_severity
                ),
                None,
                None,
            )
            .await?;

        let mut sup = self.supervisor.lock().await;
        let granted = &invocation.granted_capabilities;

        match input.action {
            BrowserActionKind::Open => {
                let summary = sup
                    .open_tab(
                        input.name.as_deref(),
                        input.url.as_deref(),
                        input.viewport,
                        input.cdp_ws_url.as_deref(),
                        granted,
                    )
                    .await?;
                let text = format!(
                    "Opened tab `{}` (target={}, url={}, mode={}, viewport={}x{})",
                    summary.name,
                    summary.target_id,
                    summary.url,
                    summary.mode.as_str(),
                    summary.viewport.width,
                    summary.viewport.height
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Navigate => {
                let url = input.url.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`navigate` requires a `url` string".to_owned())
                })?;
                let summary = sup
                    .navigate_tab(input.name.as_deref(), url, granted)
                    .await?;
                let text = format!("Navigated tab `{}` to {}", summary.name, summary.url);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&summary).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Snapshot => {
                let snap = sup
                    .snapshot_tab(
                        input.name.as_deref(),
                        AriaSnapshotOptions {
                            interactive_only: input.interactive_only.unwrap_or(false),
                            compact: input.compact.unwrap_or(false),
                            max_depth: input.max_depth,
                        },
                        granted,
                    )
                    .await?;
                let rendered = format!(
                    "## ARIA Snapshot\n```yaml\n{}\n```\n\n## Readable Summary\n{}",
                    snap.aria_tree, snap.readable_summary
                );
                let details = json!({
                    "aria_tree": snap.aria_tree,
                    "readable_summary": snap.readable_summary,
                    "refs": snap.refs,
                    "node_count": snap.node_count,
                    "interactive_count": snap.interactive_count,
                });
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text: rendered }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Click => {
                let coords = match (input.x, input.y) {
                    (Some(x), Some(y)) => Some((x, y)),
                    (None, None) => None,
                    _ => {
                        return Err(SdkError::InvalidArgument(
                            "`click` requires both `x` and `y` when clicking by coordinates"
                                .to_owned(),
                        ));
                    }
                };
                let res = sup
                    .click(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        coords,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Clicked target on tab: {res}"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Type => {
                let text = input
                    .text
                    .as_deref()
                    .or(input.value.as_deref())
                    .ok_or_else(|| {
                        SdkError::InvalidArgument("`type` requires a `text` string".to_owned())
                    })?;
                let res = sup
                    .type_text(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        text,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Typed {} chars", text.chars().count()),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Fill => {
                let aria_ref = input.aria_ref.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`fill` requires a `ref` handle".to_owned())
                })?;
                let val = input
                    .value
                    .as_deref()
                    .or(input.text.as_deref())
                    .ok_or_else(|| {
                        SdkError::InvalidArgument("`fill` requires `value` or `text`".to_owned())
                    })?;
                let res = sup
                    .fill(input.name.as_deref(), aria_ref, val, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Filled `{aria_ref}` with {} chars", val.chars().count()),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Press => {
                let key = input.key.as_deref().ok_or_else(|| {
                    SdkError::InvalidArgument("`press` requires a `key` string".to_owned())
                })?;
                let res = sup
                    .press_key(
                        input.name.as_deref(),
                        input.aria_ref.as_deref(),
                        key,
                        granted,
                    )
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!("Pressed key `{key}`"),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Evaluate => {
                let expr = input
                    .expression
                    .as_deref()
                    .or(input.code.as_deref())
                    .unwrap_or("");
                // Note: `evaluate_js` enforces `BrowserEval` capability BEFORE checking non-empty expression!
                let res = sup
                    .evaluate_js(input.name.as_deref(), expr, granted)
                    .await?;
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text {
                        text: format!(
                            "Evaluated expression: {}",
                            res.get("value").unwrap_or(&Value::Null)
                        ),
                    }],
                    details_json: res,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Screenshot => {
                let shot = sup
                    .capture_screenshot(input.name.as_deref(), input.format.as_deref(), granted)
                    .await?;
                let text = format!(
                    "Captured coordinate-safe screenshot on `{}` ({}x{}, {}, {} bytes, sha256={})",
                    shot.tab_name,
                    shot.width,
                    shot.height,
                    shot.media_type,
                    shot.byte_size,
                    shot.sha256_hex
                );
                let details = serde_json::to_value(&shot).unwrap_or(Value::Null);
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: details,
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Tabs => {
                let (managed, targets) = sup.list_tabs().await?;
                let text = format!(
                    "Managed tabs: {} (CDP targets: {})",
                    managed.len(),
                    targets.len()
                );
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({
                        "mode": sup.mode(),
                        "managed_tabs": managed,
                        "cdp_targets": targets,
                    }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Mode => {
                let target_mode = input.mode.ok_or_else(|| {
                    SdkError::InvalidArgument(
                        "`mode` action requires `mode` ('headless' or 'visible')".to_owned(),
                    )
                })?;
                let outcome = sup.apply_mode_change(target_mode).await?;
                let mut text = format!(
                    "Browser mode: {} -> {} (dropped_tabs={})",
                    outcome.previous_mode.as_str(),
                    outcome.current_mode.as_str(),
                    outcome.dropped_tabs.len()
                );
                if !outcome.tabs_not_closed.is_empty() {
                    text.push_str("\nThese tabs may still be open, use `close` to retry: ");
                    text.push_str(&outcome.tabs_not_closed.join(", "));
                }
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: serde_json::to_value(&outcome).unwrap_or(Value::Null),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }

            BrowserActionKind::Close => {
                let closed = sup
                    .close_tab(input.name.as_deref(), input.all.unwrap_or(false))
                    .await?;
                let text = format!("Closed browser tab(s): {}", closed.join(", "));
                Ok(ToolOutput {
                    content_blocks: vec![ContentBlock::Text { text }],
                    details_json: json!({ "closed_tabs": closed }),
                    is_error: false,
                    artifacts: Vec::new(),
                })
            }
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BrowserEvaluateInput {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    expression: Option<String>,
    #[serde(default)]
    code: Option<String>,
}

/// Dedicated `SchedulingClass::Exec` + `ApprovalSeverity::High` page evaluation tool
/// (`tool_id = "browser_evaluate"`), strictly gated behind `BROWSER_EVAL_CAPABILITY_HANDLE`.
#[derive(Clone, Debug)]
pub struct BrowserEvaluateTool {
    supervisor: Arc<Mutex<BrowserSupervisor>>,
}

impl BrowserEvaluateTool {
    pub fn new(supervisor: Arc<Mutex<BrowserSupervisor>>) -> Self {
        Self { supervisor }
    }
}

#[async_trait]
impl Tool for BrowserEvaluateTool {
    fn descriptor(&self) -> ToolDescriptor {
        #[expect(
            clippy::expect_used,
            reason = "the handle is a non-empty string constant that always validates"
        )]
        let eval_handle = ResourceHandleId::new(BROWSER_EVAL_CAPABILITY_HANDLE)
            .expect("static capability handle valid");
        ToolDescriptor {
            tool_id: BROWSER_EVALUATE_TOOL_ID.to_owned(),
            description: "Execute JavaScript inside an open browser tab via CDP `Runtime.evaluate` (`SchedulingClass::Exec`, `ApprovalSeverity::High`, gated by `browser-eval`)."
                .to_owned(),
            input_schema_json: json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "name": { "type": "string", "description": "Managed tab identifier (default 'main')." },
                    "expression": { "type": "string", "description": "JavaScript expression to evaluate." },
                    "code": { "type": "string", "description": "Alias of `expression`." }
                }
            }),
            scheduling_class: SchedulingClass::Exec,
            conflict_footprint: None,
            approval_severity: ApprovalSeverity::High,
            speculation_class: SpeculationClass::None,
            mount_mode: MountMode::LazyXdev,
            required_capabilities: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![eval_handle],
                allow_network: true,
            }],
        }
    }

    async fn execute(
        &self,
        invocation: ToolInvocation,
        ctx: ToolExecutionContext,
    ) -> Result<ToolOutput, SdkError> {
        if ctx.cancel.is_cancelled() {
            return Err(SdkError::Cancelled(
                "browser_evaluate cancelled before execution".to_owned(),
            ));
        }

        let input: BrowserEvaluateInput = serde_json::from_value(invocation.arguments_json.clone())
            .map_err(|error| {
                SdkError::InvalidArgument(format!("invalid browser_evaluate arguments: {error}"))
            })?;

        let expr = input
            .expression
            .as_deref()
            .or(input.code.as_deref())
            .unwrap_or("");
        let mut sup = self.supervisor.lock().await;
        let res = sup
            .evaluate_js(
                input.name.as_deref(),
                expr,
                &invocation.granted_capabilities,
            )
            .await?;
        Ok(ToolOutput {
            content_blocks: vec![ContentBlock::Text {
                text: format!(
                    "Evaluated expression: {}",
                    res.get("value").unwrap_or(&Value::Null)
                ),
            }],
            details_json: res,
            is_error: false,
            artifacts: Vec::new(),
        })
    }
}
