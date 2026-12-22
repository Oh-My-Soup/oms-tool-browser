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
use tokio::sync::Mutex;

use crate::{
    aria::{
        AriaRefTarget, AriaSnapshotOptions, CompiledAriaSnapshot, compile_aria_snapshot,
        parse_aria_ref_selector,
    },
    cdp::{CdpClient, CdpTargetInfo, DispatchKeyEventParams, ViewportClip},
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
    target_id: String,
    session_id: Option<String>,
    url: String,
    origin: Option<NormalizedOrigin>,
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

        if let Some(existing) = &self.client {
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
        let pre_auth = match url
            .map(str::trim)
            .filter(|candidate| !candidate.is_empty() && *candidate != "about:blank")
        {
            Some(target_url) => {
                let (orig, redir) = self
                    .config
                    .policy
                    .authorize_initial_navigation(target_url, granted_caps)?;
                Some((target_url.to_owned(), orig, redir))
            }
            None => None,
        };

        let client = self.ensure_client(cdp_ws_url).await?;

        // Close any previous tab under the same name first.
        if let Some(old) = self.tabs.remove(&tab_name) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the tab is already dropped from the session map"
            )]
            let _ = client.target_close_target(&old.target_id).await;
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

        let mut tab = ManagedTab {
            name: tab_name.clone(),
            target_id: target_id.clone(),
            session_id: session_id.clone(),
            url: "about:blank".to_owned(),
            origin: None,
            redirect_policy: self.config.policy.default_redirect_policy.clone(),
            mode: self.mode,
            viewport: safe_viewport,
            aria_refs: BTreeMap::new(),
        };

        if let Some((target_url, init_origin, redir_policy)) = pre_auth {
            let verified = client
                .navigate_verified(
                    &target_id,
                    session_id.as_deref(),
                    &target_url,
                    init_origin.as_ref(),
                    &redir_policy,
                    &self.config.policy,
                    granted_caps,
                    Duration::from_millis(self.config.navigation_wait_ms),
                )
                .await?;
            tab.url = verified.final_url;
            tab.origin = verified
                .final_origin
                .as_deref()
                .and_then(|origin| NormalizedOrigin::parse(origin).ok())
                .or(init_origin);
            tab.redirect_policy = redir_policy;
        }

        let summary = tab.summary();
        self.tabs.insert(tab_name, tab);
        Ok(summary)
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

        let (target_id, session_id) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (tab.target_id.clone(), tab.session_id.clone())
        };

        let client = self.ensure_client(None).await?;

        // 2. Navigate with live `Page.frameNavigated` re-verification.
        // If `navigate_verified` returns `RedirectOriginDenied`, it has ALREADY closed `target_id`
        // on the CDP server — remove the closed tab from our session map too!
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
                tab.redirect_policy = redir_policy;
                // Invalidate stale ARIA refs from prior document!
                tab.aria_refs.clear();
                Ok(tab.summary())
            }
            Err(err @ BrowserError::RedirectOriginDenied { .. }) => {
                self.tabs.remove(&tab_name);
                Err(err)
            }
            Err(other) => Err(other),
        }
    }

    /// Capture an ARIA accessibility tree snapshot (`Accessibility.getFullAXTree`), compiling
    /// deterministic `[ref=e1]`, `[ref=e2]` handles + readable text summary and updating the tab's ref map.
    pub async fn snapshot_tab(
        &mut self,
        name: Option<&str>,
        options: AriaSnapshotOptions,
    ) -> Result<CompiledAriaSnapshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let session_id = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.session_id.clone()
        };

        let client = self.ensure_client(None).await?;
        let raw_nodes = client
            .accessibility_get_full_ax_tree(session_id.as_deref())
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
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);

        match (aria_ref, coords) {
            (Some(raw_ref), _) => {
                let (target, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
                let session_id = self
                    .tabs
                    .get(&tab_name)
                    .and_then(|tab| tab.session_id.clone());
                let client = self.ensure_client(None).await?;
                client
                    .dispatch_left_click(session_id.as_deref(), x, y)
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
                let (session_id, viewport) = {
                    let tab =
                        self.tabs
                            .get(&tab_name)
                            .ok_or_else(|| BrowserError::TabNotFound {
                                tab_name: tab_name.clone(),
                            })?;
                    (tab.session_id.clone(), tab.viewport)
                };
                validate_viewport_point(x, y, viewport)?;
                let client = self.ensure_client(None).await?;
                client
                    .dispatch_left_click(session_id.as_deref(), x, y)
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
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let focused_ref = if let Some(raw_ref) = aria_ref {
            let (target, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
            let session_id = self
                .tabs
                .get(&tab_name)
                .and_then(|tab| tab.session_id.clone());
            let client = self.ensure_client(None).await?;
            client
                .dispatch_left_click(session_id.as_deref(), x, y)
                .await?;
            Some(target.aria_ref)
        } else {
            if !self.tabs.contains_key(&tab_name) {
                return Err(BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                });
            }
            None
        };

        let session_id = self
            .tabs
            .get(&tab_name)
            .and_then(|tab| tab.session_id.clone());
        let client = self.ensure_client(None).await?;
        dispatch_text_keys(&client, session_id.as_deref(), text).await?;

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
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let (target, x, y) = self.resolve_ref_click_point(&tab_name, aria_ref).await?;
        let session_id = self
            .tabs
            .get(&tab_name)
            .and_then(|tab| tab.session_id.clone());
        let client = self.ensure_client(None).await?;

        // Focus element via left click, clear existing text via Backspace key events, then type `value`.
        client
            .dispatch_left_click(session_id.as_deref(), x, y)
            .await?;

        let clear_len = target
            .value
            .as_ref()
            .map_or(1, |text| text.chars().count())
            .max(1);
        for _ in 0..clear_len {
            dispatch_named_key(&client, session_id.as_deref(), "Backspace").await?;
        }
        dispatch_text_keys(&client, session_id.as_deref(), value).await?;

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
    ) -> Result<Value, BrowserError> {
        if key.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`press` requires a non-empty `key` name".to_owned(),
            ));
        }
        let tab_name = normalize_tab_name(name);
        if let Some(raw_ref) = aria_ref {
            let (_, x, y) = self.resolve_ref_click_point(&tab_name, raw_ref).await?;
            let session_id = self
                .tabs
                .get(&tab_name)
                .and_then(|tab| tab.session_id.clone());
            let client = self.ensure_client(None).await?;
            client
                .dispatch_left_click(session_id.as_deref(), x, y)
                .await?;
        } else if !self.tabs.contains_key(&tab_name) {
            return Err(BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            });
        }

        let session_id = self
            .tabs
            .get(&tab_name)
            .and_then(|tab| tab.session_id.clone());
        let client = self.ensure_client(None).await?;
        let canonical_key = dispatch_named_key(&client, session_id.as_deref(), key.trim()).await?;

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
        let session_id = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.session_id.clone()
        };

        let client = self.ensure_client(None).await?;
        let eval_res = client
            .runtime_evaluate(session_id.as_deref(), expression, true, true)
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

        let (session_id, safe_viewport) = {
            let tab = self
                .tabs
                .get_mut(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.viewport = tab.viewport.clamp_coordinate_safe();
            (tab.session_id.clone(), tab.viewport)
        };

        let client = self.ensure_client(None).await?;
        client
            .set_viewport_metrics(
                session_id.as_deref(),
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
        let b64 = client
            .page_capture_screenshot(session_id.as_deref(), img_format, Some(clip))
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
    /// and configures subsequent `open` calls to run in `new_mode`.
    pub async fn apply_mode_change(
        &mut self,
        new_mode: BrowserMode,
    ) -> Result<ModeChangeOutcome, BrowserError> {
        let previous_mode = self.mode;
        let mut dropped_tabs = Vec::new();

        if previous_mode != new_mode {
            let old_tabs = std::mem::take(&mut self.tabs);
            if let Some(client) = &self.client {
                for (tab_name, tab) in old_tabs {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup; the tab is already dropped from the session map"
                    )]
                    let _ = client.target_close_target(&tab.target_id).await;
                    dropped_tabs.push(tab_name);
                }
            } else {
                dropped_tabs.extend(old_tabs.into_keys());
            }
            self.mode = new_mode;
        }

        Ok(ModeChangeOutcome {
            previous_mode,
            current_mode: self.mode,
            dropped_tabs,
        })
    }

    /// Close a named managed tab (`all = false`) or every managed tab (`all = true`).
    pub async fn close_tab(
        &mut self,
        name: Option<&str>,
        all: bool,
    ) -> Result<Vec<String>, BrowserError> {
        let mut closed = Vec::new();
        if all {
            let existing = std::mem::take(&mut self.tabs);
            for (tab_name, tab) in existing {
                if let Some(client) = &self.client {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort cleanup; the tab is already dropped from the session map"
                    )]
                    let _ = client.target_close_target(&tab.target_id).await;
                }
                closed.push(tab_name);
            }
            return Ok(closed);
        }

        let tab_name = normalize_tab_name(name);
        let tab = self
            .tabs
            .remove(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?;
        if let Some(client) = &self.client {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup; the tab is already dropped from the session map"
            )]
            let _ = client.target_close_target(&tab.target_id).await;
        }
        closed.push(tab_name);
        Ok(closed)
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
                    .click(input.name.as_deref(), input.aria_ref.as_deref(), coords)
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
                    .type_text(input.name.as_deref(), input.aria_ref.as_deref(), text)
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
                let res = sup.fill(input.name.as_deref(), aria_ref, val).await?;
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
                    .press_key(input.name.as_deref(), input.aria_ref.as_deref(), key)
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
                    .capture_screenshot(input.name.as_deref(), input.format.as_deref())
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
                let text = format!(
                    "Browser mode: {} -> {} (dropped_tabs={})",
                    outcome.previous_mode.as_str(),
                    outcome.current_mode.as_str(),
                    outcome.dropped_tabs.len()
                );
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
