//! The supervisor: connection, managed browser auto-launch, tabs and origin checks.

mod observe_actions;
mod page_actions;
mod rich_actions;
mod state_actions;

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    time::Duration,
};

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};

pub use self::{
    observe_actions::{
        DEFAULT_WAIT_TIMEOUT_MS, MAX_WAIT_TIMEOUT_MS, WaitSelectorState, WaitTextOptions,
    },
    page_actions::{BrowserScreenshot, MAX_EVAL_EXPRESSION_BYTES, ScreenshotCaptureOptions},
    rich_actions::{DragTarget, SelectOptionCriteria},
};
use crate::{
    browser::{
        config::{BrowserMode, BrowserToolConfig},
        request_guard::RequestGuard,
        tab::{ManagedTab, ManagedTabSummary, PageAccess, normalize_tab_name},
        tab_telemetry::TabTelemetry,
        viewport::BrowserViewport,
    },
    cdp::{CdpClient, CdpTargetInfo},
    error::BrowserError,
    launcher::ManagedBrowserLauncher,
    path_confinement::{
        create_private_directory, resolve_confined_directory, validate_private_storage_root,
    },
    policy::{BrowserSecurityPolicy, NormalizedOrigin, is_loopback_relay_url},
    screenshot::ScreenshotDiffTracker,
};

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

/// Instance-scoped pure-Rust browser supervisor managing CDP connections, optional managed
/// Chromium/Chrome/Edge lifecycle, tab sessions, ARIA snapshot ref tables, telemetry, display
/// modes, and SSRF/`B5` security invariants.
///
/// Contains ZERO process-global statics (RFC-0001 §6.2).
pub struct BrowserSupervisor {
    config: BrowserToolConfig,
    mode: BrowserMode,
    client: Option<CdpClient>,
    active_ws_url: Option<String>,
    managed_browser: Option<ManagedBrowserLauncher>,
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
            .field("managed_browser_active", &self.managed_browser.is_some())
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
            active_ws_url: None,
            managed_browser: None,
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

    /// Loopback WebSocket URL of the currently running managed browser, if auto-launched.
    pub fn managed_browser_ws_url(&self) -> Option<&str> {
        self.managed_browser
            .as_ref()
            .map(ManagedBrowserLauncher::ws_url)
    }

    /// Whether this supervisor started the browser at `ws_url`. In any other browser, settings that
    /// go beyond a tab belong to the user.
    pub(super) fn started_browser(&self, ws_url: &str) -> bool {
        self.managed_browser_ws_url() == Some(ws_url)
    }

    /// Configured workspace root used to confine uploads, screenshot saves, HAR, and trace exports.
    pub(super) fn workspace_root(&self) -> Result<&Path, BrowserError> {
        self.config.workspace_root.as_deref().ok_or_else(|| {
            BrowserError::InvalidArgument(
                "operation requires a configured `workspace_root` for path confinement".to_owned(),
            )
        })
    }

    /// Configured download confinement root (explicit `download_dir` or `workspace_root`).
    pub(super) fn download_root(&self) -> Result<&Path, BrowserError> {
        self.config
            .download_dir
            .as_deref()
            .or(self.config.workspace_root.as_deref())
            .ok_or_else(|| {
                BrowserError::InvalidArgument(
                    "download operations require a configured `download_dir` or `workspace_root`"
                        .to_owned(),
                )
            })
    }

    /// Whether [`Self::download_root`] is the workspace.
    pub(super) fn downloads_in_workspace(&self) -> bool {
        self.config.download_dir.is_none() && self.config.workspace_root.is_some()
    }

    /// Configured private root for raw `storage_state` credential files — MUST be explicitly
    /// configured, strictly disjoint from `workspace_root`, and outside any git repository.
    pub(super) fn storage_state_root(&self) -> Result<PathBuf, BrowserError> {
        let configured = self.config.storage_state_dir.as_deref().ok_or_else(|| {
            BrowserError::InvalidArgument(
                "persisting or loading raw `storage_state` files requires a dedicated private `storage_state_dir` outside `workspace_root`"
                    .to_owned(),
            )
        })?;
        create_private_directory(configured)?;
        validate_private_storage_root(configured, self.config.workspace_root.as_deref())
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

    async fn ensure_managed_browser(&mut self) -> Result<String, BrowserError> {
        let reuse = self
            .managed_browser
            .as_mut()
            .is_some_and(|launcher| launcher.mode() == self.mode && launcher.is_running());
        if reuse {
            if let Some(launcher) = &self.managed_browser {
                return Ok(launcher.ws_url().to_owned());
            }
        }
        if let Some(mut stale) = self.managed_browser.take() {
            drop(stale.shutdown().await);
        }
        let mut launch_cfg = self.config.launch_config.clone();
        launch_cfg.mode = self.mode;
        launch_cfg.viewport = self.config.default_viewport.clamp_coordinate_safe();
        let launcher = ManagedBrowserLauncher::launch(launch_cfg).await?;
        let ws_url = launcher.ws_url().to_owned();
        self.managed_browser = Some(launcher);
        Ok(ws_url)
    }

    async fn ensure_client(
        &mut self,
        override_ws_url: Option<&str>,
    ) -> Result<CdpClient, BrowserError> {
        let connect_timeout = Duration::from_millis(self.config.command_timeout_ms);
        let trimmed_override = override_ws_url
            .map(str::trim)
            .filter(|custom| !custom.is_empty());

        if let Some(custom) = trimmed_override {
            let matches_active = self.active_ws_url.as_deref() == Some(custom);
            if matches_active {
                if let Some(existing) = self.client.as_ref().filter(|client| !client.is_closed()) {
                    return Ok(existing.clone());
                }
            } else if !self.config.allow_loopback_relay_override || !is_loopback_relay_url(custom) {
                return Err(BrowserError::SsrfBlocked {
                    url: custom.to_owned(),
                    reason:
                        "CDP relay override URL must be an explicitly permitted loopback endpoint"
                            .to_owned(),
                });
            }

            let client = CdpClient::connect(custom, connect_timeout).await?;
            // Only now, so that a wrong address does not replace a connection that works.
            custom.clone_into(&mut self.config.cdp_ws_url);
            self.active_ws_url = Some(custom.to_owned());
            self.client = Some(client.clone());
            return Ok(client);
        }

        if let Some(existing) = self.client.as_ref().filter(|client| !client.is_closed()) {
            return Ok(existing.clone());
        }

        let configured_ws = self.config.cdp_ws_url.trim().to_owned();
        if !configured_ws.is_empty() {
            match CdpClient::connect(&configured_ws, connect_timeout).await {
                Ok(client) => {
                    self.active_ws_url = Some(configured_ws);
                    self.client = Some(client.clone());
                    return Ok(client);
                }
                Err(connect_error) => {
                    if !self.config.auto_launch {
                        return Err(connect_error);
                    }
                    let managed_ws = self.ensure_managed_browser().await?;
                    let client = CdpClient::connect(&managed_ws, connect_timeout).await?;
                    self.active_ws_url = Some(managed_ws);
                    self.client = Some(client.clone());
                    return Ok(client);
                }
            }
        }

        if !self.config.auto_launch {
            return Err(BrowserError::CdpTransport(
                "no CDP WebSocket URL configured and managed browser auto_launch is disabled"
                    .to_owned(),
            ));
        }

        let managed_ws = self.ensure_managed_browser().await?;
        let client = CdpClient::connect(&managed_ws, connect_timeout).await?;
        self.active_ws_url = Some(managed_ws);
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

        let browser_url = self
            .active_ws_url
            .clone()
            .unwrap_or_else(|| self.config.cdp_ws_url.clone());
        // The setting for downloads applies to the whole browser, so that of the user is left alone.
        let controls_downloads = self.started_browser(&browser_url);
        // Checked before there is a target, so that an invalid folder does not leave a tab behind.
        let initial_download_dir = match self.config.download_dir.as_deref() {
            Some(root) if controls_downloads => {
                create_private_directory(root)?;
                Some(resolve_confined_directory(root, None)?)
            }
            _ => None,
        };

        let new_target = NewTarget {
            target_id: Some(client.target_create_target("about:blank").await?),
            client: &client,
        };
        let (session_id, requests) = prepare_target(
            &client,
            new_target.target_id.as_deref().unwrap_or_default(),
            safe_viewport,
            &self.config.policy,
            granted_caps,
        )
        .await?;

        if controls_downloads {
            restrict_downloads(
                &client,
                session_id.as_deref(),
                initial_download_dir.as_deref(),
            )
            .await?;
        }

        let target_id = new_target.keep();

        let telemetry = TabTelemetry::spawn(&client, session_id.clone(), initial_download_dir);

        let tab = ManagedTab {
            name: tab_name.clone(),
            cdp_ws_url: browser_url,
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
            snapshot_baselines: BTreeMap::new(),
            screenshot_diff: ScreenshotDiffTracker::default(),
            telemetry,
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

        let (client, target_id, session_id) = {
            let tab = self
                .tabs
                .get_mut(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            let client = tab.requests.client()?;
            // Set before navigating: the page can still arrive after the wait below gave up.
            tab.navigation_origin.clone_from(&init_origin);
            tab.redirect_policy.clone_from(&redir_policy);
            tab.requests
                .update(tab.document_origin.as_ref(), granted_caps);
            // This navigation replaces whatever the page tried before.
            tab.requests.take_denied_navigation();
            // The handles belong to the document that this navigation replaces.
            tab.aria_refs.clear();
            (client, tab.target_id.clone(), tab.session_id.clone())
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
                Ok(tab.summary())
            }
            Err(err @ BrowserError::RedirectOriginDenied { .. }) => {
                Err(self.close_denied_tab(&tab_name, err).await)
            }
            Err(other) => Err(other),
        }
    }

    /// The connection to the page of a tab, without a check of what the page shows.
    pub(super) fn connect_page(&self, tab_name: &str) -> Result<PageAccess, BrowserError> {
        let tab = self
            .tabs
            .get(tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.to_owned(),
            })?;
        let client = tab.requests.client()?;
        Ok(PageAccess {
            events: client.subscribe_page_events(),
            client,
            session_id: tab.session_id.clone(),
        })
    }

    /// Start an operation on a page, after checking that its current document is allowed.
    ///
    /// Before returning anything read from the page, call [`Self::check_page_origin`] again: the
    /// page can navigate at any time, and it did not have to be the checked document that answered.
    pub(super) async fn begin_page_access(
        &mut self,
        tab_name: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<PageAccess, BrowserError> {
        let mut access = self.connect_page(tab_name)?;
        self.check_page_origin(tab_name, granted_caps, &mut access)
            .await?;
        Ok(access)
    }

    /// Check every document the tab has shown since the last check, including the current one.
    /// Closes the tab if any of them is on an origin that is not allowed, or if the page was kept
    /// from going to one.
    pub(super) async fn check_page_origin(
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
        let is_current_browser = self.active_ws_url.as_deref() == Some(cdp_ws_url.as_str())
            || cdp_ws_url == self.config.cdp_ws_url;
        let client = if is_current_browser {
            if let Some(existing) = self.client.as_ref().filter(|client| !client.is_closed()) {
                existing.clone()
            } else {
                let connected = CdpClient::connect(
                    &cdp_ws_url,
                    Duration::from_millis(self.config.command_timeout_ms),
                )
                .await?;
                self.active_ws_url = Some(cdp_ws_url.clone());
                self.client = Some(connected.clone());
                connected
            }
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
            if tabs_not_closed.is_empty() {
                if let Some(mut launcher) = self.managed_browser.take() {
                    drop(launcher.shutdown().await);
                    self.client = None;
                    self.active_ws_url = None;
                }
            }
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

    /// Shut down all tabs and any auto-launched managed browser process cleanly.
    pub async fn shutdown(&mut self) -> Result<(), BrowserError> {
        let _ = self.close_all_tabs().await;
        self.client = None;
        self.active_ws_url = None;
        if let Some(mut launcher) = self.managed_browser.take() {
            launcher.shutdown().await?;
        }
        Ok(())
    }
}

/// A target that no managed tab owns yet. It is closed if opening the tab fails or is cancelled.
struct NewTarget<'client> {
    client: &'client CdpClient,
    target_id: Option<String>,
}

impl NewTarget<'_> {
    fn keep(mut self) -> String {
        self.target_id.take().unwrap_or_default()
    }
}

impl Drop for NewTarget<'_> {
    fn drop(&mut self) {
        if let Some(target_id) = &self.target_id {
            self.client.try_close_target(target_id);
        }
    }
}

/// Attach to a new empty target, hold back its requests, enable telemetry domains, and set its
/// size.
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
    client.runtime_enable(session_id.as_deref()).await?;
    client.network_enable(session_id.as_deref()).await?;
    Ok((session_id, requests))
}

/// Let the browser save downloads only in `folder`, or refuse them without one.
async fn restrict_downloads(
    client: &CdpClient,
    session_id: Option<&str>,
    folder: Option<&Path>,
) -> Result<(), BrowserError> {
    let Some(folder) = folder else {
        return client.set_download_behavior(session_id, "deny", None).await;
    };
    client
        .set_download_behavior(session_id, "allow", Some(&folder.display().to_string()))
        .await
}
