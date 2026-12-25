//! Telemetry, HAR export, cookies, `storage_state`, downloads, JS dialogs, emulation, and CDP tracing.

use std::time::Duration;

use oms_contracts::CapabilitySpec;
use serde_json::{Value, json};

use super::BrowserSupervisor;
use crate::{
    browser::{tab::normalize_tab_name, viewport::BrowserViewport},
    emulation::{EmulationOptions, known_device_preset_names, lookup_device_preset},
    error::BrowserError,
    path_confinement::{resolve_confined_directory, write_confined_bytes},
    storage::{
        BrowserCookie, BrowserStorageState, ISOLATED_READ_STORAGE_FN, ISOLATED_WRITE_STORAGE_FN,
        MAX_STORAGE_ENTRIES_PER_AREA, MAX_STORAGE_ORIGINS, OriginStorageState,
        validate_cookies_for_policy,
    },
    telemetry::{
        ConsoleQuery, ConsoleSnapshot, DialogPolicy, DialogState, NetworkQuery, NetworkSnapshot,
        TraceStopReport, TrackedDownload,
    },
};

/// Bounded wait for `Tracing.tracingComplete` after `Tracing.end`.
const TRACE_COMPLETE_WAIT_MS: u64 = 3_000;

impl BrowserSupervisor {
    /// Query bounded console & page error entries captured for `name`.
    pub async fn console_messages(
        &mut self,
        name: Option<&str>,
        query: &ConsoleQuery,
        granted_caps: &[CapabilitySpec],
    ) -> Result<ConsoleSnapshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let _access = self.begin_page_access(&tab_name, granted_caps).await?;
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        Ok(tab.telemetry.query_console(query))
    }

    /// Query bounded network requests captured for `name` (credential headers redacted per `CS-56`).
    pub async fn network_requests(
        &mut self,
        name: Option<&str>,
        query: &NetworkQuery,
        granted_caps: &[CapabilitySpec],
    ) -> Result<NetworkSnapshot, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let _access = self.begin_page_access(&tab_name, granted_caps).await?;
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        Ok(tab.telemetry.query_network(query))
    }

    /// Export retained network entries as W3C HAR 1.2 JSON (with sensitive headers redacted `CS-56`)
    /// and optionally write to a workspace-confined path.
    pub async fn export_har(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        max_entries: Option<usize>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let _access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (page_url, har) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (
                tab.url.clone(),
                tab.telemetry.export_har(&tab.url, max_entries),
            )
        };
        let saved_path = if let Some(rel) = save_path {
            let root = self.workspace_root()?;
            let serialized = serde_json::to_vec_pretty(&har).map_err(|error| {
                BrowserError::InvalidArgument(format!("failed serializing HAR JSON: {error}"))
            })?;
            let written = write_confined_bytes(root, rel, &serialized)?;
            Some(written.display().to_string())
        } else {
            None
        };
        let entry_count = har
            .pointer("/log/entries")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        Ok(json!({
            "tab": tab_name,
            "page_url": page_url,
            "entry_count": entry_count,
            "saved_path": saved_path,
            "har": har,
        }))
    }

    /// Read cookies for the tab (or specified authorized `urls`) via `Network.getCookies`.
    pub async fn get_cookies(
        &mut self,
        name: Option<&str>,
        urls: Option<&[String]>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Vec<BrowserCookie>, BrowserError> {
        if let Some(list) = urls {
            for candidate in list {
                self.config
                    .policy
                    .authorize_initial_navigation(candidate, granted_caps)?;
            }
        }
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let cookies = access
            .client
            .network_get_cookies(access.session_id.as_deref(), urls)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(cookies)
    }

    /// Apply validated cookies to the tab via `Network.setCookies`, enforcing origin policy (`CS-34`).
    pub async fn set_cookies(
        &mut self,
        name: Option<&str>,
        cookies: &[BrowserCookie],
        granted_caps: &[CapabilitySpec],
    ) -> Result<usize, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let fallback_url = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?
            .url
            .clone();
        let fallback = (fallback_url != "about:blank").then_some(fallback_url.as_str());
        validate_cookies_for_policy(cookies, fallback, &self.config.policy, granted_caps)?;

        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .network_set_cookies(access.session_id.as_deref(), cookies)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(cookies.len())
    }

    /// Delete specific cookie names or clear all browser cookies in the session.
    pub async fn clear_cookies(
        &mut self,
        name: Option<&str>,
        cookie_names: Option<&[String]>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let page_url = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?
            .url
            .clone();
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let cleared_count = match cookie_names {
            Some(names) if !names.is_empty() => {
                let scope_url = (page_url != "about:blank").then_some(page_url.as_str());
                for cookie_name in names {
                    access
                        .client
                        .network_delete_cookies(
                            access.session_id.as_deref(),
                            cookie_name,
                            scope_url,
                            None,
                            None,
                        )
                        .await?;
                }
                names.len()
            }
            _ => {
                access
                    .client
                    .network_clear_browser_cookies(access.session_id.as_deref())
                    .await?;
                0
            }
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "cleared_all": cookie_names.is_none_or(<[String]>::is_empty),
            "deleted_named": cleared_count,
        }))
    }

    /// Export cookies + active origin `localStorage`/`sessionStorage` as [`BrowserStorageState`],
    /// optionally saving to a workspace-confined path.
    pub async fn export_storage_state(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(BrowserStorageState, Option<String>), BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let cookies = access
            .client
            .network_get_cookies(access.session_id.as_deref(), None)
            .await?;
        let origin_state = match access
            .client
            .call_in_isolated_world(
                access.session_id.as_deref(),
                ISOLATED_READ_STORAGE_FN,
                vec![json!(MAX_STORAGE_ENTRIES_PER_AREA)],
                true,
            )
            .await
        {
            Ok(reply) => reply
                .pointer("/result/value")
                .cloned()
                .filter(|val| !val.is_null())
                .and_then(|val| serde_json::from_value::<OriginStorageState>(val).ok()),
            Err(BrowserError::CdpProtocol { .. }) => None,
            Err(error) => return Err(error),
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        let state = BrowserStorageState {
            cookies,
            origins: origin_state.into_iter().collect(),
        };
        let saved_path = if let Some(rel) = save_path {
            let root = self.workspace_root()?;
            let serialized = serde_json::to_vec_pretty(&state).map_err(|error| {
                BrowserError::InvalidArgument(format!("failed serializing storage_state: {error}"))
            })?;
            let written = write_confined_bytes(root, rel, &serialized)?;
            Some(written.display().to_string())
        } else {
            None
        };
        Ok((state, saved_path))
    }

    /// Import validated [`BrowserStorageState`] cookies and current-origin web storage entries.
    pub async fn import_storage_state(
        &mut self,
        name: Option<&str>,
        state: &BrowserStorageState,
        clear_existing_storage: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if state.origins.len() > MAX_STORAGE_ORIGINS {
            return Err(BrowserError::InvalidArgument(format!(
                "storage_state origin count ({}) exceeds maximum {MAX_STORAGE_ORIGINS}",
                state.origins.len()
            )));
        }
        let tab_name = normalize_tab_name(name);
        let (page_url, current_origin) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (
                tab.url.clone(),
                tab.origin.as_ref().map(|origin| origin.as_str().to_owned()),
            )
        };
        let fallback = (page_url != "about:blank").then_some(page_url.as_str());

        if !state.cookies.is_empty() {
            validate_cookies_for_policy(
                &state.cookies,
                fallback,
                &self.config.policy,
                granted_caps,
            )?;
        }
        for origin_block in &state.origins {
            if origin_block.local_storage.len() > MAX_STORAGE_ENTRIES_PER_AREA
                || origin_block.session_storage.len() > MAX_STORAGE_ENTRIES_PER_AREA
            {
                return Err(BrowserError::InvalidArgument(format!(
                    "storage_state entries exceed maximum of {MAX_STORAGE_ENTRIES_PER_AREA}"
                )));
            }
            self.config
                .policy
                .authorize_initial_navigation(&origin_block.origin, granted_caps)?;
        }

        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        if !state.cookies.is_empty() {
            access
                .client
                .network_set_cookies(access.session_id.as_deref(), &state.cookies)
                .await?;
        }

        let mut loaded_origins = Vec::new();
        let mut skipped_origins = Vec::new();
        for origin_block in &state.origins {
            let matches_current = current_origin.as_deref().is_some_and(|cur| {
                cur.eq_ignore_ascii_case(origin_block.origin.trim_end_matches('/'))
            });
            if matches_current {
                let payload = json!({
                    "clear": clear_existing_storage,
                    "local_storage": origin_block.local_storage,
                    "session_storage": origin_block.session_storage,
                });
                let _ = access
                    .client
                    .call_in_isolated_world(
                        access.session_id.as_deref(),
                        ISOLATED_WRITE_STORAGE_FN,
                        vec![payload],
                        true,
                    )
                    .await?;
                loaded_origins.push(origin_block.origin.clone());
            } else {
                skipped_origins.push(origin_block.origin.clone());
            }
        }
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;

        Ok(json!({
            "tab": tab_name,
            "cookies_imported": state.cookies.len(),
            "loaded_origins": loaded_origins,
            "skipped_origins": skipped_origins,
        }))
    }

    /// Configure a confined download directory on the browser via `Browser.setDownloadBehavior`.
    pub async fn set_download_dir(
        &mut self,
        name: Option<&str>,
        subdir: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let root = self.download_root()?.to_path_buf();
        let confined_dir = resolve_confined_directory(&root, subdir)?;
        let dir_str = confined_dir.display().to_string();

        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .set_download_behavior(access.session_id.as_deref(), "allow", Some(&dir_str))
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        if let Some(tab) = self.tabs.get(&tab_name) {
            tab.telemetry.set_download_dir(confined_dir);
        }
        Ok(json!({
            "tab": tab_name,
            "download_dir": dir_str,
        }))
    }

    /// List (and optionally clear) tracked downloads for `name`.
    pub async fn list_downloads(
        &mut self,
        name: Option<&str>,
        clear: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(Option<String>, Vec<TrackedDownload>), BrowserError> {
        let tab_name = normalize_tab_name(name);
        let _access = self.begin_page_access(&tab_name, granted_caps).await?;
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        let dir = tab
            .telemetry
            .download_dir()
            .map(|path| path.display().to_string());
        let list = tab.telemetry.list_downloads();
        if clear {
            tab.telemetry.clear_downloads();
        }
        Ok((dir, list))
    }

    /// Return current pending JS dialog state and active auto-handle policy.
    pub async fn dialog_state(
        &mut self,
        name: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<DialogState, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let _access = self.begin_page_access(&tab_name, granted_caps).await?;
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        Ok(tab.telemetry.dialog_state())
    }

    /// Set or clear automatic JS dialog handling policy (`accept`, `dismiss`, or `None`),
    /// immediately settling any already-open dialog when enabled.
    pub async fn set_dialog_policy(
        &mut self,
        name: Option<&str>,
        policy: Option<DialogPolicy>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<DialogState, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let access = self.begin_page_access(&tab_name, granted_caps).await?;
        let pending_open = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.telemetry.set_dialog_policy(policy);
            tab.telemetry.dialog_state().open
        };
        if let (Some(active), true) = (policy, pending_open) {
            access
                .client
                .page_handle_javascript_dialog(
                    access.session_id.as_deref(),
                    active == DialogPolicy::Accept,
                    None,
                )
                .await?;
            if let Some(tab) = self.tabs.get(&tab_name) {
                tab.telemetry.mark_dialog_closed();
            }
        }
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        Ok(tab.telemetry.dialog_state())
    }

    /// Explicitly accept or dismiss a JavaScript dialog via `Page.handleJavaScriptDialog`.
    pub async fn handle_dialog(
        &mut self,
        name: Option<&str>,
        accept: bool,
        prompt_text: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .page_handle_javascript_dialog(access.session_id.as_deref(), accept, prompt_text)
            .await?;
        if let Some(tab) = self.tabs.get(&tab_name) {
            tab.telemetry.mark_dialog_closed();
        }
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "accepted": accept,
            "prompt_text_supplied": prompt_text.is_some(),
        }))
    }

    /// Apply viewport, device preset, user agent, geolocation, timezone, locale, color scheme,
    /// reduced motion, and/or offline emulation overrides via CDP.
    pub async fn emulate(
        &mut self,
        name: Option<&str>,
        options: EmulationOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        options.validate()?;
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;

        let preset = options.device.as_deref().and_then(lookup_device_preset);
        let effective_viewport: Option<BrowserViewport> = options
            .viewport
            .or_else(|| preset.map(|dev| dev.viewport))
            .map(BrowserViewport::clamp_coordinate_safe);
        let effective_ua: Option<&str> = options
            .user_agent
            .as_deref()
            .or_else(|| preset.map(|dev| dev.user_agent));

        if let Some(vp) = effective_viewport {
            access
                .client
                .set_viewport_metrics(
                    access.session_id.as_deref(),
                    vp.width,
                    vp.height,
                    vp.scale,
                    vp.is_mobile,
                )
                .await?;
            if let Some(tab) = self.tabs.get_mut(&tab_name) {
                tab.viewport = vp;
            }
        }
        if let Some(ua) = effective_ua {
            access
                .client
                .emulation_set_user_agent_override(access.session_id.as_deref(), ua)
                .await?;
        }
        if options.clear_geolocation {
            access
                .client
                .emulation_clear_geolocation_override(access.session_id.as_deref())
                .await?;
        } else if let Some(geo) = options.geolocation {
            access
                .client
                .emulation_set_geolocation_override(access.session_id.as_deref(), geo)
                .await?;
        }
        if let Some(tz) = options.timezone_id.as_deref() {
            access
                .client
                .emulation_set_timezone_override(access.session_id.as_deref(), tz.trim())
                .await?;
        }
        if let Some(locale) = options.locale.as_deref() {
            access
                .client
                .emulation_set_locale_override(access.session_id.as_deref(), locale.trim())
                .await?;
        }
        let mut media_features = Vec::new();
        if let Some(scheme) = options.color_scheme.as_deref() {
            media_features.push(("prefers-color-scheme", scheme));
        }
        if let Some(reduced) = options.reduced_motion {
            media_features.push((
                "prefers-reduced-motion",
                if reduced { "reduce" } else { "no-preference" },
            ));
        }
        if !media_features.is_empty() {
            access
                .client
                .emulation_set_emulated_media(access.session_id.as_deref(), &media_features)
                .await?;
        }
        if let Some(offline) = options.offline {
            access
                .client
                .network_emulate_network_conditions(access.session_id.as_deref(), offline)
                .await?;
        }

        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "device": preset.map(|dev| dev.name),
            "viewport": effective_viewport,
            "user_agent": effective_ua,
            "geolocation": options.geolocation,
            "timezone_id": options.timezone_id,
            "locale": options.locale,
            "color_scheme": options.color_scheme,
            "reduced_motion": options.reduced_motion,
            "offline": options.offline,
            "known_devices": known_device_preset_names(),
        }))
    }

    /// Start CDP performance tracing (`Tracing.start`) on `name`.
    pub async fn trace_start(
        &mut self,
        name: Option<&str>,
        categories: Option<&[String]>,
        screenshots: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.telemetry.start_trace()?;
        }
        if let Err(error) = access
            .client
            .tracing_start(access.session_id.as_deref(), categories, screenshots)
            .await
        {
            if let Some(tab) = self.tabs.get(&tab_name) {
                tab.telemetry.cancel_trace();
            }
            return Err(error);
        }
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "tracing": true,
            "screenshots": screenshots,
        }))
    }

    /// Stop CDP performance tracing (`Tracing.end`), await collected chunks, and optionally save
    /// the bounded trace JSON to a workspace-confined file.
    pub async fn trace_stop(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<TraceStopReport, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        access
            .client
            .tracing_end(access.session_id.as_deref())
            .await?;
        if let Some(tab) = self.tabs.get(&tab_name) {
            tab.telemetry
                .wait_trace_complete(Duration::from_millis(TRACE_COMPLETE_WAIT_MS))
                .await;
        }
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let (events, byte_size, truncated) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            tab.telemetry.finish_trace()?
        };

        let saved_path = if let Some(rel) = save_path {
            let root = self.workspace_root()?;
            let doc = json!({ "traceEvents": events });
            let serialized = serde_json::to_vec(&doc).map_err(|error| {
                BrowserError::InvalidArgument(format!("failed serializing trace JSON: {error}"))
            })?;
            let written = write_confined_bytes(root, rel, &serialized)?;
            Some(written.display().to_string())
        } else {
            None
        };

        Ok(TraceStopReport {
            event_count: events.len(),
            byte_size,
            truncated,
            saved_path,
            trace_events: events,
        })
    }
}
