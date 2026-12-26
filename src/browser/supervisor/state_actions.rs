//! Telemetry, HAR export, cookies, `storage_state`, downloads, JS dialogs, emulation, and CDP tracing.

use std::{collections::BTreeSet, time::Duration};

use oms_contracts::CapabilitySpec;
use serde_json::{Value, json};

use super::BrowserSupervisor;
use crate::{
    browser::{tab::normalize_tab_name, viewport::BrowserViewport},
    emulation::{EmulationOptions, known_device_preset_names, lookup_device_preset},
    error::BrowserError,
    path_confinement::{
        check_confined_write_target, resolve_confined_directory, write_confined_bytes,
        write_confined_private_bytes,
    },
    policy::NormalizedOrigin,
    storage::{
        BrowserCookie, BrowserStorageState, ISOLATED_READ_STORAGE_FN, ISOLATED_WRITE_STORAGE_FN,
        MAX_STORAGE_ENTRIES_PER_AREA, OriginStorageState, resolve_host_only_cookie_url,
        validate_cookies_for_policy, validate_storage_state_for_policy,
    },
    telemetry::{
        ConsoleQuery, ConsoleSnapshot, DialogPolicy, DialogState, NetworkQuery, NetworkSnapshot,
        TraceStopReport, TrackedDownload, redact_sensitive_url,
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
    /// and optionally write to a workspace-confined path. An existing file is replaced only with
    /// `overwrite`.
    pub async fn export_har(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        overwrite: bool,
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
            let written = write_confined_bytes(root, rel, &serialized, overwrite)?;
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
            "page_url": redact_sensitive_url(&page_url),
            "entry_count": entry_count,
            "saved_path": saved_path,
            "har": har,
        }))
    }

    /// Read cookies for the tab's current document URL (or explicitly authorized `urls`) via
    /// `Network.getCookies`, never invoking CDP with omitted `urls` so cross-origin subframe
    /// cookies cannot leak (`R13`, `R19`, `CS-54`).
    pub async fn get_cookies(
        &mut self,
        name: Option<&str>,
        urls: Option<&[String]>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Vec<BrowserCookie>, BrowserError> {
        if let Some(list) = urls {
            for candidate in list {
                let (Some(_), _) = self
                    .config
                    .policy
                    .authorize_initial_navigation(candidate, granted_caps)?
                else {
                    return Err(BrowserError::InvalidArgument(format!(
                        "cookie URL `{candidate}` must be an HTTP(S) URL"
                    )));
                };
            }
        }
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (page_url_before, origin_before) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (tab.url.clone(), tab.origin.clone())
        };
        let cookies = match urls {
            Some(list) if !list.is_empty() => {
                access
                    .client
                    .network_get_cookies(access.session_id.as_deref(), Some(list))
                    .await?
            }
            _ if origin_before.is_some() => {
                let scoped_urls = [page_url_before];
                access
                    .client
                    .network_get_cookies(access.session_id.as_deref(), Some(&scoped_urls))
                    .await?
            }
            _ => Vec::new(),
        };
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
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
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

        access
            .client
            .network_set_cookies(access.session_id.as_deref(), cookies, fallback)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(cookies.len())
    }

    /// Delete the named cookies of the page that the tab shows, or all cookies that the browser
    /// sends to that page. The cookies of other sites stay.
    pub async fn clear_cookies(
        &mut self,
        name: Option<&str>,
        cookie_names: Option<&[String]>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?;
        let page_url = tab.origin.is_some().then(|| tab.url.clone());
        let session_id = access.session_id.as_deref();
        let selection = cookie_names.filter(|list| !list.is_empty());
        let deleted = match (selection, &page_url) {
            (Some(list), _) => {
                for cookie_name in list {
                    access
                        .client
                        .network_delete_cookies(
                            session_id,
                            cookie_name,
                            page_url.as_deref(),
                            None,
                            None,
                        )
                        .await?;
                }
                list.len()
            }
            (None, Some(url)) => {
                let cookies = access
                    .client
                    .network_get_cookies(session_id, Some(std::slice::from_ref(url)))
                    .await?;
                for cookie in &cookies {
                    access
                        .client
                        .network_delete_cookies(
                            session_id,
                            &cookie.name,
                            None,
                            cookie.domain.as_deref(),
                            cookie.path.as_deref(),
                        )
                        .await?;
                }
                cookies.len()
            }
            // An empty page has no cookies.
            (None, None) => 0,
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "page_url": page_url.as_deref().map(redact_sensitive_url),
            "all_cookies_of_page": selection.is_none(),
            "deleted": deleted,
        }))
    }

    /// Export cookies + active origin `localStorage`/`sessionStorage` as [`BrowserStorageState`],
    /// strictly gated behind explicit high-risk `SecretUse` authority (`R19`, `CS-54`, `CS-56`),
    /// scoped to the verified main-frame document URL (never omitting CDP `urls` so cross-origin
    /// subframe cookies cannot leak), rejecting any mid-export origin change, and optionally
    /// saving to a private `0o600` file inside `storage_state_dir` outside `workspace_root`.
    pub async fn export_storage_state(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(BrowserStorageState, Option<String>), BrowserError> {
        if !self
            .config
            .policy
            .has_any_storage_state_export_grant(granted_caps)
        {
            let tab_name = normalize_tab_name(name);
            let hint_origin = self.tabs.get(&tab_name).and_then(|tab| tab.origin.clone());
            self.config
                .policy
                .authorize_storage_state_export(hint_origin.as_ref(), granted_caps)?;
        }
        let private_root = if save_path.is_some() {
            Some(self.storage_state_root()?)
        } else {
            None
        };

        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (page_url_before, origin_before) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (tab.url.clone(), tab.origin.clone())
        };
        self.config
            .policy
            .authorize_storage_state_export(origin_before.as_ref(), granted_caps)?;

        let (cookies, origin_state) = if origin_before.is_some() {
            let scoped_urls = [page_url_before];
            let cookies = access
                .client
                .network_get_cookies(access.session_id.as_deref(), Some(&scoped_urls))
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
            (cookies, origin_state)
        } else {
            (Vec::new(), None)
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let (page_url_after, origin_after) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (tab.url.clone(), tab.origin.clone())
        };
        if origin_after != origin_before {
            return Err(BrowserError::RedirectOriginDenied {
                from_origin: origin_before
                    .as_ref()
                    .map_or("about:blank", NormalizedOrigin::as_str)
                    .to_owned(),
                to_url: origin_after
                    .as_ref()
                    .map_or(page_url_after.as_str(), NormalizedOrigin::as_str)
                    .to_owned(),
                reason: "tab origin changed during storage_state export".to_owned(),
            });
        }
        self.config
            .policy
            .authorize_storage_state_export(origin_after.as_ref(), granted_caps)?;
        if let Some(ref storage_block) = origin_state {
            let block_origin = NormalizedOrigin::parse(&storage_block.origin)?;
            if origin_after.as_ref() != Some(&block_origin) {
                return Err(BrowserError::RedirectOriginDenied {
                    from_origin: origin_before
                        .as_ref()
                        .map_or("about:blank", NormalizedOrigin::as_str)
                        .to_owned(),
                    to_url: storage_block.origin.clone(),
                    reason: "tab origin changed while reading web storage during export".to_owned(),
                });
            }
        }

        let state = BrowserStorageState {
            cookies,
            origins: origin_state.into_iter().collect(),
        };
        let saved_path = if let (Some(root), Some(rel)) = (private_root.as_deref(), save_path) {
            let serialized = serde_json::to_vec_pretty(&state).map_err(|error| {
                BrowserError::InvalidArgument(format!("failed serializing storage_state: {error}"))
            })?;
            let written = write_confined_private_bytes(root, rel, &serialized)?;
            Some(written.display().to_string())
        } else {
            None
        };
        Ok((state, saved_path))
    }

    /// Pre-flight check before reading a private `storage_state` bundle from disk or touching CDP.
    pub(crate) fn require_any_storage_state_import_grant(
        &self,
        name: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        if self
            .config
            .policy
            .has_any_storage_state_import_grant(granted_caps)
        {
            return Ok(());
        }
        let tab_name = normalize_tab_name(name);
        let hint_origin = self.tabs.get(&tab_name).and_then(|tab| tab.origin.clone());
        self.config
            .policy
            .authorize_storage_state_import(hint_origin.as_ref(), granted_caps)
    }

    /// Import validated [`BrowserStorageState`] cookies and current-origin web storage entries,
    /// refreshing live frame state before policy/origin and `SecretUse` checks and asserting exact
    /// origin identity inside the isolated world before writing storage.
    pub async fn import_storage_state(
        &mut self,
        name: Option<&str>,
        state: &BrowserStorageState,
        clear_existing_storage: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        self.require_any_storage_state_import_grant(name, granted_caps)?;

        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (page_url, current_origin) = {
            let tab = self
                .tabs
                .get(&tab_name)
                .ok_or_else(|| BrowserError::TabNotFound {
                    tab_name: tab_name.clone(),
                })?;
            (tab.url.clone(), tab.origin.clone())
        };
        let fallback = (page_url != "about:blank").then_some(page_url.as_str());

        validate_storage_state_for_policy(state, fallback, &self.config.policy, granted_caps)?;

        let mut secret_origins = BTreeSet::new();
        if let Some(ref origin) = current_origin {
            secret_origins.insert(origin.clone());
        }
        for cookie in &state.cookies {
            let cookie_url = resolve_host_only_cookie_url(cookie, fallback)?;
            secret_origins.insert(NormalizedOrigin::parse(&cookie_url)?);
        }
        for origin_block in &state.origins {
            secret_origins.insert(NormalizedOrigin::parse(&origin_block.origin)?);
        }
        if secret_origins.is_empty() {
            self.config
                .policy
                .authorize_storage_state_import(None, granted_caps)?;
        } else {
            for target_origin in &secret_origins {
                self.config
                    .policy
                    .authorize_storage_state_import(Some(target_origin), granted_caps)?;
            }
        }

        if !state.cookies.is_empty() {
            access
                .client
                .network_set_cookies(access.session_id.as_deref(), &state.cookies, fallback)
                .await?;
        }

        let mut loaded_origins = Vec::new();
        let mut skipped_origins = Vec::new();
        for origin_block in &state.origins {
            let block_origin = NormalizedOrigin::parse(&origin_block.origin)?;
            let matches_current = current_origin.as_ref() == Some(&block_origin);
            if matches_current {
                let payload = json!({
                    "expected_origin": block_origin.as_str(),
                    "clear": clear_existing_storage,
                    "local_storage": origin_block.local_storage,
                    "session_storage": origin_block.session_storage,
                });
                let reply = access
                    .client
                    .call_in_isolated_world(
                        access.session_id.as_deref(),
                        ISOLATED_WRITE_STORAGE_FN,
                        vec![payload],
                        true,
                    )
                    .await?;
                let res = reply
                    .pointer("/result/value")
                    .cloned()
                    .unwrap_or(Value::Null);
                if res.get("ok").and_then(Value::as_bool) != Some(true) {
                    self.check_page_origin(&tab_name, granted_caps, &mut access)
                        .await?;
                    if res.get("mismatch").and_then(Value::as_bool) == Some(true) {
                        let actual = res
                            .get("origin")
                            .and_then(Value::as_str)
                            .unwrap_or("unknown");
                        return Err(BrowserError::RedirectOriginDenied {
                            from_origin: block_origin.as_str().to_owned(),
                            to_url: actual.to_owned(),
                            reason: "tab origin changed before web storage write; aborted to prevent cross-origin credential leakage".to_owned(),
                        });
                    }
                    let reason = res
                        .get("error")
                        .and_then(Value::as_str)
                        .unwrap_or("failed writing web storage");
                    return Err(BrowserError::InvalidArgument(reason.to_owned()));
                }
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
    /// Fails for a browser that this supervisor did not start.
    pub async fn set_download_dir(
        &mut self,
        name: Option<&str>,
        subdir: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?;
        if !self.started_browser(&tab.cdp_ws_url) {
            return Err(BrowserError::InvalidArgument(
                "the download folder can only be set in a browser that this tool started. In this one it would also change where the user's own downloads go"
                    .to_owned(),
            ));
        }
        let root = self.download_root()?.to_path_buf();
        let confined_dir = resolve_confined_directory(&root, subdir)?;
        let dir_str = confined_dir.display().to_string();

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
    ///
    /// It asks the browser nothing, because a page with an open dialog does not answer.
    pub fn dialog_state(&self, name: Option<&str>) -> Result<DialogState, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let tab = self
            .tabs
            .get(&tab_name)
            .ok_or(BrowserError::TabNotFound { tab_name })?;
        // Without its connection the tab no longer learns about dialogs.
        tab.requests.client()?;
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
        let is_open = self.dialog_state(name)?.open;
        if let Some(tab) = self.tabs.get(&tab_name) {
            tab.telemetry.set_dialog_policy(policy);
        }
        if let (Some(active), true) = (policy, is_open) {
            let accept = active == DialogPolicy::Accept;
            self.answer_dialog(&tab_name, accept, None, granted_caps)
                .await?;
        }
        self.dialog_state(name)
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
        self.answer_dialog(&tab_name, accept, prompt_text, granted_caps)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "accepted": accept,
            "prompt_text_supplied": prompt_text.is_some(),
        }))
    }

    /// Answer the open dialog of a tab, and only then check the page: the browser does not tell what
    /// a page shows while a dialog is open in it.
    async fn answer_dialog(
        &mut self,
        tab_name: &str,
        accept: bool,
        prompt_text: Option<&str>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(), BrowserError> {
        let mut access = self.connect_page(tab_name)?;
        let tab = self
            .tabs
            .get(tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.to_owned(),
            })?;
        // The page goes on as soon as the dialog is answered, with the grants of this call.
        tab.requests
            .update(tab.document_origin.as_ref(), granted_caps);
        // Not after the answer, which would forget a dialog that the page opens right then.
        tab.telemetry.mark_dialog_closed();
        let next_dialog = tab.telemetry.dialog_opened();
        access
            .client
            .page_handle_javascript_dialog(access.session_id.as_deref(), accept, prompt_text)
            .await?;

        let page_answers = tokio::select! {
            shown = access.client.page_main_frame_url(access.session_id.as_deref()) => {
                shown?;
                true
            }
            // The page is checked after the last of its dialogs.
            () = next_dialog => false,
        };
        if page_answers {
            self.check_page_origin(tab_name, granted_caps, &mut access)
                .await?;
        }
        Ok(())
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
    /// the bounded trace JSON to a workspace-confined file. An existing file is replaced only with
    /// `overwrite`.
    pub async fn trace_stop(
        &mut self,
        name: Option<&str>,
        save_path: Option<&str>,
        overwrite: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<TraceStopReport, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let is_active = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?
            .telemetry
            .is_trace_active();
        if !is_active {
            return Err(BrowserError::InvalidArgument(
                "no active CDP trace on this tab; call `trace_start` first".to_owned(),
            ));
        }
        // A trace that ended cannot be saved again under another name.
        if let Some(rel) = save_path {
            check_confined_write_target(self.workspace_root()?, rel, overwrite)?;
        }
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
            let written = write_confined_bytes(root, rel, &serialized, overwrite)?;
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
