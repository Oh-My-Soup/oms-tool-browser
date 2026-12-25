//! Bounded waits, ARIA snapshot diffing, and accessibility (a11y) audits on managed tabs.

use std::time::Duration;

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::time::{Instant, sleep};

use super::BrowserSupervisor;
use crate::{
    a11y::{A11yAuditReport, DomA11ySupplement, ISOLATED_DOM_A11Y_AUDIT_FN, run_aria_a11y_audit},
    aria::AriaSnapshotOptions,
    aria_diff::{AriaSnapshotDiffResult, aria_snapshot_baseline_key, diff_aria_snapshot},
    browser::tab::normalize_tab_name,
    error::BrowserError,
    selectors::{
        BrowserSelector, ISOLATED_CONTAINS_TEXT_FN, ISOLATED_NODE_CONTAINS_TEXT_FN,
        ISOLATED_NODE_IS_CONNECTED_FN, parse_browser_selector,
    },
};

/// Default timeout for `wait_for_selector` and `wait_for_text` (5 seconds).
pub const DEFAULT_WAIT_TIMEOUT_MS: u64 = 5_000;

/// Hard upper bound on `wait_for_selector` / `wait_for_text` timeouts (`CS-37`).
pub const MAX_WAIT_TIMEOUT_MS: u64 = 30_000;

/// Poll interval for bounded selector/text waits.
const WAIT_POLL_INTERVAL_MS: u64 = 50;

/// Desired visibility/attachment state for `wait_for_selector` and `wait_for_text`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WaitSelectorState {
    Attached,
    #[default]
    Visible,
    Hidden,
    Detached,
}

/// Options for [`BrowserSupervisor::wait_for_text`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WaitTextOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    #[serde(default)]
    pub exact: bool,
    #[serde(default)]
    pub state: WaitSelectorState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_ms: Option<u64>,
}

impl BrowserSupervisor {
    /// Poll for a rich selector to satisfy `state` within a bounded timeout (`<= MAX_WAIT_TIMEOUT_MS`).
    pub async fn wait_for_selector(
        &mut self,
        name: Option<&str>,
        selector: &str,
        state: WaitSelectorState,
        timeout_ms: Option<u64>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let parsed = parse_browser_selector(selector)?;
        let budget_ms = timeout_ms
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_MS)
            .clamp(50, MAX_WAIT_TIMEOUT_MS);
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let started = Instant::now();
        let deadline = started + Duration::from_millis(budget_ms);

        loop {
            let satisfied = match &parsed {
                BrowserSelector::AriaRef { aria_ref } => {
                    let target = self
                        .tabs
                        .get(&tab_name)
                        .and_then(|tab| tab.aria_refs.get(aria_ref))
                        .cloned();
                    match target {
                        None => matches!(
                            state,
                            WaitSelectorState::Hidden | WaitSelectorState::Detached
                        ),
                        Some(entry) => {
                            let (attached, visible) = match entry.backend_node_id {
                                Some(bid) => {
                                    let resolved = access
                                        .client
                                        .dom_resolve_node(access.session_id.as_deref(), bid)
                                        .await;
                                    let is_attached = match resolved {
                                        Ok(obj) if obj.object_id.is_some() => {
                                            match access
                                                .client
                                                .call_function_on_backend_node(
                                                    access.session_id.as_deref(),
                                                    bid,
                                                    ISOLATED_NODE_IS_CONNECTED_FN,
                                                    Vec::new(),
                                                    true,
                                                )
                                                .await
                                            {
                                                Ok(reply) => reply
                                                    .pointer("/result/value")
                                                    .and_then(Value::as_bool)
                                                    .unwrap_or(true),
                                                Err(BrowserError::CdpProtocol { .. }) => false,
                                                Err(error) => return Err(error),
                                            }
                                        }
                                        Ok(_) | Err(BrowserError::CdpProtocol { .. }) => false,
                                        Err(error) => return Err(error),
                                    };
                                    let is_visible = if is_attached
                                        && matches!(
                                            state,
                                            WaitSelectorState::Visible | WaitSelectorState::Hidden
                                        ) {
                                        !access
                                            .client
                                            .dom_get_content_quads(
                                                access.session_id.as_deref(),
                                                bid,
                                            )
                                            .await?
                                            .is_empty()
                                    } else {
                                        false
                                    };
                                    (is_attached, is_visible)
                                }
                                None => (true, entry.bounds.is_some()),
                            };
                            match state {
                                WaitSelectorState::Attached => attached,
                                WaitSelectorState::Visible => attached && visible,
                                WaitSelectorState::Hidden => !attached || !visible,
                                WaitSelectorState::Detached => !attached,
                            }
                        }
                    }
                }
                other => {
                    let located = Self::locate_rich_selector(&access, other, false).await?;
                    match state {
                        WaitSelectorState::Attached => located.found,
                        WaitSelectorState::Visible => located.found && located.visible,
                        WaitSelectorState::Hidden => !located.found || !located.visible,
                        WaitSelectorState::Detached => !located.found,
                    }
                }
            };
            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
            if satisfied {
                return Ok(json!({
                    "tab": tab_name,
                    "selector": selector,
                    "state": state,
                    "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }));
            }
            if Instant::now() >= deadline {
                return Err(BrowserError::Timeout {
                    operation: format!("wait_for_selector `{selector}` ({state:?})"),
                    timeout_ms: budget_ms,
                });
            }
            sleep(Duration::from_millis(WAIT_POLL_INTERVAL_MS)).await;
        }
    }

    /// Poll for text to appear (or disappear when `state` is `Hidden`/`Detached`) within a bounded timeout.
    pub async fn wait_for_text(
        &mut self,
        name: Option<&str>,
        text: &str,
        options: WaitTextOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if text.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`wait_for_text` requires non-empty `text`".to_owned(),
            ));
        }
        let parsed_scope = options
            .selector
            .as_deref()
            .map(parse_browser_selector)
            .transpose()?;

        let budget_ms = options
            .timeout_ms
            .unwrap_or(DEFAULT_WAIT_TIMEOUT_MS)
            .clamp(50, MAX_WAIT_TIMEOUT_MS);
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let started = Instant::now();
        let deadline = started + Duration::from_millis(budget_ms);

        let scope_query = match &parsed_scope {
            Some(BrowserSelector::AriaRef { .. }) => None,
            Some(rich) => Some(json!({
                "text": text,
                "exact": options.exact,
                "scopeSelector": serde_json::to_value(rich).map_err(|error| {
                    BrowserError::InvalidArgument(format!("invalid scope selector: {error}"))
                })?,
            })),
            None => Some(json!({
                "text": text,
                "exact": options.exact,
                "scopeSelector": Value::Null,
            })),
        };

        loop {
            let (found, visible) =
                if let Some(BrowserSelector::AriaRef { aria_ref }) = &parsed_scope {
                    let target = self
                        .tabs
                        .get(&tab_name)
                        .and_then(|tab| tab.aria_refs.get(aria_ref))
                        .cloned()
                        .ok_or_else(|| BrowserError::StaleAriaRef {
                            aria_ref: aria_ref.clone(),
                        })?;
                    if let Some(bid) = target.backend_node_id {
                        match access
                            .client
                            .call_function_on_backend_node(
                                access.session_id.as_deref(),
                                bid,
                                ISOLATED_NODE_CONTAINS_TEXT_FN,
                                vec![json!({ "text": text, "exact": options.exact })],
                                true,
                            )
                            .await
                        {
                            Ok(reply) => {
                                let attached = reply
                                    .pointer("/result/value/found")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(false);
                                let vis = reply
                                    .pointer("/result/value/visible")
                                    .and_then(Value::as_bool)
                                    .unwrap_or(attached);
                                (attached, vis)
                            }
                            Err(BrowserError::CdpProtocol { .. }) => (false, false),
                            Err(error) => return Err(error),
                        }
                    } else {
                        let needle = text.trim();
                        let hay = target.value.as_deref().unwrap_or(target.name.as_str());
                        let matched = if options.exact {
                            hay.trim() == needle
                        } else {
                            hay.to_ascii_lowercase()
                                .contains(&needle.to_ascii_lowercase())
                        };
                        (matched, matched && target.bounds.is_some())
                    }
                } else {
                    let reply = access
                        .client
                        .call_in_isolated_world(
                            access.session_id.as_deref(),
                            ISOLATED_CONTAINS_TEXT_FN,
                            vec![scope_query.clone().unwrap_or(Value::Null)],
                            true,
                        )
                        .await?;
                    let attached = reply
                        .pointer("/result/value/found")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    let vis = reply
                        .pointer("/result/value/visible")
                        .and_then(Value::as_bool)
                        .unwrap_or(attached);
                    (attached, vis)
                };

            self.check_page_origin(&tab_name, granted_caps, &mut access)
                .await?;
            let satisfied = match options.state {
                WaitSelectorState::Attached => found,
                WaitSelectorState::Visible => visible,
                WaitSelectorState::Hidden => !visible,
                WaitSelectorState::Detached => !found,
            };
            if satisfied {
                return Ok(json!({
                    "tab": tab_name,
                    "text": text,
                    "found": found,
                    "visible": visible,
                    "state": options.state,
                    "elapsed_ms": u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                }));
            }
            if Instant::now() >= deadline {
                return Err(BrowserError::Timeout {
                    operation: format!("wait_for_text `{text}`"),
                    timeout_ms: budget_ms,
                });
            }
            sleep(Duration::from_millis(WAIT_POLL_INTERVAL_MS)).await;
        }
    }

    /// Capture an ARIA snapshot and return a revisioned diff against the tab's prior baseline.
    pub async fn snapshot_tab_diff(
        &mut self,
        name: Option<&str>,
        options: AriaSnapshotOptions,
        granted_caps: &[CapabilitySpec],
    ) -> Result<(crate::aria::CompiledAriaSnapshot, AriaSnapshotDiffResult), BrowserError> {
        let tab_name = normalize_tab_name(name);
        let compiled = self
            .snapshot_tab(Some(&tab_name), options, granted_caps)
            .await?;
        let key = aria_snapshot_baseline_key(options);
        let tab = self
            .tabs
            .get_mut(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?;
        let diff = diff_aria_snapshot(
            &mut tab.snapshot_baselines,
            &key,
            &tab.url,
            &compiled.aria_tree,
        );
        Ok((compiled, diff))
    }

    /// Run accessibility (a11y) audit checks over the tab's ARIA tree + optional isolated-world DOM checks.
    pub async fn a11y_audit(
        &mut self,
        name: Option<&str>,
        rules: Option<&[String]>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<A11yAuditReport, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let snapshot = self
            .snapshot_tab(
                Some(&tab_name),
                AriaSnapshotOptions::default(),
                granted_caps,
            )
            .await?;
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let dom_supplement = match access
            .client
            .call_in_isolated_world(
                access.session_id.as_deref(),
                ISOLATED_DOM_A11Y_AUDIT_FN,
                Vec::new(),
                true,
            )
            .await
        {
            Ok(reply) => reply
                .pointer("/result/value")
                .cloned()
                .and_then(|val| serde_json::from_value::<DomA11ySupplement>(val).ok()),
            // Lightweight mock CDP endpoints may not implement DOM.getDocument; fall back cleanly.
            Err(BrowserError::CdpProtocol { .. }) => None,
            Err(error) => return Err(error),
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let url = self
            .tabs
            .get(&tab_name)
            .map_or_else(String::new, |tab| tab.url.clone());
        Ok(run_aria_a11y_audit(
            &url,
            &snapshot,
            dom_supplement.as_ref(),
            rules,
        ))
    }
}
