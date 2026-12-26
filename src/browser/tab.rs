//! Managed tabs: the origin each one may show and the navigations seen during an operation.

use std::collections::BTreeMap;

use oms_contracts::{CapabilitySpec, RedirectPolicy};
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast::{Receiver, error::TryRecvError};

use crate::{
    aria::AriaRefTarget,
    aria_diff::AriaSnapshotBaseline,
    browser::{
        config::BrowserMode, request_guard::RequestGuard, tab_telemetry::TabTelemetry,
        viewport::BrowserViewport,
    },
    cdp::{CdpClient, CdpEvent, main_frame_navigation_url},
    error::BrowserError,
    policy::{BrowserSecurityPolicy, NormalizedOrigin},
    screenshot::ScreenshotDiffTracker,
};

/// Default tab name matching upstream `DEFAULT_TAB_NAME = "main"`.
pub const DEFAULT_TAB_NAME: &str = "main";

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

pub(super) struct ManagedTab {
    pub(super) name: String,
    /// Endpoint of the browser that owns the target. `open` can switch the supervisor to another.
    pub(super) cdp_ws_url: String,
    pub(super) target_id: String,
    pub(super) session_id: Option<String>,
    pub(super) url: String,
    pub(super) origin: Option<NormalizedOrigin>,
    /// Origin of the last document that was verified in this tab. A slow navigation leaves the
    /// old document in place, so this can differ from `navigation_origin`.
    pub(super) document_origin: Option<NormalizedOrigin>,
    /// Origin that the latest navigation was authorized for. `redirect_policy` applies to it.
    pub(super) navigation_origin: Option<NormalizedOrigin>,
    pub(super) redirect_policy: RedirectPolicy,
    pub(super) mode: BrowserMode,
    pub(super) viewport: BrowserViewport,
    pub(super) aria_refs: BTreeMap<String, AriaRefTarget>,
    /// Revisioned ARIA snapshot baselines for compact diffing.
    pub(super) snapshot_baselines: BTreeMap<String, AriaSnapshotBaseline>,
    /// Bounded screenshot diff tracker for this tab.
    pub(super) screenshot_diff: ScreenshotDiffTracker,
    /// Per-tab background CDP telemetry (console, network, downloads, dialogs, tracing).
    pub(super) telemetry: TabTelemetry,
    /// Checks the requests of the page before they are sent.
    pub(super) requests: RequestGuard,
}

impl ManagedTab {
    pub(super) fn summary(&self) -> ManagedTabSummary {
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
    pub(super) fn admit_document(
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
pub(super) struct PageAccess {
    pub(super) client: CdpClient,
    pub(super) session_id: Option<String>,
    /// From [`CdpClient::subscribe_page_events`].
    pub(super) events: Receiver<CdpEvent>,
}

impl PageAccess {
    /// Main-frame navigations that committed since the last call.
    pub(super) fn take_navigations(&mut self) -> Result<Vec<String>, BrowserError> {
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

pub(super) fn normalize_tab_name(name: Option<&str>) -> String {
    match name.map(str::trim) {
        Some(n) if !n.is_empty() => n.to_owned(),
        _ => DEFAULT_TAB_NAME.to_owned(),
    }
}
