//! Commands of the `Page` domain, viewport metrics and verified navigation.

use std::time::Duration;

use oms_contracts::{CapabilitySpec, RedirectPolicy};
use serde_json::{Value, json};
use tokio::sync::broadcast;

use crate::{
    cdp::{
        client::CdpClient,
        payload::{CdpEvent, VerifiedNavigation, ViewportClip},
    },
    error::BrowserError,
    policy::{BrowserSecurityPolicy, NormalizedOrigin},
};

impl CdpClient {
    /// `Page.enable` on the target session.
    pub async fn page_enable(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        let _ = self
            .send_command("Page.enable", json!({}), session_id)
            .await?;
        Ok(())
    }

    /// `Page.getFrameTree` -> returns the URL of the document the main frame shows right now.
    ///
    /// `Target.getTargets` is not enough for this: it can already report the URL of a navigation
    /// whose document has not replaced the old one yet.
    pub async fn page_main_frame_url(
        &self,
        session_id: Option<&str>,
    ) -> Result<String, BrowserError> {
        let res = self
            .send_command("Page.getFrameTree", json!({}), session_id)
            .await?;
        res.pointer("/frameTree/frame")
            .and_then(frame_document_url)
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "Page.getFrameTree response missing the main frame `url`".to_owned(),
            })
    }

    /// `Page.getFrameTree` -> returns the id of the main frame, if the endpoint reports one.
    pub(crate) async fn page_main_frame_id(
        &self,
        session_id: Option<&str>,
    ) -> Result<Option<String>, BrowserError> {
        let res = self
            .send_command("Page.getFrameTree", json!({}), session_id)
            .await?;
        Ok(res
            .pointer("/frameTree/frame/id")
            .and_then(Value::as_str)
            .map(str::to_owned))
    }

    /// `Page.stopLoading` best-effort abort on the target session.
    pub async fn page_stop_loading(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        #[expect(
            clippy::let_underscore_must_use,
            reason = "best-effort abort; the caller does not depend on it succeeding"
        )]
        let _ = self
            .send_command("Page.stopLoading", json!({}), session_id)
            .await;
        Ok(())
    }

    /// `Emulation.setDeviceMetricsOverride` enforcing coordinate-safe viewport dimensions (e.g. `1280x896`).
    pub async fn set_viewport_metrics(
        &self,
        session_id: Option<&str>,
        width: u32,
        height: u32,
        device_scale_factor: f64,
        mobile: bool,
    ) -> Result<(), BrowserError> {
        match self
            .send_command(
                "Emulation.setDeviceMetricsOverride",
                json!({
                    "width": width,
                    "height": height,
                    "deviceScaleFactor": device_scale_factor,
                    "mobile": mobile,
                }),
                session_id,
            )
            .await
        {
            // Allow lightweight relay/mock servers that don't implement Emulation domain to continue.
            Ok(_) | Err(BrowserError::CdpProtocol { .. }) => Ok(()),
            Err(error) => Err(error),
        }
    }

    /// Execute `Page.navigate` while monitoring async `Page.frameNavigated` and `Page.loadEventFired`
    /// events, enforcing RFC-0001 `B5` origin reauthorization on every document the main frame shows.
    ///
    /// This sees a document only after its request was sent. The supervisor checks the requests
    /// themselves, including those of embedded frames, before they are sent.
    ///
    /// If any `Page.frameNavigated` event lands on an ungranted cross-origin URL or SSRF address,
    /// immediately aborts loading, closes `target_id` fail-closed, and returns `BrowserError::RedirectOriginDenied`!
    #[expect(
        clippy::too_many_arguments,
        reason = "public signature; each argument is a separate navigation input"
    )]
    pub async fn navigate_verified(
        &self,
        target_id: &str,
        session_id: Option<&str>,
        url: &str,
        initial_origin: Option<&NormalizedOrigin>,
        redirect_policy: &RedirectPolicy,
        policy: &BrowserSecurityPolicy,
        granted_caps: &[CapabilitySpec],
        nav_wait_timeout: Duration,
    ) -> Result<VerifiedNavigation, BrowserError> {
        // Subscribe BEFORE issuing `Page.navigate` so zero async events are missed!
        let mut events_rx = self.subscribe_page_events();

        let nav_res = self
            .send_command("Page.navigate", json!({ "url": url }), session_id)
            .await?;

        if let Some(error_text) = nav_res.get("errorText").and_then(Value::as_str) {
            if !error_text.is_empty() {
                return Err(BrowserError::CdpProtocol {
                    code: None,
                    message: format!("Page.navigate failed: {error_text}"),
                });
            }
        }

        let frame_id = nav_res
            .get("frameId")
            .and_then(Value::as_str)
            .map(str::to_owned);

        let mut final_url = url.to_owned();
        let mut final_origin = initial_origin.map(|origin| origin.as_str().to_owned());
        let mut load_event_fired = false;
        let mut frame_navigations_verified = 0usize;

        let deadline = tokio::time::Instant::now() + nav_wait_timeout;
        loop {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                break;
            }
            match tokio::time::timeout(remaining, events_rx.recv()).await {
                Ok(Ok(ev)) => {
                    // Filter by sessionId when both sides attach a sessionId.
                    if let (Some(expected_sid), Some(actual_sid)) =
                        (session_id, ev.session_id.as_deref())
                    {
                        if expected_sid != actual_sid {
                            continue;
                        }
                    }

                    if ev.method == "Page.frameNavigated" {
                        let nav_url = ev
                            .params
                            .get("frame")
                            .and_then(frame_address)
                            .or_else(|| ev.params.get("url").and_then(Value::as_str))
                            .unwrap_or("");
                        if !nav_url.is_empty() {
                            match policy.reauthorize_frame_navigated(
                                initial_origin,
                                redirect_policy,
                                nav_url,
                                granted_caps,
                            ) {
                                Ok(verified_origin) => {
                                    frame_navigations_verified += 1;
                                    final_url = nav_url.to_owned();
                                    final_origin =
                                        verified_origin.map(|origin| origin.as_str().to_owned());
                                }
                                Err(err) => {
                                    // RFC-0001 B5 fail-closed enforcement: stop loading and close target immediately!
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "best-effort abort; the fail-closed error is returned either way"
                                    )]
                                    let _ = self.page_stop_loading(session_id).await;
                                    #[expect(
                                        clippy::let_underscore_must_use,
                                        reason = "best-effort abort; the fail-closed error is returned either way"
                                    )]
                                    let _ = self.target_close_target(target_id).await;
                                    return Err(err);
                                }
                            }
                        }
                    } else if ev.method == "Page.loadEventFired" {
                        load_event_fired = true;
                        break;
                    }
                }
                Ok(Err(broadcast::error::RecvError::Lagged(skipped))) => {
                    // Fail closed: dropped CDP events could conceal an unauthorized `Page.frameNavigated` redirect!
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort abort; the fail-closed error is returned either way"
                    )]
                    let _ = self.page_stop_loading(session_id).await;
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "best-effort abort; the fail-closed error is returned either way"
                    )]
                    let _ = self.target_close_target(target_id).await;
                    return Err(BrowserError::RedirectOriginDenied {
                        from_origin: initial_origin
                            .map_or("data:", NormalizedOrigin::as_str)
                            .to_owned(),
                        to_url: final_url,
                        reason: format!(
                            "CDP event stream lagged ({skipped} event(s) dropped); aborting navigation fail-closed"
                        ),
                    });
                }
                Ok(Err(broadcast::error::RecvError::Closed)) | Err(_) => break,
            }
        }

        if !load_event_fired && self.is_closed() {
            return Err(BrowserError::ConnectionLost(
                "the CDP WebSocket was closed while the page loaded".to_owned(),
            ));
        }
        Ok(VerifiedNavigation {
            frame_id,
            final_url,
            final_origin,
            load_event_fired,
            frame_navigations_verified,
        })
    }

    /// `Page.captureScreenshot` -> returns base64-encoded image string.
    pub async fn page_capture_screenshot(
        &self,
        session_id: Option<&str>,
        format: &str,
        clip: Option<ViewportClip>,
    ) -> Result<String, BrowserError> {
        self.page_capture_screenshot_with_options(session_id, format, clip, false, None)
            .await
    }

    /// `Page.captureScreenshot` with optional full-page (`captureBeyondViewport`) and quality controls.
    #[expect(
        clippy::indexing_slicing,
        reason = "`params` is the JSON object literal built in this function"
    )]
    pub async fn page_capture_screenshot_with_options(
        &self,
        session_id: Option<&str>,
        format: &str,
        clip: Option<ViewportClip>,
        capture_beyond_viewport: bool,
        quality: Option<u8>,
    ) -> Result<String, BrowserError> {
        let mut params = json!({
            "format": format,
            "captureBeyondViewport": capture_beyond_viewport,
        });
        if let Some(clip) = clip {
            params["clip"] = json!({
                "x": clip.x,
                "y": clip.y,
                "width": clip.width,
                "height": clip.height,
                "scale": clip.scale,
            });
        }
        if let Some(qual) = quality {
            if format != "png" {
                params["quality"] = json!(qual.min(100));
            }
        }

        let res = self
            .send_command("Page.captureScreenshot", params, session_id)
            .await?;
        res.get("data")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "Page.captureScreenshot response missing base64 `data`".to_owned(),
            })
    }
}

/// Address a CDP `Page.Frame` stands for. When a page fails to load, Chromium shows its own error
/// page and puts the address that failed in `unreachableUrl`.
fn frame_address(frame: &Value) -> Option<&str> {
    let url = frame.get("url").and_then(Value::as_str)?;
    if url.starts_with("chrome-error:") {
        if let Some(failed_url) = frame.get("unreachableUrl").and_then(Value::as_str) {
            return Some(failed_url);
        }
    }
    Some(url)
}

/// Document URL of a CDP `Page.Frame`. Chromium reports the initial empty document as `:`.
fn frame_document_url(frame: &Value) -> Option<String> {
    let url = frame_address(frame)?;
    if matches!(url, "" | ":") {
        return Some("about:blank".to_owned());
    }
    let fragment = frame
        .get("urlFragment")
        .and_then(Value::as_str)
        .unwrap_or("");
    Some(format!("{url}{fragment}"))
}

/// Whether an event tells which document a main frame shows, or that it has loaded. An embedded
/// frame does not count: if its address was refused, it shows an error page.
pub(super) fn is_main_frame_event(event: &CdpEvent) -> bool {
    match event.method.as_str() {
        "Page.loadEventFired" => true,
        "Page.frameNavigated" => event.params.pointer("/frame/parentId").is_none(),
        _ => false,
    }
}

/// URL committed by a main-frame `Page.frameNavigated` event, or `None` for any other event.
pub(crate) fn main_frame_navigation_url(event: &CdpEvent) -> Option<String> {
    if event.method != "Page.frameNavigated" {
        return None;
    }
    let frame = event.params.get("frame")?;
    if frame.get("parentId").is_some() {
        return None;
    }
    frame_document_url(frame)
}
