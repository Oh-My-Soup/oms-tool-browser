//! Real async Chrome `DevTools` Protocol (CDP) WebSocket client over `tokio-tungstenite`.
//!
//! Multiplexes typed CDP JSON-RPC commands (`Target.createTarget`, `Target.getTargets`,
//! `Target.closeTarget`, `Page.enable`, `Page.navigate`, `Page.getFrameTree`,
//! `Emulation.setDeviceMetricsOverride`,
//! `Accessibility.getFullAXTree`, `DOM.resolveNode`, `DOM.getBoxModel`,
//! `Input.dispatchMouseEvent`, `Input.dispatchKeyEvent`, `Runtime.evaluate`,
//! `Page.captureScreenshot`) and streams async CDP events (`Page.frameNavigated`,
//! `Page.loadEventFired`) with real-time `B5` redirect origin re-verification.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use oms_contracts::{CapabilitySpec, RedirectPolicy};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::Message;

use crate::{
    aria::{AriaElementBox, RawCdpAxNode},
    error::BrowserError,
    policy::{BrowserSecurityPolicy, NormalizedOrigin},
};

/// Async CDP notification event emitted by the browser over WebSocket.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpEvent {
    pub method: String,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub session_id: Option<String>,
}

/// CDP `Target.TargetInfo` entry returned by `Target.getTargets`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpTargetInfo {
    pub target_id: String,
    #[serde(rename = "type", default)]
    pub target_type: String,
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub url: String,
    #[serde(default)]
    pub attached: bool,
}

/// CDP `Runtime.RemoteObject` returned by `DOM.resolveNode` and `Runtime.evaluate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CdpRemoteObject {
    #[serde(rename = "type", default)]
    pub object_type: String,
    #[serde(default)]
    pub subtype: Option<String>,
    #[serde(default)]
    pub class_name: Option<String>,
    #[serde(default)]
    pub value: Option<Value>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub object_id: Option<String>,
}

/// Result of `Runtime.evaluate`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CdpEvalResult {
    pub result: CdpRemoteObject,
    #[serde(default)]
    pub exception_text: Option<String>,
}

/// Validated navigation outcome returned by [`CdpClient::navigate_verified`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedNavigation {
    pub frame_id: Option<String>,
    pub final_url: String,
    pub final_origin: Option<String>,
    pub load_event_fired: bool,
    pub frame_navigations_verified: usize,
}

/// Mouse event payload for `Input.dispatchMouseEvent`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchMouseEventParams {
    #[serde(rename = "type")]
    pub event_type: String,
    pub x: f64,
    pub y: f64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub button: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub buttons: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub click_count: Option<u32>,
}

/// Key event payload for `Input.dispatchKeyEvent`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DispatchKeyEventParams {
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub windows_virtual_key_code: Option<u32>,
}

/// Optional viewport clip rectangle for `Page.captureScreenshot`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ViewportClip {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
    pub scale: f64,
}

type PendingMap = HashMap<u64, oneshot::Sender<Result<Value, BrowserError>>>;

/// Multiplexed async CDP WebSocket client.
#[derive(Clone)]
pub struct CdpClient {
    ws_url: String,
    next_id: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<Message>,
    pending: Arc<Mutex<PendingMap>>,
    events_tx: broadcast::Sender<CdpEvent>,
    command_timeout: Duration,
}

#[expect(
    clippy::missing_fields_in_debug,
    reason = "Debug omits channels and in-flight request state on purpose"
)]
impl std::fmt::Debug for CdpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CdpClient")
            .field("ws_url", &self.ws_url)
            .field("command_timeout", &self.command_timeout)
            .finish()
    }
}

impl CdpClient {
    /// Connect asynchronously to a CDP WebSocket endpoint (`ws://...` or `wss://...`).
    pub async fn connect(ws_url: &str, command_timeout: Duration) -> Result<Self, BrowserError> {
        let (ws_stream, _) =
            tokio::time::timeout(command_timeout, tokio_tungstenite::connect_async(ws_url))
                .await
                .map_err(|_| BrowserError::Timeout {
                    operation: format!("CDP WebSocket connect `{ws_url}`"),
                    timeout_ms: u64::try_from(command_timeout.as_millis()).unwrap_or(u64::MAX),
                })?
                .map_err(|error| {
                    BrowserError::CdpTransport(format!(
                        "failed to connect CDP WebSocket `{ws_url}`: {error}"
                    ))
                })?;

        let (mut ws_sink, mut ws_reader) = ws_stream.split();
        let (outbound_tx, mut outbound_rx) = mpsc::channel::<Message>(256);
        let (events_tx, _) = broadcast::channel::<CdpEvent>(512);
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(HashMap::new()));

        // Writer task
        tokio::spawn(async move {
            while let Some(msg) = outbound_rx.recv().await {
                if ws_sink.send(msg).await.is_err() {
                    break;
                }
            }
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort close; the writer task is ending anyway"
            )]
            let _ = ws_sink.close().await;
        });

        // Reader & demux task
        let pending_reader = Arc::clone(&pending);
        let events_reader = events_tx.clone();
        let pong_tx = outbound_tx.clone();
        tokio::spawn(async move {
            while let Some(frame_res) = ws_reader.next().await {
                match frame_res {
                    Ok(Message::Text(txt)) => {
                        handle_incoming_json(txt.as_str(), &pending_reader, &events_reader);
                    }
                    Ok(Message::Binary(bin)) => {
                        if let Ok(txt) = std::str::from_utf8(&bin) {
                            handle_incoming_json(txt, &pending_reader, &events_reader);
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        #[expect(
                            clippy::let_underscore_must_use,
                            reason = "best-effort pong; a full or closed writer queue is left to the reader and writer tasks"
                        )]
                        let _ = pong_tx.try_send(Message::Pong(payload));
                    }
                    Ok(Message::Close(_)) | Err(_) => {
                        break;
                    }
                    _ => {}
                }
            }

            // Fail all in-flight RPC calls cleanly when the WebSocket closes.
            if let Ok(mut guard) = pending_reader.lock() {
                for (_, waiter) in guard.drain() {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the caller may have stopped waiting for this reply"
                    )]
                    let _ = waiter.send(Err(BrowserError::CdpTransport(
                        "CDP WebSocket connection closed before response arrived".to_owned(),
                    )));
                }
            }
        });

        Ok(Self {
            ws_url: ws_url.to_owned(),
            next_id: Arc::new(AtomicU64::new(1)),
            outbound_tx,
            pending,
            events_tx,
            command_timeout,
        })
    }

    /// Connected WebSocket endpoint URL.
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Whether the WebSocket connection is known to be dead, so no further command can succeed.
    pub fn is_closed(&self) -> bool {
        self.outbound_tx.is_closed()
    }

    /// Subscribe to live async CDP events (`Page.frameNavigated`, `Page.loadEventFired`, etc.).
    pub fn subscribe_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    /// Send a raw CDP JSON-RPC command with optional `sessionId` and await its `result` payload.
    #[expect(
        clippy::indexing_slicing,
        reason = "`payload` is the JSON object literal built in this function"
    )]
    pub async fn send_command(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, BrowserError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| BrowserError::CdpTransport("CDP pending map poisoned".to_owned()))?;
            guard.insert(id, tx);
        }

        let mut payload = json!({
            "id": id,
            "method": method,
            "params": params,
        });
        if let Some(sid) = session_id {
            payload["sessionId"] = Value::String(sid.to_owned());
        }

        let serialized = serde_json::to_string(&payload).map_err(|error| {
            BrowserError::InvalidArgument(format!(
                "failed serializing CDP command `{method}`: {error}"
            ))
        })?;

        if self
            .outbound_tx
            .send(Message::Text(serialized.into()))
            .await
            .is_err()
        {
            if let Ok(mut guard) = self.pending.lock() {
                guard.remove(&id);
            }
            return Err(BrowserError::CdpTransport(format!(
                "CDP WebSocket closed while sending `{method}`"
            )));
        }

        match tokio::time::timeout(self.command_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(BrowserError::CdpTransport(format!(
                "CDP response channel dropped for `{method}`"
            ))),
            Err(_) => {
                if let Ok(mut guard) = self.pending.lock() {
                    guard.remove(&id);
                }
                Err(BrowserError::Timeout {
                    operation: method.to_owned(),
                    timeout_ms: u64::try_from(self.command_timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }

    /// `Target.createTarget` -> returns `targetId`.
    pub async fn target_create_target(&self, url: &str) -> Result<String, BrowserError> {
        let res = self
            .send_command("Target.createTarget", json!({ "url": url }), None)
            .await?;
        res.get("targetId")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "Target.createTarget response missing `targetId`".to_owned(),
            })
    }

    /// `Target.attachToTarget` with `flatten: true` -> returns `Option<String>` `sessionId`.
    /// Gracefully returns `Ok(None)` if the CDP endpoint is already a direct page/relay target
    /// that does not implement `Target.attachToTarget`.
    pub async fn target_attach_to_target(
        &self,
        target_id: &str,
    ) -> Result<Option<String>, BrowserError> {
        match self
            .send_command(
                "Target.attachToTarget",
                json!({ "targetId": target_id, "flatten": true }),
                None,
            )
            .await
        {
            Ok(val) => Ok(val
                .get("sessionId")
                .and_then(Value::as_str)
                .map(str::to_owned)),
            Err(BrowserError::CdpProtocol { .. }) => Ok(None),
            Err(other) => Err(other),
        }
    }

    /// `Target.getTargets` -> returns active `targetInfos`.
    pub async fn target_get_targets(&self) -> Result<Vec<CdpTargetInfo>, BrowserError> {
        let res = self
            .send_command("Target.getTargets", json!({}), None)
            .await?;
        // An empty list means that no target is open, so a reply without one must not read as empty.
        let arr = res
            .get("targetInfos")
            .cloned()
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "Target.getTargets response missing `targetInfos`".to_owned(),
            })?;
        serde_json::from_value(arr).map_err(|error| BrowserError::CdpProtocol {
            code: None,
            message: format!("malformed Target.getTargets payload: {error}"),
        })
    }

    /// `Target.closeTarget` -> closes the specified `targetId`.
    pub async fn target_close_target(&self, target_id: &str) -> Result<bool, BrowserError> {
        let res = self
            .send_command("Target.closeTarget", json!({ "targetId": target_id }), None)
            .await?;
        Ok(res.get("success").and_then(Value::as_bool).unwrap_or(true))
    }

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
    /// events, enforcing RFC-0001 `B5` origin reauthorization on EVERY navigation hop.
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
        let mut events_rx = self.subscribe_events();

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

        Ok(VerifiedNavigation {
            frame_id,
            final_url,
            final_origin,
            load_event_fired,
            frame_navigations_verified,
        })
    }

    /// `Accessibility.getFullAXTree` -> returns flat vector of [`RawCdpAxNode`]s.
    pub async fn accessibility_get_full_ax_tree(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<RawCdpAxNode>, BrowserError> {
        let res = self
            .send_command("Accessibility.getFullAXTree", json!({}), session_id)
            .await?;
        let nodes_val = res
            .get("nodes")
            .cloned()
            .unwrap_or_else(|| Value::Array(Vec::new()));
        serde_json::from_value(nodes_val).map_err(|error| BrowserError::CdpProtocol {
            code: None,
            message: format!("malformed Accessibility.getFullAXTree payload: {error}"),
        })
    }

    /// `DOM.resolveNode` by `backendNodeId` -> returns [`CdpRemoteObject`].
    pub async fn dom_resolve_node(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
    ) -> Result<CdpRemoteObject, BrowserError> {
        let res = self
            .send_command(
                "DOM.resolveNode",
                json!({ "backendNodeId": backend_node_id }),
                session_id,
            )
            .await?;
        let obj_val = res.get("object").cloned().unwrap_or(res);
        serde_json::from_value(obj_val).map_err(|error| BrowserError::CdpProtocol {
            code: None,
            message: format!("malformed DOM.resolveNode payload: {error}"),
        })
    }

    /// `DOM.getBoxModel` by `backendNodeId` -> extracts bounding [`AriaElementBox`] from `content` or `border` quad.
    pub async fn dom_get_box_model(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
    ) -> Result<Option<AriaElementBox>, BrowserError> {
        let res = match self
            .send_command(
                "DOM.getBoxModel",
                json!({ "backendNodeId": backend_node_id }),
                session_id,
            )
            .await
        {
            Ok(value) => value,
            Err(BrowserError::CdpProtocol { .. }) => return Ok(None),
            Err(error) => return Err(error),
        };

        let quad = res
            .pointer("/model/content")
            .or_else(|| res.pointer("/model/border"))
            .and_then(Value::as_array);
        if let Some([x1, y1, x2, y2, x3, y3, x4, y4, ..]) = quad.map(Vec::as_slice) {
            let xs = [x1, x2, x3, x4].map(|point| point.as_f64().unwrap_or(0.0));
            let ys = [y1, y2, y3, y4].map(|point| point.as_f64().unwrap_or(0.0));
            let min_x = xs.into_iter().fold(f64::INFINITY, f64::min);
            let max_x = xs.into_iter().fold(f64::NEG_INFINITY, f64::max);
            let min_y = ys.into_iter().fold(f64::INFINITY, f64::min);
            let max_y = ys.into_iter().fold(f64::NEG_INFINITY, f64::max);
            return Ok(Some(AriaElementBox {
                x: min_x,
                y: min_y,
                width: (max_x - min_x).max(1.0),
                height: (max_y - min_y).max(1.0),
            }));
        }
        Ok(None)
    }

    /// `Input.dispatchMouseEvent` (`mouseMoved`, `mousePressed`, `mouseReleased`).
    pub async fn input_dispatch_mouse_event(
        &self,
        session_id: Option<&str>,
        params: &DispatchMouseEventParams,
    ) -> Result<(), BrowserError> {
        let val = serde_json::to_value(params).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid mouse event params: {error}"))
        })?;
        let _ = self
            .send_command("Input.dispatchMouseEvent", val, session_id)
            .await?;
        Ok(())
    }

    /// Perform a full left-button mouse click (`mouseMoved` -> `mousePressed` -> `mouseReleased`) at `(x, y)`.
    pub async fn dispatch_left_click(
        &self,
        session_id: Option<&str>,
        x: f64,
        y: f64,
    ) -> Result<(), BrowserError> {
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mouseMoved".to_owned(),
                x,
                y,
                button: Some("none".to_owned()),
                buttons: Some(0),
                click_count: Some(0),
            },
        )
        .await?;
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mousePressed".to_owned(),
                x,
                y,
                button: Some("left".to_owned()),
                buttons: Some(1),
                click_count: Some(1),
            },
        )
        .await?;
        self.input_dispatch_mouse_event(
            session_id,
            &DispatchMouseEventParams {
                event_type: "mouseReleased".to_owned(),
                x,
                y,
                button: Some("left".to_owned()),
                buttons: Some(0),
                click_count: Some(1),
            },
        )
        .await?;
        Ok(())
    }

    /// `Input.dispatchKeyEvent` (`keyDown`, `char`, `keyUp`).
    pub async fn input_dispatch_key_event(
        &self,
        session_id: Option<&str>,
        params: &DispatchKeyEventParams,
    ) -> Result<(), BrowserError> {
        let val = serde_json::to_value(params).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid key event params: {error}"))
        })?;
        let _ = self
            .send_command("Input.dispatchKeyEvent", val, session_id)
            .await?;
        Ok(())
    }

    /// `Runtime.evaluate` (caller MUST authorize `BrowserEval` prior to calling!).
    pub async fn runtime_evaluate(
        &self,
        session_id: Option<&str>,
        expression: &str,
        return_by_value: bool,
        await_promise: bool,
    ) -> Result<CdpEvalResult, BrowserError> {
        let res = self
            .send_command(
                "Runtime.evaluate",
                json!({
                    "expression": expression,
                    "returnByValue": return_by_value,
                    "awaitPromise": await_promise,
                }),
                session_id,
            )
            .await?;

        let exception_text = res
            .get("exceptionDetails")
            .and_then(|ed| {
                ed.pointer("/exception/description")
                    .or_else(|| ed.get("text"))
                    .and_then(Value::as_str)
            })
            .map(str::to_owned);

        let result_obj: CdpRemoteObject = res
            .get("result")
            .cloned()
            .map(serde_json::from_value)
            .transpose()
            .map_err(|error| BrowserError::CdpProtocol {
                code: None,
                message: format!("malformed Runtime.evaluate result: {error}"),
            })?
            .unwrap_or(CdpRemoteObject {
                object_type: "undefined".to_owned(),
                subtype: None,
                class_name: None,
                value: None,
                description: None,
                object_id: None,
            });

        Ok(CdpEvalResult {
            result: result_obj,
            exception_text,
        })
    }

    /// `Page.captureScreenshot` -> returns base64-encoded image string.
    #[expect(
        clippy::indexing_slicing,
        reason = "`params` is the JSON object literal built in this function"
    )]
    pub async fn page_capture_screenshot(
        &self,
        session_id: Option<&str>,
        format: &str,
        clip: Option<ViewportClip>,
    ) -> Result<String, BrowserError> {
        let mut params = json!({
            "format": format,
            "captureBeyondViewport": false,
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

fn handle_incoming_json(
    raw: &str,
    pending: &Arc<Mutex<PendingMap>>,
    events_tx: &broadcast::Sender<CdpEvent>,
) {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return;
    };

    if let Some(id) = val.get("id").and_then(Value::as_u64) {
        let waiter = pending.lock().ok().and_then(|mut map| map.remove(&id));
        if let Some(tx) = waiter {
            if let Some(err_obj) = val.get("error") {
                let code = err_obj.get("code").and_then(Value::as_i64);
                let message = err_obj
                    .get("message")
                    .and_then(Value::as_str)
                    .unwrap_or("unknown CDP error")
                    .to_owned();
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the caller may have timed out and dropped the receiver"
                )]
                let _ = tx.send(Err(BrowserError::CdpProtocol { code, message }));
            } else {
                let result = val.get("result").cloned().unwrap_or(Value::Null);
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "the caller may have timed out and dropped the receiver"
                )]
                let _ = tx.send(Ok(result));
            }
        }
        return;
    }

    if let Some(method) = val.get("method").and_then(Value::as_str) {
        let params = val.get("params").cloned().unwrap_or(Value::Null);
        let session_id = val
            .get("sessionId")
            .and_then(Value::as_str)
            .map(str::to_owned);
        #[expect(
            clippy::let_underscore_must_use,
            reason = "sending fails only when nobody is subscribed to events"
        )]
        let _ = events_tx.send(CdpEvent {
            method: method.to_owned(),
            params,
            session_id,
        });
    }
}
