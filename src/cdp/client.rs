//! The connection: commands, replies and event delivery.

use std::{
    collections::HashMap,
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use futures_util::{SinkExt, StreamExt};
use serde_json::{Value, json};
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio_tungstenite::tungstenite::{Message, protocol::WebSocketConfig};

use crate::{
    cdp::{page::is_main_frame_event, payload::CdpEvent},
    error::BrowserError,
};

/// Commands that wait for a reply. `None` once the connection has ended, so that no command starts
/// to wait after the last reply.
pub(super) type PendingMap = Option<HashMap<u64, oneshot::Sender<Result<Value, BrowserError>>>>;

/// Where the events that hold back requests go, by the CDP session they come from.
type GuardRoutes = HashMap<Option<String>, mpsc::Sender<CdpEvent>>;

/// Guard events of one tab that may wait for an answer. A page chooses how many requests it makes,
/// so there must be a limit. Pages stay far below it.
const MAX_WAITING_GUARD_EVENTS: usize = 4096;

/// Largest reply of the browser. It sends a reply in one frame, and the accessibility tree of a
/// long page or a screenshot can exceed the 16 MiB that the WebSocket library allows for one.
const MAX_REPLY_BYTES: usize = 64 * 1024 * 1024;

/// Multiplexed async CDP WebSocket client.
#[derive(Clone)]
pub struct CdpClient {
    ws_url: String,
    next_id: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<Message>,
    pending: Arc<Mutex<PendingMap>>,
    events_tx: broadcast::Sender<CdpEvent>,
    page_events_tx: broadcast::Sender<CdpEvent>,
    guard_routes: Arc<Mutex<GuardRoutes>>,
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
        let config = WebSocketConfig::default()
            .max_message_size(Some(MAX_REPLY_BYTES))
            .max_frame_size(Some(MAX_REPLY_BYTES));
        let connecting = tokio_tungstenite::connect_async_with_config(ws_url, Some(config), false);
        let (ws_stream, _) = tokio::time::timeout(command_timeout, connecting)
            .await
            .map_err(|_| BrowserError::ConnectTimeout {
                ws_url: ws_url.to_owned(),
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
        let (page_events_tx, _) = broadcast::channel::<CdpEvent>(512);
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(Some(HashMap::new())));
        let guard_routes: Arc<Mutex<GuardRoutes>> = Arc::default();

        // Writer task. It ends when the last clone of the client is dropped, and then the reader
        // ends too, so that the connection is closed.
        let (writer_ended_tx, mut writer_ended) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _writer_ended_tx = writer_ended_tx;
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
        let page_events_reader = page_events_tx.clone();
        let guard_reader = Arc::clone(&guard_routes);
        let pong_tx = outbound_tx.downgrade();
        tokio::spawn(async move {
            loop {
                let frame_res = tokio::select! {
                    frame_res = ws_reader.next() => frame_res,
                    _ = &mut writer_ended => None,
                };
                let Some(frame_res) = frame_res else {
                    break;
                };
                match frame_res {
                    Ok(Message::Text(txt)) => {
                        handle_incoming_json(
                            txt.as_str(),
                            &pending_reader,
                            &events_reader,
                            &page_events_reader,
                            &guard_reader,
                        );
                    }
                    Ok(Message::Binary(bin)) => {
                        if let Ok(txt) = std::str::from_utf8(&bin) {
                            handle_incoming_json(
                                txt,
                                &pending_reader,
                                &events_reader,
                                &page_events_reader,
                                &guard_reader,
                            );
                        }
                    }
                    Ok(Message::Ping(payload)) => {
                        if let Some(pong_tx) = pong_tx.upgrade() {
                            #[expect(
                                clippy::let_underscore_must_use,
                                reason = "best-effort pong; a full or closed writer queue is left to the reader and writer tasks"
                            )]
                            let _ = pong_tx.try_send(Message::Pong(payload));
                        }
                    }
                    Ok(Message::Close(_)) | Err(_) => {
                        break;
                    }
                    _ => {}
                }
            }

            // Ends the request guards, which have nothing left to answer.
            if let Ok(mut routes) = guard_reader.lock() {
                routes.clear();
            }

            // Fail all in-flight RPC calls cleanly when the WebSocket closes.
            if let Ok(mut guard) = pending_reader.lock() {
                for waiter in guard.take().into_iter().flat_map(HashMap::into_values) {
                    #[expect(
                        clippy::let_underscore_must_use,
                        reason = "the caller may have stopped waiting for this reply"
                    )]
                    let _ = waiter.send(Err(BrowserError::ConnectionLost(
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
            page_events_tx,
            guard_routes,
            command_timeout,
        })
    }

    /// Connected WebSocket endpoint URL.
    pub fn ws_url(&self) -> &str {
        &self.ws_url
    }

    /// Whether the WebSocket connection is known to be dead, so no further command can succeed.
    pub fn is_closed(&self) -> bool {
        self.outbound_tx.is_closed() || self.pending.lock().is_ok_and(|pending| pending.is_none())
    }

    /// Subscribe to live async CDP events (`Page.frameNavigated`, `Page.loadEventFired`, etc.).
    pub fn subscribe_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.events_tx.subscribe()
    }

    /// Subscribe to what the main frames of all tabs show: each new document, and when it has
    /// loaded.
    ///
    /// A busy page reports hundreds of requests per second, and those would push these events out of
    /// [`Self::subscribe_events`]. The origin checks must not miss a document.
    pub(crate) fn subscribe_page_events(&self) -> broadcast::Receiver<CdpEvent> {
        self.page_events_tx.subscribe()
    }

    /// Receive every event of `session_id` that holds back a request or announces a new session.
    ///
    /// Unlike [`Self::subscribe_events`] this drops nothing: a request whose event got lost would
    /// stay paused forever. The receiver ends instead if more than [`MAX_WAITING_GUARD_EVENTS`]
    /// wait in it. These events no longer reach the other subscribers.
    pub(crate) fn route_guard_events(
        &self,
        session_id: Option<&str>,
    ) -> Result<mpsc::Receiver<CdpEvent>, BrowserError> {
        let (tx, rx) = mpsc::channel(MAX_WAITING_GUARD_EVENTS);
        let mut routes = self.lock_guard_routes()?;
        // Guards of closed tabs are gone, but the browser no longer mentions their sessions.
        routes.retain(|_, route| !route.is_closed());
        routes.insert(session_id.map(str::to_owned), tx);
        Ok(rx)
    }

    /// Send the guard events of the session `child` to the receiver that gets those of `parent`.
    pub(crate) fn share_guard_route(
        &self,
        parent: Option<&str>,
        child: &str,
    ) -> Result<(), BrowserError> {
        let mut routes = self.lock_guard_routes()?;
        let route = routes.get(&parent.map(str::to_owned)).cloned();
        if let Some(route) = route {
            routes.insert(Some(child.to_owned()), route);
        }
        Ok(())
    }

    /// Forget the route of a session that ended.
    pub(crate) fn end_guard_route(&self, session_id: &str) -> Result<(), BrowserError> {
        self.lock_guard_routes()?
            .remove(&Some(session_id.to_owned()));
        Ok(())
    }

    fn lock_guard_routes(&self) -> Result<MutexGuard<'_, GuardRoutes>, BrowserError> {
        self.guard_routes
            .lock()
            .map_err(|_| BrowserError::CdpTransport("CDP guard routes poisoned".to_owned()))
    }

    /// Send a raw CDP JSON-RPC command without waiting for its reply, which is ignored.
    pub(crate) async fn post_command(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<(), BrowserError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let command = encode_command(id, method, &params, session_id)?;
        self.outbound_tx.send(command).await.map_err(|_| {
            BrowserError::ConnectionLost(format!("CDP WebSocket closed while sending `{method}`"))
        })
    }

    /// Close a target without waiting, also where nothing can wait. Does nothing if the connection
    /// is closed or busy.
    pub(crate) fn try_close_target(&self, target_id: &str) {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let params = json!({ "targetId": target_id });
        if let Ok(command) = encode_command(id, "Target.closeTarget", &params, None) {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort cleanup of an empty tab"
            )]
            let _ = self.outbound_tx.try_send(command);
        }
    }

    fn stop_waiting(&self, id: u64) {
        if let Ok(mut pending) = self.pending.lock() {
            if let Some(waiting) = pending.as_mut() {
                waiting.remove(&id);
            }
        }
    }

    /// Send a raw CDP JSON-RPC command with optional `sessionId` and await its `result` payload.
    pub async fn send_command(
        &self,
        method: &str,
        params: Value,
        session_id: Option<&str>,
    ) -> Result<Value, BrowserError> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let command = encode_command(id, method, &params, session_id)?;
        let (tx, rx) = oneshot::channel();
        {
            let mut guard = self
                .pending
                .lock()
                .map_err(|_| BrowserError::CdpTransport("CDP pending map poisoned".to_owned()))?;
            let Some(waiting) = guard.as_mut() else {
                return Err(BrowserError::ConnectionLost(format!(
                    "the CDP WebSocket was closed before `{method}`"
                )));
            };
            waiting.insert(id, tx);
        }

        if self.outbound_tx.send(command).await.is_err() {
            self.stop_waiting(id);
            return Err(BrowserError::ConnectionLost(format!(
                "CDP WebSocket closed while sending `{method}`"
            )));
        }

        match tokio::time::timeout(self.command_timeout, rx).await {
            Ok(Ok(res)) => res,
            Ok(Err(_)) => Err(BrowserError::ConnectionLost(format!(
                "CDP response channel dropped for `{method}`"
            ))),
            Err(_) => {
                self.stop_waiting(id);
                Err(BrowserError::Timeout {
                    operation: method.to_owned(),
                    timeout_ms: u64::try_from(self.command_timeout.as_millis()).unwrap_or(u64::MAX),
                })
            }
        }
    }
}

#[expect(
    clippy::indexing_slicing,
    reason = "`payload` is the JSON object literal built in this function"
)]
fn encode_command(
    id: u64,
    method: &str,
    params: &Value,
    session_id: Option<&str>,
) -> Result<Message, BrowserError> {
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
    Ok(Message::Text(serialized.into()))
}

fn handle_incoming_json(
    raw: &str,
    pending: &Arc<Mutex<PendingMap>>,
    events_tx: &broadcast::Sender<CdpEvent>,
    page_events_tx: &broadcast::Sender<CdpEvent>,
    guard_routes: &Arc<Mutex<GuardRoutes>>,
) {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return;
    };

    if let Some(id) = val.get("id").and_then(Value::as_u64) {
        let waiter = pending
            .lock()
            .ok()
            .and_then(|mut map| map.as_mut()?.remove(&id));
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
        let event = CdpEvent {
            method: method.to_owned(),
            params,
            session_id,
        };
        if matches!(
            method,
            "Fetch.requestPaused" | "Target.attachedToTarget" | "Target.detachedFromTarget"
        ) {
            let Ok(mut routes) = guard_routes.lock() else {
                return;
            };
            if let Some(route) = routes.get(&event.session_id).cloned() {
                if route.try_send(event).is_err() {
                    // The guard has ended, or cannot keep up and must end. The requests that it
                    // does not answer are never sent.
                    routes.retain(|_, other| !other.same_channel(&route));
                }
                return;
            }
        }
        // Sending fails only when nobody is subscribed.
        if is_main_frame_event(&event) {
            drop(page_events_tx.send(event.clone()));
        }
        drop(events_tx.send(event));
    }
}
