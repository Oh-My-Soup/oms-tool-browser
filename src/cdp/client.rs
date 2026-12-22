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
use tokio_tungstenite::tungstenite::Message;

use crate::{cdp::payload::CdpEvent, error::BrowserError};

/// Commands that wait for a reply. `None` once the connection has ended, so that no command starts
/// to wait after the last reply.
pub(super) type PendingMap = Option<HashMap<u64, oneshot::Sender<Result<Value, BrowserError>>>>;

/// Where the events that hold back requests go, by the CDP session they come from.
type GuardRoutes = HashMap<Option<String>, mpsc::UnboundedSender<CdpEvent>>;

/// Multiplexed async CDP WebSocket client.
#[derive(Clone)]
pub struct CdpClient {
    ws_url: String,
    next_id: Arc<AtomicU64>,
    outbound_tx: mpsc::Sender<Message>,
    pending: Arc<Mutex<PendingMap>>,
    events_tx: broadcast::Sender<CdpEvent>,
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
        let (ws_stream, _) =
            tokio::time::timeout(command_timeout, tokio_tungstenite::connect_async(ws_url))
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
        let pending: Arc<Mutex<PendingMap>> = Arc::new(Mutex::new(Some(HashMap::new())));
        let guard_routes: Arc<Mutex<GuardRoutes>> = Arc::default();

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
        let guard_reader = Arc::clone(&guard_routes);
        let pong_tx = outbound_tx.clone();
        tokio::spawn(async move {
            while let Some(frame_res) = ws_reader.next().await {
                match frame_res {
                    Ok(Message::Text(txt)) => {
                        handle_incoming_json(
                            txt.as_str(),
                            &pending_reader,
                            &events_reader,
                            &guard_reader,
                        );
                    }
                    Ok(Message::Binary(bin)) => {
                        if let Ok(txt) = std::str::from_utf8(&bin) {
                            handle_incoming_json(
                                txt,
                                &pending_reader,
                                &events_reader,
                                &guard_reader,
                            );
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

    /// Receive every event of `session_id` that holds back a request or announces a new session.
    ///
    /// Unlike [`Self::subscribe_events`] this drops nothing: a request whose event got lost would
    /// stay paused forever. These events no longer reach the other subscribers.
    pub(crate) fn route_guard_events(
        &self,
        session_id: Option<&str>,
    ) -> Result<mpsc::UnboundedReceiver<CdpEvent>, BrowserError> {
        let (tx, rx) = mpsc::unbounded_channel();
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
            let route = guard_routes
                .lock()
                .ok()
                .and_then(|routes| routes.get(&event.session_id).cloned());
            if let Some(route) = route {
                #[expect(
                    clippy::let_underscore_must_use,
                    reason = "sending fails only when the guard ended together with its tab"
                )]
                let _ = route.send(event);
                return;
            }
        }
        #[expect(
            clippy::let_underscore_must_use,
            reason = "sending fails only when nobody is subscribed to events"
        )]
        let _ = events_tx.send(event);
    }
}
