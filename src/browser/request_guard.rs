//! Checks every request of a tab against the origin policy before the browser sends it
//! (RFC-0001 §4.3, `B5`).
//!
//! The browser pauses each request, and each redirect of one, until this module answers. A frame,
//! worker or window that the page creates stays paused until its own requests are held back too.

use std::{
    collections::HashMap,
    sync::{Arc, Mutex},
};

use oms_contracts::{CapabilitySpec, RedirectPolicy};
use serde_json::Value;
use tokio::{sync::mpsc::Receiver, task::JoinHandle};

use crate::{
    cdp::{CdpClient, CdpEvent},
    error::BrowserError,
    policy::{BrowserSecurityPolicy, NormalizedOrigin},
};

/// A request that the browser holds back.
struct PausedRequest<'event> {
    request_id: &'event str,
    url: &'event str,
    is_document: bool,
    frame_id: Option<&'event str>,
    network_id: Option<&'event str>,
    /// Set if a redirect of another request led to this one.
    redirected_from: Option<&'event str>,
}

impl<'event> PausedRequest<'event> {
    /// `None` if the event names no request, so that it cannot be answered.
    fn parse(params: &'event Value) -> Option<Self> {
        let text = |name: &str| params.get(name).and_then(Value::as_str);
        Some(Self {
            request_id: text("requestId")?,
            // A missing URL is refused like any other invalid one.
            url: params
                .pointer("/request/url")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            is_document: text("resourceType") == Some("Document"),
            frame_id: text("frameId"),
            network_id: text("networkId"),
            redirected_from: text("redirectedRequestId"),
        })
    }
}

/// The latest navigation of a window, from its first request through all redirects.
struct NavigationChain {
    network_id: Option<String>,
    first_origin: Option<NormalizedOrigin>,
    /// What the grant of `first_origin` says about redirects.
    redirect_policy: RedirectPolicy,
}

impl NavigationChain {
    /// Whether `request` is a redirect of this navigation. Older browsers only show that by the
    /// network id, which stays the same.
    fn leads_to(&self, request: &PausedRequest<'_>) -> bool {
        request.redirected_from.is_some()
            || (request.network_id.is_some() && request.network_id == self.network_id.as_deref())
    }
}

/// What the requests of one tab are checked against.
struct RequestRules {
    policy: BrowserSecurityPolicy,
    /// Capabilities of the latest operation on the tab.
    granted_caps: Vec<CapabilitySpec>,
    /// Origin of the last document that was verified in the tab.
    document_origin: Option<NormalizedOrigin>,
    main_frame_id: String,
    /// Target ids of the windows that the page opened. Each is also the id of the main frame.
    popups: Vec<String>,
    navigations: HashMap<String, NavigationChain>,
    denied_navigation: Option<BrowserError>,
}

impl RequestRules {
    fn check(&mut self, request: &PausedRequest<'_>) -> Result<(), BrowserError> {
        if request.is_document {
            let frame_id = request.frame_id.unwrap_or(&self.main_frame_id).to_owned();
            if frame_id == self.main_frame_id {
                let verdict = self.check_navigation(frame_id, request);
                if let Err(denial) = &verdict {
                    self.denied_navigation = Some(denial.clone());
                }
                return verdict;
            }
            if self.popups.contains(&frame_id) {
                return self.check_navigation(frame_id, request);
            }
        }
        self.policy.authorize_subresource(
            request.url,
            self.document_origin.as_ref(),
            &self.granted_caps,
        )
    }

    /// Check a request for the main document of a window.
    fn check_navigation(
        &mut self,
        frame_id: String,
        request: &PausedRequest<'_>,
    ) -> Result<(), BrowserError> {
        let redirected = self
            .navigations
            .get(&frame_id)
            .filter(|navigation| navigation.leads_to(request));
        if let Some(navigation) = redirected {
            return self
                .policy
                .reauthorize_frame_navigated(
                    navigation.first_origin.as_ref(),
                    &navigation.redirect_policy,
                    request.url,
                    &self.granted_caps,
                )
                .map(|_| ());
        }

        let (first_origin, redirect_policy) = self
            .policy
            .authorize_initial_navigation(request.url, &self.granted_caps)
            .or_else(|denial| self.stay_on_shown_origin(request.url, &denial))?;
        self.navigations.insert(
            frame_id,
            NavigationChain {
                network_id: request.network_id.map(str::to_owned),
                first_origin,
                redirect_policy,
            },
        );
        Ok(())
    }

    /// A page may load another page of the origin the tab already shows, also when the latest
    /// operation came without a grant for it.
    fn stay_on_shown_origin(
        &self,
        url: &str,
        denial: &BrowserError,
    ) -> Result<(Option<NormalizedOrigin>, RedirectPolicy), BrowserError> {
        let shown = self.document_origin.as_ref();
        shown
            .and_then(|origin| {
                self.policy
                    .reauthorize_frame_navigated(
                        Some(origin),
                        &RedirectPolicy::DenyAll,
                        url,
                        &self.granted_caps,
                    )
                    .ok()
            })
            .map(|origin| (origin, RedirectPolicy::DenyAll))
            .ok_or_else(|| BrowserError::RedirectOriginDenied {
                from_origin: shown
                    .map_or("about:blank", NormalizedOrigin::as_str)
                    .to_owned(),
                to_url: url.to_owned(),
                reason: denial.to_string(),
            })
    }
}

/// Holds back the requests of one tab. Dropping it leaves later requests unanswered, so the
/// browser does not send them while it is connected.
pub(super) struct RequestGuard {
    client: CdpClient,
    rules: Arc<Mutex<RequestRules>>,
    task: JoinHandle<()>,
}

impl RequestGuard {
    /// Hold back the requests of a tab that has not loaded anything yet.
    ///
    /// Fails if the browser cannot do that. The caller must not use the tab then.
    pub(super) async fn install(
        client: &CdpClient,
        target_id: &str,
        session_id: Option<&str>,
        policy: &BrowserSecurityPolicy,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Self, BrowserError> {
        let main_frame_id = client
            .page_main_frame_id(session_id)
            .await?
            .unwrap_or_else(|| target_id.to_owned());
        let rules = Arc::new(Mutex::new(RequestRules {
            policy: policy.clone(),
            granted_caps: granted_caps.to_vec(),
            document_origin: None,
            main_frame_id,
            popups: Vec::new(),
            navigations: HashMap::new(),
            denied_navigation: None,
        }));
        let events = client.route_guard_events(session_id)?;
        let guard = Self {
            client: client.clone(),
            task: tokio::spawn(answer_events(client.clone(), events, Arc::clone(&rules))),
            rules,
        };
        hold_back_requests(client, session_id)
            .await
            .map_err(|error| match error {
                BrowserError::CdpProtocol { code, message } => BrowserError::CdpProtocol {
                    code,
                    message: format!(
                        "the browser cannot hold back requests until they are checked, so the tab was not opened: {message}"
                    ),
                },
                other => other,
            })?;
        Ok(guard)
    }

    /// The connection that checks the requests of the tab. Whatever is done in the tab must go
    /// through it: on another connection nobody would check what the page requests then.
    pub(super) fn client(&self) -> Result<CdpClient, BrowserError> {
        if self.client.is_closed() || self.task.is_finished() {
            return Err(BrowserError::CdpTransport(
                "the requests of this tab are no longer checked, because the connection to the browser ended or the page sent too many at once. Close the tab or open it again"
                    .to_owned(),
            ));
        }
        Ok(self.client.clone())
    }

    /// Check requests from now on for an operation with `granted_caps` on a tab that shows
    /// `document_origin`.
    pub(super) fn update(
        &self,
        document_origin: Option<&NormalizedOrigin>,
        granted_caps: &[CapabilitySpec],
    ) {
        if let Ok(mut rules) = self.rules.lock() {
            rules.document_origin = document_origin.cloned();
            rules.granted_caps = granted_caps.to_vec();
        }
    }

    /// Take the reason why the tab was last kept from leaving its page, if it was.
    pub(super) fn take_denied_navigation(&self) -> Option<BrowserError> {
        self.rules
            .lock()
            .ok()
            .and_then(|mut rules| rules.denied_navigation.take())
    }

    /// Target ids of the windows that the page opened. Some may be closed already.
    pub(super) fn popups(&self) -> Vec<String> {
        self.rules
            .lock()
            .map_or_default(|rules| rules.popups.clone())
    }
}

impl Drop for RequestGuard {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Pause the requests of a session, and the frames, workers and windows it creates.
async fn hold_back_requests(
    client: &CdpClient,
    session_id: Option<&str>,
) -> Result<(), BrowserError> {
    client.fetch_enable(session_id).await?;
    client.target_set_auto_attach(session_id).await
}

/// Answer the events of one tab until its connection closes or too many of them wait.
async fn answer_events(
    client: CdpClient,
    mut events: Receiver<CdpEvent>,
    rules: Arc<Mutex<RequestRules>>,
) {
    while let Some(event) = events.recv().await {
        let answered = match event.method.as_str() {
            "Fetch.requestPaused" => answer_request(&client, &event, &rules).await,
            "Target.attachedToTarget" => admit_child(&client, &event, &rules).await,
            "Target.detachedFromTarget" => match child_session(&event) {
                Some(child) => client.end_guard_route(child),
                None => Ok(()),
            },
            _ => Ok(()),
        };
        if answered.is_err() {
            // The connection is gone, and with it every paused request.
            return;
        }
    }
}

/// Send the paused request if the policy allows it, and end it otherwise.
async fn answer_request(
    client: &CdpClient,
    event: &CdpEvent,
    rules: &Mutex<RequestRules>,
) -> Result<(), BrowserError> {
    let Some(request) = PausedRequest::parse(&event.params) else {
        return Ok(());
    };
    let allowed = rules
        .lock()
        .is_ok_and(|mut rules| rules.check(&request).is_ok());
    let session_id = event.session_id.as_deref();
    if allowed {
        client
            .fetch_continue_request(session_id, request.request_id)
            .await
    } else {
        client
            .fetch_fail_request(session_id, request.request_id)
            .await
    }
}

fn child_session(event: &CdpEvent) -> Option<&str> {
    event.params.get("sessionId").and_then(Value::as_str)
}

/// Let a frame, worker or window of the page start once its requests are held back too.
async fn admit_child(
    client: &CdpClient,
    event: &CdpEvent,
    rules: &Mutex<RequestRules>,
) -> Result<(), BrowserError> {
    let Some(child) = child_session(event) else {
        return Ok(());
    };
    let target_text = |name: &str| {
        event
            .params
            .get("targetInfo")
            .and_then(|target| target.get(name))
            .and_then(Value::as_str)
            .unwrap_or_default()
    };
    let (target_id, target_type) = (target_text("targetId"), target_text("type"));
    if target_type == "page" {
        if let Ok(mut rules) = rules.lock() {
            if !rules.popups.iter().any(|popup| popup == target_id) {
                rules.popups.push(target_id.to_owned());
            }
        }
    }

    client.share_guard_route(event.session_id.as_deref(), child)?;
    let held_back = if target_type == "worker" {
        // A dedicated worker has no `Fetch` domain. The browser reports its requests on the
        // session of the frame that started it.
        client.target_set_auto_attach(Some(child)).await
    } else {
        hold_back_requests(client, Some(child)).await
    };
    match held_back {
        Ok(()) => client.runtime_run_if_waiting(Some(child)).await,
        Err(error @ BrowserError::ConnectionLost(_)) => Err(error),
        // It was not told to run, so it sends nothing.
        Err(_) => client.target_post_close(target_id).await,
    }
}
