//! Commands that hold back the requests of a page until they are checked.

use serde_json::json;

use crate::{cdp::client::CdpClient, error::BrowserError};

impl CdpClient {
    /// `Fetch.enable`: pause every request of the session, and every redirect of one, before it is
    /// sent. Each pause is reported as `Fetch.requestPaused`.
    pub(crate) async fn fetch_enable(&self, session_id: Option<&str>) -> Result<(), BrowserError> {
        self.send_command(
            "Fetch.enable",
            json!({ "patterns": [{ "urlPattern": "*", "requestStage": "Request" }] }),
            session_id,
        )
        .await?;
        Ok(())
    }

    /// `Fetch.continueRequest`: send a paused request.
    pub(crate) async fn fetch_continue_request(
        &self,
        session_id: Option<&str>,
        request_id: &str,
    ) -> Result<(), BrowserError> {
        self.post_command(
            "Fetch.continueRequest",
            json!({ "requestId": request_id }),
            session_id,
        )
        .await
    }

    /// `Fetch.failRequest`: end a paused request without sending it.
    pub(crate) async fn fetch_fail_request(
        &self,
        session_id: Option<&str>,
        request_id: &str,
    ) -> Result<(), BrowserError> {
        self.post_command(
            "Fetch.failRequest",
            json!({ "requestId": request_id, "errorReason": "BlockedByClient" }),
            session_id,
        )
        .await
    }

    /// `Target.setAutoAttach`: attach to the frames, workers and windows that the page creates.
    /// They stay paused until [`Self::runtime_run_if_waiting`]. Each one is reported as
    /// `Target.attachedToTarget`.
    pub(crate) async fn target_set_auto_attach(
        &self,
        session_id: Option<&str>,
    ) -> Result<(), BrowserError> {
        self.send_command(
            "Target.setAutoAttach",
            json!({ "autoAttach": true, "waitForDebuggerOnStart": true, "flatten": true }),
            session_id,
        )
        .await?;
        Ok(())
    }

    /// `Runtime.runIfWaitingForDebugger`: let an auto-attached target start.
    pub(crate) async fn runtime_run_if_waiting(
        &self,
        session_id: Option<&str>,
    ) -> Result<(), BrowserError> {
        self.post_command("Runtime.runIfWaitingForDebugger", json!({}), session_id)
            .await
    }

    /// `Target.closeTarget` without waiting for the browser to confirm it.
    pub(crate) async fn target_post_close(&self, target_id: &str) -> Result<(), BrowserError> {
        self.post_command("Target.closeTarget", json!({ "targetId": target_id }), None)
            .await
    }
}
