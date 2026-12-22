//! Commands of the `Target` domain.

use serde_json::{Value, json};

use crate::{
    cdp::{client::CdpClient, payload::CdpTargetInfo},
    error::BrowserError,
};

impl CdpClient {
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
}
