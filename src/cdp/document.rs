//! The accessibility tree, DOM nodes and script evaluation.

use serde_json::{Value, json};

use crate::{
    aria::{AriaElementBox, MAX_TREE_NODES, RawCdpAxNode},
    cdp::{
        client::CdpClient,
        payload::{CdpEvalResult, CdpRemoteObject},
    },
    error::BrowserError,
};

impl CdpClient {
    /// `Accessibility.getFullAXTree` -> returns flat vector of [`RawCdpAxNode`]s.
    ///
    /// Returns at most one node more than a snapshot reads, which shows that some are missing.
    pub async fn accessibility_get_full_ax_tree(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<RawCdpAxNode>, BrowserError> {
        let mut res = self
            .send_command("Accessibility.getFullAXTree", json!({}), session_id)
            .await?;
        let mut nodes_val = res
            .get_mut("nodes")
            .map_or_else(|| Value::Array(Vec::new()), Value::take);
        if let Value::Array(nodes) = &mut nodes_val {
            nodes.truncate(MAX_TREE_NODES.saturating_add(1));
        }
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

    /// `DOM.scrollIntoViewIfNeeded` by `backendNodeId`, so that a click can reach the element.
    pub(crate) async fn dom_scroll_into_view(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
    ) -> Result<(), BrowserError> {
        match self
            .send_command(
                "DOM.scrollIntoViewIfNeeded",
                json!({ "backendNodeId": backend_node_id }),
                session_id,
            )
            .await
        {
            // An element without a layout cannot be scrolled to. It has no box either, which the
            // caller finds out next.
            Ok(_) | Err(BrowserError::CdpProtocol { .. }) => Ok(()),
            Err(error) => Err(error),
        }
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
}
