//! The accessibility tree, DOM nodes and script evaluation.

use serde_json::{Value, json};

use crate::{
    aria::{AriaElementBox, RawCdpAxNode},
    cdp::{
        client::CdpClient,
        payload::{CdpEvalResult, CdpRemoteObject},
    },
    error::BrowserError,
    selectors::{BrowserSelector, ISOLATED_SELECTOR_HIT_TEST_FN},
};

/// Runs on the target of a click, with points in the viewport. Returns the index of the first point
/// where a click reaches the target. Without one it returns the tag of the element that is at the
/// first point.
const HIT_TEST: &str = r#"function (points) {
  // A text or a pseudo-element cannot be hit itself, the element it belongs to is.
  const isElement = this.nodeType === 1 && !this.nodeName.startsWith("::");
  const target = isElement ? this : (this.element ?? this.parentNode);
  const root = target.getRootNode();
  // Text in a slot counts as its host, which is also around the target. What shows it comes next.
  const hosts = [];
  for (let { host } = root; host; { host } = host.getRootNode()) hosts.push(host);
  const hitAt = ([x, y]) =>
    root.elementsFromPoint(x, y).find((element) => !hosts.includes(element));
  // Look down from the target: an element does not tell which closed shadow root shows it.
  const holds = (node, hit) =>
    node.contains(hit) ||
    [node, ...(node.querySelectorAll?.("slot") ?? [])].some((slot) =>
      slot.assignedNodes?.().some((assigned) => holds(assigned, hit)),
    );
  // A click on a label goes to its control, except on a link or another control in the label.
  const labels = [...(target.labels ?? [])];
  const controls = "label, a[href], button, input, select, textarea";
  const reached = points.findIndex((point) => {
    const hit = hitAt(point);
    return hit && (holds(target, hit) || labels.includes(hit.closest(controls)));
  });
  if (reached >= 0) return reached;
  const hit = hitAt(points[0]);
  if (!hit) return "nothing";
  const attributes = ["id", "class"]
    .filter((name) => hit.hasAttribute(name))
    .map((name) => ` ${name}="${hit.getAttribute(name)}"`);
  return `<${hit.localName}${attributes.join("")}>`.slice(0, 120).replace(/[^ -~]/g, "?");
}"#;

impl CdpClient {
    /// `Accessibility.getFullAXTree` -> returns flat vector of [`RawCdpAxNode`]s.
    pub async fn accessibility_get_full_ax_tree(
        &self,
        session_id: Option<&str>,
    ) -> Result<Vec<RawCdpAxNode>, BrowserError> {
        let mut res = self
            .send_command("Accessibility.getFullAXTree", json!({}), session_id)
            .await?;
        let nodes_val = res
            .get_mut("nodes")
            .map_or_else(|| Value::Array(Vec::new()), Value::take);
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

    /// The first of `points` where a click reaches `backend_node_id`, a part of it or its label.
    /// Without one it is the tag of the element that is at the first point.
    pub(crate) async fn dom_first_reached_point(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
        points: &[(f64, f64)],
    ) -> Result<Result<(f64, f64), String>, BrowserError> {
        // Scripts of the page cannot change the functions of an isolated world. The browser makes
        // only one with this name for each document.
        let frame_id = self.page_main_frame_id(session_id).await?;
        let world = self
            .send_command(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": "oms-tool-browser" }),
                session_id,
            )
            .await?;
        let node = self
            .send_command(
                "DOM.resolveNode",
                json!({
                    "backendNodeId": backend_node_id,
                    "executionContextId": world.get("executionContextId"),
                }),
                session_id,
            )
            .await?;
        let reply = self
            .send_command(
                "Runtime.callFunctionOn",
                json!({
                    "objectId": node.pointer("/object/objectId"),
                    "functionDeclaration": HIT_TEST,
                    "arguments": [{ "value": points }],
                    "returnByValue": true,
                    "silent": true,
                }),
                session_id,
            )
            .await?;
        parse_hit_test_reply(&reply, points)
    }

    /// Verify via isolated-world `elementsFromPoint` that a click at one of `points` reaches the
    /// resolved rich selector (and every ancestor iframe boundary) without being occluded or cut off.
    pub(crate) async fn dom_first_reached_selector_point(
        &self,
        session_id: Option<&str>,
        selector: &BrowserSelector,
        points: &[(f64, f64)],
    ) -> Result<Result<(f64, f64), String>, BrowserError> {
        let selector_val = serde_json::to_value(selector)
            .map_err(|error| BrowserError::InvalidArgument(format!("invalid selector: {error}")))?;
        let reply = self
            .call_in_isolated_world(
                session_id,
                ISOLATED_SELECTOR_HIT_TEST_FN,
                vec![selector_val, json!(points)],
                true,
            )
            .await?;
        parse_hit_test_reply(&reply, points)
    }

    /// Resolve the document root node inside the `oms-tool-browser` isolated world and run a
    /// static `functionDeclaration` with structured JSON arguments (never touches `Runtime.evaluate`).
    pub(crate) async fn call_in_isolated_world(
        &self,
        session_id: Option<&str>,
        function_declaration: &str,
        args: Vec<Value>,
        return_by_value: bool,
    ) -> Result<Value, BrowserError> {
        let frame_id = self.page_main_frame_id(session_id).await?;
        let world = self
            .send_command(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": "oms-tool-browser" }),
                session_id,
            )
            .await?;
        let doc = self
            .send_command("DOM.getDocument", json!({ "depth": 0 }), session_id)
            .await?;
        let mut resolve_params = serde_json::Map::new();
        if let Some(backend_id) = doc.pointer("/root/backendNodeId").and_then(Value::as_i64) {
            resolve_params.insert("backendNodeId".to_owned(), json!(backend_id));
        } else if let Some(node_id) = doc.pointer("/root/nodeId").and_then(Value::as_i64) {
            resolve_params.insert("nodeId".to_owned(), json!(node_id));
        }
        if let Some(ctx_id) = world.get("executionContextId") {
            resolve_params.insert("executionContextId".to_owned(), ctx_id.clone());
        }
        let node = self
            .send_command("DOM.resolveNode", Value::Object(resolve_params), session_id)
            .await?;
        let object_id = node
            .pointer("/object/objectId")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "DOM.resolveNode did not return an isolated-world document objectId"
                    .to_owned(),
            })?;
        self.call_function_on_object(
            session_id,
            object_id,
            function_declaration,
            args,
            return_by_value,
        )
        .await
    }

    /// Run a static `functionDeclaration` on an already-resolved CDP `objectId`.
    pub(crate) async fn call_function_on_object(
        &self,
        session_id: Option<&str>,
        object_id: &str,
        function_declaration: &str,
        args: Vec<Value>,
        return_by_value: bool,
    ) -> Result<Value, BrowserError> {
        let wire_args: Vec<Value> = args
            .into_iter()
            .map(|val| json!({ "value": val }))
            .collect();
        self.send_command(
            "Runtime.callFunctionOn",
            json!({
                "objectId": object_id,
                "functionDeclaration": function_declaration,
                "arguments": wire_args,
                "returnByValue": return_by_value,
                "awaitPromise": true,
                "silent": true,
            }),
            session_id,
        )
        .await
    }

    /// Resolve a `backendNodeId` inside the isolated world and invoke `function_declaration` on it.
    pub(crate) async fn call_function_on_backend_node(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
        function_declaration: &str,
        args: Vec<Value>,
        return_by_value: bool,
    ) -> Result<Value, BrowserError> {
        let frame_id = self.page_main_frame_id(session_id).await?;
        let world = self
            .send_command(
                "Page.createIsolatedWorld",
                json!({ "frameId": frame_id, "worldName": "oms-tool-browser" }),
                session_id,
            )
            .await?;
        let node = self
            .send_command(
                "DOM.resolveNode",
                json!({
                    "backendNodeId": backend_node_id,
                    "executionContextId": world.get("executionContextId"),
                }),
                session_id,
            )
            .await?;
        let object_id = node
            .pointer("/object/objectId")
            .and_then(Value::as_str)
            .ok_or_else(|| BrowserError::CdpProtocol {
                code: None,
                message: "DOM.resolveNode did not return an objectId".to_owned(),
            })?;
        self.call_function_on_object(
            session_id,
            object_id,
            function_declaration,
            args,
            return_by_value,
        )
        .await
    }

    /// `DOM.setFileInputFiles` attaching workspace-confined local files to an `<input type="file">`.
    pub async fn dom_set_file_input_files(
        &self,
        session_id: Option<&str>,
        backend_node_id: Option<i64>,
        object_id: Option<&str>,
        files: &[String],
    ) -> Result<(), BrowserError> {
        let mut params = serde_json::Map::new();
        params.insert("files".to_owned(), json!(files));
        if let Some(bid) = backend_node_id {
            params.insert("backendNodeId".to_owned(), json!(bid));
        }
        if let Some(oid) = object_id {
            params.insert("objectId".to_owned(), json!(oid));
        }
        let _ = self
            .send_command("DOM.setFileInputFiles", Value::Object(params), session_id)
            .await?;
        Ok(())
    }

    /// `DOM.getContentQuads` by `backendNodeId` -> the box of each piece of the element that has a
    /// size. A link has one piece for each line that it is on.
    pub(crate) async fn dom_get_content_quads(
        &self,
        session_id: Option<&str>,
        backend_node_id: i64,
    ) -> Result<Vec<AriaElementBox>, BrowserError> {
        match self
            .send_command(
                "DOM.getContentQuads",
                json!({ "backendNodeId": backend_node_id }),
                session_id,
            )
            .await
        {
            Ok(reply) => Ok(boxes_with_size(&reply)),
            // An element without a layout has no quads.
            Err(BrowserError::CdpProtocol { .. }) => Ok(Vec::new()),
            Err(error) => Err(error),
        }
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
                    .or_else(|| ed.pointer("/exception/value"))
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

fn parse_hit_test_reply(
    reply: &Value,
    points: &[(f64, f64)],
) -> Result<Result<(f64, f64), String>, BrowserError> {
    let reached = reply.pointer("/result/value");
    if let Some(tag) = reached.and_then(Value::as_str) {
        return Ok(Err(tag.to_owned()));
    }
    reached
        .and_then(Value::as_u64)
        .and_then(|index| usize::try_from(index).ok())
        .and_then(|index| points.get(index))
        .map(|point| Ok(*point))
        .ok_or_else(|| BrowserError::CdpProtocol {
            code: None,
            message: "could not check which element a click reaches".to_owned(),
        })
}

/// The box around each quad of a `DOM.getContentQuads` reply, without the empty ones.
fn boxes_with_size(reply: &Value) -> Vec<AriaElementBox> {
    let quads = reply.get("quads").and_then(Value::as_array);
    quads
        .into_iter()
        .flatten()
        .filter_map(|quad| {
            let [x1, y1, x2, y2, x3, y3, x4, y4] = quad.as_array()?.as_slice() else {
                return None;
            };
            let xs = [x1, x2, x3, x4].map(|point| point.as_f64().unwrap_or(0.0));
            let ys = [y1, y2, y3, y4].map(|point| point.as_f64().unwrap_or(0.0));
            let min_x = xs.into_iter().fold(f64::INFINITY, f64::min);
            let max_x = xs.into_iter().fold(f64::NEG_INFINITY, f64::max);
            let min_y = ys.into_iter().fold(f64::INFINITY, f64::min);
            let max_y = ys.into_iter().fold(f64::NEG_INFINITY, f64::max);
            (min_x < max_x && min_y < max_y).then_some(AriaElementBox {
                x: min_x,
                y: min_y,
                width: max_x - min_x,
                height: max_y - min_y,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pieces_without_size_have_no_box() {
        let quad = |width: f64, height: f64| {
            let (right, bottom) = (10.0 + width, 20.0 + height);
            json!([10.0, 20.0, right, 20.0, right, bottom, 10.0, bottom])
        };
        let reply = json!({
            "quads": [quad(0.0, 0.0), quad(0.0, 40.0), quad(30.0, 40.0), quad(30.0, 0.0)],
        });
        assert_eq!(
            boxes_with_size(&reply),
            [AriaElementBox {
                x: 10.0,
                y: 20.0,
                width: 30.0,
                height: 40.0,
            }]
        );
    }
}
