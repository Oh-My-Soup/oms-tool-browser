//! Rich CDP interaction actions and selectors: hover, drag, scroll, `select_option`,
//! `set_checked`, and workspace-confined `upload_file`.

use oms_contracts::CapabilitySpec;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::BrowserSupervisor;
use crate::{
    aria::AriaElementBox,
    browser::{
        tab::{PageAccess, normalize_tab_name},
        viewport::validate_viewport_point,
    },
    error::BrowserError,
    path_confinement::resolve_confined_upload_files,
    selectors::{
        BrowserSelector, ISOLATED_FIND_NODE_HANDLE_FN, ISOLATED_LOCATE_ELEMENT_FN,
        ISOLATED_SELECT_OPTION_FN, ISOLATED_SET_CHECKED_FN, parse_browser_selector,
    },
};

/// Hard magnitude bound on mouse wheel scroll deltas (`CS-37`).
const MAX_SCROLL_DELTA: f64 = 100_000.0;

/// Target endpoint for a [`BrowserSupervisor::drag`] operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum DragTarget {
    Selector(String),
    Point { x: f64, y: f64 },
}

/// Criteria for selecting option(s) on a `<select>` control.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SelectOptionCriteria {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub values: Option<Vec<String>>,
}

#[derive(Debug, Deserialize)]
pub(super) struct LocatedElement {
    pub(super) found: bool,
    #[serde(default)]
    pub(super) visible: bool,
    #[serde(default)]
    pub(super) x: f64,
    #[serde(default)]
    pub(super) y: f64,
    #[serde(default)]
    pub(super) width: f64,
    #[serde(default)]
    pub(super) height: f64,
    #[serde(default)]
    pub(super) rects: Vec<AriaElementBox>,
    #[serde(default)]
    pub(super) reason: Option<String>,
}

enum ResolvedNodeRef {
    BackendNode(i64),
    ObjectId(String),
}

impl BrowserSupervisor {
    /// Locate a rich selector (non-ARIA-ref) inside the isolated world.
    pub(super) async fn locate_rich_selector(
        access: &PageAccess,
        selector: &BrowserSelector,
        scroll_into_view: bool,
    ) -> Result<LocatedElement, BrowserError> {
        let reply = access
            .client
            .call_in_isolated_world(
                access.session_id.as_deref(),
                ISOLATED_LOCATE_ELEMENT_FN,
                vec![
                    serde_json::to_value(selector).map_err(|error| {
                        BrowserError::InvalidArgument(format!("invalid selector: {error}"))
                    })?,
                    json!({ "scrollIntoView": scroll_into_view }),
                ],
                true,
            )
            .await?;
        let val = reply
            .pointer("/result/value")
            .cloned()
            .unwrap_or_else(|| json!({ "found": false }));
        serde_json::from_value(val).map_err(|error| BrowserError::CdpProtocol {
            code: None,
            message: format!("malformed isolated selector resolution response: {error}"),
        })
    }

    /// Resolve an ARIA ref OR rich selector (`css=`, `role=`, `text=`, `iframe >> ...`) into
    /// `(label, x, y)` inside the active viewport.
    pub(super) async fn resolve_target_point(
        &mut self,
        tab_name: &str,
        raw_selector: &str,
        granted_caps: &[CapabilitySpec],
        access: &mut PageAccess,
    ) -> Result<(String, f64, f64), BrowserError> {
        let parsed = parse_browser_selector(raw_selector)?;
        match parsed {
            BrowserSelector::AriaRef { aria_ref } => {
                let (target, x, y) = self
                    .resolve_ref_click_point(tab_name, &aria_ref, granted_caps, access)
                    .await?;
                Ok((target.aria_ref, x, y))
            }
            other => {
                let viewport = self
                    .tabs
                    .get(tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.to_owned(),
                    })?
                    .viewport;
                let located = Self::locate_rich_selector(access, &other, true).await?;
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                if !located.found {
                    let detail = located
                        .reason
                        .unwrap_or_else(|| "no matching element found".to_owned());
                    return Err(BrowserError::InvalidArgument(format!(
                        "selector `{raw_selector}` did not match: {detail}"
                    )));
                }
                if !located.visible {
                    return Err(BrowserError::InvalidArgument(format!(
                        "selector `{raw_selector}` is not visible"
                    )));
                }
                let elem_box = AriaElementBox {
                    x: located.x,
                    y: located.y,
                    width: located.width,
                    height: located.height,
                };
                let mut points: Vec<(f64, f64)> = located
                    .rects
                    .iter()
                    .filter_map(|piece| piece.click_point(viewport.width, viewport.height))
                    .collect();
                if points.is_empty() {
                    if let Some(center) = elem_box.click_point(viewport.width, viewport.height) {
                        points.push(center);
                    }
                }
                let Some(&first) = points.first() else {
                    return Err(BrowserError::InvalidArgument(format!(
                        "selector `{raw_selector}` is not visible inside viewport"
                    )));
                };
                let reached = access
                    .client
                    .dom_first_reached_selector_point(access.session_id.as_deref(), &other, &points)
                    .await?;
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                let (x, y) = match reached {
                    Ok(point) => point,
                    Err(tag) => {
                        let (first_x, first_y) = first;
                        return Err(BrowserError::InvalidArgument(format!(
                            "selector `{raw_selector}` was not clicked: it is covered or cut off at ({first_x}, {first_y}), where the page shows `{tag}`"
                        )));
                    }
                };
                Ok((raw_selector.trim().to_owned(), x, y))
            }
        }
    }

    /// Resolve a selector into its visible bounding box (for element screenshots).
    pub(super) async fn resolve_selector_box(
        &mut self,
        tab_name: &str,
        raw_selector: &str,
        granted_caps: &[CapabilitySpec],
        access: &mut PageAccess,
    ) -> Result<AriaElementBox, BrowserError> {
        let parsed = parse_browser_selector(raw_selector)?;
        match parsed {
            BrowserSelector::AriaRef { aria_ref } => {
                let target = self
                    .tabs
                    .get(tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.to_owned(),
                    })?
                    .aria_refs
                    .get(&aria_ref)
                    .cloned()
                    .ok_or_else(|| BrowserError::StaleAriaRef {
                        aria_ref: aria_ref.clone(),
                    })?;
                let pieces = match target.backend_node_id {
                    Some(bid) => {
                        access
                            .client
                            .dom_scroll_into_view(access.session_id.as_deref(), bid)
                            .await?;
                        access
                            .client
                            .dom_get_content_quads(access.session_id.as_deref(), bid)
                            .await?
                    }
                    None => target.bounds.into_iter().collect(),
                };
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                pieces.into_iter().next().ok_or_else(|| {
                    BrowserError::InvalidArgument(format!(
                        "`{aria_ref}` has no visible layout box to screenshot"
                    ))
                })
            }
            other => {
                let located = Self::locate_rich_selector(access, &other, true).await?;
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                if !located.found
                    || !located.visible
                    || located.width <= 0.0
                    || located.height <= 0.0
                {
                    return Err(BrowserError::InvalidArgument(format!(
                        "selector `{raw_selector}` has no visible layout box"
                    )));
                }
                Ok(AriaElementBox {
                    x: located.x,
                    y: located.y,
                    width: located.width,
                    height: located.height,
                })
            }
        }
    }

    /// Resolve an ARIA ref or rich selector into a live CDP node reference (`backendNodeId` or `objectId`).
    async fn resolve_node_handle(
        &mut self,
        tab_name: &str,
        raw_selector: &str,
        granted_caps: &[CapabilitySpec],
        access: &mut PageAccess,
    ) -> Result<ResolvedNodeRef, BrowserError> {
        let parsed = parse_browser_selector(raw_selector)?;
        match parsed {
            BrowserSelector::AriaRef { aria_ref } => {
                let target = self
                    .tabs
                    .get(tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.to_owned(),
                    })?
                    .aria_refs
                    .get(&aria_ref)
                    .cloned()
                    .ok_or_else(|| BrowserError::StaleAriaRef {
                        aria_ref: aria_ref.clone(),
                    })?;
                let bid = target.backend_node_id.ok_or_else(|| {
                    BrowserError::InvalidArgument(format!(
                        "`{aria_ref}` does not carry a DOM backendNodeId"
                    ))
                })?;
                Ok(ResolvedNodeRef::BackendNode(bid))
            }
            other => {
                let reply = access
                    .client
                    .call_in_isolated_world(
                        access.session_id.as_deref(),
                        ISOLATED_FIND_NODE_HANDLE_FN,
                        vec![serde_json::to_value(&other).map_err(|error| {
                            BrowserError::InvalidArgument(format!("invalid selector: {error}"))
                        })?],
                        false,
                    )
                    .await?;
                self.check_page_origin(tab_name, granted_caps, access)
                    .await?;
                let object_id = reply
                    .pointer("/result/objectId")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                    .ok_or_else(|| {
                        BrowserError::InvalidArgument(format!(
                            "selector `{raw_selector}` matched no DOM element"
                        ))
                    })?;
                Ok(ResolvedNodeRef::ObjectId(object_id))
            }
        }
    }

    /// Click an element located by a rich selector (`css=`, `role=`, `text=`, `iframe >> ...`).
    pub async fn click_selector(
        &mut self,
        name: Option<&str>,
        selector: &str,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (label, x, y) = self
            .resolve_target_point(&tab_name, selector, granted_caps, &mut access)
            .await?;
        access
            .client
            .dispatch_left_click(access.session_id.as_deref(), x, y)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "selector": label,
            "x": x,
            "y": y,
        }))
    }

    /// Move pointer (`mouseMoved`) over an element (`selector`/`ref`) or `(x, y)` coordinates.
    pub async fn hover(
        &mut self,
        name: Option<&str>,
        selector: Option<&str>,
        coords: Option<(f64, f64)>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let (label, x, y) = match (selector, coords) {
            (Some(sel), _) => {
                self.resolve_target_point(&tab_name, sel, granted_caps, &mut access)
                    .await?
            }
            (None, Some((x, y))) => {
                let viewport = self
                    .tabs
                    .get(&tab_name)
                    .ok_or_else(|| BrowserError::TabNotFound {
                        tab_name: tab_name.clone(),
                    })?
                    .viewport;
                validate_viewport_point(x, y, viewport)?;
                ("coordinates".to_owned(), x, y)
            }
            (None, None) => {
                return Err(BrowserError::InvalidArgument(
                    "`hover` requires `selector`/`ref` or `x` and `y` coordinates".to_owned(),
                ));
            }
        };
        access
            .client
            .dispatch_hover(access.session_id.as_deref(), x, y)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "target": label,
            "x": x,
            "y": y,
        }))
    }

    /// Drag from `source` to `destination` (selectors/refs or viewport points) in `steps` increments.
    pub async fn drag(
        &mut self,
        name: Option<&str>,
        source: DragTarget,
        destination: DragTarget,
        steps: Option<u8>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let viewport = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?
            .viewport;
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;

        let (from_x, from_y) = match source {
            DragTarget::Selector(sel) => {
                let (_, x, y) = self
                    .resolve_target_point(&tab_name, &sel, granted_caps, &mut access)
                    .await?;
                (x, y)
            }
            DragTarget::Point { x, y } => {
                validate_viewport_point(x, y, viewport)?;
                (x, y)
            }
        };
        let (to_x, to_y) = match destination {
            DragTarget::Selector(sel) => {
                let (_, x, y) = self
                    .resolve_target_point(&tab_name, &sel, granted_caps, &mut access)
                    .await?;
                (x, y)
            }
            DragTarget::Point { x, y } => {
                validate_viewport_point(x, y, viewport)?;
                (x, y)
            }
        };

        let effective_steps = steps.unwrap_or(10).clamp(1, 50);
        access
            .client
            .dispatch_drag(
                access.session_id.as_deref(),
                from_x,
                from_y,
                to_x,
                to_y,
                effective_steps,
            )
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "from": { "x": from_x, "y": from_y },
            "to": { "x": to_x, "y": to_y },
            "steps": effective_steps,
        }))
    }

    /// Scroll an element into view (`selector`/`ref`) OR dispatch a wheel scroll by `(delta_x, delta_y)`.
    pub async fn scroll(
        &mut self,
        name: Option<&str>,
        selector: Option<&str>,
        delta_x: f64,
        delta_y: f64,
        coords: Option<(f64, f64)>,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if !delta_x.is_finite()
            || !delta_y.is_finite()
            || delta_x.abs() > MAX_SCROLL_DELTA
            || delta_y.abs() > MAX_SCROLL_DELTA
        {
            return Err(BrowserError::InvalidArgument(format!(
                "scroll deltas ({delta_x}, {delta_y}) must be finite and within ±{MAX_SCROLL_DELTA}"
            )));
        }
        let tab_name = normalize_tab_name(name);
        let viewport = self
            .tabs
            .get(&tab_name)
            .ok_or_else(|| BrowserError::TabNotFound {
                tab_name: tab_name.clone(),
            })?
            .viewport;
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;

        let (x, y) = if let Some(raw_sel) = selector {
            let parsed = parse_browser_selector(raw_sel)?;
            match parsed {
                BrowserSelector::AriaRef { aria_ref } => {
                    let target = self
                        .tabs
                        .get(&tab_name)
                        .ok_or_else(|| BrowserError::TabNotFound {
                            tab_name: tab_name.clone(),
                        })?
                        .aria_refs
                        .get(&aria_ref)
                        .cloned()
                        .ok_or_else(|| BrowserError::StaleAriaRef {
                            aria_ref: aria_ref.clone(),
                        })?;
                    if let Some(bid) = target.backend_node_id {
                        access
                            .client
                            .dom_scroll_into_view(access.session_id.as_deref(), bid)
                            .await?;
                    }
                    self.check_page_origin(&tab_name, granted_caps, &mut access)
                        .await?;
                    if delta_x == 0.0 && delta_y == 0.0 {
                        return Ok(json!({
                            "tab": tab_name,
                            "scrolled_into_view": aria_ref,
                        }));
                    }
                    (
                        f64::from(viewport.width) * 0.5,
                        f64::from(viewport.height) * 0.5,
                    )
                }
                other => {
                    let located = Self::locate_rich_selector(&access, &other, true).await?;
                    self.check_page_origin(&tab_name, granted_caps, &mut access)
                        .await?;
                    if !located.found {
                        return Err(BrowserError::InvalidArgument(format!(
                            "selector `{raw_sel}` matched no element to scroll"
                        )));
                    }
                    if delta_x == 0.0 && delta_y == 0.0 {
                        return Ok(json!({
                            "tab": tab_name,
                            "scrolled_into_view": raw_sel,
                        }));
                    }
                    let center_x = (located.x + located.width * 0.5)
                        .clamp(0.0, f64::from(viewport.width.saturating_sub(1)));
                    let center_y = (located.y + located.height * 0.5)
                        .clamp(0.0, f64::from(viewport.height.saturating_sub(1)));
                    (center_x, center_y)
                }
            }
        } else if let Some((px, py)) = coords {
            validate_viewport_point(px, py, viewport)?;
            (px, py)
        } else {
            (
                f64::from(viewport.width) * 0.5,
                f64::from(viewport.height) * 0.5,
            )
        };

        access
            .client
            .dispatch_scroll(access.session_id.as_deref(), x, y, delta_x, delta_y)
            .await?;
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "x": x,
            "y": y,
            "delta_x": delta_x,
            "delta_y": delta_y,
        }))
    }

    /// Select option(s) on a `<select>` element by value, label, index, or value list.
    pub async fn select_option(
        &mut self,
        name: Option<&str>,
        selector: &str,
        criteria: SelectOptionCriteria,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        if criteria.value.is_none()
            && criteria.label.is_none()
            && criteria.index.is_none()
            && criteria.values.is_none()
        {
            return Err(BrowserError::InvalidArgument(
                "`select_option` requires `value`, `label`, `index`, or `values`".to_owned(),
            ));
        }
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let handle = self
            .resolve_node_handle(&tab_name, selector, granted_caps, &mut access)
            .await?;
        let arg = serde_json::to_value(&criteria).map_err(|error| {
            BrowserError::InvalidArgument(format!("invalid select_option criteria: {error}"))
        })?;
        let reply = match handle {
            ResolvedNodeRef::BackendNode(bid) => {
                access
                    .client
                    .call_function_on_backend_node(
                        access.session_id.as_deref(),
                        bid,
                        ISOLATED_SELECT_OPTION_FN,
                        vec![arg],
                        true,
                    )
                    .await?
            }
            ResolvedNodeRef::ObjectId(oid) => {
                access
                    .client
                    .call_function_on_object(
                        access.session_id.as_deref(),
                        &oid,
                        ISOLATED_SELECT_OPTION_FN,
                        vec![arg],
                        true,
                    )
                    .await?
            }
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let res = reply
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null);
        if res.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("select_option failed");
            return Err(BrowserError::InvalidArgument(reason.to_owned()));
        }
        Ok(json!({
            "tab": tab_name,
            "selector": selector,
            "selected": res.get("selected").cloned().unwrap_or_else(|| json!([])),
        }))
    }

    /// Set a checkbox, radio, or ARIA switch control to `checked` (`true` or `false`).
    pub async fn set_checked(
        &mut self,
        name: Option<&str>,
        selector: &str,
        checked: bool,
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let handle = self
            .resolve_node_handle(&tab_name, selector, granted_caps, &mut access)
            .await?;
        let reply = match handle {
            ResolvedNodeRef::BackendNode(bid) => {
                access
                    .client
                    .call_function_on_backend_node(
                        access.session_id.as_deref(),
                        bid,
                        ISOLATED_SET_CHECKED_FN,
                        vec![json!(checked)],
                        true,
                    )
                    .await?
            }
            ResolvedNodeRef::ObjectId(oid) => {
                access
                    .client
                    .call_function_on_object(
                        access.session_id.as_deref(),
                        &oid,
                        ISOLATED_SET_CHECKED_FN,
                        vec![json!(checked)],
                        true,
                    )
                    .await?
            }
        };
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        let res = reply
            .pointer("/result/value")
            .cloned()
            .unwrap_or(Value::Null);
        if res.get("ok").and_then(Value::as_bool) != Some(true) {
            let reason = res
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("set_checked failed");
            return Err(BrowserError::InvalidArgument(reason.to_owned()));
        }
        Ok(json!({
            "tab": tab_name,
            "selector": selector,
            "checked": res.get("checked").and_then(Value::as_bool).unwrap_or(checked),
            "changed": res.get("changed").and_then(Value::as_bool).unwrap_or(false),
        }))
    }

    /// Attach workspace-confined local file(s) to an `<input type="file">` via `DOM.setFileInputFiles`.
    pub async fn upload_file(
        &mut self,
        name: Option<&str>,
        selector: &str,
        files: &[String],
        granted_caps: &[CapabilitySpec],
    ) -> Result<Value, BrowserError> {
        let workspace_root = self.workspace_root()?.to_path_buf();
        let confined_paths = resolve_confined_upload_files(&workspace_root, files)?;
        let path_strings: Vec<String> = confined_paths
            .iter()
            .map(|path| path.display().to_string())
            .collect();

        let tab_name = normalize_tab_name(name);
        let mut access = self.begin_page_access(&tab_name, granted_caps).await?;
        let handle = self
            .resolve_node_handle(&tab_name, selector, granted_caps, &mut access)
            .await?;
        match handle {
            ResolvedNodeRef::BackendNode(bid) => {
                access
                    .client
                    .dom_set_file_input_files(
                        access.session_id.as_deref(),
                        Some(bid),
                        None,
                        &path_strings,
                    )
                    .await?;
            }
            ResolvedNodeRef::ObjectId(oid) => {
                access
                    .client
                    .dom_set_file_input_files(
                        access.session_id.as_deref(),
                        None,
                        Some(&oid),
                        &path_strings,
                    )
                    .await?;
            }
        }
        self.check_page_origin(&tab_name, granted_caps, &mut access)
            .await?;
        Ok(json!({
            "tab": tab_name,
            "selector": selector,
            "uploaded_files": path_strings,
        }))
    }
}
