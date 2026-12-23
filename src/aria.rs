//! CDP `Accessibility.getFullAXTree` -> hierarchical ARIA YAML/markdown compiler,
//! deterministic `[ref=e1]` interactive handle allocator, ref selector parser, and
//! readable text summary extractor (faithful to upstream `browser/snapshot-plus.ts`
//! and `browser/aria/aria-snapshot.ts`).

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};

/// Most text of a page that one result carries, for each kind of text. The page decides how much it
/// has, and all of a result goes to the model.
pub(crate) const MAX_PAGE_TEXT_BYTES: usize = 128 * 1024;

/// Deepest nesting of elements that a snapshot follows. A script can nest elements without end, and
/// each level needs a call on the stack.
const MAX_TREE_DEPTH: usize = 256;

/// Most elements that a snapshot has, and so the most handles that a tab keeps. These are the first
/// ones of the page. The text of a result is full long before that.
const MAX_TREE_NODES: usize = 50_000;

/// Interactive ARIA roles that receive deterministic `[ref=eN]` handles (parity with upstream `INTERACTIVE_ROLES`).
pub const INTERACTIVE_ARIA_ROLES: &[&str] = &[
    "button",
    "link",
    "textbox",
    "combobox",
    "listbox",
    "checkbox",
    "radio",
    "tab",
    "menuitem",
    "menuitemcheckbox",
    "menuitemradio",
    "slider",
    "switch",
    "option",
    "spinbutton",
    "searchbox",
];

/// Unnamed structural container roles omitted in `compact` mode when they hold no interactive descendants.
const COMPACT_STRUCTURAL_ROLES: &[&str] = &["generic", "none", "group", "presentation"];

/// Check whether a normalized lowercase ARIA role is an interactive user control.
pub fn is_interactive_aria_role(role: &str) -> bool {
    INTERACTIVE_ARIA_ROLES.contains(&role)
}

/// Recognize an ARIA snapshot ref selector (`"e1"`, `"@e1"`, `"aria-ref=e1"`, `"aria-ref/e1"`,
/// `"ariaref/e1"`, or `"[ref=e1]"`) and return canonical `"e1"`, else `None`.
pub fn parse_aria_ref_selector(selector: &str) -> Option<String> {
    let trimmed = selector.trim();
    let candidate = if let Some(inner) = trimmed
        .strip_prefix("[ref=")
        .and_then(|rest| rest.strip_suffix(']'))
    {
        inner.trim()
    } else if let Some(rest) = trimmed.strip_prefix("aria-ref=") {
        rest.trim()
    } else if let Some(rest) = trimmed.strip_prefix("aria-ref/") {
        rest.trim()
    } else if let Some(rest) = trimmed.strip_prefix("ariaref/") {
        rest.trim()
    } else if let Some(rest) = trimmed.strip_prefix('@') {
        rest.trim()
    } else {
        trimmed
    };

    let digits = candidate.strip_prefix('e')?;
    if !digits.is_empty() && digits.chars().all(|ch| ch.is_ascii_digit()) {
        Some(format!("e{digits}"))
    } else {
        None
    }
}

/// Raw CDP `AXValue` wrapper inside `Accessibility.getFullAXTree`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct RawCdpAxValue {
    #[serde(rename = "type", default)]
    pub value_type: String,
    #[serde(default)]
    pub value: serde_json::Value,
}

impl RawCdpAxValue {
    pub fn as_str(&self) -> Option<String> {
        match &self.value {
            serde_json::Value::String(text) => Some(text.clone()),
            serde_json::Value::Number(number) => Some(number.to_string()),
            serde_json::Value::Bool(flag) => Some(flag.to_string()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.value {
            serde_json::Value::Bool(flag) => Some(*flag),
            serde_json::Value::String(text) if text == "true" => Some(true),
            serde_json::Value::String(text) if text == "false" => Some(false),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match &self.value {
            serde_json::Value::Number(number) => number.as_u64(),
            serde_json::Value::String(text) => text.parse::<u64>().ok(),
            _ => None,
        }
    }
}

/// Raw CDP `AXProperty` entry on an `AXNode`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RawCdpAxProperty {
    pub name: String,
    pub value: RawCdpAxValue,
}

/// Optional bounding box in CSS viewport coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct AriaElementBox {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl AriaElementBox {
    /// Center point `(cx, cy)` inside the element's bounding box.
    pub fn center(&self) -> (f64, f64) {
        (self.x + self.width * 0.5, self.y + self.height * 0.5)
    }

    /// Where to click in a viewport of this size: the center or, if that is outside, the center of
    /// the visible part. `None` if no part is visible.
    pub(crate) fn click_point(&self, width: u32, height: u32) -> Option<(f64, f64)> {
        let (width, height) = (f64::from(width), f64::from(height));
        let (x, y) = self.center();
        if (0.0..width).contains(&x) && (0.0..height).contains(&y) {
            return Some((x, y));
        }
        let (left, top) = (self.x.max(0.0), self.y.max(0.0));
        let right = (self.x + self.width).min(width);
        let bottom = (self.y + self.height).min(height);
        (left < right && top < bottom)
            .then(|| (f64::midpoint(left, right), f64::midpoint(top, bottom)))
    }
}

/// Single node returned by CDP `Accessibility.getFullAXTree`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawCdpAxNode {
    pub node_id: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub ignored: bool,
    #[serde(default)]
    pub role: Option<RawCdpAxValue>,
    #[serde(default)]
    pub name: Option<RawCdpAxValue>,
    #[serde(default)]
    pub description: Option<RawCdpAxValue>,
    #[serde(default)]
    pub value: Option<RawCdpAxValue>,
    #[serde(default)]
    pub properties: Vec<RawCdpAxProperty>,
    #[serde(default)]
    pub child_ids: Vec<String>,
    #[serde(rename = "backendDOMNodeId", default)]
    pub backend_dom_node_id: Option<i64>,
    /// Optional pre-populated bounding box (supported by relay/extensions and mock CDP servers).
    #[serde(default)]
    pub bounds: Option<AriaElementBox>,
}

/// Resolved target metadata bound to a deterministic `[ref=eN]` handle.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AriaRefTarget {
    pub aria_ref: String,
    pub node_id: String,
    pub role: String,
    pub name: String,
    pub value: Option<String>,
    pub backend_node_id: Option<i64>,
    pub bounds: Option<AriaElementBox>,
}

/// Options controlling ARIA snapshot compilation and post-processing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AriaSnapshotOptions {
    /// Keep only interactive controls and the ancestor structural path leading to them.
    pub interactive_only: bool,
    /// Collapse unnamed generic/group structural wrappers that hold no interactive controls.
    pub compact: bool,
    /// Optional maximum depth to render (`None` renders full depth).
    pub max_depth: Option<usize>,
}

/// Compiled hierarchical ARIA node ready for rendering and inspection.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledAriaNode {
    pub node_id: String,
    pub role: String,
    pub name: String,
    pub value: Option<String>,
    pub aria_ref: Option<String>,
    pub attributes: Vec<String>,
    pub backend_node_id: Option<i64>,
    pub bounds: Option<AriaElementBox>,
    pub contains_interactive: bool,
    pub children: Vec<CompiledAriaNode>,
}

/// Output produced by [`compile_aria_snapshot`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CompiledAriaSnapshot {
    /// Hierarchical Playwright/OMS-style ARIA YAML/markdown tree with `[ref=e1]`, `[ref=e2]`, ...
    pub aria_tree: String,
    /// Clean human/model-readable text summary of document headings, content, and interactive controls.
    pub readable_summary: String,
    /// Deterministic map of `"e1" -> AriaRefTarget` valid until the next navigation/snapshot.
    pub refs: BTreeMap<String, AriaRefTarget>,
    /// Total compiled non-ignored ARIA nodes.
    pub node_count: usize,
    /// Number of interactive elements assigned `[ref=eN]` handles.
    pub interactive_count: usize,
    /// Structured root nodes.
    pub roots: Vec<CompiledAriaNode>,
}

fn normalize_cdp_role(raw_role: &str) -> String {
    let lower = raw_role.trim().to_ascii_lowercase();
    match lower.as_str() {
        "rootwebarea" | "webarea" => "document".to_owned(),
        "statictext" => "text".to_owned(),
        "inlinetextbox" => "inlinetextbox".to_owned(),
        "genericcontainer" | "div" | "span" => "generic".to_owned(),
        "textfield" | "input" => "textbox".to_owned(),
        "comboboxgrouping" | "comboboxselect" | "menulistpopup" => "combobox".to_owned(),
        "linebreak" => "linebreak".to_owned(),
        other => other.to_owned(),
    }
}

fn extract_node_attributes(raw: &RawCdpAxNode) -> Vec<String> {
    let mut attrs = Vec::new();
    for prop in &raw.properties {
        match prop.name.as_str() {
            "level" => {
                if let Some(lvl) = prop.value.as_u64() {
                    attrs.push(format!("level={lvl}"));
                }
            }
            "checked" => {
                if let Some(state) = prop.value.as_str() {
                    if state == "true" {
                        attrs.push("checked".to_owned());
                    } else if state == "mixed" {
                        attrs.push("checked=mixed".to_owned());
                    }
                }
            }
            "disabled" => {
                if prop.value.as_bool() == Some(true) {
                    attrs.push("disabled".to_owned());
                }
            }
            "focused" => {
                if prop.value.as_bool() == Some(true) {
                    attrs.push("focused".to_owned());
                }
            }
            "expanded" => {
                if let Some(expanded) = prop.value.as_bool() {
                    attrs.push(format!("expanded={expanded}"));
                }
            }
            "selected" => {
                if prop.value.as_bool() == Some(true) {
                    attrs.push("selected".to_owned());
                }
            }
            "required" => {
                if prop.value.as_bool() == Some(true) {
                    attrs.push("required".to_owned());
                }
            }
            "readonly" => {
                if prop.value.as_bool() == Some(true) {
                    attrs.push("readonly".to_owned());
                }
            }
            "url" => {
                if let Some(url) = prop.value.as_str() {
                    if !url.is_empty() {
                        attrs.push(format!("url={url:?}"));
                    }
                }
            }
            _ => {}
        }
    }
    attrs
}

struct BuilderCtx<'a> {
    by_id: &'a HashMap<&'a str, &'a RawCdpAxNode>,
    children_map: &'a HashMap<&'a str, Vec<&'a str>>,
    visited: HashSet<&'a str>,
    next_ref_num: usize,
    refs: BTreeMap<String, AriaRefTarget>,
    node_count: usize,
    /// Whether elements were left out because of [`MAX_TREE_DEPTH`].
    is_too_deep: bool,
    /// Whether elements were left out because of [`MAX_TREE_NODES`].
    is_too_large: bool,
}

fn build_subtree<'a>(
    ctx: &mut BuilderCtx<'a>,
    node_id: &'a str,
    depth: usize,
) -> Vec<CompiledAriaNode> {
    if depth >= MAX_TREE_DEPTH {
        ctx.is_too_deep = true;
        return Vec::new();
    }
    if !ctx.visited.insert(node_id) {
        return Vec::new();
    }
    let Some(raw) = ctx.by_id.get(node_id).copied() else {
        return Vec::new();
    };

    let raw_role = raw
        .role
        .as_ref()
        .and_then(RawCdpAxValue::as_str)
        .unwrap_or_else(|| "generic".to_owned());
    let role = normalize_cdp_role(&raw_role);

    // Skip Chromium's internal InlineTextBox fragments (already represented by parent StaticText).
    if role == "inlinetextbox" {
        return Vec::new();
    }

    let child_ids = ctx.children_map.get(node_id).cloned().unwrap_or_default();

    // If `ignored == true`, promote non-ignored descendants transparently.
    if raw.ignored {
        let mut promoted = Vec::new();
        for cid in child_ids {
            promoted.extend(build_subtree(ctx, cid, depth + 1));
        }
        return promoted;
    }

    // Counted on the way down. The browser lists the page level by level, so the end of its list is
    // not the end of the page.
    if ctx.node_count >= MAX_TREE_NODES {
        ctx.is_too_large = true;
        return Vec::new();
    }
    ctx.node_count += 1;

    let name = raw
        .name
        .as_ref()
        .and_then(RawCdpAxValue::as_str)
        .unwrap_or_default()
        .trim()
        .to_owned();
    let value = raw
        .value
        .as_ref()
        .and_then(RawCdpAxValue::as_str)
        .filter(|text| !text.is_empty());
    let attributes = extract_node_attributes(raw);

    let is_interactive = is_interactive_aria_role(&role);
    let aria_ref = if is_interactive {
        let handle = format!("e{}", ctx.next_ref_num);
        ctx.next_ref_num += 1;
        ctx.refs.insert(
            handle.clone(),
            AriaRefTarget {
                aria_ref: handle.clone(),
                node_id: raw.node_id.clone(),
                role: role.clone(),
                name: name.clone(),
                value: value.clone(),
                backend_node_id: raw.backend_dom_node_id,
                bounds: raw.bounds,
            },
        );
        Some(handle)
    } else {
        None
    };

    let mut children = Vec::new();
    // Avoid duplicating redundant `StaticText` child when a leaf button/link/heading already carries identical `name`.
    for cid in child_ids {
        for child in build_subtree(ctx, cid, depth + 1) {
            let redundant_leaf_text = child.role == "text"
                && child.children.is_empty()
                && !name.is_empty()
                && child.name == name;
            if !redundant_leaf_text {
                children.push(child);
            }
        }
    }

    let contains_interactive =
        is_interactive || children.iter().any(|child| child.contains_interactive);

    vec![CompiledAriaNode {
        node_id: raw.node_id.clone(),
        role,
        name,
        value,
        aria_ref,
        attributes,
        backend_node_id: raw.backend_dom_node_id,
        bounds: raw.bounds,
        contains_interactive,
        children,
    }]
}

/// Compile a flat CDP `Accessibility.getFullAXTree` node vector into a hierarchical ARIA
/// snapshot with deterministic `[ref=e1]`, `[ref=e2]` handles and a readable text summary.
pub fn compile_aria_snapshot(
    raw_nodes: &[RawCdpAxNode],
    options: AriaSnapshotOptions,
) -> CompiledAriaSnapshot {
    if raw_nodes.is_empty() {
        return CompiledAriaSnapshot {
            aria_tree: "- document \"(empty)\"".to_owned(),
            readable_summary: "(empty document)".to_owned(),
            refs: BTreeMap::new(),
            node_count: 0,
            interactive_count: 0,
            roots: Vec::new(),
        };
    }

    let mut by_id: HashMap<&str, &RawCdpAxNode> = HashMap::with_capacity(raw_nodes.len());
    let mut children_map: HashMap<&str, Vec<&str>> = HashMap::with_capacity(raw_nodes.len());
    let mut has_parent: HashSet<&str> = HashSet::with_capacity(raw_nodes.len());

    for node in raw_nodes {
        by_id.insert(node.node_id.as_str(), node);
    }

    // Build ordered children map from `child_ids` first, then supplement from `parent_id`. A node
    // that is in both lists is only built once.
    for node in raw_nodes {
        let entry = children_map.entry(node.node_id.as_str()).or_default();
        for cid in &node.child_ids {
            if by_id.contains_key(cid.as_str()) {
                entry.push(cid.as_str());
                has_parent.insert(cid.as_str());
            }
        }
    }
    for node in raw_nodes {
        if let Some(pid) = node.parent_id.as_deref() {
            if by_id.contains_key(pid) {
                children_map
                    .entry(pid)
                    .or_default()
                    .push(node.node_id.as_str());
                has_parent.insert(node.node_id.as_str());
            }
        }
    }

    let mut root_ids: Vec<&str> = raw_nodes
        .iter()
        .filter(|n| !has_parent.contains(n.node_id.as_str()))
        .map(|n| n.node_id.as_str())
        .collect();
    if root_ids.is_empty() {
        root_ids.extend(raw_nodes.first().map(|node| node.node_id.as_str()));
    }

    let mut ctx = BuilderCtx {
        by_id: &by_id,
        children_map: &children_map,
        visited: HashSet::with_capacity(raw_nodes.len()),
        next_ref_num: 1,
        refs: BTreeMap::new(),
        node_count: 0,
        is_too_deep: false,
        is_too_large: false,
    };

    let mut roots = Vec::new();
    for rid in root_ids {
        roots.extend(build_subtree(&mut ctx, rid, 0));
    }

    let mut lines = BoundedLines::default();
    render_aria_lines(&roots, options, 0, &mut lines);
    let mut aria_tree = lines.finish(
        "- document \"(empty)\"",
        "use `interactive_only`, `compact` or `max_depth` for a shorter snapshot",
    );
    if ctx.is_too_deep {
        aria_tree =
            format!("{aria_tree}\n[elements nested deeper than {MAX_TREE_DEPTH} levels left out]");
    }

    let mut readable_summary = build_readable_summary(&roots);
    if ctx.is_too_large {
        for text in [&mut aria_tree, &mut readable_summary] {
            *text = format!(
                "{text}\n[the page has more than {MAX_TREE_NODES} elements, the rest is left out]"
            );
        }
    }
    let interactive_count = ctx.refs.len();

    CompiledAriaSnapshot {
        aria_tree,
        readable_summary,
        refs: ctx.refs,
        node_count: ctx.node_count,
        interactive_count,
        roots,
    }
}

/// Lines of text up to [`MAX_PAGE_TEXT_BYTES`].
#[derive(Default)]
struct BoundedLines {
    text: String,
    /// Lines that are missing. The first of them is there in part.
    cut_lines: usize,
}

impl BoundedLines {
    fn push(&mut self, line: &str) {
        if self.cut_lines > 0 {
            self.cut_lines += 1;
            return;
        }
        if !self.text.is_empty() {
            self.text.push('\n');
        }
        // A page can be one long line, so the last line is cut and not left out.
        let remaining = MAX_PAGE_TEXT_BYTES.saturating_sub(self.text.len());
        let kept = line.floor_char_boundary(remaining);
        self.text.push_str(line.get(..kept).unwrap_or_default());
        self.cut_lines = usize::from(kept < line.len());
    }

    /// The text, or `empty` if there was none, and a note if lines are missing.
    fn finish(self, empty: &str, advice: &str) -> String {
        match (self.text.is_empty(), self.cut_lines) {
            (true, 0) => empty.to_owned(),
            (_, 0) => self.text,
            (_, cut) => format!(
                "{}\n[text cut here, {cut} lines are missing or incomplete: {advice}]",
                self.text
            ),
        }
    }
}

fn escape_aria_quoted(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push('"');
    for ch in text.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            other => out.push(other),
        }
    }
    out.push('"');
    out
}

fn render_aria_lines(
    nodes: &[CompiledAriaNode],
    options: AriaSnapshotOptions,
    depth: usize,
    out: &mut BoundedLines,
) {
    if let Some(max_d) = options.max_depth {
        if depth > max_d {
            return;
        }
    }

    for node in nodes {
        if options.interactive_only && !node.contains_interactive {
            continue;
        }

        let can_compact_promote = options.compact
            && COMPACT_STRUCTURAL_ROLES.contains(&node.role.as_str())
            && node.name.is_empty()
            && node.aria_ref.is_none()
            && node.value.is_none();
        if can_compact_promote {
            render_aria_lines(&node.children, options, depth, out);
            continue;
        }

        let indent = "  ".repeat(depth);
        let mut line = format!("{indent}- {}", node.role);
        if !node.name.is_empty() {
            line.push(' ');
            line.push_str(&escape_aria_quoted(&node.name));
        }
        if let Some(handle) = &node.aria_ref {
            line.push_str(" [ref=");
            line.push_str(handle);
            line.push(']');
        }
        for attr in &node.attributes {
            line.push_str(" [");
            line.push_str(attr);
            line.push(']');
        }

        let within_child_budget = options.max_depth.is_none_or(|max_d| depth < max_d);
        let has_rendered_children = within_child_budget
            && node
                .children
                .iter()
                .any(|child| !options.interactive_only || child.contains_interactive);

        match (&node.value, has_rendered_children) {
            (Some(val), true) => {
                line.push_str(": ");
                line.push_str(&escape_aria_quoted(val));
                out.push(&line);
                render_aria_lines(&node.children, options, depth + 1, out);
            }
            (Some(val), false) => {
                line.push_str(": ");
                line.push_str(&escape_aria_quoted(val));
                out.push(&line);
            }
            (None, true) => {
                line.push(':');
                out.push(&line);
                render_aria_lines(&node.children, options, depth + 1, out);
            }
            (None, false) => {
                out.push(&line);
            }
        }
    }
}

fn collect_summary_parts(node: &CompiledAriaNode, parts: &mut BoundedLines) {
    match node.role.as_str() {
        "document" => {
            if !node.name.is_empty() {
                parts.push(&format!("Title: {}", node.name));
            }
        }
        "heading" => {
            if !node.name.is_empty() {
                let level = node
                    .attributes
                    .iter()
                    .find_map(|attr| attr.strip_prefix("level="))
                    .and_then(|digits| digits.parse::<usize>().ok())
                    .unwrap_or(1)
                    .clamp(1, 6);
                parts.push(&format!("{} {}", "#".repeat(level), node.name));
            }
        }
        "text" | "paragraph" => {
            if !node.name.is_empty() {
                parts.push(&node.name);
            }
        }
        role if is_interactive_aria_role(role) => {
            let ref_tag = node
                .aria_ref
                .as_deref()
                .map_or_default(|handle| format!("[ref={handle}] "));
            let label = if node.name.is_empty() {
                role.to_owned()
            } else {
                format!("{role} {:?}", node.name)
            };
            if let Some(value) = &node.value {
                parts.push(&format!("{ref_tag}{label} = {value:?}"));
            } else {
                parts.push(&format!("{ref_tag}{label}"));
            }
        }
        _ => {}
    }

    for child in &node.children {
        collect_summary_parts(child, parts);
    }
}

fn build_readable_summary(roots: &[CompiledAriaNode]) -> String {
    let mut parts = BoundedLines::default();

    for root in roots {
        collect_summary_parts(root, &mut parts);
    }

    parts.finish("(no readable text extracted)", "the page has more text")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: usize, parent: Option<usize>, role: &str, name: &str) -> RawCdpAxNode {
        let text = |value: &str| {
            Some(RawCdpAxValue {
                value_type: String::new(),
                value: value.into(),
            })
        };
        RawCdpAxNode {
            node_id: id.to_string(),
            parent_id: parent.map(|parent| parent.to_string()),
            role: text(role),
            name: text(name),
            ..RawCdpAxNode::default()
        }
    }

    #[test]
    fn elements_that_a_script_nested_without_end_are_left_out() {
        for ignored in [false, true] {
            let mut nodes: Vec<_> = (0..40_000)
                .map(|id: usize| RawCdpAxNode {
                    ignored,
                    ..node(id, id.checked_sub(1), "generic", "")
                })
                .collect();
            nodes.push(node(40_000, Some(0), "button", "Save"));
            let snapshot = compile_aria_snapshot(&nodes, AriaSnapshotOptions::default());
            assert!(snapshot.node_count <= MAX_TREE_DEPTH + 1);
            assert_eq!(snapshot.interactive_count, 1);
            assert!(snapshot.aria_tree.contains("nested deeper than 256 levels"));
        }
    }

    #[test]
    fn a_wide_page_with_too_many_elements_is_cut_with_a_note() {
        let mut nodes = vec![node(0, None, "document", "Wide")];
        nodes.extend((1..=200_000).map(|id| node(id, Some(0), "button", "")));
        let snapshot = compile_aria_snapshot(&nodes, AriaSnapshotOptions::default());
        assert_eq!(snapshot.node_count, MAX_TREE_NODES);
        assert_eq!(snapshot.refs.len(), MAX_TREE_NODES - 1);
        for text in [&snapshot.aria_tree, &snapshot.readable_summary] {
            assert!(text.contains("more than 50000 elements"));
        }

        nodes.truncate(MAX_TREE_NODES);
        let snapshot = compile_aria_snapshot(&nodes, AriaSnapshotOptions::default());
        assert!(!snapshot.aria_tree.contains("elements, the rest"));
    }

    #[test]
    fn the_first_rows_of_a_long_table_keep_their_links() {
        // The browser lists all rows, then all cells, then all links.
        let mut nodes = vec![node(0, None, "document", "Table")];
        nodes.extend((0..10_000).map(|row| node(1 + row, Some(0), "row", "")));
        nodes.extend((0..50_000).map(|cell| node(10_001 + cell, Some(1 + cell / 5), "cell", "")));
        nodes.extend((0..50_000).map(|link| node(60_001 + link, Some(10_001 + link), "link", "")));
        let snapshot = compile_aria_snapshot(
            &nodes,
            AriaSnapshotOptions {
                interactive_only: true,
                ..AriaSnapshotOptions::default()
            },
        );
        // A row with its cells and links has 11 elements. After 4545 rows there is room for one
        // more row with one link and the cell after it.
        assert_eq!(snapshot.node_count, MAX_TREE_NODES);
        assert_eq!(snapshot.refs.len(), 4545 * 5 + 1);
        for link in 0..5 {
            let target = &snapshot.refs[&format!("e{}", link + 1)];
            assert_eq!(target.node_id, (60_001 + link).to_string());
        }
        assert!(snapshot.aria_tree.contains("- link [ref=e1]"));
        assert!(snapshot.aria_tree.contains("more than 50000 elements"));
    }

    #[test]
    fn a_page_with_too_much_text_is_cut_with_a_note() {
        let mut nodes = vec![node(0, None, "document", "Long")];
        nodes.extend((1..=20_000).map(|id| node(id, Some(0), "link", "€ entry")));
        let long_list = compile_aria_snapshot(&nodes, AriaSnapshotOptions::default());
        let one_line = compile_aria_snapshot(
            &[node(0, None, "text", &"€".repeat(MAX_PAGE_TEXT_BYTES))],
            AriaSnapshotOptions::default(),
        );
        for snapshot in [&long_list, &one_line] {
            for text in [&snapshot.aria_tree, &snapshot.readable_summary] {
                assert!(text.len() > MAX_PAGE_TEXT_BYTES / 2);
                assert!(text.len() < MAX_PAGE_TEXT_BYTES + 200);
                assert!(text.contains("[text cut here, "));
            }
        }
        assert_eq!(long_list.refs.len(), 20_000);
    }
}
