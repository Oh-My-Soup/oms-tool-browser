//! CDP `Accessibility.getFullAXTree` -> hierarchical ARIA YAML/markdown compiler,
//! deterministic `[ref=e1]` interactive handle allocator, ref selector parser, and
//! readable text summary extractor (faithful to upstream `browser/snapshot-plus.ts`
//! and `browser/aria/aria-snapshot.ts`).

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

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
        .and_then(|s| s.strip_suffix(']'))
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
    if !digits.is_empty() && digits.chars().all(|c| c.is_ascii_digit()) {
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
            serde_json::Value::String(s) => Some(s.clone()),
            serde_json::Value::Number(n) => Some(n.to_string()),
            serde_json::Value::Bool(b) => Some(b.to_string()),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match &self.value {
            serde_json::Value::Bool(b) => Some(*b),
            serde_json::Value::String(s) if s == "true" => Some(true),
            serde_json::Value::String(s) if s == "false" => Some(false),
            _ => None,
        }
    }

    pub fn as_u64(&self) -> Option<u64> {
        match &self.value {
            serde_json::Value::Number(n) => n.as_u64(),
            serde_json::Value::String(s) => s.parse::<u64>().ok(),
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
                if let Some(s) = prop.value.as_str() {
                    if s == "true" {
                        attrs.push("checked".to_owned());
                    } else if s == "mixed" {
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
                if let Some(b) = prop.value.as_bool() {
                    attrs.push(format!("expanded={b}"));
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
                if let Some(u) = prop.value.as_str() {
                    if !u.is_empty() {
                        attrs.push(format!("url={u:?}"));
                    }
                }
            }
            _ => {}
        }
    }
    attrs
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

    // Build ordered children map from `child_ids` first, then supplement from `parent_id`.
    for node in raw_nodes {
        let entry = children_map.entry(node.node_id.as_str()).or_default();
        for cid in &node.child_ids {
            if by_id.contains_key(cid.as_str()) && !entry.contains(&cid.as_str()) {
                entry.push(cid.as_str());
                has_parent.insert(cid.as_str());
            }
        }
    }
    for node in raw_nodes {
        if let Some(pid) = node.parent_id.as_deref() {
            if by_id.contains_key(pid) {
                let entry = children_map.entry(pid).or_default();
                if !entry.contains(&node.node_id.as_str()) {
                    entry.push(node.node_id.as_str());
                }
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
        root_ids.push(raw_nodes[0].node_id.as_str());
    }

    struct BuilderCtx<'a> {
        by_id: &'a HashMap<&'a str, &'a RawCdpAxNode>,
        children_map: &'a HashMap<&'a str, Vec<&'a str>>,
        visited: HashSet<&'a str>,
        next_ref_num: usize,
        refs: BTreeMap<String, AriaRefTarget>,
        node_count: usize,
    }

    fn build_subtree<'a>(ctx: &mut BuilderCtx<'a>, node_id: &'a str) -> Vec<CompiledAriaNode> {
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

        let child_ids = ctx
            .children_map
            .get(node_id)
            .cloned()
            .unwrap_or_default();

        // If `ignored == true`, promote non-ignored descendants transparently.
        if raw.ignored {
            let mut promoted = Vec::new();
            for cid in child_ids {
                promoted.extend(build_subtree(ctx, cid));
            }
            return promoted;
        }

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
            .filter(|v| !v.is_empty());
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
            for child in build_subtree(ctx, cid) {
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
            is_interactive || children.iter().any(|c| c.contains_interactive);
        ctx.node_count += 1;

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

    let mut ctx = BuilderCtx {
        by_id: &by_id,
        children_map: &children_map,
        visited: HashSet::with_capacity(raw_nodes.len()),
        next_ref_num: 1,
        refs: BTreeMap::new(),
        node_count: 0,
    };

    let mut roots = Vec::new();
    for rid in root_ids {
        roots.extend(build_subtree(&mut ctx, rid));
    }

    let mut lines = Vec::new();
    render_aria_lines(&roots, options, 0, &mut lines);
    let aria_tree = if lines.is_empty() {
        "- document \"(empty)\"".to_owned()
    } else {
        lines.join("\n")
    };

    let readable_summary = build_readable_summary(&roots);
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

fn escape_aria_quoted(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn render_aria_lines(
    nodes: &[CompiledAriaNode],
    options: AriaSnapshotOptions,
    depth: usize,
    out: &mut Vec<String>,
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
        if let Some(r) = &node.aria_ref {
            line.push_str(&format!(" [ref={r}]"));
        }
        for attr in &node.attributes {
            line.push_str(&format!(" [{attr}]"));
        }

        let within_child_budget = options
            .max_depth
            .map(|max_d| depth < max_d)
            .unwrap_or(true);
        let has_rendered_children = within_child_budget
            && node
                .children
                .iter()
                .any(|c| !options.interactive_only || c.contains_interactive);

        match (&node.value, has_rendered_children) {
            (Some(val), true) => {
                line.push_str(&format!(": {}", escape_aria_quoted(val)));
                out.push(line);
                render_aria_lines(&node.children, options, depth + 1, out);
            }
            (Some(val), false) => {
                line.push_str(&format!(": {}", escape_aria_quoted(val)));
                out.push(line);
            }
            (None, true) => {
                line.push(':');
                out.push(line);
                render_aria_lines(&node.children, options, depth + 1, out);
            }
            (None, false) => {
                out.push(line);
            }
        }
    }
}

fn build_readable_summary(roots: &[CompiledAriaNode]) -> String {
    let mut parts: Vec<String> = Vec::new();

    fn walk(node: &CompiledAriaNode, parts: &mut Vec<String>) {
        match node.role.as_str() {
            "document" => {
                if !node.name.is_empty() {
                    parts.push(format!("Title: {}", node.name));
                }
            }
            "heading" => {
                if !node.name.is_empty() {
                    let level = node
                        .attributes
                        .iter()
                        .find_map(|a| a.strip_prefix("level="))
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1)
                        .clamp(1, 6);
                    parts.push(format!("{} {}", "#".repeat(level), node.name));
                }
            }
            "text" | "paragraph" => {
                if !node.name.is_empty() {
                    parts.push(node.name.clone());
                }
            }
            role if is_interactive_aria_role(role) => {
                let ref_tag = node
                    .aria_ref
                    .as_deref()
                    .map(|r| format!("[ref={r}] "))
                    .unwrap_or_default();
                let label = if node.name.is_empty() {
                    role.to_owned()
                } else {
                    format!("{role} {:?}", node.name)
                };
                if let Some(v) = &node.value {
                    parts.push(format!("{ref_tag}{label} = {v:?}"));
                } else {
                    parts.push(format!("{ref_tag}{label}"));
                }
            }
            _ => {}
        }

        for child in &node.children {
            walk(child, parts);
        }
    }

    for root in roots {
        walk(root, &mut parts);
    }

    if parts.is_empty() {
        "(no readable text extracted)".to_owned()
    } else {
        parts.join("\n")
    }
}
