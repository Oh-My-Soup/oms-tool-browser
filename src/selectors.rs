//! Rich browser selector parser and isolated-world DOM interaction scripts.
//!
//! Supports:
//! - Deterministic ARIA snapshot refs: `e1`, `@e1`, `aria-ref=e1`, `aria-ref/e1`, `[ref=e1]`
//! - ARIA role queries: `role=button`, `role=button[name="Sign In"]`, `role=link[name="Docs" exact]`
//! - Text queries: `text=Sign In` (case-insensitive substring), `text="Sign In"` (exact)
//! - CSS selectors: `css=button.primary`, `#submit`, `.nav > a`
//! - Same-origin iframe traversal: `iframe#checkout >> button.pay` (bounded to [`MAX_IFRAME_DEPTH`])
//!
//! Every DOM script executes in an isolated world (`Page.createIsolatedWorld`) and receives
//! parsed selector data exclusively as a JSON argument — never via string interpolation.

use serde::{Deserialize, Serialize};

use crate::{aria::parse_aria_ref_selector, error::BrowserError};

/// Hard cap on selector string length (`CS-37`).
pub const MAX_SELECTOR_LEN: usize = 2048;

/// Maximum nested iframe hops permitted in an iframe chain selector (`CS-37`).
pub const MAX_IFRAME_DEPTH: usize = 8;

/// Structured browser selector parsed from user/agent input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BrowserSelector {
    /// Deterministic ARIA snapshot handle (`e1`, `e2`, ...).
    AriaRef { aria_ref: String },
    /// Standard CSS selector (`#submit`, `input[name="email"]`).
    Css { css: String },
    /// ARIA role selector (`role=button[name="Save"]`).
    Role {
        role: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        name: Option<String>,
        #[serde(default)]
        exact: bool,
    },
    /// Text content selector (`text=Welcome` or `text="Welcome"`).
    Text { text: String, exact: bool },
    /// Same-origin iframe traversal chain (`frames[0] >> frames[1] >> target`).
    IframeChain {
        frames: Vec<BrowserSelector>,
        target: Box<BrowserSelector>,
    },
}

/// Parse a rich browser selector string into a typed [`BrowserSelector`].
pub fn parse_browser_selector(raw: &str) -> Result<BrowserSelector, BrowserError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "browser selector must not be empty".to_owned(),
        ));
    }
    if trimmed.len() > MAX_SELECTOR_LEN {
        return Err(BrowserError::InvalidArgument(format!(
            "browser selector length {} exceeds maximum {MAX_SELECTOR_LEN}",
            trimmed.len()
        )));
    }
    if trimmed.bytes().any(|byte| byte == 0) {
        return Err(BrowserError::InvalidArgument(
            "browser selector must not contain NUL bytes".to_owned(),
        ));
    }

    let segments = split_iframe_chain(trimmed)?;
    if segments.len() == 1 {
        let first = segments.first().map_or(trimmed, String::as_str);
        return parse_single_selector(first);
    }

    let frame_count = segments.len().saturating_sub(1);
    if frame_count > MAX_IFRAME_DEPTH {
        return Err(BrowserError::InvalidArgument(format!(
            "iframe traversal depth {frame_count} exceeds maximum {MAX_IFRAME_DEPTH}"
        )));
    }

    let mut frames = Vec::with_capacity(frame_count);
    for segment in segments.iter().take(frame_count) {
        let stripped = segment
            .trim()
            .strip_prefix("frame=")
            .unwrap_or(segment.as_str());
        let frame_selector = parse_single_selector(stripped)?;
        if matches!(frame_selector, BrowserSelector::AriaRef { .. }) {
            return Err(BrowserError::InvalidArgument(format!(
                "ARIA ref `{stripped}` cannot be used as an iframe segment inside an iframe chain; use CSS, `role=`, or `text=`"
            )));
        }
        frames.push(frame_selector);
    }
    let last = segments.last().ok_or_else(|| {
        BrowserError::InvalidArgument("iframe chain selector missing target segment".to_owned())
    })?;
    let target_selector = parse_single_selector(last)?;
    if matches!(target_selector, BrowserSelector::AriaRef { .. }) {
        return Err(BrowserError::InvalidArgument(format!(
            "ARIA ref `{last}` cannot be used as the target of an iframe chain; use CSS, `role=`, or `text=`"
        )));
    }
    Ok(BrowserSelector::IframeChain {
        frames,
        target: Box::new(target_selector),
    })
}

fn split_iframe_chain(input: &str) -> Result<Vec<String>, BrowserError> {
    let mut segments = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    let mut escaped = false;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if escaped {
            current.push(ch);
            escaped = false;
            continue;
        }
        if let Some(active_quote) = quote {
            if ch == '\\' {
                current.push(ch);
                escaped = true;
            } else if ch == active_quote {
                current.push(ch);
                quote = None;
            } else {
                current.push(ch);
            }
            continue;
        }
        if ch == '"' || ch == '\'' {
            quote = Some(ch);
            current.push(ch);
            continue;
        }
        if ch == '>' && chars.peek() == Some(&'>') {
            let _ = chars.next();
            let piece = current.trim().to_owned();
            if piece.is_empty() {
                return Err(BrowserError::InvalidArgument(format!(
                    "malformed iframe chain selector `{input}`: empty segment around `>>`"
                )));
            }
            segments.push(piece);
            current.clear();
            continue;
        }
        current.push(ch);
    }

    if quote.is_some() {
        return Err(BrowserError::InvalidArgument(format!(
            "unterminated quote in selector `{input}`"
        )));
    }
    let tail = current.trim().to_owned();
    if tail.is_empty() {
        return Err(BrowserError::InvalidArgument(format!(
            "malformed selector `{input}`: trailing `>>`"
        )));
    }
    segments.push(tail);
    Ok(segments)
}

fn parse_single_selector(raw: &str) -> Result<BrowserSelector, BrowserError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "selector segment must not be empty".to_owned(),
        ));
    }

    if let Some(aria_ref) = parse_aria_ref_selector(trimmed) {
        return Ok(BrowserSelector::AriaRef { aria_ref });
    }

    if let Some(rest) = trimmed.strip_prefix("role=") {
        return parse_role_selector(rest.trim());
    }

    if let Some(rest) = trimmed.strip_prefix("text=") {
        return parse_text_selector(rest.trim());
    }

    if let Some(rest) = trimmed.strip_prefix("css=") {
        let css = rest.trim();
        if css.is_empty() {
            return Err(BrowserError::InvalidArgument(
                "`css=` selector must not be empty".to_owned(),
            ));
        }
        return Ok(BrowserSelector::Css {
            css: css.to_owned(),
        });
    }

    Ok(BrowserSelector::Css {
        css: trimmed.to_owned(),
    })
}

fn parse_role_selector(body: &str) -> Result<BrowserSelector, BrowserError> {
    if body.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "`role=` selector requires a role name".to_owned(),
        ));
    }
    let (role_raw, attr_part) = match body.find('[') {
        Some(idx) => {
            let role = body.get(..idx).unwrap_or_default().trim();
            let attrs = body.get(idx..).unwrap_or_default().trim();
            (role, Some(attrs))
        }
        None => (body, None),
    };
    if role_raw.is_empty()
        || !role_raw
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_')
    {
        return Err(BrowserError::InvalidArgument(format!(
            "invalid ARIA role `{role_raw}` in `role=` selector"
        )));
    }

    let mut name = None;
    let mut exact = false;
    if let Some(attrs) = attr_part {
        let inner = attrs
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
            .ok_or_else(|| {
                BrowserError::InvalidArgument(format!(
                    "malformed attribute clause `{attrs}` in `role=` selector"
                ))
            })?
            .trim();
        if let Some(after_name) = inner.strip_prefix("name=") {
            let (parsed_name, remainder) = parse_quoted_or_bare(after_name.trim())?;
            name = Some(parsed_name);
            let rem = remainder.trim();
            if !rem.is_empty() {
                if rem == "exact" || rem == "exact=true" {
                    exact = true;
                } else if rem == "exact=false" {
                    exact = false;
                } else {
                    return Err(BrowserError::InvalidArgument(format!(
                        "unsupported `role=` modifier `{rem}`"
                    )));
                }
            }
        } else if !inner.is_empty() {
            return Err(BrowserError::InvalidArgument(format!(
                "unsupported `role=` attribute `{inner}`; expected `[name=\"...\"]`"
            )));
        }
    }

    Ok(BrowserSelector::Role {
        role: role_raw.to_ascii_lowercase(),
        name,
        exact,
    })
}

fn parse_text_selector(body: &str) -> Result<BrowserSelector, BrowserError> {
    if body.is_empty() {
        return Err(BrowserError::InvalidArgument(
            "`text=` selector requires non-empty text".to_owned(),
        ));
    }
    if (body.starts_with('"') && body.ends_with('"') && body.len() >= 2)
        || (body.starts_with('\'') && body.ends_with('\'') && body.len() >= 2)
    {
        let (unquoted, remainder) = parse_quoted_or_bare(body)?;
        if !remainder.trim().is_empty() {
            return Err(BrowserError::InvalidArgument(format!(
                "unexpected trailing text `{remainder}` in quoted `text=` selector"
            )));
        }
        return Ok(BrowserSelector::Text {
            text: unquoted,
            exact: true,
        });
    }
    Ok(BrowserSelector::Text {
        text: body.to_owned(),
        exact: false,
    })
}

fn parse_quoted_or_bare(input: &str) -> Result<(String, &str), BrowserError> {
    let mut chars = input.char_indices();
    let Some((_, first)) = chars.next() else {
        return Err(BrowserError::InvalidArgument(
            "expected selector value".to_owned(),
        ));
    };
    if first == '"' || first == '\'' {
        let mut out = String::new();
        let mut escaped = false;
        for (idx, ch) in chars {
            if escaped {
                match ch {
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    other => out.push(other),
                }
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == first {
                let rest = input.get(idx.saturating_add(ch.len_utf8())..).unwrap_or("");
                return Ok((out, rest));
            } else {
                out.push(ch);
            }
        }
        return Err(BrowserError::InvalidArgument(format!(
            "unterminated quoted string `{input}`"
        )));
    }
    match input.find(char::is_whitespace) {
        Some(idx) => Ok((
            input.get(..idx).unwrap_or_default().to_owned(),
            input.get(idx..).unwrap_or(""),
        )),
        None => Ok((input.to_owned(), "")),
    }
}

/// Single shared isolated-world selector resolution engine (`CS-85`: one source of truth for
/// `ISOLATED_LOCATE_ELEMENT_FN`, `ISOLATED_FIND_NODE_HANDLE_FN`, and `ISOLATED_CONTAINS_TEXT_FN`).
macro_rules! isolated_selector_core_js {
    () => {
        r#"  const MAX_SCAN = 10000;
  const collapse = (val) => String(val ?? "").replace(/\s+/g, " ").trim();
  const implicitRole = (el) => {
    const explicit = el.getAttribute?.("role");
    if (explicit) return explicit.trim().toLowerCase().split(/\s+/)[0];
    const tag = (el.localName || "").toLowerCase();
    if (tag === "button") return "button";
    if (tag === "a" && el.hasAttribute("href")) return "link";
    if (tag === "select") return el.multiple ? "listbox" : "combobox";
    if (tag === "textarea") return "textbox";
    if (tag === "option") return "option";
    if (tag === "img") return "img";
    if (/^h[1-6]$/.test(tag)) return "heading";
    if (tag === "input") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (t === "checkbox") return "checkbox";
      if (t === "radio") return "radio";
      if (t === "button" || t === "submit" || t === "reset") return "button";
      if (t === "search") return "searchbox";
      if (t === "range") return "slider";
      if (t === "number") return "spinbutton";
      return "textbox";
    }
    return tag;
  };
  const accessibleName = (el) => {
    const aria = el.getAttribute?.("aria-label");
    if (aria) return collapse(aria);
    const labelledBy = el.getAttribute?.("aria-labelledby");
    if (labelledBy) {
      const doc = el.ownerDocument || document;
      const joined = labelledBy.split(/\s+/).map((id) => collapse(doc.getElementById(id)?.textContent)).filter(Boolean).join(" ");
      if (joined) return joined;
    }
    if (el.labels && el.labels.length > 0) {
      const joined = Array.from(el.labels).map((lbl) => collapse(lbl.textContent)).filter(Boolean).join(" ");
      if (joined) return joined;
    }
    const alt = el.getAttribute?.("alt");
    if (alt) return collapse(alt);
    const title = el.getAttribute?.("title");
    if (title) return collapse(title);
    const text = collapse(el.innerText || el.textContent);
    if (text) return text;
    return collapse(el.getAttribute?.("placeholder") || el.value);
  };
  const isVisible = (el) => {
    if (!el || !el.isConnected) return false;
    const style = (el.ownerDocument?.defaultView || window).getComputedStyle(el);
    if (!style || style.display === "none" || style.visibility === "hidden" || Number(style.opacity) === 0) return false;
    const rect = el.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  };
  const findInDoc = (doc, spec) => {
    if (!doc || !spec) return null;
    if (spec.kind === "css") {
      try {
        return doc.querySelector(spec.css);
      } catch {
        return null;
      }
    }
    if (spec.kind === "role") {
      const nodes = doc.querySelectorAll("*");
      const limit = Math.min(nodes.length, MAX_SCAN);
      const wantRole = String(spec.role || "").toLowerCase();
      const wantName = spec.name != null ? collapse(spec.name) : null;
      for (let idx = 0; idx < limit; idx += 1) {
        const el = nodes[idx];
        if (implicitRole(el) !== wantRole) continue;
        if (wantName !== null) {
          const got = accessibleName(el);
          const matched = spec.exact ? got === wantName : got.toLowerCase().includes(wantName.toLowerCase());
          if (!matched) continue;
        }
        return el;
      }
      return null;
    }
    if (spec.kind === "text") {
      const want = collapse(spec.text);
      const wantLower = want.toLowerCase();
      const nodes = doc.querySelectorAll("*");
      const limit = Math.min(nodes.length, MAX_SCAN);
      let best = null;
      for (let idx = 0; idx < limit; idx += 1) {
        const el = nodes[idx];
        const tag = (el.localName || "").toLowerCase();
        if (tag === "script" || tag === "style" || tag === "noscript") continue;
        const text = collapse(el.innerText || el.textContent);
        const matched = spec.exact ? text === want : text.toLowerCase().includes(wantLower);
        if (matched) best = el;
      }
      return best;
    }
    return null;
  };
  const resolveSelector = (selectorSpec) => {
    let currentDoc = document;
    const frameElements = [];
    let targetSpec = selectorSpec;
    if (selectorSpec && selectorSpec.kind === "iframe_chain") {
      for (const frameSpec of selectorSpec.frames || []) {
        const frameEl = findInDoc(currentDoc, frameSpec);
        if (!frameEl) return { el: null, frameElements, reason: "iframe not found" };
        frameElements.push(frameEl);
        try {
          currentDoc = frameEl.contentDocument;
        } catch {
          return { el: null, frameElements, reason: "cross-origin iframe is inaccessible" };
        }
        if (!currentDoc) return { el: null, frameElements, reason: "iframe has no accessible document" };
      }
      targetSpec = selectorSpec.target;
    }
    const el = findInDoc(currentDoc, targetSpec);
    return { el, frameElements, reason: el ? null : "no matching element found" };
  };"#
    };
}

/// Static isolated-world JS helper resolving a [`BrowserSelector`] JSON payload into a DOM element
/// (including `role=`, `text=`, `css=`, and same-origin `iframe_chain` traversal) and returning
/// click/visibility geometry AFTER any requested scrolling completes, clipped strictly to all
/// ancestor iframe content viewports.
pub(crate) const ISOLATED_LOCATE_ELEMENT_FN: &str = concat!(
    "function (selectorSpec, options) {\n",
    isolated_selector_core_js!(),
    r#"
  const resolved = resolveSelector(selectorSpec);
  if (!resolved.el) return { found: false, reason: resolved.reason || undefined };
  const el = resolved.el;
  if (options && options.scrollIntoView) {
    for (const frameEl of resolved.frameElements) {
      if (typeof frameEl.scrollIntoView === "function") {
        frameEl.scrollIntoView({ block: "center", inline: "center" });
      }
    }
    if (typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "center", inline: "center" });
    }
  }
  let offsetX = 0;
  let offsetY = 0;
  let clipLeft = -Infinity;
  let clipTop = -Infinity;
  let clipRight = Infinity;
  let clipBottom = Infinity;
  for (const frameEl of resolved.frameElements) {
    const frameRect = frameEl.getBoundingClientRect();
    const contentLeft = offsetX + frameRect.left + (frameEl.clientLeft || 0);
    const contentTop = offsetY + frameRect.top + (frameEl.clientTop || 0);
    const contentWidth = frameEl.clientWidth > 0 ? frameEl.clientWidth : Math.max(0, frameRect.width - (frameEl.clientLeft || 0));
    const contentHeight = frameEl.clientHeight > 0 ? frameEl.clientHeight : Math.max(0, frameRect.height - (frameEl.clientTop || 0));
    clipLeft = Math.max(clipLeft, contentLeft);
    clipTop = Math.max(clipTop, contentTop);
    clipRight = Math.min(clipRight, contentLeft + contentWidth);
    clipBottom = Math.min(clipBottom, contentTop + contentHeight);
    offsetX = contentLeft;
    offsetY = contentTop;
  }
  const clipBox = (r) => {
    const rawLeft = offsetX + r.left;
    const rawTop = offsetY + r.top;
    const rawRight = rawLeft + r.width;
    const rawBottom = rawTop + r.height;
    const left = Math.max(rawLeft, clipLeft);
    const top = Math.max(rawTop, clipTop);
    const right = Math.min(rawRight, clipRight);
    const bottom = Math.min(rawBottom, clipBottom);
    return { x: left, y: top, width: Math.max(0, right - left), height: Math.max(0, bottom - top) };
  };
  const rect = clipBox(el.getBoundingClientRect());
  const rects = [];
  if (typeof el.getClientRects === "function") {
    const rawRects = el.getClientRects();
    for (let idx = 0; idx < rawRects.length && idx < 64; idx += 1) {
      const clipped = clipBox(rawRects[idx]);
      if (clipped.width > 0 && clipped.height > 0) rects.push(clipped);
    }
  }
  const inFrameClip = rect.width > 0 && rect.height > 0;
  return {
    found: true,
    visible: isVisible(el) && resolved.frameElements.every(isVisible) && inFrameClip,
    tag: (el.localName || "").toLowerCase(),
    role: implicitRole(el),
    name: accessibleName(el).slice(0, 200),
    x: rect.x,
    y: rect.y,
    width: rect.width,
    height: rect.height,
    rects,
  };
}"#
);

/// Static isolated-world JS helper performing `elementsFromPoint` occlusion hit-testing for a
/// resolved [`BrowserSelector`] (including every ancestor iframe boundary and shadow DOM / label
/// forwarding). Returns the index of the first reached point or the sanitized occluding tag.
pub(crate) const ISOLATED_SELECTOR_HIT_TEST_FN: &str = concat!(
    "function (selectorSpec, points) {\n",
    isolated_selector_core_js!(),
    r#"
  const formatHit = (hit) => {
    if (!hit) return "nothing";
    const attributes = ["id", "class"]
      .filter((name) => hit.hasAttribute?.(name))
      .map((name) => ` ${name}="${hit.getAttribute(name)}"`);
    return `<${hit.localName}${attributes.join("")}>`.slice(0, 120).replace(/[^ -~]/g, "?");
  };
  const holds = (node, hit) =>
    node.contains(hit) ||
    [node, ...(node.querySelectorAll?.("slot") ?? [])].some((slot) =>
      slot.assignedNodes?.().some((assigned) => holds(assigned, hit)),
    );
  const topHitAt = (root, x, y) => {
    const hosts = [];
    for (let { host } = root; host; { host } = host.getRootNode()) hosts.push(host);
    return root.elementsFromPoint(x, y).find((element) => !hosts.includes(element));
  };
  const resolved = resolveSelector(selectorSpec);
  if (!resolved.el) return "nothing";
  const el = resolved.el;
  const isElement = el.nodeType === 1 && !el.nodeName.startsWith("::");
  const target = isElement ? el : (el.element ?? el.parentNode);
  if (!target) return "nothing";
  const targetRoot = target.getRootNode();
  const labels = [...(target.labels ?? [])];
  const controls = "label, a[href], button, input, select, textarea";
  const testPoint = ([vx, vy]) => {
    let localX = vx;
    let localY = vy;
    for (const frameEl of resolved.frameElements) {
      const frameRoot = frameEl.getRootNode();
      const frameRect = frameEl.getBoundingClientRect();
      const contentLeft = frameRect.left + (frameEl.clientLeft || 0);
      const contentTop = frameRect.top + (frameEl.clientTop || 0);
      const contentWidth = frameEl.clientWidth > 0 ? frameEl.clientWidth : Math.max(0, frameRect.width - (frameEl.clientLeft || 0));
      const contentHeight = frameEl.clientHeight > 0 ? frameEl.clientHeight : Math.max(0, frameRect.height - (frameEl.clientTop || 0));
      if (
        localX < contentLeft ||
        localX >= contentLeft + contentWidth ||
        localY < contentTop ||
        localY >= contentTop + contentHeight
      ) {
        return { ok: false, blocker: "outside-iframe" };
      }
      const frameHit = topHitAt(frameRoot, localX, localY);
      if (!frameHit || !holds(frameEl, frameHit)) {
        return { ok: false, blocker: formatHit(frameHit) };
      }
      localX -= contentLeft;
      localY -= contentTop;
    }
    const hit = topHitAt(targetRoot, localX, localY);
    if (hit && (holds(target, hit) || labels.includes(hit.closest?.(controls)))) {
      return { ok: true };
    }
    return { ok: false, blocker: formatHit(hit) };
  };
  let firstBlocker = "nothing";
  for (let idx = 0; idx < (points || []).length; idx += 1) {
    const verdict = testPoint(points[idx]);
    if (verdict.ok) return idx;
    if (idx === 0) firstBlocker = verdict.blocker;
  }
  return firstBlocker;
}"#
);

/// Static isolated-world JS helper checking whether a resolved DOM node handle is still connected
/// to its document.
pub(crate) const ISOLATED_NODE_IS_CONNECTED_FN: &str =
    "function () { return Boolean(this && this.isConnected); }";

/// Static isolated-world JS helper resolving a [`BrowserSelector`] to the live DOM Element handle
/// (returned as remote object, not by value) for `DOM.setFileInputFiles`, `select_option`, `set_checked`.
pub(crate) const ISOLATED_FIND_NODE_HANDLE_FN: &str = concat!(
    "function (selectorSpec) {\n",
    isolated_selector_core_js!(),
    r#"
  return resolveSelector(selectorSpec).el;
}"#
);

/// Static isolated-world JS helper selecting `<option>`(s) on a `<select>` element.
pub(crate) const ISOLATED_SELECT_OPTION_FN: &str = r#"function (criteria) {
  if (!this || (this.localName || "").toLowerCase() !== "select") {
    return { ok: false, error: "target element is not a <select>" };
  }
  const options = Array.from(this.options || []);
  const wantValues = Array.isArray(criteria.values) ? criteria.values : null;
  const matched = [];
  for (let idx = 0; idx < options.length; idx += 1) {
    const opt = options[idx];
    let hit = false;
    if (wantValues !== null) {
      hit = wantValues.includes(opt.value) || wantValues.includes((opt.textContent || "").trim());
    } else if (criteria.index != null) {
      hit = idx === criteria.index;
    } else if (criteria.value != null) {
      hit = opt.value === criteria.value;
    } else if (criteria.label != null) {
      hit = (opt.textContent || "").trim() === criteria.label;
    }
    if (hit) {
      matched.push({ index: idx, value: opt.value, label: (opt.textContent || "").trim() });
    }
    if (this.multiple) {
      opt.selected = hit;
    } else if (hit && matched.length === 1) {
      opt.selected = true;
    }
  }
  if (matched.length === 0) {
    return { ok: false, error: "no matching <option> found in <select>" };
  }
  if (!this.multiple) {
    this.value = matched[0].value;
  }
  this.dispatchEvent(new Event("input", { bubbles: true }));
  this.dispatchEvent(new Event("change", { bubbles: true }));
  return { ok: true, selected: matched };
}"#;

/// Static isolated-world JS helper setting a checkbox/radio/switch checked state without
/// double-toggling ARIA click handlers and reporting the live post-action DOM state.
pub(crate) const ISOLATED_SET_CHECKED_FN: &str = r#"function (desiredChecked) {
  const desired = Boolean(desiredChecked);
  const tag = (this?.localName || "").toLowerCase();
  const inputType = (this?.getAttribute?.("type") || "").toLowerCase();
  if (tag === "input" && (inputType === "checkbox" || inputType === "radio")) {
    const previous = Boolean(this.checked);
    if (previous !== desired) {
      this.checked = desired;
      this.dispatchEvent(new Event("input", { bubbles: true }));
      this.dispatchEvent(new Event("change", { bubbles: true }));
    }
    const actual = Boolean(this.checked);
    return { ok: true, checked: actual, changed: previous !== actual };
  }
  const role = (this?.getAttribute?.("role") || "").toLowerCase();
  if (role === "checkbox" || role === "switch" || role === "radio") {
    const previous = this.getAttribute("aria-checked") === "true";
    if (previous !== desired) {
      if (typeof this.click === "function") this.click();
      const afterClick = this.getAttribute("aria-checked") === "true";
      if (afterClick !== desired) {
        this.setAttribute("aria-checked", desired ? "true" : "false");
        this.dispatchEvent(new Event("input", { bubbles: true }));
        this.dispatchEvent(new Event("change", { bubbles: true }));
      }
    }
    const actual = this.getAttribute("aria-checked") === "true";
    if (actual !== desired) {
      return {
        ok: false,
        checked: actual,
        changed: previous !== actual,
        error: "ARIA control did not transition to requested checked state",
      };
    }
    return { ok: true, checked: actual, changed: previous !== actual };
  }
  return { ok: false, error: "target element is not a checkbox, radio, or switch" };
}"#;

/// Static isolated-world JS helper searching for text in the document or inside any parsed rich
/// [`BrowserSelector`] scope (`css=`, `role=`, `text=`, `iframe >> ...`).
pub(crate) const ISOLATED_CONTAINS_TEXT_FN: &str = concat!(
    "function (query) {\n",
    isolated_selector_core_js!(),
    r#"
  let root = document.body || document.documentElement;
  let frameElements = [];
  if (query.scopeSelector) {
    const resolved = resolveSelector(query.scopeSelector);
    if (!resolved.el) return { found: false, visible: false };
    root = resolved.el;
    frameElements = resolved.frameElements;
  }
  if (!root) return { found: false, visible: false };
  const needle = collapse(query.text);
  const needleLower = needle.toLowerCase();
  const attachedHay = collapse(root.textContent ?? root.innerText ?? "");
  const visibleHay = collapse(root.innerText !== undefined ? root.innerText : root.textContent);
  const attachedMatched = query.exact ? attachedHay === needle : attachedHay.toLowerCase().includes(needleLower);
  const visibleTextMatched = query.exact ? visibleHay === needle : visibleHay.toLowerCase().includes(needleLower);
  const rootStyle = (root.ownerDocument?.defaultView || window).getComputedStyle(root);
  const rootStyleVisible = Boolean(rootStyle && rootStyle.display !== "none" && rootStyle.visibility !== "hidden" && Number(rootStyle.opacity) !== 0);
  const scopedVisible = query.scopeSelector ? isVisible(root) : rootStyleVisible;
  const visible = visibleTextMatched && scopedVisible && frameElements.every(isVisible);
  return { found: attachedMatched, visible };
}"#
);

/// Static isolated-world JS helper checking text content and visibility on a specific resolved
/// DOM element (`this`), used when `wait_for_text` is scoped by an ARIA ref.
pub(crate) const ISOLATED_NODE_CONTAINS_TEXT_FN: &str = r#"function (query) {
  const checkNodeText = (node) => {
    if (!node || !node.isConnected) return { found: false, visible: false };
    const collapse = (val) => String(val ?? "").replace(/\s+/g, " ").trim();
    const needle = collapse(query.text);
    const needleLower = needle.toLowerCase();
    const attachedHay = collapse(node.textContent ?? node.innerText ?? "");
    const visibleHay = collapse(node.innerText !== undefined ? node.innerText : node.textContent);
    const found = query.exact ? attachedHay === needle : attachedHay.toLowerCase().includes(needleLower);
    const visibleText = query.exact ? visibleHay === needle : visibleHay.toLowerCase().includes(needleLower);
    const style = (node.ownerDocument?.defaultView || window).getComputedStyle(node);
    const rect = node.getBoundingClientRect();
    const visible = visibleText && Boolean(style && style.display !== "none" && style.visibility !== "hidden" && Number(style.opacity) !== 0 && rect.width > 0 && rect.height > 0);
    return { found, visible };
  };
  return checkNodeText(this);
}"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rich_selector_parser_handles_aria_refs_roles_text_css_and_iframe_chains() {
        assert_eq!(
            parse_browser_selector("e12").expect("aria ref"),
            BrowserSelector::AriaRef {
                aria_ref: "e12".to_owned()
            }
        );
        assert_eq!(
            parse_browser_selector("role=button[name=\"Sign In\" exact]").expect("role"),
            BrowserSelector::Role {
                role: "button".to_owned(),
                name: Some("Sign In".to_owned()),
                exact: true,
            }
        );
        assert_eq!(
            parse_browser_selector("text=Welcome Back").expect("substring text"),
            BrowserSelector::Text {
                text: "Welcome Back".to_owned(),
                exact: false,
            }
        );
        assert_eq!(
            parse_browser_selector("text=\"Welcome Back\"").expect("exact text"),
            BrowserSelector::Text {
                text: "Welcome Back".to_owned(),
                exact: true,
            }
        );
        assert_eq!(
            parse_browser_selector("css=form > button.primary").expect("css"),
            BrowserSelector::Css {
                css: "form > button.primary".to_owned(),
            }
        );
        assert_eq!(
            parse_browser_selector(
                "iframe#checkout >> frame=iframe.inner >> role=button[name=\"Pay\"]"
            )
            .expect("iframe chain"),
            BrowserSelector::IframeChain {
                frames: vec![
                    BrowserSelector::Css {
                        css: "iframe#checkout".to_owned()
                    },
                    BrowserSelector::Css {
                        css: "iframe.inner".to_owned()
                    },
                ],
                target: Box::new(BrowserSelector::Role {
                    role: "button".to_owned(),
                    name: Some("Pay".to_owned()),
                    exact: false,
                }),
            }
        );

        assert!(parse_browser_selector("").is_err());
        assert!(parse_browser_selector("iframe >> ").is_err());
        assert!(parse_browser_selector("role=button[name=\"unclosed]").is_err());
        let too_deep = ["iframe"; MAX_IFRAME_DEPTH + 2].join(" >> ");
        assert!(parse_browser_selector(&too_deep).is_err());

        // AriaRef inside iframe chain must be rejected cleanly instead of silently failing in JS.
        for bad_chain in [
            "iframe#checkout >> e1",
            "iframe#checkout >> @e2",
            "iframe#checkout >> aria-ref=e3",
            "e1 >> button.pay",
            "frame=e1 >> button.pay",
        ] {
            assert!(
                parse_browser_selector(bad_chain).is_err(),
                "expected rejection for AriaRef in iframe chain `{bad_chain}`"
            );
        }
    }

    #[test]
    fn isolated_selector_scripts_share_core_engine_and_measure_iframe_after_scroll() {
        // Shared engine parity between locate, find-node-handle, and contains-text (`CS-85`).
        for script in [
            ISOLATED_LOCATE_ELEMENT_FN,
            ISOLATED_SELECTOR_HIT_TEST_FN,
            ISOLATED_FIND_NODE_HANDLE_FN,
            ISOLATED_CONTAINS_TEXT_FN,
        ] {
            assert!(script.contains("aria-labelledby"));
            assert!(script.contains("getAttribute?.(\"alt\")"));
            assert!(script.contains("getAttribute?.(\"title\")"));
            assert!(script.contains("tag === \"noscript\""));
            assert!(script.contains("cross-origin iframe is inaccessible"));
            assert!(script.contains("resolveSelector"));
        }

        // In ISOLATED_LOCATE_ELEMENT_FN, iframe `frameRect` MUST be measured AFTER `scrollIntoView`
        // and clip child coordinates to ancestor iframe content viewports.
        let scroll_idx = ISOLATED_LOCATE_ELEMENT_FN
            .find("el.scrollIntoView")
            .expect("scrollIntoView present");
        let frame_rect_idx = ISOLATED_LOCATE_ELEMENT_FN
            .find("const frameRect = frameEl.getBoundingClientRect()")
            .expect("frameRect measurement present");
        assert!(
            frame_rect_idx > scroll_idx,
            "iframe frameRect must be measured after scrollIntoView"
        );
        assert!(ISOLATED_LOCATE_ELEMENT_FN.contains("clipLeft = Math.max(clipLeft, contentLeft)"));
        assert!(
            ISOLATED_LOCATE_ELEMENT_FN
                .contains("clipRight = Math.min(clipRight, contentLeft + contentWidth)")
        );
        assert!(ISOLATED_SELECTOR_HIT_TEST_FN.contains("elementsFromPoint"));
        assert!(ISOLATED_SELECTOR_HIT_TEST_FN.contains("outside-iframe"));

        // ARIA set_checked clicks BEFORE falling back to setAttribute and reads live aria-checked.
        let click_idx = ISOLATED_SET_CHECKED_FN
            .find("this.click()")
            .expect("click present");
        let set_attr_idx = ISOLATED_SET_CHECKED_FN
            .find("this.setAttribute(\"aria-checked\"")
            .expect("fallback setAttribute present");
        assert!(
            click_idx < set_attr_idx,
            "ARIA switch must invoke click() before fallback setAttribute to avoid double-toggle"
        );
        assert!(
            ISOLATED_SET_CHECKED_FN
                .contains("const actual = this.getAttribute(\"aria-checked\") === \"true\"")
        );
    }
}
