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
        frames.push(parse_single_selector(stripped)?);
    }
    let last = segments.last().ok_or_else(|| {
        BrowserError::InvalidArgument("iframe chain selector missing target segment".to_owned())
    })?;
    let target = Box::new(parse_single_selector(last)?);
    Ok(BrowserSelector::IframeChain { frames, target })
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

/// Static isolated-world JS helper resolving a [`BrowserSelector`] JSON payload into a DOM element
/// (including `role=`, `text=`, `css=`, and same-origin `iframe_chain` traversal) and returning
/// click/visibility geometry or state.
pub(crate) const ISOLATED_LOCATE_ELEMENT_FN: &str = r#"function (selectorSpec, options) {
  const MAX_SCAN = 10000;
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
    if (!doc) return null;
    if (spec.kind === "css") {
      return doc.querySelector(spec.css);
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
  let currentDoc = document;
  let offsetX = 0;
  let offsetY = 0;
  let targetSpec = selectorSpec;
  if (selectorSpec.kind === "iframe_chain") {
    for (const frameSpec of selectorSpec.frames || []) {
      const frameEl = findInDoc(currentDoc, frameSpec);
      if (!frameEl) return { found: false, reason: "iframe not found" };
      const frameRect = frameEl.getBoundingClientRect();
      offsetX += frameRect.left;
      offsetY += frameRect.top;
      try {
        currentDoc = frameEl.contentDocument;
      } catch {
        return { found: false, reason: "cross-origin iframe is inaccessible" };
      }
      if (!currentDoc) return { found: false, reason: "iframe has no accessible document" };
    }
    targetSpec = selectorSpec.target;
  }
  const el = findInDoc(currentDoc, targetSpec);
  if (!el) return { found: false };
  if (options && options.scrollIntoView && typeof el.scrollIntoView === "function") {
    el.scrollIntoView({ block: "center", inline: "center" });
  }
  const rect = el.getBoundingClientRect();
  return {
    found: true,
    visible: isVisible(el),
    tag: (el.localName || "").toLowerCase(),
    role: implicitRole(el),
    name: accessibleName(el).slice(0, 200),
    x: offsetX + rect.left,
    y: offsetY + rect.top,
    width: rect.width,
    height: rect.height,
  };
}"#;

/// Static isolated-world JS helper resolving a [`BrowserSelector`] to the live DOM Element handle
/// (returned as remote object, not by value) for `DOM.setFileInputFiles`, `select_option`, `set_checked`.
pub(crate) const ISOLATED_FIND_NODE_HANDLE_FN: &str = r#"function (selectorSpec) {
  const MAX_SCAN = 10000;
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
    if (tag === "input") {
      const t = (el.getAttribute("type") || "text").toLowerCase();
      if (t === "checkbox") return "checkbox";
      if (t === "radio") return "radio";
      if (t === "button" || t === "submit" || t === "reset") return "button";
      return "textbox";
    }
    return tag;
  };
  const accessibleName = (el) => {
    const aria = el.getAttribute?.("aria-label");
    if (aria) return collapse(aria);
    if (el.labels && el.labels.length > 0) {
      const joined = Array.from(el.labels).map((lbl) => collapse(lbl.textContent)).filter(Boolean).join(" ");
      if (joined) return joined;
    }
    return collapse(el.innerText || el.textContent || el.getAttribute?.("placeholder") || el.value);
  };
  const findInDoc = (doc, spec) => {
    if (!doc) return null;
    if (spec.kind === "css") return doc.querySelector(spec.css);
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
        const text = collapse(el.innerText || el.textContent);
        if (spec.exact ? text === want : text.toLowerCase().includes(wantLower)) best = el;
      }
      return best;
    }
    return null;
  };
  let currentDoc = document;
  let targetSpec = selectorSpec;
  if (selectorSpec.kind === "iframe_chain") {
    for (const frameSpec of selectorSpec.frames || []) {
      const frameEl = findInDoc(currentDoc, frameSpec);
      if (!frameEl || !frameEl.contentDocument) return null;
      currentDoc = frameEl.contentDocument;
    }
    targetSpec = selectorSpec.target;
  }
  return findInDoc(currentDoc, targetSpec);
}"#;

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

/// Static isolated-world JS helper setting a checkbox/radio/switch checked state.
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
    return { ok: true, checked: Boolean(this.checked), changed: previous !== desired };
  }
  const role = (this?.getAttribute?.("role") || "").toLowerCase();
  if (role === "checkbox" || role === "switch" || role === "radio") {
    const previous = this.getAttribute("aria-checked") === "true";
    if (previous !== desired) {
      this.setAttribute("aria-checked", desired ? "true" : "false");
      if (typeof this.click === "function") this.click();
    }
    return { ok: true, checked: desired, changed: previous !== desired };
  }
  return { ok: false, error: "target element is not a checkbox, radio, or switch" };
}"#;

/// Static isolated-world JS helper searching for text in the document (or scoped iframe chain).
pub(crate) const ISOLATED_CONTAINS_TEXT_FN: &str = r#"function (query) {
  const collapse = (val) => String(val ?? "").replace(/\s+/g, " ").trim();
  let currentDoc = document;
  if (query.frameChain && Array.isArray(query.frameChain)) {
    for (const css of query.frameChain) {
      const frameEl = currentDoc.querySelector(css);
      if (!frameEl || !frameEl.contentDocument) return { found: false };
      currentDoc = frameEl.contentDocument;
    }
  }
  const root = query.scopeCss ? currentDoc.querySelector(query.scopeCss) : currentDoc.body || currentDoc.documentElement;
  if (!root) return { found: false };
  const hay = collapse(root.innerText || root.textContent);
  const needle = collapse(query.text);
  const matched = query.exact ? hay === needle : hay.toLowerCase().includes(needle.toLowerCase());
  return { found: matched };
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
    }
}
