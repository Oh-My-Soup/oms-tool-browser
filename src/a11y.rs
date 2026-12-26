//! Built-in accessibility (a11y) audit checks over the compiled ARIA accessibility tree
//! and optional isolated-world DOM metadata (RFC-0002 `CS-37`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::aria::{CompiledAriaNode, CompiledAriaSnapshot};

/// Maximum representative node samples retained per a11y rule finding (`CS-37`).
pub const MAX_A11Y_NODES_PER_FINDING: usize = 10;

/// Severity level assigned to an accessibility audit finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A11ySeverity {
    Minor,
    Moderate,
    Serious,
    Critical,
}

/// Representative element sample inside an [`A11yFinding`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yNodeSample {
    pub target: String,
    pub detail: String,
}

/// Single accessibility rule finding produced by [`run_aria_a11y_audit`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yFinding {
    pub rule_id: String,
    pub severity: A11ySeverity,
    pub help: String,
    pub tags: Vec<String>,
    pub node_count: usize,
    pub nodes: Vec<A11yNodeSample>,
}

/// Aggregate counts in an [`A11yAuditReport`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yAuditCounts {
    pub violations: usize,
    pub passes: usize,
}

/// Structured accessibility audit report returned by `a11y_audit`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct A11yAuditReport {
    pub url: String,
    pub counts: A11yAuditCounts,
    pub findings: Vec<A11yFinding>,
    pub summary: String,
}

/// Optional DOM-level supplement captured via isolated world (checks `html[lang]` and duplicate `id`s).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DomA11ySupplement {
    #[serde(default)]
    pub has_lang: Option<bool>,
    #[serde(default)]
    pub duplicate_ids: Vec<String>,
    #[serde(default)]
    pub images_missing_alt: Vec<String>,
}

/// Static isolated-world JS snippet collecting DOM-only a11y signals (`html[lang]`, duplicate IDs,
/// `<img>` missing `alt`).
pub(crate) const ISOLATED_DOM_A11Y_AUDIT_FN: &str = r#"function () {
  const MAX_SCAN = 10000;
  const lang = (document.documentElement?.getAttribute("lang") || "").trim();
  const seenIds = new Map();
  const duplicateIds = [];
  const withId = document.querySelectorAll("[id]");
  const idLimit = Math.min(withId.length, MAX_SCAN);
  for (let idx = 0; idx < idLimit; idx += 1) {
    const id = withId[idx].getAttribute("id");
    if (!id) continue;
    const count = (seenIds.get(id) || 0) + 1;
    seenIds.set(id, count);
    if (count === 2 && duplicateIds.length < 20) duplicateIds.push(id);
  }
  const imagesMissingAlt = [];
  const imgs = document.querySelectorAll("img");
  const imgLimit = Math.min(imgs.length, MAX_SCAN);
  for (let idx = 0; idx < imgLimit; idx += 1) {
    const img = imgs[idx];
    const role = (img.getAttribute("role") || "").toLowerCase();
    if (role === "presentation" || role === "none") continue;
    if (!img.hasAttribute("alt") && !img.getAttribute("aria-label") && !img.getAttribute("aria-labelledby")) {
      if (imagesMissingAlt.length < 20) {
        const src = (img.getAttribute("src") || "").slice(0, 80);
        imagesMissingAlt.push(src ? `img[src="${src}"]` : `img:nth-of-type(${idx + 1})`);
      }
    }
  }
  return {
    has_lang: lang.length > 0,
    duplicate_ids: duplicateIds,
    images_missing_alt: imagesMissingAlt,
  };
}"#;

#[derive(Default)]
struct AuditAccumulator {
    has_document_title: bool,
    has_main_landmark: bool,
    heading_levels: Vec<(u8, String)>,
    unlabeled_buttons: Vec<A11yNodeSample>,
    unlabeled_links: Vec<A11yNodeSample>,
    unlabeled_inputs: Vec<A11yNodeSample>,
    unlabeled_images: Vec<A11yNodeSample>,
}

fn node_target_label(node: &CompiledAriaNode) -> String {
    match &node.aria_ref {
        Some(aria_ref) => format!("{} [ref={aria_ref}]", node.role),
        None => format!("{}#{}", node.role, node.node_id),
    }
}

fn walk_aria_for_audit(node: &CompiledAriaNode, acc: &mut AuditAccumulator) {
    match node.role.as_str() {
        "document" => {
            if !node.name.trim().is_empty() {
                acc.has_document_title = true;
            }
        }
        "main" => {
            acc.has_main_landmark = true;
        }
        "heading" => {
            let level = node
                .attributes
                .iter()
                .find_map(|attr| attr.strip_prefix("level="))
                .and_then(|digits| digits.parse::<u8>().ok())
                .unwrap_or(1)
                .clamp(1, 6);
            acc.heading_levels.push((level, node.name.clone()));
        }
        "button" if node.name.trim().is_empty() => {
            acc.unlabeled_buttons.push(A11yNodeSample {
                target: node_target_label(node),
                detail: "button has no accessible name".to_owned(),
            });
        }
        "link" if node.name.trim().is_empty() => {
            acc.unlabeled_links.push(A11yNodeSample {
                target: node_target_label(node),
                detail: "link has no accessible name".to_owned(),
            });
        }
        "textbox" | "searchbox" | "combobox" | "checkbox" | "radio" | "slider" | "spinbutton"
            if node.name.trim().is_empty() =>
        {
            acc.unlabeled_inputs.push(A11yNodeSample {
                target: node_target_label(node),
                detail: format!("{} control has no accessible label", node.role),
            });
        }
        "img" | "image" if node.name.trim().is_empty() => {
            acc.unlabeled_images.push(A11yNodeSample {
                target: node_target_label(node),
                detail: "image has no alt text or accessible name".to_owned(),
            });
        }
        _ => {}
    }

    for child in &node.children {
        walk_aria_for_audit(child, acc);
    }
}

fn push_finding(
    findings: &mut Vec<A11yFinding>,
    rule_id: &str,
    severity: A11ySeverity,
    help: &str,
    tags: &[&str],
    samples: Vec<A11yNodeSample>,
) {
    if samples.is_empty() {
        return;
    }
    let total = samples.len();
    findings.push(A11yFinding {
        rule_id: rule_id.to_owned(),
        severity,
        help: help.to_owned(),
        tags: tags.iter().map(|tag| (*tag).to_owned()).collect(),
        node_count: total,
        nodes: samples
            .into_iter()
            .take(MAX_A11Y_NODES_PER_FINDING)
            .collect(),
    });
}

/// Run structural WCAG 2.1 A/AA accessibility checks over `snapshot` and optional DOM supplement.
pub fn run_aria_a11y_audit(
    url: &str,
    snapshot: &CompiledAriaSnapshot,
    dom_supplement: Option<&DomA11ySupplement>,
    rule_filter: Option<&[String]>,
) -> A11yAuditReport {
    let mut acc = AuditAccumulator::default();
    for root in &snapshot.roots {
        walk_aria_for_audit(root, &mut acc);
    }

    let mut all_findings = Vec::new();
    let mut rules_checked = 0usize;

    let want_rule = |rule_id: &str| -> bool {
        rule_filter.is_none_or(|allowed| {
            allowed.is_empty()
                || allowed
                    .iter()
                    .any(|item| item.eq_ignore_ascii_case(rule_id))
        })
    };

    if want_rule("document-title") {
        rules_checked = rules_checked.saturating_add(1);
        if !acc.has_document_title {
            push_finding(
                &mut all_findings,
                "document-title",
                A11ySeverity::Serious,
                "Document must have a non-empty accessible title",
                &["wcag2a", "wcag242"],
                vec![A11yNodeSample {
                    target: "document".to_owned(),
                    detail: "missing or empty document title".to_owned(),
                }],
            );
        }
    }

    if want_rule("button-name") {
        rules_checked = rules_checked.saturating_add(1);
        push_finding(
            &mut all_findings,
            "button-name",
            A11ySeverity::Critical,
            "Buttons must have discernible accessible text",
            &["wcag2a", "wcag412"],
            acc.unlabeled_buttons,
        );
    }

    if want_rule("link-name") {
        rules_checked = rules_checked.saturating_add(1);
        push_finding(
            &mut all_findings,
            "link-name",
            A11ySeverity::Serious,
            "Links must have discernible accessible text",
            &["wcag2a", "wcag244", "wcag412"],
            acc.unlabeled_links,
        );
    }

    if want_rule("label") {
        rules_checked = rules_checked.saturating_add(1);
        push_finding(
            &mut all_findings,
            "label",
            A11ySeverity::Critical,
            "Form controls must have an associated accessible label",
            &["wcag2a", "wcag131", "wcag412"],
            acc.unlabeled_inputs,
        );
    }

    if want_rule("image-alt") {
        rules_checked = rules_checked.saturating_add(1);
        let mut img_samples = acc.unlabeled_images;
        if let Some(dom) = dom_supplement {
            for target in &dom.images_missing_alt {
                img_samples.push(A11yNodeSample {
                    target: target.clone(),
                    detail: "<img> element missing alt attribute".to_owned(),
                });
            }
        }
        push_finding(
            &mut all_findings,
            "image-alt",
            A11ySeverity::Critical,
            "Images must provide alternative text",
            &["wcag2a", "wcag111"],
            img_samples,
        );
    }

    if want_rule("heading-order") {
        rules_checked = rules_checked.saturating_add(1);
        let mut skipped = Vec::new();
        let mut prev_level: Option<u8> = None;
        for (level, heading_name) in &acc.heading_levels {
            if let Some(prev) = prev_level {
                if *level > prev.saturating_add(1) {
                    skipped.push(A11yNodeSample {
                        target: format!("heading[level={level}]"),
                        detail: format!(
                            "heading level jumped from h{prev} to h{level} (`{heading_name}`)"
                        ),
                    });
                }
            }
            prev_level = Some(*level);
        }
        push_finding(
            &mut all_findings,
            "heading-order",
            A11ySeverity::Moderate,
            "Heading levels should increase by at most one level at a time",
            &["best-practice"],
            skipped,
        );
    }

    if want_rule("landmark-one-main") {
        rules_checked = rules_checked.saturating_add(1);
        if !snapshot.roots.is_empty() && !acc.has_main_landmark {
            push_finding(
                &mut all_findings,
                "landmark-one-main",
                A11ySeverity::Moderate,
                "Document should contain a main landmark region",
                &["best-practice"],
                vec![A11yNodeSample {
                    target: "document".to_owned(),
                    detail: "no `main` landmark found in accessibility tree".to_owned(),
                }],
            );
        }
    }

    if let Some(dom) = dom_supplement {
        if want_rule("html-has-lang") {
            rules_checked = rules_checked.saturating_add(1);
            if dom.has_lang == Some(false) {
                push_finding(
                    &mut all_findings,
                    "html-has-lang",
                    A11ySeverity::Serious,
                    "<html> element must declare a non-empty `lang` attribute",
                    &["wcag2a", "wcag311"],
                    vec![A11yNodeSample {
                        target: "html".to_owned(),
                        detail: "<html> is missing a non-empty `lang` attribute".to_owned(),
                    }],
                );
            }
        }
        if want_rule("duplicate-id") {
            rules_checked = rules_checked.saturating_add(1);
            let dup_samples: Vec<A11yNodeSample> = dom
                .duplicate_ids
                .iter()
                .map(|dup| A11yNodeSample {
                    target: format!("#{dup}"),
                    detail: format!("duplicate DOM id `{dup}`"),
                })
                .collect();
            push_finding(
                &mut all_findings,
                "duplicate-id",
                A11ySeverity::Moderate,
                "DOM `id` attribute values must be unique",
                &["wcag2a", "wcag411"],
                dup_samples,
            );
        }
    }

    // Sort deterministically by severity (Critical first), then rule_id.
    let mut by_key: BTreeMap<(std::cmp::Reverse<A11ySeverity>, String), A11yFinding> =
        BTreeMap::new();
    for finding in all_findings {
        by_key.insert(
            (std::cmp::Reverse(finding.severity), finding.rule_id.clone()),
            finding,
        );
    }
    let findings: Vec<A11yFinding> = by_key.into_values().collect();
    let violations = findings.len();
    let passes = rules_checked.saturating_sub(violations);

    let summary = format_a11y_summary(url, violations, passes, &findings);
    A11yAuditReport {
        url: url.to_owned(),
        counts: A11yAuditCounts { violations, passes },
        findings,
        summary,
    }
}

fn format_a11y_summary(
    url: &str,
    violations: usize,
    passes: usize,
    findings: &[A11yFinding],
) -> String {
    let mut lines = vec![format!(
        "A11y audit for {url}: violations={violations}, passes={passes}"
    )];
    for finding in findings {
        lines.push(format!(
            "- [{:?}] {}: {} ({} node(s))",
            finding.severity, finding.rule_id, finding.help, finding.node_count
        ));
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::aria::{
        AriaSnapshotOptions, RawCdpAxNode, RawCdpAxProperty, RawCdpAxValue, compile_aria_snapshot,
    };

    fn ax_node(id: &str, parent: Option<&str>, role: &str, name: &str) -> RawCdpAxNode {
        RawCdpAxNode {
            node_id: id.to_owned(),
            parent_id: parent.map(str::to_owned),
            role: Some(RawCdpAxValue {
                value_type: "role".to_owned(),
                value: json!(role),
            }),
            name: Some(RawCdpAxValue {
                value_type: "string".to_owned(),
                value: json!(name),
            }),
            ..RawCdpAxNode::default()
        }
    }

    #[test]
    fn a11y_audit_flags_unlabeled_controls_heading_skips_missing_lang_and_duplicate_ids() {
        let mut h1 = ax_node("2", Some("1"), "heading", "Top");
        h1.properties.push(RawCdpAxProperty {
            name: "level".to_owned(),
            value: RawCdpAxValue {
                value_type: "integer".to_owned(),
                value: json!(1),
            },
        });
        let mut h3 = ax_node("3", Some("1"), "heading", "Skipped");
        h3.properties.push(RawCdpAxProperty {
            name: "level".to_owned(),
            value: RawCdpAxValue {
                value_type: "integer".to_owned(),
                value: json!(3),
            },
        });
        let nodes = vec![
            ax_node("1", None, "RootWebArea", ""),
            h1,
            h3,
            ax_node("4", Some("1"), "button", ""),
            ax_node("5", Some("1"), "textbox", ""),
            ax_node("6", Some("1"), "img", ""),
        ];
        let snap = compile_aria_snapshot(&nodes, AriaSnapshotOptions::default());
        let dom = DomA11ySupplement {
            has_lang: Some(false),
            duplicate_ids: vec!["dup-field".to_owned()],
            images_missing_alt: Vec::new(),
        };
        let report = run_aria_a11y_audit("https://example.com/", &snap, Some(&dom), None);
        let rule_ids: Vec<&str> = report
            .findings
            .iter()
            .map(|finding| finding.rule_id.as_str())
            .collect();
        for expected in [
            "document-title",
            "button-name",
            "label",
            "image-alt",
            "heading-order",
            "landmark-one-main",
            "html-has-lang",
            "duplicate-id",
        ] {
            assert!(
                rule_ids.contains(&expected),
                "missing rule `{expected}` in {rule_ids:?}"
            );
        }
    }
}
