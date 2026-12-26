//! Revisioned ARIA accessibility snapshot baseline tracking and compact unified diffing
//! (parity with upstream `browser/snapshot-plus.ts`, RFC-0002 `CS-37`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::aria::AriaSnapshotOptions;

/// Maximum per-tab option-keyed ARIA baselines retained in memory (`CS-37`).
pub const MAX_SNAPSHOT_BASELINES: usize = 16;

/// Retained ARIA snapshot baseline for a given `(options)` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AriaSnapshotBaseline {
    pub url: String,
    pub revision: u64,
    pub snapshot: String,
}

/// Compact diff outcome comparing a new ARIA snapshot against the prior baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AriaSnapshotDiffResult {
    /// First capture on this URL/key or diff was not smaller than the full snapshot.
    Full { revision: u64, snapshot: String },
    /// Exact match against the previous baseline on the same URL.
    Unchanged { revision: u64 },
    /// Compact unified-diff delta relative to `base_revision`.
    Delta {
        revision: u64,
        base_revision: u64,
        added_lines: usize,
        removed_lines: usize,
        delta: String,
    },
}

/// Build a stable baseline key from [`AriaSnapshotOptions`].
pub fn aria_snapshot_baseline_key(options: AriaSnapshotOptions) -> String {
    format!(
        "interactive={}|compact={}|depth={}",
        options.interactive_only,
        options.compact,
        options
            .max_depth
            .map_or_else(|| "none".to_owned(), |depth| depth.to_string())
    )
}

/// Compute a single unified-diff hunk replacing the differing middle span of `old_text` and
/// `new_text`, preserving up to three leading/trailing context lines.
pub fn compute_unified_snapshot_delta(old_text: &str, new_text: &str) -> (String, usize, usize) {
    let old_lines: Vec<&str> = old_text.lines().collect();
    let new_lines: Vec<&str> = new_text.lines().collect();

    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines.get(prefix) == new_lines.get(prefix)
    {
        prefix = prefix.saturating_add(1);
    }

    let mut suffix = 0usize;
    while suffix < old_lines.len().saturating_sub(prefix)
        && suffix < new_lines.len().saturating_sub(prefix)
        && old_lines.get(old_lines.len().saturating_sub(1).saturating_sub(suffix))
            == new_lines.get(new_lines.len().saturating_sub(1).saturating_sub(suffix))
    {
        suffix = suffix.saturating_add(1);
    }

    let start = prefix.saturating_sub(3);
    let old_change_end = old_lines.len().saturating_sub(suffix);
    let new_change_end = new_lines.len().saturating_sub(suffix);
    let after = suffix.min(3);

    let removed_lines = old_change_end.saturating_sub(prefix);
    let added_lines = new_change_end.saturating_sub(prefix);
    let old_span = old_change_end.saturating_add(after).saturating_sub(start);
    let new_span = new_change_end.saturating_add(after).saturating_sub(start);

    let mut out = Vec::with_capacity(old_span.saturating_add(new_span).saturating_add(1));
    out.push(format!(
        "@@ -{},{} +{},{} @@",
        start.saturating_add(1),
        old_span,
        start.saturating_add(1),
        new_span
    ));
    for line in old_lines.get(start..prefix).unwrap_or_default() {
        out.push(format!(" {line}"));
    }
    for line in old_lines.get(prefix..old_change_end).unwrap_or_default() {
        out.push(format!("-{line}"));
    }
    for line in new_lines.get(prefix..new_change_end).unwrap_or_default() {
        out.push(format!("+{line}"));
    }
    for line in old_lines
        .get(old_change_end..old_change_end.saturating_add(after))
        .unwrap_or_default()
    {
        out.push(format!(" {line}"));
    }

    (out.join("\n"), added_lines, removed_lines)
}

/// Update `baselines` for `key` and return an [`AriaSnapshotDiffResult`].
pub fn diff_aria_snapshot(
    baselines: &mut BTreeMap<String, AriaSnapshotBaseline>,
    key: &str,
    url: &str,
    snapshot: &str,
) -> AriaSnapshotDiffResult {
    if let Some(previous) = baselines.get(key) {
        if previous.url == url && previous.snapshot == snapshot {
            return AriaSnapshotDiffResult::Unchanged {
                revision: previous.revision,
            };
        }
        let revision = previous.revision.saturating_add(1);
        let base_revision = previous.revision;
        let same_url = previous.url == url;
        let previous_snapshot = previous.snapshot.clone();
        baselines.insert(
            key.to_owned(),
            AriaSnapshotBaseline {
                url: url.to_owned(),
                revision,
                snapshot: snapshot.to_owned(),
            },
        );
        if same_url {
            let (delta, added_lines, removed_lines) =
                compute_unified_snapshot_delta(&previous_snapshot, snapshot);
            if delta.len() < snapshot.len() {
                return AriaSnapshotDiffResult::Delta {
                    revision,
                    base_revision,
                    added_lines,
                    removed_lines,
                    delta,
                };
            }
        }
        return AriaSnapshotDiffResult::Full {
            revision,
            snapshot: snapshot.to_owned(),
        };
    }

    if baselines.len() >= MAX_SNAPSHOT_BASELINES {
        if let Some(oldest) = baselines.keys().next().cloned() {
            baselines.remove(&oldest);
        }
    }
    baselines.insert(
        key.to_owned(),
        AriaSnapshotBaseline {
            url: url.to_owned(),
            revision: 1,
            snapshot: snapshot.to_owned(),
        },
    );
    AriaSnapshotDiffResult::Full {
        revision: 1,
        snapshot: snapshot.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aria_snapshot_diff_returns_full_then_unchanged_then_compact_delta() {
        let mut baselines = BTreeMap::new();
        let key = aria_snapshot_baseline_key(AriaSnapshotOptions::default());
        let url = "https://portal.example.com/app";

        let base = [
            "- document \"Portal\":",
            "  - heading \"Dashboard\" [level=1]",
            "  - navigation \"Main\":",
            "    - link \"Home\" [ref=e1]",
            "    - link \"Settings\" [ref=e2]",
            "  - main:",
            "    - button \"Start Job\" [ref=e3]",
            "    - paragraph \"Status: Idle\"",
            "  - contentinfo \"Footer\"",
        ]
        .join("\n");

        let first = diff_aria_snapshot(&mut baselines, &key, url, &base);
        assert!(matches!(
            first,
            AriaSnapshotDiffResult::Full { revision: 1, .. }
        ));

        let second = diff_aria_snapshot(&mut baselines, &key, url, &base);
        assert_eq!(second, AriaSnapshotDiffResult::Unchanged { revision: 1 });

        let updated = base.replace("Status: Idle", "Status: Running");
        let third = diff_aria_snapshot(&mut baselines, &key, url, &updated);
        match third {
            AriaSnapshotDiffResult::Delta {
                revision,
                base_revision,
                added_lines,
                removed_lines,
                delta,
            } => {
                assert_eq!(revision, 2);
                assert_eq!(base_revision, 1);
                assert_eq!(added_lines, 1);
                assert_eq!(removed_lines, 1);
                assert!(delta.contains("-    - paragraph \"Status: Idle\""));
                assert!(delta.contains("+    - paragraph \"Status: Running\""));
            }
            other => panic!("expected compact Delta, got {other:?}"),
        }
    }
}
