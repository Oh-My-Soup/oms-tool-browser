//! Text for the captured entries of a tab. The model sees only the text of a result, not its
//! `details_json`.

use crate::{
    a11y::{A11yAuditReport, A11yFinding},
    browser::tab::ManagedTabSummary,
    telemetry::{
        ConsoleSnapshot, DialogPolicy, DialogState, DownloadState, NetworkEntry, NetworkSnapshot,
        TrackedDownload,
    },
};

/// Most bytes of entries in one result.
const MAX_ENTRIES_TEXT_BYTES: usize = 32 * 1024;

/// Most bytes of one entry, so that a single long one does not push out all others.
const MAX_ENTRY_TEXT_BYTES: usize = 4 * 1024;

pub(super) fn console_text(snapshot: &ConsoleSnapshot) -> String {
    let heading = format!(
        "Console entries: {} (next_seq={}, dropped={})",
        snapshot.entries.len(),
        snapshot.next_seq,
        snapshot.dropped_count
    );
    let entries = snapshot.entries.iter().map(|entry| {
        let location = entry
            .location
            .as_deref()
            .map_or_else(String::new, |location| format!(" ({location})"));
        format!(
            "[{}] {}: {}{location}",
            entry.seq,
            entry.level.as_str(),
            entry.text
        )
    });
    entry_list(heading, entries)
}

pub(super) fn network_text(snapshot: &NetworkSnapshot) -> String {
    let heading = format!(
        "Network requests: {} (next_seq={}, dropped={})",
        snapshot.entries.len(),
        snapshot.next_seq,
        snapshot.dropped_count
    );
    entry_list(heading, snapshot.entries.iter().map(network_entry))
}

fn network_entry(entry: &NetworkEntry) -> String {
    let outcome = match (entry.failed, entry.status) {
        (true, _) => format!(
            "failed: {}",
            entry.error_text.as_deref().unwrap_or("unknown error")
        ),
        (false, Some(status)) => status.to_string(),
        (false, None) => "no response yet".to_owned(),
    };
    let mut facts = vec![entry.resource_type.clone()];
    facts.extend(entry.mime_type.clone());
    facts.extend(
        entry
            .encoded_data_length
            .map(|size| format!("{size} bytes")),
    );
    facts.extend(
        entry
            .duration_ms
            .map(|duration| format!("{duration:.0} ms")),
    );
    format!(
        "[{}] {} {} -> {outcome} ({})",
        entry.seq,
        entry.method,
        entry.url,
        facts.join(", ")
    )
}

pub(super) fn downloads_text(folder: Option<&str>, downloads: &[TrackedDownload]) -> String {
    let mut heading = format!("Tracked downloads: {}", downloads.len());
    if let Some(folder) = folder {
        heading.push_str(" (download_dir=");
        heading.push_str(folder);
        heading.push(')');
    }
    let entries = downloads.iter().map(|download| {
        let state = match download.state {
            DownloadState::InProgress => "in progress",
            DownloadState::Completed => "completed",
            DownloadState::Canceled => "canceled",
        };
        format!(
            "{}: {state}, {} of {} bytes, from {}",
            download.suggested_filename,
            download.received_bytes,
            download.total_bytes,
            download.url
        )
    });
    entry_list(heading, entries)
}

pub(super) fn dialog_text(state: &DialogState) -> String {
    let policy = match state.policy {
        Some(DialogPolicy::Accept) => "accept",
        Some(DialogPolicy::Dismiss) => "dismiss",
        None => "none",
    };
    if !state.open {
        return format!("No JS dialog is open (automatic answer: {policy})");
    }
    let default_text = state
        .default_prompt
        .as_deref()
        .map_or_else(String::new, |text| format!(", default text {text:?}"));
    format!(
        "An open JS dialog waits for an answer: {} {:?} on {}{default_text} (automatic answer: {policy})",
        state.dialog_type.as_deref().unwrap_or("dialog"),
        state.message.as_deref().unwrap_or_default(),
        state.url.as_deref().unwrap_or("an unknown page"),
    )
}

pub(super) fn a11y_text(report: &A11yAuditReport) -> String {
    entry_list(
        report.summary.clone(),
        report.findings.iter().map(finding_entry),
    )
}

fn finding_entry(finding: &A11yFinding) -> String {
    let nodes: Vec<String> = finding
        .nodes
        .iter()
        .map(|node| format!("{}: {}", node.target, node.detail))
        .collect();
    format!("{}:\n{}", finding.rule_id, nodes.join("\n"))
}

/// The other targets of the browser are only counted: they can be private pages of the user.
pub(super) fn tabs_text(managed: &[ManagedTabSummary], target_count: usize) -> String {
    let heading = format!(
        "Managed tabs: {} (CDP targets: {target_count})",
        managed.len()
    );
    let entries = managed
        .iter()
        .map(|tab| format!("`{}`: {}", tab.name, tab.url));
    entry_list(heading, entries)
}

/// Put `entries`, oldest first, below `heading`. The newest ones stay if there are too many.
fn entry_list(
    heading: String,
    entries: impl DoubleEndedIterator<Item = String> + ExactSizeIterator,
) -> String {
    let total = entries.len();
    let mut size = 0usize;
    let mut kept = Vec::new();
    for entry in entries.rev() {
        let line = entry_line(&entry);
        size = size.saturating_add(line.len()).saturating_add(1);
        if size > MAX_ENTRIES_TEXT_BYTES {
            break;
        }
        kept.push(line);
    }

    let mut text = heading;
    let left_out = total.saturating_sub(kept.len());
    if left_out > 0 {
        let note = format!("\n[{left_out} earlier entries left out]");
        text.push_str(&note);
    }
    for line in kept.iter().rev() {
        text.push('\n');
        text.push_str(line);
    }
    text
}

/// Cut a long entry, and indent its further lines so that none of them looks like an entry.
fn entry_line(entry: &str) -> String {
    let kept = entry.floor_char_boundary(MAX_ENTRY_TEXT_BYTES);
    let mut line = entry
        .get(..kept)
        .unwrap_or_default()
        .replace('\n', "\n    ");
    if kept < entry.len() {
        line.push_str(" [cut]");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_that_do_not_fit_are_counted_and_the_newest_stay() {
        let entries: Vec<String> = (0..100)
            .map(|number| format!("entry-{number} {}", "x".repeat(2 * MAX_ENTRY_TEXT_BYTES)))
            .collect();

        let text = entry_list("heading".to_owned(), entries.into_iter());

        assert!(text.len() < MAX_ENTRIES_TEXT_BYTES + 100, "{}", text.len());
        assert!(text.contains("entry-99 "));
        assert!(!text.contains("entry-0 "));
        assert!(text.contains("[93 earlier entries left out]"), "{text}");
    }
}
