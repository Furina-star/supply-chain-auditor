//! Unified diff generation and inline finding anchor helpers.

use std::collections::HashSet;

use similar::{ChangeTag, TextDiff};

use crate::model::{DiffHunk, DiffLine, DiffLineKind, Finding};

// Default unchanged context lines shown around each change.
pub const DEFAULT_CONTEXT_LINES: usize = 3;

/// Strips a single trailing LF or CRLF without allocating.
fn strip_line_ending(line: &str) -> &str {
    let without_lf = line.strip_suffix('\n').unwrap_or(line);
    without_lf.strip_suffix('\r').unwrap_or(without_lf)
}

/// Converts a 0-based index from similar into a 1-based line number.
fn to_one_based(index: usize) -> Option<u32> {
    index.checked_add(1).and_then(|n| u32::try_from(n).ok())
}

/// Builds one all-added diff hunk for a new file.
pub fn diff_new_file(new_source: &str) -> Vec<DiffHunk> {
    let lines: Vec<DiffLine> = new_source
        .lines()
        .enumerate()
        .map(|(idx, line)| DiffLine {
            old_line: None,
            new_line: to_one_based(idx),
            kind: DiffLineKind::Added,
            content: line.to_string(),
        })
        .collect();

    if lines.is_empty() {
        return Vec::new();
    }

    vec![DiffHunk {
        header: format!("@@ -0,0 +1,{} @@", lines.len()),
        lines,
    }]
}

/// Computes unified diff hunks between an optional old source and the new source.
pub fn unified_diff(
    old_source: Option<&str>,
    new_source: &str,
    context_lines: usize,
) -> Vec<DiffHunk> {
    let Some(old_source) = old_source else {
        return diff_new_file(new_source);
    };

    // Skip the diff engine entirely when both versions are byte-identical.
    if old_source == new_source {
        return Vec::new();
    }

    let text_diff = TextDiff::from_lines(old_source, new_source);
    let mut unified = text_diff.unified_diff();
    unified.context_radius(context_lines);

    unified
        .iter_hunks()
        .map(|hunk| {
            let mut header = hunk.header().to_string();
            while header.ends_with('\n') || header.ends_with('\r') {
                header.pop();
            }

            let lines = hunk
                .iter_changes()
                .map(|change| {
                    let kind = match change.tag() {
                        ChangeTag::Equal => DiffLineKind::Context,
                        ChangeTag::Insert => DiffLineKind::Added,
                        ChangeTag::Delete => DiffLineKind::Removed,
                    };

                    DiffLine {
                        old_line: change.old_index().and_then(to_one_based),
                        new_line: change.new_index().and_then(to_one_based),
                        kind,
                        content: strip_line_ending(change.value()).to_string(),
                    }
                })
                .collect();

            DiffHunk { header, lines }
        })
        .collect()
}

/// Iterates findings anchored to a 1-based line without allocating.
pub fn findings_for_line(
    findings: &[Finding],
    line: Option<u32>,
) -> impl Iterator<Item = &Finding> {
    findings
        .iter()
        .filter(move |finding| line.is_some() && finding.line == line)
}

/// Ensures every line-anchored finding appears in at least one diff hunk.
pub fn ensure_finding_hunks(
    hunks: &mut Vec<DiffHunk>,
    new_source: &str,
    findings: &[Finding],
    context_lines: usize,
) {
    let source_lines: Vec<&str> = new_source.lines().collect();
    if source_lines.is_empty() || findings.is_empty() {
        return;
    }

    let covered_lines: HashSet<usize> = hunks
        .iter()
        .flat_map(|hunk| hunk.lines.iter())
        .filter_map(|diff_line| diff_line.new_line)
        .filter_map(|line_no| usize::try_from(line_no).ok())
        .collect();

    let max_line = source_lines.len();
    let mut missing_lines: Vec<usize> = findings
        .iter()
        .filter_map(|finding| finding.line)
        .filter_map(|line_no| {
            let idx = usize::try_from(line_no).ok()?;
            (idx >= 1 && idx <= max_line && !covered_lines.contains(&idx)).then_some(idx)
        })
        .collect();

    if missing_lines.is_empty() {
        return;
    }

    missing_lines.sort_unstable();
    missing_lines.dedup();

    // Expand each missing line by +/- context_lines (1-based inclusive) and merge
    // overlapping or back-to-back ranges (`<= last_end + 1`) so we don't emit
    // awkward adjacent hunks with zero lines between them.
    let mut windows: Vec<(usize, usize)> = Vec::new();
    for line_no in missing_lines {
        let start = line_no.saturating_sub(context_lines).max(1);
        let end = line_no.saturating_add(context_lines).min(max_line);

        if let Some((_, last_end)) = windows.last_mut()
            && start <= last_end.saturating_add(1)
        {
            *last_end = (*last_end).max(end);
            continue;
        }
        windows.push((start, end));
    }

    // Carve out any lines already present in existing hunks...
    // if a `new_line` ends up in two hunks, the diff pane and scrollbar markers
    // will anchor and render the same finding twice.
    for (start, end) in windows {
        let mut seg_start: Option<usize> = None;
        for line_no in start..=end {
            if covered_lines.contains(&line_no) {
                if let Some(s) = seg_start.take() {
                    let count = line_no - s;
                    let lines = (s..line_no)
                        .map(|n| DiffLine {
                            old_line: None,
                            new_line: u32::try_from(n).ok(),
                            kind: DiffLineKind::Context,
                            content: source_lines[n - 1].to_string(),
                        })
                        .collect();
                    hunks.push(DiffHunk {
                        header: format!("@@ +{s},{count} @@ finding context"),
                        lines,
                    });
                }
            } else if seg_start.is_none() {
                seg_start = Some(line_no);
            }
        }
        if let Some(s) = seg_start {
            let count = end - s + 1;
            let lines = (s..=end)
                .map(|n| DiffLine {
                    old_line: None,
                    new_line: u32::try_from(n).ok(),
                    kind: DiffLineKind::Context,
                    content: source_lines[n - 1].to_string(),
                })
                .collect();
            hunks.push(DiffHunk {
                header: format!("@@ +{s},{count} @@ finding context"),
                lines,
            });
        }
    }

    // Sort hunks top-to-bottom for TUI scrolling. Worth noting, deletion-only hunks
    // have no `new_line`, so falling back to `old_line` keeps them roughly in place...
    // not perfect if the file shifted a lot, but good enough for display order.
    hunks.sort_by_key(|hunk| {
        hunk.lines
            .iter()
            .find_map(|line| line.new_line.or(line.old_line))
            .unwrap_or(0)
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AnalyzerKind, Severity};

    // Builds a test finding anchored to an optional 1-based line.
    fn finding_at(line: Option<u32>) -> Finding {
        Finding {
            rule_id: "R-RS01".to_string(),
            severity: Severity::Critical,
            analyzer: AnalyzerKind::SynAst,
            line,
            message: "test finding".to_string(),
        }
    }

    #[test]
    fn new_file_produces_single_all_added_hunk() {
        let hunks = unified_diff(None, "fn main() {\n    println!(\"hi\");\n}\n", 3);
        assert_eq!(hunks.len(), 1);
        assert_eq!(hunks[0].header, "@@ -0,0 +1,3 @@");
        assert_eq!(hunks[0].lines.len(), 3);
        assert!(hunks[0].lines.iter().all(|l| l.kind == DiffLineKind::Added));
        assert_eq!(hunks[0].lines[0].old_line, None);
        assert_eq!(hunks[0].lines[0].new_line, Some(1));
        assert_eq!(hunks[0].lines[2].new_line, Some(3));
    }

    #[test]
    fn empty_new_file_and_identical_files_produce_no_hunks() {
        assert!(unified_diff(None, "", DEFAULT_CONTEXT_LINES).is_empty());
        assert!(unified_diff(Some("fn main() {}\n"), "fn main() {}\n", 3).is_empty());
    }

    #[test]
    fn modified_file_generates_context_removed_and_added_lines() {
        let old = "line1\r\nold_line\r\nline3\r\n";
        let new = "line1\r\nnew_line\r\nline3\r\n";

        let hunks = unified_diff(Some(old), new, 1);
        assert_eq!(hunks.len(), 1);

        let lines = &hunks[0].lines;
        assert_eq!(lines.len(), 4);

        assert_eq!(lines[0].kind, DiffLineKind::Context);
        assert_eq!(lines[0].old_line, Some(1));
        assert_eq!(lines[0].new_line, Some(1));
        assert_eq!(lines[0].content, "line1");

        assert_eq!(lines[1].kind, DiffLineKind::Removed);
        assert_eq!(lines[1].old_line, Some(2));
        assert_eq!(lines[1].new_line, None);
        assert_eq!(lines[1].content, "old_line");

        assert_eq!(lines[2].kind, DiffLineKind::Added);
        assert_eq!(lines[2].old_line, None);
        assert_eq!(lines[2].new_line, Some(2));
        assert_eq!(lines[2].content, "new_line");

        assert_eq!(lines[3].kind, DiffLineKind::Context);
        assert_eq!(lines[3].old_line, Some(3));
        assert_eq!(lines[3].new_line, Some(3));
    }

    #[test]
    fn ensure_finding_hunks_adds_merged_context_for_uncovered_lines() {
        let source = (1..=15)
            .map(|n| format!("let x{n} = {n};"))
            .collect::<Vec<_>>()
            .join("\n");

        // Start with no diff hunks (for example, an unchanged build.rs with existing risky code).
        let mut hunks = Vec::new();
        let findings = [
            finding_at(Some(3)),
            finding_at(Some(5)),
            finding_at(Some(14)),
        ];

        ensure_finding_hunks(&mut hunks, &source, &findings, 1);

        // Lines 3 (window 2..=4) and 5 (window 4..=6) merge into 2..=6; line 14 is 13..=15.
        assert_eq!(hunks.len(), 2);
        assert_eq!(hunks[0].header, "@@ +2,5 @@ finding context");
        assert_eq!(hunks[0].lines.first().and_then(|l| l.new_line), Some(2));
        assert_eq!(hunks[0].lines.last().and_then(|l| l.new_line), Some(6));
        assert_eq!(hunks[1].header, "@@ +13,3 @@ finding context");
        assert_eq!(hunks[1].lines.first().and_then(|l| l.new_line), Some(13));
        assert_eq!(hunks[1].lines.last().and_then(|l| l.new_line), Some(15));
    }

    #[test]
    fn ensure_finding_hunks_clips_windows_against_existing_hunks_without_duplicating_lines() {
        let source = (1..=15)
            .map(|n| format!("let x{n} = {n};"))
            .collect::<Vec<_>>()
            .join("\n");

        let mut hunks = vec![DiffHunk {
            header: "@@ -1,5 +1,5 @@".to_string(),
            lines: (1..=5)
                .map(|n| DiffLine {
                    old_line: Some(n),
                    new_line: Some(n),
                    kind: DiffLineKind::Context,
                    content: format!("let x{n} = {n};"),
                })
                .collect(),
        }];
        let findings = [finding_at(Some(4)), finding_at(Some(6))];

        ensure_finding_hunks(&mut hunks, &source, &findings, 2);

        let all_new_lines: Vec<u32> = hunks
            .iter()
            .flat_map(|h| h.lines.iter())
            .filter_map(|l| l.new_line)
            .collect();
        assert_eq!(all_new_lines.iter().filter(|&&n| n == 4).count(), 1);
        assert_eq!(all_new_lines.iter().filter(|&&n| n == 5).count(), 1);
        assert_eq!(hunks.len(), 2);
        assert_eq!(hunks[1].header, "@@ +6,3 @@ finding context");
        assert_eq!(hunks[1].lines.first().and_then(|l| l.new_line), Some(6));
        assert_eq!(hunks[1].lines.last().and_then(|l| l.new_line), Some(8));
    }

    #[test]
    fn findings_for_line_matches_only_exact_line_and_skips_none() {
        let findings = [
            finding_at(Some(2)),
            finding_at(None),
            finding_at(Some(2)),
            finding_at(Some(9)),
        ];

        assert_eq!(findings_for_line(&findings, Some(2)).count(), 2);
        assert_eq!(findings_for_line(&findings, Some(9)).count(), 1);
        assert_eq!(findings_for_line(&findings, None).count(), 0);
    }
}
