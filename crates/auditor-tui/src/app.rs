//! Interactive TUI state machine for pane focus, tree navigation, diff scrolling, and decisions.

use auditor_core::model::{AuditReport, Decision, FileAudit, Finding, PackageAudit};
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

/// Visual row height occupied by each inline AST callout card in the diff pane.
pub const CALLOUT_ROWS: u16 = 3;

/// Which of the two main panes currently recieves 'j'/'k' and 'Enter' input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    /// Left package / dependency tree pane.
    Tree,
    /// Right unified diff & inline AST findings pane.
    Diff,
}

/// Lightweight index pointer representing one selectable row in the left tree pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeRow {
    /// Top-level crate or AUR package row at 'report.packages[pkg_idx]'.
    Package { pkg_idx: usize },
    /// Nested file row under an expanded package at 'files[file_idx]'.
    File { pkg_idx: usize, file_idx: usize },
}

/// Complete mutable UI state driven by keyboard events and rendered by Ratatui.
#[derive(Debug)]
pub struct AppState {
    /// Scored audit report being inspected.
    pub report: AuditReport,
    /// Currently focused pane ('Tab' switches betweem 'Tree' and 'Diff').
    pub active_pane: ActivePane,
    /// Expansion flag aligned by index with 'report.packages'.
    pub expanded: Vec<bool>,
    /// Cursor position inside the flattened 'visible_rows()' list.
    pub selected_row: usize,
    /// Vertical scroll offset (in terminal rows) for the right diff pane.
    pub diff_scroll: u16,
    /// Active finding index for 'n'/'N' navigation inside the current file.
    pub selected_finding: Option<usize>,
    /// Transient feedback banner (for example, why one-key approve was blocked).
    pub status_message: Option<String>,
    /// Set to 'true' when the user aborts or finishes the session,
    pub should_quit: bool,
}

impl AppState {
    /// Initializes TUI state, auto-expanding the first flagged package for immediate review.
    pub fn new(report: AuditReport) -> Self {
        let (expanded, selected_row) = initial_selection(&report);

        Self {
            report,
            active_pane: ActivePane::Tree,
            expanded,
            selected_row,
            diff_scroll: 0,
            selected_finding: None,
            status_message: None,
            should_quit: false,
        }
    }

    /// Replaces the active report when a background audit finishes and resets selection state.
    pub fn apply_report(&mut self, report: AuditReport) {
        let (expanded, selected_row) = initial_selection(&report);
        let pkg_count = report.packages.len();
        let finding_count = report.all_findings().count();

        self.report = report;
        self.active_pane = ActivePane::Tree;
        self.expanded = expanded;
        self.selected_row = selected_row;
        self.diff_scroll = 0;
        self.selected_finding = None;
        self.status_message = Some(format!(
            "Audit complete: {pkg_count} crates scanned, {finding_count} findings"
        ));
    }

    /// Builds the ordered list of currently visible package and child file rows.
    pub fn visible_rows(&self) -> Vec<TreeRow> {
        let mut rows = Vec::with_capacity(self.report.packages.len() * 2);

        for (pkg_idx, pkg) in self.report.packages.iter().enumerate() {
            rows.push(TreeRow::Package { pkg_idx });
            if self.expanded.get(pkg_idx).copied().unwrap_or(false) {
                for file_idx in 0..pkg.files.len() {
                    rows.push(TreeRow::File { pkg_idx, file_idx });
                }
            }
        }

        rows
    }

    /// Returns the index of the package currently selcted (directly or via one of its files).
    pub fn active_package_index(&self) -> Option<usize> {
        match self.visible_rows().get(self.selected_row).copied()? {
            TreeRow::Package { pkg_idx } | TreeRow::File { pkg_idx, .. } => Some(pkg_idx),
        }
    }

    /// Returns the currently active '(pkg_idx, file_idx)' pair for the right diff pane.
    pub fn active_file_indices(&self) -> Option<(usize, usize)> {
        match self.visible_rows().get(self.selected_row).copied()? {
            TreeRow::File { pkg_idx, file_idx } => Some((pkg_idx, file_idx)),
            TreeRow::Package { pkg_idx } => {
                if self.report.packages.get(pkg_idx)?.files.is_empty() {
                    None
                } else {
                    Some((pkg_idx, 0))
                }
            }
        }
    }

    /// Returns a reference to the currently selected package, if any.
    pub fn active_package(&self) -> Option<&PackageAudit> {
        self.report.packages.get(self.active_package_index()?)
    }

    /// Returns a reference to the file currently shown in the diff pane, if any.
    pub fn active_file(&self) -> Option<&FileAudit> {
        let (pkg_idx, file_idx) = self.active_file_indices()?;
        self.report.packages.get(pkg_idx)?.files.get(file_idx)
    }

    /// Processes a single keyboard press and mutates UI state accordingly.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.abort();
            return;
        }

        match key.code {
            KeyCode::Char('x') | KeyCode::Esc => self.abort(),
            KeyCode::Tab => self.toggle_pane(),
            KeyCode::Char('j') | KeyCode::Down => self.move_down(),
            KeyCode::Char('k') | KeyCode::Up => self.move_up(),
            KeyCode::Enter | KeyCode::Char(' ') => {
                if self.active_pane == ActivePane::Tree {
                    self.toggle_expand();
                }
            }
            KeyCode::Char('n') => self.jump_finding(true),
            KeyCode::Char('N') => self.jump_finding(false),
            KeyCode::Char('a') => self.approve_selected(),
            KeyCode::Char('Q') => self.quarantine_selected(),
            _ => {}
        }
    }

    /// Switches keyboard focus between the left tree pane and right diff pane.
    pub fn toggle_pane(&mut self) {
        self.status_message = None;
        self.active_pane = match self.active_pane {
            ActivePane::Tree => ActivePane::Diff,
            ActivePane::Diff => ActivePane::Tree,
        };
    }

    /// Moves the tree cursor down or scrolls the diff pane down depending on focus.
    pub fn move_down(&mut self) {
        self.status_message = None;
        match self.active_pane {
            ActivePane::Tree => {
                let row_count = self.visible_rows().len();
                if row_count == 0 {
                    return;
                }
                let prev_file = self.active_file_indices();
                self.selected_row = (self.selected_row + 1).min(row_count - 1);
                if self.active_file_indices() != prev_file {
                    self.reset_diff_view();
                }
            }
            ActivePane::Diff => {
                let max_scroll = self
                    .active_file()
                    .map(total_diff_rows)
                    .unwrap_or(0)
                    .saturating_sub(1);
                self.diff_scroll = self.diff_scroll.saturating_add(1).min(max_scroll);
            }
        }
    }

    /// Moves the tree cursor up or scrolls the diff pane up depending on focus.
    pub fn move_up(&mut self) {
        self.status_message = None;
        match self.active_pane {
            ActivePane::Tree => {
                let prev_file = self.active_file_indices();
                self.selected_row = self.selected_row.saturating_sub(1);
                if self.active_file_indices() != prev_file {
                    self.reset_diff_view();
                }
            }
            ActivePane::Diff => {
                self.diff_scroll = self.diff_scroll.saturating_sub(1);
            }
        }
    }

    /// Expands or collapses the currently selected package nod in the tree pane.
    pub fn toggle_expand(&mut self) {
        self.status_message = None;
        let rows = self.visible_rows();
        let Some(row) = rows.get(self.selected_row).copied() else {
            return;
        };

        match row {
            TreeRow::Package { pkg_idx } => {
                if !self.report.packages[pkg_idx].files.is_empty() {
                    self.expanded[pkg_idx] = !self.expanded[pkg_idx]
                }
            }
            TreeRow::File { pkg_idx, .. } => {
                // Collapsing from a child file returns the cursor cleanly to its parent row.
                self.expanded[pkg_idx] = false;
                if let Some(parent_row) = self
                    .visible_rows()
                    .iter()
                    .position(|r| *r == TreeRow::Package { pkg_idx })
                {
                    self.selected_row = parent_row;
                }
            }
        }
    }

    /// Jump 'diff_scroll' to the next ('forward = true') or previous finding in the active file.
    pub fn jump_finding(&mut self, forward: bool) {
        let Some(file) = self.active_file() else {
            return;
        };
        let offsets = finding_scroll_offsets(file);
        if offsets.is_empty() {
            return;
        }

        let next_idx = match self.selected_finding {
            None if forward => 0,
            None => offsets.len() - 1,
            Some(curr) if forward => (curr + 1) % offsets.len(),
            Some(0) => offsets.len() - 1,
            Some(curr) => curr - 1,
        };

        self.selected_finding = Some(next_idx);
        // leave 1 line of context above the flagged source line when possible.
        self.diff_scroll = offsets[next_idx].saturating_sub(1);
    }

    /// Marks the active package approved unless it contains blocking `CRITICAL` findings.
    pub fn approve_selected(&mut self) {
        let Some(pkg_idx) = self.active_package_index() else {
            return;
        };
        let pkg = &mut self.report.packages[pkg_idx];

        if pkg.all_findings().any(Finding::blocks_auto_approve) {
            self.status_message = Some(format!(
                "Blocked: {} has CRITICAL findings — one-key approve disabled",
                pkg.name
            ));
            return;
        }

        pkg.decision = Decision::Approved;
        self.status_message = Some(format!("Approved {}", pkg.name));
    }

    /// Marks the active package as quarantined so it is skipped during installation.
    pub fn quarantine_selected(&mut self) {
        let Some(pkg_idx) = self.active_package_index() else {
            return;
        };
        let pkg = &mut self.report.packages[pkg_idx];
        pkg.decision = Decision::Quarantined;
        self.status_message = Some(format!("Quarantined {}", pkg.name));
    }

    /// Aborts the audit session and signals the event loop to exit with a blocking status.
    pub fn abort(&mut self) {
        self.report.decision = Decision::Aborted;
        self.should_quit = true;
    }

    /// Resets diff scroll position and finding cursor when switching to a different file.
    fn reset_diff_view(&mut self) {
        self.diff_scroll = 0;
        self.selected_finding = None;
    }
}

/// Computes default tree expansion and initial cursor row for an audit report.
fn initial_selection(report: &AuditReport) -> (Vec<bool>, usize) {
    let mut expanded = vec![false; report.packages.len()];
    let mut selected_row = 0;

    let initial_pkg = report
        .packages
        .iter()
        .position(|pkg| pkg.finding_count() > 0 && !pkg.files.is_empty())
        .or_else(|| report.packages.iter().position(|pkg| !pkg.files.is_empty()));

    if let Some(pkg_idx) = initial_pkg {
        expanded[pkg_idx] = true;
        selected_row = pkg_idx + 1;
    }

    (expanded, selected_row)
}

/// Computes the visual row index of each anchored finding inside a file's rendered diff.
pub fn finding_scroll_offsets(file: &FileAudit) -> Vec<u16> {
    let mut offsets = Vec::with_capacity(file.findings.len());
    let mut row: u16 = 0;

    for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
        if hunk_idx > 0 {
            row = row.saturating_add(1);
        }
        // Hunk header (`@@ ... @@`) occupies 1 row.
        row = row.saturating_add(1);

        for line in &hunk.lines {
            let code_row = row;
            row = row.saturating_add(1);

            if let Some(new_line) = line.new_line {
                let hits = file
                    .findings
                    .iter()
                    .filter(|f| f.line == Some(new_line))
                    .count();
                for _ in 0..hits {
                    offsets.push(code_row);
                    row = row.saturating_add(CALLOUT_ROWS);
                }
            }
        }
    }

    offsets
}

/// Returns the total rendered row height of a file's hunks and inline finding callouts.
pub fn total_diff_rows(file: &FileAudit) -> u16 {
    let mut row: u16 = 0;

    for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
        if hunk_idx > 0 {
            row = row.saturating_add(1);
        }
        row = row.saturating_add(1);

        for line in &hunk.lines {
            row = row.saturating_add(1);
            if let Some(new_line) = line.new_line {
                let hits = file
                    .findings
                    .iter()
                    .filter(|f| f.line == Some(new_line))
                    .count();
                row = row.saturating_add(CALLOUT_ROWS.saturating_mul(hits as u16));
            }
        }
    }

    row
}

#[cfg(test)]
mod tests {
    use auditor_core::model::AuditMode;

    use super::*;
    use crate::demo;

    fn key(code: KeyCode) -> KeyEvent {
        KeyEvent::new(code, KeyModifiers::NONE)
    }

    fn cargo_state() -> AppState {
        AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ))
    }

    #[test]
    fn startup_expands_first_flagged_package_and_selects_first_file() {
        let state = cargo_state();

        assert_eq!(state.active_pane, ActivePane::Tree);
        assert!(state.expanded[0]);
        assert_eq!(state.selected_row, 1);
        assert_eq!(
            state.active_file().map(|f| f.path.as_str()),
            Some("build.rs")
        );
    }

    #[test]
    fn tab_switches_focus_and_scrolls_diff_independently() {
        let mut state = cargo_state();

        state.handle_key(key(KeyCode::Tab));
        assert_eq!(state.active_pane, ActivePane::Diff);

        state.handle_key(key(KeyCode::Char('j')));
        assert_eq!(state.diff_scroll, 1);
        assert_eq!(state.selected_row, 1);

        state.handle_key(key(KeyCode::Char('k')));
        assert_eq!(state.diff_scroll, 0);
    }

    #[test]
    fn enter_collapses_and_expands_package_cleanly() {
        let mut state = cargo_state();

        // Pressing Enter while on child file `build.rs` collapses parent and moves to row 0.
        state.handle_key(key(KeyCode::Enter));
        assert!(!state.expanded[0]);
        assert_eq!(state.selected_row, 0);
        assert_eq!(state.visible_rows().len(), 5);

        // Pressing Space on the collapsed package re-expands its 2 files.
        state.handle_key(key(KeyCode::Char(' ')));
        assert!(state.expanded[0]);
        assert_eq!(state.visible_rows().len(), 7);
    }

    #[test]
    fn next_and_prev_finding_jump_between_anchored_lines() {
        let mut state = cargo_state();

        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(0));
        let first_scroll = state.diff_scroll;

        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(1));
        assert!(state.diff_scroll > first_scroll);

        state.handle_key(key(KeyCode::Char('N')));
        assert_eq!(state.selected_finding, Some(0));
        assert_eq!(state.diff_scroll, first_scroll);
    }

    #[test]
    fn critical_package_blocks_one_key_approve_but_allows_quarantine_and_abort() {
        let mut state = cargo_state();

        // Package 0 (`fast-serde-ext`) has CRITICAL findings -> approve must stay Pending.
        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(state.report.packages[0].decision, Decision::Pending);
        assert!(state.status_message.is_some());

        // Quarantine (`Q`) works on any package.
        state.handle_key(key(KeyCode::Char('Q')));
        assert_eq!(state.report.packages[0].decision, Decision::Quarantined);

        // Abort (`x`) quits and records Decision::Aborted.
        state.handle_key(key(KeyCode::Char('x')));
        assert!(state.should_quit);
        assert_eq!(state.report.decision, Decision::Aborted);
    }

    #[test]
    fn switching_files_resets_diff_scroll_and_clamps_bounds() {
        let mut state = cargo_state();

        // Scroll down inside `build.rs`, then switch to `Cargo.toml` in the tree.
        state.handle_key(key(KeyCode::Tab));
        for _ in 0..50 {
            state.handle_key(key(KeyCode::Char('j')));
        }
        let max_expected = total_diff_rows(state.active_file().unwrap()).saturating_sub(1);
        assert_eq!(state.diff_scroll, max_expected);

        state.handle_key(key(KeyCode::Tab));
        state.handle_key(key(KeyCode::Char('j')));
        assert_eq!(
            state.active_file().map(|f| f.path.as_str()),
            Some("Cargo.toml")
        );
        assert_eq!(state.diff_scroll, 0);
        assert_eq!(state.selected_finding, None);
    }

    #[test]
    fn non_critical_package_can_be_approved_with_one_key() {
        let mut state = cargo_state();

        // Row 0: fast-serde-ext, Row 1: build.rs, Row 2: Cargo.toml, Row 3: macro-magic (WARN only).
        state.selected_row = 3;
        state.handle_key(key(KeyCode::Char('a')));

        assert_eq!(state.report.packages[1].decision, Decision::Approved);
        assert_eq!(
            state.status_message.as_deref(),
            Some("Approved macro-magic")
        );
    }

    #[test]
    fn empty_report_handles_all_navigation_keys_safely() {
        let empty = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(empty);

        for code in [
            KeyCode::Char('j'),
            KeyCode::Char('k'),
            KeyCode::Enter,
            KeyCode::Tab,
            KeyCode::Char('n'),
            KeyCode::Char('N'),
            KeyCode::Char('a'),
            KeyCode::Char('Q'),
        ] {
            state.handle_key(key(code));
        }

        assert!(state.visible_rows().is_empty());
        assert_eq!(state.active_file(), None);
        assert!(!state.should_quit);
    }

    #[test]
    fn apply_report_replaces_loading_placeholder_and_expands_first_flagged_crate() {
        let placeholder = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo --dry-run".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(placeholder);
        assert!(state.visible_rows().is_empty());

        let loaded =
            demo::build_report(AuditMode::Cargo, "audit cargo --dry-run".to_string(), true);
        state.apply_report(loaded);

        assert!(state.expanded[0]);
        assert_eq!(state.selected_row, 1);
        assert_eq!(
            state.active_file().map(|f| f.path.as_str()),
            Some("build.rs")
        );
        assert!(state.status_message.is_some());
    }
}
