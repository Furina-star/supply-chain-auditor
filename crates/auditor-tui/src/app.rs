//! Interactive TUI state for pane focus, tree navigation, diff scrolling, and decisions.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use auditor_core::config::{QuarantineList, save_quarantine_to_path};
use auditor_core::export::{
    ExportError, export_report_json, export_report_markdown, write_export_to_path,
};
use auditor_core::model::{
    AuditMode, AuditReport, Decision, FileAudit, Finding, PackageAudit, Severity,
};

use crate::gatekeeper::unresolved_critical_count;

use crossterm::event::{
    KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use ratatui::layout::Rect;
use ratatui::widgets::ListState;

// Row height of each inline AST callout card in the diff pane.
pub const CALLOUT_ROWS: u16 = 3;

// Lines scrolled per mouse wheel tick inside the diff pane.
pub const DIFF_SCROLL_LINES: u16 = 3;

// Minimum interval between consecutive same-direction tree scroll ticks.
const TREE_SCROLL_COOLDOWN: Duration = Duration::from_millis(45);

/// Cached screen rectangles updated on each render pass for mouse hit-testing.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct LayoutAreas {
    pub tree_pane: Rect,
    pub tree_inner: Rect,
    pub diff_pane: Rect,
    pub diff_inner: Rect,
    pub diff_scrollbar: Rect,
}

/// Single flattened visual row inside the cached diff pane view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffRow {
    HunkSeparator,
    HunkHeader {
        hunk_idx: usize,
    },
    CodeLine {
        hunk_idx: usize,
        line_idx: usize,
        max_severity: Option<Severity>,
    },
    Callout {
        file_finding_idx: usize,
        marker_idx: usize,
        // 0 = top border, 1 = message row, 2 = bottom border.
        card_row: u8,
    },
}

/// Anchored finding marker using a `usize` row offset so huge files don't cap at `u16::MAX`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CachedFindingMarker {
    pub row: usize,
    pub severity: Severity,
    pub finding_idx: usize,
}

/// Precomputed row layout and scroll state for the currently selected diff file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffViewCache {
    active_file: Option<(usize, usize)>,
    // Worth noting is that keeping an explicit `dirty` flag, handles `apply_report`
    // replacing the report when both old and new happen to select `(0,0)`.
    dirty: bool,
    pub rows: Vec<DiffRow>,
    pub markers: Vec<CachedFindingMarker>,
    pub line_num_width: usize,
    pub scroll: usize,
    #[cfg(test)]
    pub(crate) rebuilds: usize,
}

impl Default for DiffViewCache {
    fn default() -> Self {
        Self {
            active_file: None,
            dirty: true,
            rows: Vec::new(),
            markers: Vec::new(),
            line_num_width: 3,
            scroll: 0,
            #[cfg(test)]
            rebuilds: 0,
        }
    }
}

impl DiffViewCache {
    /// Marks the cache stale so the next ensure pass rebuilds even if file indices match.
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }

    /// Rebuilds the flat row index only if the active file changed or the cache was invalidated.
    pub fn ensure_for(&mut self, report: &AuditReport, target: Option<(usize, usize)>) {
        if !self.dirty && self.active_file == target {
            return;
        }
        self.rebuild(report, target);
    }

    /// Flattens hunks, code lines, and inline callout cards for `target` in one pass.
    fn rebuild(&mut self, report: &AuditReport, target: Option<(usize, usize)>) {
        self.active_file = target;
        self.dirty = false;
        self.rows.clear();
        self.markers.clear();
        self.scroll = 0;

        #[cfg(test)]
        {
            self.rebuilds += 1;
        }

        let Some((pkg_idx, file_idx)) = target else {
            self.line_num_width = 3;
            return;
        };
        let Some(file) = report
            .packages
            .get(pkg_idx)
            .and_then(|pkg| pkg.files.get(file_idx))
        else {
            self.line_num_width = 3;
            return;
        };

        let mut max_line_no: u32 = 0;
        let mut marker_idx: usize = 0;
        let callout_rows = u8::try_from(CALLOUT_ROWS).unwrap_or(3);

        for (hunk_idx, hunk) in file.hunks.iter().enumerate() {
            if hunk_idx > 0 {
                self.rows.push(DiffRow::HunkSeparator);
            }
            self.rows.push(DiffRow::HunkHeader { hunk_idx });

            for (line_idx, line) in hunk.lines.iter().enumerate() {
                if let Some(n) = line.old_line {
                    max_line_no = max_line_no.max(n);
                }
                if let Some(n) = line.new_line {
                    max_line_no = max_line_no.max(n);
                }

                // Push the code row first, then patch its `max_severity` once we scan
                // findings for this line so we don't allocate a scratch Vec per line.
                let code_row = self.rows.len();
                let mut max_severity: Option<Severity> = None;
                self.rows.push(DiffRow::CodeLine {
                    hunk_idx,
                    line_idx,
                    max_severity: None,
                });

                if let Some(new_line) = line.new_line {
                    for (file_finding_idx, finding) in file.findings.iter().enumerate() {
                        if finding.line != Some(new_line) {
                            continue;
                        }
                        max_severity = Some(match max_severity {
                            Some(prev) => prev.max(finding.severity),
                            None => finding.severity,
                        });
                        self.markers.push(CachedFindingMarker {
                            row: code_row,
                            severity: finding.severity,
                            finding_idx: marker_idx,
                        });
                        for card_row in 0..callout_rows {
                            self.rows.push(DiffRow::Callout {
                                file_finding_idx,
                                marker_idx,
                                card_row,
                            });
                        }
                        marker_idx += 1;
                    }
                }

                if let Some(sev) = max_severity
                    && let DiffRow::CodeLine {
                        max_severity: slot, ..
                    } = &mut self.rows[code_row]
                {
                    *slot = Some(sev);
                }
            }
        }

        // Minimum 3 digits keeps short files from looking cramped in the gutter.
        self.line_num_width = digit_count(max_line_no).max(3);
    }

    /// Total number of flattened visual rows for the cached file.
    pub fn total_rows(&self) -> usize {
        self.rows.len()
    }

    /// Largest valid vertical scroll offset for a viewport of `viewport_height` rows.
    pub fn max_scroll(&self, viewport_height: u16) -> usize {
        let total = self.rows.len();
        if viewport_height > 0 {
            total.saturating_sub(usize::from(viewport_height))
        } else {
            total.saturating_sub(1)
        }
    }

    /// Projects a `usize` diff row onto a scrollbar track row without overflowing.
    pub fn scrollbar_row_for_diff_row(&self, diff_row: usize, track_height: u16) -> u16 {
        if track_height == 0 {
            return 0;
        }
        // Cautious with u128 here so huge row counts * track_height can't wrap on 32-bit targets.
        let total = (self.rows.len().max(1)) as u128;
        let y = ((diff_row as u128) * u128::from(track_height)) / total;
        let clamped = y.min(u128::from(track_height - 1));
        u16::try_from(clamped).unwrap_or(track_height - 1)
    }

    /// Maps a scrollbar track row back to a clamped `usize` diff scroll offset.
    pub fn scroll_for_scrollbar_y(
        &self,
        track_y: u16,
        track_height: u16,
        viewport_height: u16,
    ) -> usize {
        let max_scroll = self.max_scroll(viewport_height);
        if max_scroll == 0 || track_height <= 1 || track_y == 0 {
            return 0;
        }
        if track_y >= track_height - 1 {
            return max_scroll;
        }
        let numerator = u128::from(track_y) * (max_scroll as u128);
        let denominator = u128::from(track_height - 1);
        let offset = (numerator / denominator).min(max_scroll as u128);
        usize::try_from(offset).unwrap_or(max_scroll)
    }
}

/// Decimal digit count of a line number (returns 1 for 0).
const fn digit_count(n: u32) -> usize {
    match n.checked_ilog10() {
        Some(exp) => (exp as usize) + 1,
        None => 1,
    }
}

/// Direction of the most recent tree wheel scroll tick.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScrollDir {
    Up,
    Down,
}

/// Which main pane currently receives navigation keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivePane {
    Tree,
    Diff,
}

/// Index pointer for one visible row in the left tree pane.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TreeRow {
    Package { pkg_idx: usize },
    File { pkg_idx: usize, file_idx: usize },
}

/// Precomputed visible tree rows, filter match count, and header severity counts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeViewCache {
    pub visible_rows: Vec<TreeRow>,
    pub matching_packages: usize,
    pub severity_counts: (usize, usize, usize),
    // Note to myself, storing lightweight snapshots of query + expanded lets
    // `ensure_tree_cache()` catch direct field edits in tests without hurting hot paths...
    cached_query: String,
    cached_expanded: Vec<bool>,
    dirty: bool,
    #[cfg(test)]
    pub(crate) rebuilds: usize,
}

impl Default for TreeViewCache {
    fn default() -> Self {
        Self {
            visible_rows: Vec::new(),
            matching_packages: 0,
            severity_counts: (0, 0, 0),
            cached_query: String::new(),
            cached_expanded: Vec::new(),
            dirty: true,
            #[cfg(test)]
            rebuilds: 0,
        }
    }
}

impl TreeViewCache {
    /// True when marked dirty or when `search_query`/`expanded` diverged from the last build.
    fn is_stale(&self, search_query: &str, expanded: &[bool]) -> bool {
        self.dirty
            || self.cached_query != search_query
            || self.cached_expanded.as_slice() != expanded
    }
    /// Recomputes visible rows, matching package count, and `(crit, warn, clean)` totals in one pass.
    fn rebuild(&mut self, report: &AuditReport, search_query: &str, expanded: &[bool]) {
        self.visible_rows.clear();
        self.matching_packages = 0;
        self.cached_query.clear();
        self.cached_query.push_str(search_query);
        self.cached_expanded.clear();
        self.cached_expanded.extend_from_slice(expanded);
        self.dirty = false;

        #[cfg(test)]
        {
            self.rebuilds += 1;
        }

        let needle = search_query.trim();
        let needle_lower = (!needle.is_empty()).then(|| needle.to_lowercase());

        let mut crit = 0usize;
        let mut warn = 0usize;
        let mut clean = 0usize;

        for (pkg_idx, pkg) in report.packages.iter().enumerate() {
            // Tally header severities before applying the search filter so top-bar
            // badges always reflect the full audit report, not just filtered rows.
            match pkg.max_severity() {
                Some(Severity::Critical) => crit += 1,
                Some(Severity::High | Severity::Warn) => warn += 1,
                Some(Severity::Info) | None => clean += 1,
            }

            if let Some(query) = needle_lower.as_deref()
                && !package_matches_query(pkg, query)
            {
                continue;
            }

            self.matching_packages += 1;
            self.visible_rows.push(TreeRow::Package { pkg_idx });
            if expanded.get(pkg_idx).copied().unwrap_or(false) {
                for file_idx in 0..pkg.files.len() {
                    self.visible_rows.push(TreeRow::File { pkg_idx, file_idx });
                }
            }
        }
        self.severity_counts = (crit, warn, clean);
    }
}

/// Semantic severity driving the color of the transient header status banner.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum StatusKind {
    #[default]
    Info,
    Warn,
    Error,
}

/// Active modal overlay rendered above the 3-pane workspace.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveModal {
    Help,
    ConfirmCriticalApprove { pkg_idx: usize },
}

/// Mutable UI state driven by key events and rendered by Ratatui.
#[derive(Debug)]
pub struct AppState {
    pub report: AuditReport,
    pub active_pane: ActivePane,
    // Indexed 1:1 with report.packages.
    pub expanded: Vec<bool>,
    // Cursor into visible_rows().
    pub selected_row: usize,
    // Persistent Ratatui list state so scroll offset survives redraws.
    pub tree_state: ListState,
    pub tree_cache: TreeViewCache,
    pub diff_cache: DiffViewCache,
    pub selected_finding: Option<usize>,
    // Cached pane geometry from the last frame for mouse routing.
    pub layout: LayoutAreas,
    // Pane currently underneath the mouse cursor, used for edge-triggered hover focus.
    pub hovered_pane: Option<ActivePane>,
    // Whether the user is actively dragging the diff overview scrollbar.
    pub dragging_scrollbar: bool,
    last_tree_scroll: Option<(Instant, ScrollDir)>,
    pub status_message: Option<String>,
    pub status_kind: StatusKind,
    pub scanning: bool,
    // Persists across key presses (unlike transient 'status_message') while a live scan runs.
    pub scan_status: Option<String>,
    pub quarantine: QuarantineList,
    // None keeps quarantine changes in-memory only.
    quarantine_path: Option<PathBuf>,
    // Directory where e writes timestamped .json and .md audit logs.
    export_dir: Option<PathBuf>,
    pub search_active: bool,
    pub search_query: String,
    pub active_modal: Option<ActiveModal>,
    pub should_quit: bool,
}

impl AppState {
    /// Builds initial state, auto-expanding the first flagged package.
    pub fn new(report: AuditReport) -> Self {
        let (expanded, selected_row) = initial_selection(&report);
        let mut tree_state = ListState::default();
        tree_state.select(Some(selected_row));

        let mut state = Self {
            report,
            active_pane: ActivePane::Tree,
            expanded,
            selected_row,
            tree_state,
            tree_cache: TreeViewCache::default(),
            diff_cache: DiffViewCache::default(),
            selected_finding: None,
            layout: LayoutAreas::default(),
            hovered_pane: None,
            dragging_scrollbar: false,
            last_tree_scroll: None,
            status_message: None,
            status_kind: StatusKind::Info,
            scanning: false,
            scan_status: None,
            quarantine: QuarantineList::default(),
            quarantine_path: None,
            export_dir: None,
            search_active: false,
            search_query: String::new(),
            active_modal: None,
            should_quit: false,
        };
        state.invalidate_tree_cache();
        state.ensure_diff_cache();
        state
    }

    /// Attaches a loaded quarantine list and optional path, syncing existing decisions.
    pub fn with_quarantine(
        mut self,
        quarantine: QuarantineList,
        quarantine_path: Option<PathBuf>,
    ) -> Self {
        self.quarantine = quarantine;
        self.quarantine_path = quarantine_path;
        self.sync_quarantined_decisions();
        self
    }

    /// Sets the directory used for timestamped JSON and Markdown report exports.
    pub fn with_export_dir(mut self, export_dir: Option<PathBuf>) -> Self {
        self.export_dir = export_dir;
        self
    }

    /// Sets the transient header status banner with its semantic severity.
    pub fn set_status(&mut self, kind: StatusKind, message: impl Into<String>) {
        self.status_kind = kind;
        self.status_message = Some(message.into());
    }

    /// Clears any active transient header status banner.
    pub fn clear_status(&mut self) {
        self.status_kind = StatusKind::Info;
        self.status_message = None;
    }

    /// Marks the TUI as waiting on a live background scan with a progress label.
    pub fn start_scanning(&mut self, message: impl Into<String>) {
        let msg = message.into();
        self.scanning = true;
        self.scan_status = Some(msg.clone());
        self.set_status(StatusKind::Info, msg);
    }

    /// Updates the live scan progress label while a background audit is still running.
    pub fn update_scan_progress(&mut self, message: impl Into<String>) {
        if !self.scanning {
            return;
        }
        let msg = message.into();
        self.scan_status = Some(msg.clone());
        self.set_status(StatusKind::Info, msg);
    }

    /// Marks every package present in `self.quarantine` as [`Decision::Quarantined`].
    fn sync_quarantined_decisions(&mut self) -> usize {
        let mode = self.report.mode;
        let mut count = 0usize;
        for pkg in &mut self.report.packages {
            if self.quarantine.is_quarantined(mode, &pkg.name) {
                pkg.decision = Decision::Quarantined;
                count += 1;
            }
        }
        count
    }

    /// Replaces the active report when a background audit finishes and resets selection state.
    pub fn apply_report(&mut self, report: AuditReport) {
        let (expanded, selected_row) = initial_selection(&report);
        let pkg_count = report.packages.len();
        let finding_count = report.all_findings().count();
        let mut tree_state = ListState::default();
        tree_state.select(Some(selected_row));

        self.report = report;
        self.active_pane = ActivePane::Tree;
        self.expanded = expanded;
        self.selected_row = selected_row;
        self.tree_state = tree_state;
        self.selected_finding = None;
        self.dragging_scrollbar = false;
        self.last_tree_scroll = None;
        self.search_active = false;
        self.search_query.clear();
        self.active_modal = None;
        self.scanning = false;
        self.scan_status = None;
        self.invalidate_tree_cache();
        self.diff_cache.invalidate();
        self.ensure_diff_cache();

        let quarantined_count = self.sync_quarantined_decisions();
        let unit = match self.report.mode {
            AuditMode::Cargo => "crates",
            AuditMode::Aur => "packages",
        };
        let message = if quarantined_count > 0 {
            format!(
                "Audit complete: {pkg_count} {unit} scanned, {finding_count} findings, {quarantined_count} quarantined"
            )
        } else {
            format!("Audit complete: {pkg_count} {unit} scanned, {finding_count} findings")
        };
        self.set_status(StatusKind::Info, message);
    }

    /// Returns `true` when a non-blank package filter query is currently active.
    pub fn has_active_filter(&self) -> bool {
        !self.search_query.trim().is_empty()
    }

    /// Invalidates and rebuilds cached tree rows, filter matches, and header severity counts.
    pub fn invalidate_tree_cache(&mut self) {
        self.tree_cache.dirty = true;
        self.tree_cache
            .rebuild(&self.report, &self.search_query, &self.expanded);
    }

    /// Rebuilds the tree cache only if stale or if `search_query`/`expanded` changed directly.
    pub fn ensure_tree_cache(&mut self) {
        if self.tree_cache.is_stale(&self.search_query, &self.expanded) {
            self.tree_cache
                .rebuild(&self.report, &self.search_query, &self.expanded);
        }
    }

    /// Cached `(crit, warn, clean)` package counts across the full audit report.
    pub const fn severity_counts(&self) -> (usize, usize, usize) {
        self.tree_cache.severity_counts
    }

    /// Returns the cached number of packages matching the current search filter.
    pub fn matching_package_count(&self) -> usize {
        if !self.tree_cache.dirty && self.tree_cache.cached_query == self.search_query {
            return self.tree_cache.matching_packages;
        }
        // Failed test before... fallback for `&self` callers (like standalone `footer::render` tests)
        // that mutate `search_query` directly without calling `ensure_tree_cache()` first.
        // normal TUI frames always hit the O(1) branch above.
        let needle = self.search_query.trim();
        if needle.is_empty() {
            return self.report.packages.len();
        }
        let needle_lower = needle.to_lowercase();
        self.report
            .packages
            .iter()
            .filter(|pkg| package_matches_query(pkg, &needle_lower))
            .count()
    }

    /// Returns the cached ordered slice of currently visible package and child file rows.
    pub fn visible_rows(&self) -> &[TreeRow] {
        &self.tree_cache.visible_rows
    }

    /// Index of the selected package (directly or via one of its files).
    pub fn active_package_index(&self) -> Option<usize> {
        match self.visible_rows().get(self.selected_row).copied()? {
            TreeRow::Package { pkg_idx } | TreeRow::File { pkg_idx, .. } => Some(pkg_idx),
        }
    }

    /// Active (pkg_idx, file_idx) pair shown in the diff pane.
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

    /// Currently selected package, if any.
    pub fn active_package(&self) -> Option<&PackageAudit> {
        self.report.packages.get(self.active_package_index()?)
    }

    /// File currently shown in the diff pane, if any.
    pub fn active_file(&self) -> Option<&FileAudit> {
        let (pkg_idx, file_idx) = self.active_file_indices()?;
        self.report.packages.get(pkg_idx)?.files.get(file_idx)
    }

    /// Keeps `diff_cache` synchronized with the currently selected file.
    pub fn ensure_diff_cache(&mut self) {
        self.ensure_tree_cache();
        let target = self.active_file_indices();
        self.diff_cache.ensure_for(&self.report, target);
    }

    /// Current vertical diff scroll offset in `usize` rows.
    pub const fn diff_scroll_offset(&self) -> usize {
        self.diff_cache.scroll
    }

    /// Sets the `usize` diff scroll offset.
    pub fn set_diff_scroll(&mut self, offset: usize) {
        self.diff_cache.scroll = offset;
    }

    /// Handles one key press or repeat event and updates UI state.
    pub fn handle_key(&mut self, key: KeyEvent) {
        if key.kind == KeyEventKind::Release {
            return;
        }
        let is_repeat = key.kind == KeyEventKind::Repeat;

        if !is_repeat
            && key.code == KeyCode::Char('c')
            && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            self.abort();
            return;
        }
        if let Some(modal) = self.active_modal {
            if !is_repeat {
                self.handle_modal_key(modal, key);
            }
            return;
        }
        if self.search_active {
            self.handle_search_key(key);
            return;
        }
        if key.code == KeyCode::Char('d') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.page_down();
            return;
        }
        if key.code == KeyCode::Char('u') && key.modifiers.contains(KeyModifiers::CONTROL) {
            self.page_up();
            return;
        }

        // Navigation and scrolling respond to held-key repeats; destructive and
        // toggle actions stay Press-only so holding a key never double-triggers.
        match key.code {
            KeyCode::Char('j') | KeyCode::Down => self.move_down(),
            KeyCode::Char('k') | KeyCode::Up => self.move_up(),
            KeyCode::PageDown => self.page_down(),
            KeyCode::PageUp => self.page_up(),
            KeyCode::Char('n') => self.jump_finding(true),
            KeyCode::Char('N') => self.jump_finding(false),
            _ if is_repeat => {}
            KeyCode::Char('x') => self.abort(),
            KeyCode::Esc => {
                if self.has_active_filter() {
                    self.clear_search();
                } else {
                    self.abort();
                }
            }
            KeyCode::Tab => self.toggle_pane(),
            KeyCode::Home | KeyCode::Char('g') => self.jump_top(),
            KeyCode::End | KeyCode::Char('G') => self.jump_bottom(),
            KeyCode::Enter | KeyCode::Char(' ') => {
                if self.active_pane == ActivePane::Tree {
                    self.toggle_expand();
                }
            }
            KeyCode::Char('/') => self.start_search(),
            KeyCode::Char('a') => self.approve_selected(),
            KeyCode::Char('f') => self.finish_session(),
            KeyCode::Char('Q') => self.quarantine_selected(),
            KeyCode::Char('e') => self.export_report(),
            KeyCode::Char('?') => self.toggle_help(),
            _ => {}
        }
    }

    /// Handles keyboard input while a modal overlay is active.
    fn handle_modal_key(&mut self, modal: ActiveModal, key: KeyEvent) {
        match modal {
            ActiveModal::Help => match key.code {
                // Swallow `x` to close Help instead of aborting an audit while reading docs.
                KeyCode::Esc
                | KeyCode::Char('?' | 'q' | 'x')
                | KeyCode::Enter
                | KeyCode::Char(' ') => self.close_modal(),
                _ => {}
            },
            ActiveModal::ConfirmCriticalApprove { pkg_idx } => match key.code {
                // Require explicit `y`/`Y` so accidental `Enter`/`Space` taps never override `CRITICAL`.
                KeyCode::Char('y' | 'Y') => self.confirm_critical_approve(pkg_idx),
                KeyCode::Esc | KeyCode::Char('n' | 'N' | 'q' | 'x') => {
                    self.cancel_critical_approve(pkg_idx);
                }
                _ => {}
            },
        }
    }

    /// Toggles the Help and Rule Legend modal overlay.
    pub fn toggle_help(&mut self) {
        self.active_modal = match self.active_modal {
            Some(ActiveModal::Help) => None,
            _ => {
                self.dragging_scrollbar = false;
                Some(ActiveModal::Help)
            }
        };
    }

    /// Dismisses any currently open modal overlay.
    pub fn close_modal(&mut self) {
        self.active_modal = None;
    }

    /// Approves the target package after explicit confirmation of its `CRITICAL` findings.
    fn confirm_critical_approve(&mut self, pkg_idx: usize) {
        self.close_modal();
        let Some(pkg) = self.report.packages.get_mut(pkg_idx) else {
            return;
        };
        pkg.decision = Decision::Approved;
        let msg = format!("Approved {} (critical findings overridden)", pkg.name);
        self.set_status(StatusKind::Warn, msg);
    }

    /// Cancels a pending `CRITICAL` override confirmation while leaving the package pending.
    fn cancel_critical_approve(&mut self, pkg_idx: usize) {
        self.close_modal();
        if let Some(pkg) = self.report.packages.get(pkg_idx) {
            let msg = format!("Cancelled critical override for {}", pkg.name);
            self.set_status(StatusKind::Warn, msg);
        }
    }

    /// Enters inline search mode and focuses the tree pane for live package filtering.
    pub fn start_search(&mut self) {
        self.clear_status();
        self.dragging_scrollbar = false;
        self.active_pane = ActivePane::Tree;
        self.search_active = true;
    }

    /// Exits search text entry while keeping the current filter applied to the tree pane.
    pub fn confirm_search(&mut self) {
        self.search_active = false;
    }

    /// Exits search mode, clears the active query, and restores valid tree selection.
    pub fn clear_search(&mut self) {
        let prev_file = self.active_file_indices();
        self.search_active = false;
        self.search_query.clear();
        self.sync_selection_after_filter(prev_file);
    }

    /// Handles text editing and confirmation keys while the inline `/` search bar is active.
    fn handle_search_key(&mut self, key: KeyEvent) {
        let is_repeat = key.kind == KeyEventKind::Repeat;
        if !is_repeat
            && key.code == KeyCode::Char('u')
            && key.modifiers.contains(KeyModifiers::CONTROL)
        {
            let prev_file = self.active_file_indices();
            self.search_query.clear();
            self.sync_selection_after_filter(prev_file);
            return;
        }

        match key.code {
            // Keep Esc/Enter Press-only so holding Esc doesn't exit search and abort the audit.
            KeyCode::Esc if !is_repeat => self.clear_search(),
            KeyCode::Enter if !is_repeat => self.confirm_search(),
            KeyCode::Backspace => {
                let prev_file = self.active_file_indices();
                self.search_query.pop();
                self.sync_selection_after_filter(prev_file);
            }
            KeyCode::Char(ch)
                if !ch.is_control()
                    && !key.modifiers.contains(KeyModifiers::CONTROL)
                    && !key.modifiers.contains(KeyModifiers::ALT) =>
            {
                let prev_file = self.active_file_indices();
                self.search_query.push(ch);
                self.sync_selection_after_filter(prev_file);
            }
            _ => {}
        }
    }

    /// Clamps tree selection and resets the diff view if the active file changed after filtering.
    fn sync_selection_after_filter(&mut self, prev_file: Option<(usize, usize)>) {
        self.invalidate_tree_cache();
        let row_count = self.visible_rows().len();
        if row_count == 0 {
            self.selected_row = 0;
            self.tree_state.select(None);
            self.reset_diff_view();
            return;
        }

        if self.selected_row >= row_count {
            self.selected_row = 0;
        }
        self.tree_state.select(Some(self.selected_row));
        if self.active_file_indices() != prev_file {
            self.reset_diff_view();
        }
    }

    /// Dispatches a mouse event using the current monotonic timestamp.
    pub fn handle_mouse(&mut self, mouse: MouseEvent) -> bool {
        self.handle_mouse_at(mouse, Instant::now())
    }

    /// Dispatches a mouse event and returns true when rendered state changed.
    pub fn handle_mouse_at(&mut self, mouse: MouseEvent, now: Instant) -> bool {
        if self.active_modal.is_some() {
            return false;
        }
        let col = mouse.column;
        let row = mouse.row;

        match mouse.kind {
            MouseEventKind::Moved => {
                let new_hover = pane_at(col, row, self.layout);
                if new_hover == self.hovered_pane {
                    return false;
                }
                self.hovered_pane = new_hover;
                // Only switch focus on boundary crossing so Tab is not fought by cursor jitter.
                if let Some(pane) = new_hover
                    && !self.dragging_scrollbar
                    && self.active_pane != pane
                {
                    self.active_pane = pane;
                    return true;
                }
                false
            }
            MouseEventKind::Down(MouseButton::Left) => {
                self.clear_status();
                if self.is_in_diff_scrollbar_hitbox(col, row) {
                    self.active_pane = ActivePane::Diff;
                    self.hovered_pane = Some(ActivePane::Diff);
                    self.dragging_scrollbar = true;
                    let track_y = row.saturating_sub(self.layout.diff_scrollbar.y);
                    self.click_scrollbar_at(track_y);
                    return true;
                }

                if rect_contains(self.layout.tree_inner, col, row) {
                    self.active_pane = ActivePane::Tree;
                    self.hovered_pane = Some(ActivePane::Tree);
                    if let Some(clicked_row) = self.hit_test_tree_row(row) {
                        let is_package = matches!(
                            self.visible_rows().get(clicked_row),
                            Some(TreeRow::Package { .. })
                        );
                        if clicked_row == self.selected_row && is_package {
                            self.toggle_expand();
                        } else {
                            self.select_row(clicked_row);
                        }
                    }
                    return true;
                }

                if let Some(pane) = pane_at(col, row, self.layout) {
                    self.hovered_pane = Some(pane);
                    if self.active_pane != pane {
                        self.active_pane = pane;
                        return true;
                    }
                }
                false
            }
            MouseEventKind::Drag(MouseButton::Left) => {
                if !self.dragging_scrollbar || self.layout.diff_scrollbar.height == 0 {
                    return false;
                }
                self.ensure_diff_cache();
                let prev = self.diff_cache.scroll;
                let sb = self.layout.diff_scrollbar;
                let clamped_row = row.clamp(sb.y, sb.y + sb.height - 1);
                let track_y = clamped_row - sb.y;
                if !self.diff_cache.rows.is_empty() {
                    let viewport = self.effective_diff_viewport();
                    let next = self
                        .diff_cache
                        .scroll_for_scrollbar_y(track_y, sb.height, viewport);
                    self.set_diff_scroll(next);
                }
                self.diff_cache.scroll != prev
            }
            MouseEventKind::Up(MouseButton::Left) => {
                self.dragging_scrollbar = false;
                false
            }
            MouseEventKind::ScrollUp => self.handle_scroll(col, row, ScrollDir::Up, now),
            MouseEventKind::ScrollDown => self.handle_scroll(col, row, ScrollDir::Down, now),
            _ => false,
        }
    }

    /// Largest valid vertical scroll offset in `usize` rows for the active diff file.
    pub fn max_diff_scroll_usize(&self) -> usize {
        self.diff_cache.max_scroll(self.layout.diff_inner.height)
    }

    /// Keeps diff scroll within valid bounds after resizes or file switches.
    pub fn clamp_diff_scroll(&mut self) {
        self.ensure_diff_cache();
        let clamped = self.diff_cache.scroll.min(self.max_diff_scroll_usize());
        self.set_diff_scroll(clamped);
    }

    /// True when (col, row) lands on the right-border diff scrollbar hitbox.
    fn is_in_diff_scrollbar_hitbox(&self, col: u16, row: u16) -> bool {
        let sb = self.layout.diff_scrollbar;
        sb.width > 0
            && sb.height > 0
            && col >= sb.x.saturating_sub(1)
            && col <= sb.x
            && row >= sb.y
            && row < sb.y.saturating_add(sb.height)
    }

    /// Visual line height occupied by one visible tree row.
    pub fn tree_row_height(&self, row: TreeRow) -> usize {
        match row {
            TreeRow::Package { pkg_idx }
                if self.expanded.get(pkg_idx).copied().unwrap_or(false)
                    && !self.report.packages[pkg_idx].dependency_path.is_empty() =>
            {
                2
            }
            _ => 1,
        }
    }

    /// Viewport height used for scrollbar scrubbing math.
    fn effective_diff_viewport(&self) -> u16 {
        if self.layout.diff_inner.height > 0 {
            self.layout.diff_inner.height
        } else {
            1
        }
    }

    /// Handles a click on track row track_y by jumping to a marker or scrubbing.
    fn click_scrollbar_at(&mut self, track_y: u16) {
        self.ensure_diff_cache();
        if self.diff_cache.rows.is_empty() {
            return;
        }
        let track_height = self.layout.diff_scrollbar.height;
        let viewport = self.effective_diff_viewport();

        let hit_marker = self
            .diff_cache
            .markers
            .iter()
            .filter(|m| {
                self.diff_cache
                    .scrollbar_row_for_diff_row(m.row, track_height)
                    == track_y
            })
            .max_by_key(|m| (m.severity, self.selected_finding == Some(m.finding_idx)))
            .copied();

        if let Some(marker) = hit_marker {
            self.selected_finding = Some(marker.finding_idx);
            let target = self.finding_jump_scroll(marker.row);
            self.set_diff_scroll(target);
        } else {
            let target = self
                .diff_cache
                .scroll_for_scrollbar_y(track_y, track_height, viewport);
            self.set_diff_scroll(target);
        }
    }

    /// Clamped scroll offset placing a finding near the upper third of the viewport.
    fn finding_jump_scroll(&self, finding_row: usize) -> usize {
        let viewport = usize::from(self.layout.diff_inner.height);
        if viewport == 0 {
            return finding_row.saturating_sub(1);
        }
        let top_margin = viewport.saturating_sub(1 + usize::from(CALLOUT_ROWS)) / 3;
        finding_row
            .saturating_sub(top_margin)
            .min(self.max_diff_scroll_usize())
    }

    /// Resolves a terminal row inside the tree pane into an index in visible_rows().
    fn hit_test_tree_row(&self, term_row: u16) -> Option<usize> {
        let rows = self.visible_rows();
        let offset = self.tree_state.offset();
        let target_y = usize::from(term_row.saturating_sub(self.layout.tree_inner.y));
        let mut cursor_y = 0usize;

        for (idx, row) in rows.iter().enumerate().skip(offset) {
            let item_h = self.tree_row_height(*row);
            if target_y < cursor_y + item_h {
                return Some(idx);
            }
            cursor_y += item_h;
        }
        None
    }

    /// Moves the tree cursor to row_idx and resets diff scroll on file switch.
    fn select_row(&mut self, row_idx: usize) {
        let row_count = self.visible_rows().len();
        if row_count == 0 {
            return;
        }
        let prev_file = self.active_file_indices();
        self.selected_row = row_idx.min(row_count - 1);
        self.tree_state.select(Some(self.selected_row));
        if self.active_file_indices() != prev_file {
            self.reset_diff_view();
        }
    }

    /// Routes mouse wheel ticks to the hovered pane with tree burst cooldown.
    fn handle_scroll(&mut self, col: u16, row: u16, dir: ScrollDir, now: Instant) -> bool {
        let target = pane_at(col, row, self.layout).unwrap_or(self.active_pane);
        let focus_changed = self.active_pane != target;
        self.active_pane = target;
        self.hovered_pane = Some(target);

        match target {
            ActivePane::Tree => {
                // Cooldown suppresses synthetic multi-tick bursts while allowing instant reversal.
                if let Some((prev_time, prev_dir)) = self.last_tree_scroll
                    && prev_dir == dir
                    && now.saturating_duration_since(prev_time) < TREE_SCROLL_COOLDOWN
                {
                    return focus_changed;
                }
                self.last_tree_scroll = Some((now, dir));
                let prev_row = self.selected_row;
                match dir {
                    ScrollDir::Up => self.move_up(),
                    ScrollDir::Down => self.move_down(),
                }
                focus_changed || self.selected_row != prev_row
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let prev_scroll = self.diff_cache.scroll;
                let step = usize::from(DIFF_SCROLL_LINES);
                self.clear_status();
                let next_scroll = match dir {
                    ScrollDir::Up => prev_scroll.saturating_sub(step),
                    ScrollDir::Down => prev_scroll
                        .saturating_add(step)
                        .min(self.max_diff_scroll_usize()),
                };
                self.set_diff_scroll(next_scroll);
                focus_changed || self.diff_cache.scroll != prev_scroll
            }
        }
    }

    /// Row step used by PageUp/PageDown/Ctrl+U/Ctrl+D.
    fn page_step(&self) -> u16 {
        match self.active_pane {
            ActivePane::Tree => 10,
            ActivePane::Diff => (self.layout.diff_inner.height / 2).max(10),
        }
    }

    /// Scrolls or moves selection down by one page.
    pub fn page_down(&mut self) {
        self.clear_status();
        let step = usize::from(self.page_step());
        match self.active_pane {
            ActivePane::Tree => {
                let target = self.selected_row.saturating_add(step);
                self.select_row(target);
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let next = self
                    .diff_cache
                    .scroll
                    .saturating_add(step)
                    .min(self.max_diff_scroll_usize());
                self.set_diff_scroll(next);
            }
        }
    }

    /// Scrolls or moves selection up by one page.
    pub fn page_up(&mut self) {
        self.clear_status();
        let step = usize::from(self.page_step());
        match self.active_pane {
            ActivePane::Tree => {
                let target = self.selected_row.saturating_sub(step);
                self.select_row(target);
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let next = self.diff_cache.scroll.saturating_sub(step);
                self.set_diff_scroll(next);
            }
        }
    }

    /// Jumps to the top of the currently focused pane.
    pub fn jump_top(&mut self) {
        self.clear_status();
        match self.active_pane {
            ActivePane::Tree => self.select_row(0),
            ActivePane::Diff => {
                self.ensure_diff_cache();
                self.set_diff_scroll(0);
            }
        }
    }

    /// Jumps to the bottom of the currently focused pane.
    pub fn jump_bottom(&mut self) {
        self.clear_status();
        match self.active_pane {
            ActivePane::Tree => {
                let last = self.visible_rows().len().saturating_sub(1);
                self.select_row(last);
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let bottom = self.max_diff_scroll_usize();
                self.set_diff_scroll(bottom);
            }
        }
    }

    /// Toggles keyboard focus between the tree and diff panes.
    pub fn toggle_pane(&mut self) {
        self.clear_status();
        self.active_pane = match self.active_pane {
            ActivePane::Tree => ActivePane::Diff,
            ActivePane::Diff => ActivePane::Tree,
        };
    }

    /// Moves the tree cursor down or scrolls the diff pane down.
    pub fn move_down(&mut self) {
        self.clear_status();
        match self.active_pane {
            ActivePane::Tree => {
                let row_count = self.visible_rows().len();
                if row_count == 0 {
                    return;
                }
                self.select_row((self.selected_row + 1).min(row_count - 1));
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let next = self
                    .diff_cache
                    .scroll
                    .saturating_add(1)
                    .min(self.max_diff_scroll_usize());
                self.set_diff_scroll(next);
            }
        }
    }

    /// Moves the tree cursor up or scrolls the diff pane up.
    pub fn move_up(&mut self) {
        self.clear_status();
        match self.active_pane {
            ActivePane::Tree => {
                self.select_row(self.selected_row.saturating_sub(1));
            }
            ActivePane::Diff => {
                self.ensure_diff_cache();
                let next = self.diff_cache.scroll.saturating_sub(1);
                self.set_diff_scroll(next);
            }
        }
    }

    /// Expands or collapses the selected package node in the tree.
    pub fn toggle_expand(&mut self) {
        self.clear_status();
        let prev_file = self.active_file_indices();
        let Some(row) = self.visible_rows().get(self.selected_row).copied() else {
            return;
        };

        match row {
            TreeRow::Package { pkg_idx } => {
                if !self.report.packages[pkg_idx].files.is_empty() {
                    self.expanded[pkg_idx] = !self.expanded[pkg_idx];
                    self.invalidate_tree_cache();
                }
            }
            TreeRow::File { pkg_idx, .. } => {
                // Collapsing from a child file returns the cursor cleanly to its parent row.
                self.expanded[pkg_idx] = false;
                self.invalidate_tree_cache();
                if let Some(parent_row) = self
                    .visible_rows()
                    .iter()
                    .position(|r| *r == TreeRow::Package { pkg_idx })
                {
                    self.selected_row = parent_row;
                    self.tree_state.select(Some(parent_row));
                }
            }
        }

        if self.active_file_indices() != prev_file {
            self.reset_diff_view();
        }
    }

    /// Jumps diff_scroll to the next (forward = true) or previous finding.
    pub fn jump_finding(&mut self, forward: bool) {
        self.ensure_diff_cache();
        let count = self.diff_cache.markers.len();
        if count == 0 {
            return;
        }

        let next_idx = match self.selected_finding {
            None if forward => 0,
            None => count - 1,
            Some(curr) if forward => (curr + 1) % count,
            Some(0) => count - 1,
            Some(curr) => curr - 1,
        };

        let target_row = self.diff_cache.markers[next_idx].row;
        self.selected_finding = Some(next_idx);
        let scroll = self.finding_jump_scroll(target_row);
        self.set_diff_scroll(scroll);
    }

    /// Marks the active package approved, or opens confirmation for `CRITICAL` findings.
    pub fn approve_selected(&mut self) {
        let Some(pkg_idx) = self.active_package_index() else {
            return;
        };
        let pkg = &mut self.report.packages[pkg_idx];

        if pkg.decision == Decision::Quarantined {
            let msg = format!(
                "Blocked: {} is quarantined — press Q to unquarantine first",
                pkg.name
            );
            self.set_status(StatusKind::Error, msg);
            return;
        }

        if pkg.decision == Decision::Approved {
            let msg = format!("{} is already approved", pkg.name);
            self.set_status(StatusKind::Info, msg);
            return;
        }

        if pkg.all_findings().any(Finding::blocks_auto_approve) {
            let msg = format!(
                "Blocked: {} has CRITICAL findings — confirm override to approve",
                pkg.name
            );
            self.dragging_scrollbar = false;
            self.active_modal = Some(ActiveModal::ConfirmCriticalApprove { pkg_idx });
            self.set_status(StatusKind::Error, msg);
            return;
        }

        pkg.decision = Decision::Approved;
        let msg = format!("Approved {}", pkg.name);
        self.set_status(StatusKind::Info, msg);
    }

    /// Toggles quarantine on the active package and persists when configured.
    pub fn quarantine_selected(&mut self) {
        let Some(pkg_idx) = self.active_package_index() else {
            return;
        };

        let mode = self.report.mode;
        let pkg_name = self.report.packages[pkg_idx].name.clone();
        let was_quarantined = self.report.packages[pkg_idx].decision == Decision::Quarantined
            || self.quarantine.is_quarantined(mode, &pkg_name);

        let changed = if was_quarantined {
            self.quarantine.remove(mode, &pkg_name)
        } else {
            self.quarantine.add(mode, &pkg_name)
        };

        if let Some(path) = self.quarantine_path.as_deref()
            && let Err(err) = save_quarantine_to_path(path, &self.quarantine)
        {
            if changed {
                if was_quarantined {
                    self.quarantine.add(mode, &pkg_name);
                } else {
                    self.quarantine.remove(mode, &pkg_name);
                }
            }
            self.set_status(
                StatusKind::Error,
                format!("Failed to save quarantine.toml: {err}"),
            );
            return;
        }

        let persisted = self.quarantine_path.is_some();
        let (decision, kind, msg) = if was_quarantined {
            let msg = if persisted {
                format!("Unquarantined {pkg_name} (updated quarantine.toml)")
            } else {
                format!("Unquarantined {pkg_name}")
            };
            (Decision::Pending, StatusKind::Info, msg)
        } else {
            let msg = if persisted {
                format!("Quarantined {pkg_name} (saved to quarantine.toml)")
            } else {
                format!("Quarantined {pkg_name}")
            };
            (Decision::Quarantined, StatusKind::Warn, msg)
        };
        self.report.packages[pkg_idx].decision = decision;
        self.set_status(kind, msg);
    }

    /// Exports the current audit report as timestamped JSON and Markdown logs.
    pub fn export_report(&mut self) {
        self.export_report_at(SystemTime::now());
    }

    /// Exports the current report using an explicit timestamp for deterministic testing.
    fn export_report_at(&mut self, now: SystemTime) {
        let Some(dir) = self.export_dir.as_deref() else {
            self.set_status(StatusKind::Warn, "Export directory unavailable");
            return;
        };

        let mode_slug = match self.report.mode {
            AuditMode::Cargo => "cargo",
            AuditMode::Aur => "aur",
        };
        let stamp = format_utc_timestamp(now);
        let stem = format!("audit-{mode_slug}-{stamp}");

        let json_path = dir.join(format!("{stem}.json"));
        let md_path = dir.join(format!("{stem}.md"));

        if let Err(err) = write_export_files(&self.report, &json_path, &md_path) {
            self.set_status(
                StatusKind::Error,
                format!("Failed to export audit report: {err}"),
            );
            return;
        }

        self.set_status(
            StatusKind::Info,
            format!("Exported {stem}.json & {stem}.md to {}", dir.display()),
        );
    }

    /// Confirms the audit session and exits without aborting when no `CRITICAL` blocks remain.
    pub fn finish_session(&mut self) {
        if self.scanning {
            self.set_status(
                StatusKind::Warn,
                "Scan still in progress - wait for results or press x to abort",
            );
            return;
        }

        let blocking = unresolved_critical_count(&self.report);
        if blocking > 0 {
            let noun = if blocking == 1 { "package" } else { "packages" };
            self.set_status(
                StatusKind::Error,
                format!(
                    "Blocked: {blocking} {noun} still have unresolved CRITICAL findings — approve (a) or quarantine (Q) first"
                ),
            );
            return;
        }

        self.report.decision = Decision::Approved;
        self.should_quit = true;
    }

    /// Aborts the audit session and signals the event loop to exit with a blocking status.
    pub fn abort(&mut self) {
        self.report.decision = Decision::Aborted;
        self.should_quit = true;
    }

    /// Resets diff scroll and finding cursor when switching files.
    fn reset_diff_view(&mut self) {
        self.ensure_diff_cache();
        self.set_diff_scroll(0);
        self.selected_finding = None;
        self.dragging_scrollbar = false;
    }
}

/// Whether (col, row) falls inside rect.
fn rect_contains(rect: Rect, col: u16, row: u16) -> bool {
    rect.width > 0
        && rect.height > 0
        && col >= rect.x
        && col < rect.x.saturating_add(rect.width)
        && row >= rect.y
        && row < rect.y.saturating_add(rect.height)
}

/// Identifies which main pane contains (col, row).
fn pane_at(col: u16, row: u16, layout: LayoutAreas) -> Option<ActivePane> {
    if rect_contains(layout.tree_pane, col, row) {
        Some(ActivePane::Tree)
    } else if rect_contains(layout.diff_pane, col, row) {
        Some(ActivePane::Diff)
    } else {
        None
    }
}

/// Default tree expansion and initial cursor row for an audit report.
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

/// Serializes and atomically writes JSON and Markdown snapshots of report to disk.
fn write_export_files(
    report: &AuditReport,
    json_path: &Path,
    md_path: &Path,
) -> Result<(), ExportError> {
    // Serialize both formats before writing so serialization errors never leave a partial export.
    let json = export_report_json(report)?;
    let markdown = export_report_markdown(report);
    write_export_to_path(json_path, &json)?;
    write_export_to_path(md_path, &markdown)?;
    Ok(())
}

/// Formats a SystemTime as a compact UTC filename stamp (YYYYMMDD-HHMMSSZ).
fn format_utc_timestamp(time: SystemTime) -> String {
    let secs = time
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = i64::try_from(secs / 86_400).unwrap_or(0);
    let day_secs = secs % 86_400;
    let hour = day_secs / 3_600;
    let minute = (day_secs % 3_600) / 60;
    let second = day_secs % 60;

    // Howard Hinnant's civil-from-days algorithm avoids adding a datetime dependency.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = u64::try_from(z.rem_euclid(146_097)).unwrap_or(0);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = i64::try_from(yoe).unwrap_or(0) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };

    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}Z")
}

/// Returns `true` when `haystack` contains `needle_lower` case-insensitively.
fn contains_ignore_case(haystack: &str, needle_lower: &str) -> bool {
    // Fast ASCII byte-window scan avoids allocating lowercased copies for package and file names.
    if haystack.is_ascii() && needle_lower.is_ascii() {
        let h = haystack.as_bytes();
        let n = needle_lower.as_bytes();
        return n.is_empty()
            || h.windows(n.len())
                .any(|window| window.eq_ignore_ascii_case(n));
    }
    haystack.to_lowercase().contains(needle_lower)
}

/// Returns `true` when `pkg` matches a pre-lowercased search query by name, note, file, or rule ID.
fn package_matches_query(pkg: &PackageAudit, needle_lower: &str) -> bool {
    if needle_lower.is_empty() {
        return true;
    }

    contains_ignore_case(&pkg.name, needle_lower)
        || pkg
            .status_note
            .as_deref()
            .is_some_and(|note| contains_ignore_case(note, needle_lower))
        || pkg
            .files
            .iter()
            .any(|file| contains_ignore_case(&file.path, needle_lower))
        || pkg
            .all_findings()
            .any(|finding| contains_ignore_case(&finding.rule_id, needle_lower))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::demo;

    // RAII temp dir that cleans itself up on drop, even if a test panics.
    struct TestTempDir(PathBuf);

    impl TestTempDir {
        fn new(label: &str) -> Self {
            static NEXT_ID: AtomicU64 = AtomicU64::new(0);
            let seq = NEXT_ID.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "supply-chain-auditor-tui-test-{}-{seq}-{label}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).expect("create temp test dir");
            Self(dir)
        }

        fn path(&self) -> &std::path::Path {
            &self.0
        }
    }

    impl Drop for TestTempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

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
        assert_eq!(state.diff_scroll_offset(), 1);
        assert_eq!(state.selected_row, 1);

        state.handle_key(key(KeyCode::Char('k')));
        assert_eq!(state.diff_scroll_offset(), 0);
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
        let first_scroll = state.diff_scroll_offset();

        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(1));
        assert!(state.diff_scroll_offset() > first_scroll);

        state.handle_key(key(KeyCode::Char('N')));
        assert_eq!(state.selected_finding, Some(0));
        assert_eq!(state.diff_scroll_offset(), first_scroll);
    }

    #[test]
    fn critical_package_blocks_one_key_approve_but_allows_quarantine_and_abort() {
        let mut state = cargo_state();

        // Package 0 (`fast-serde-ext`) has CRITICAL findings -> opens confirmation and stays Pending.
        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(
            state.active_modal,
            Some(ActiveModal::ConfirmCriticalApprove { pkg_idx: 0 })
        );
        assert_eq!(state.report.packages[0].decision, Decision::Pending);
        assert!(state.status_message.is_some());

        // Dismiss the confirmation modal before testing quarantine and abort.
        state.handle_key(key(KeyCode::Esc));
        assert_eq!(state.active_modal, None);
        assert!(!state.should_quit);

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
        let max_expected = state.diff_cache.total_rows().saturating_sub(1);
        assert_eq!(state.diff_scroll_offset(), max_expected);

        state.handle_key(key(KeyCode::Tab));
        state.handle_key(key(KeyCode::Char('j')));
        assert_eq!(
            state.active_file().map(|f| f.path.as_str()),
            Some("Cargo.toml")
        );
        assert_eq!(state.diff_scroll_offset(), 0);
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

    fn mouse(kind: MouseEventKind, column: u16, row: u16) -> MouseEvent {
        MouseEvent {
            kind,
            column,
            row,
            modifiers: KeyModifiers::NONE,
        }
    }

    fn standard_layout() -> LayoutAreas {
        LayoutAreas {
            tree_pane: Rect::new(0, 3, 38, 30),
            tree_inner: Rect::new(1, 4, 36, 28),
            diff_pane: Rect::new(38, 3, 82, 30),
            diff_inner: Rect::new(39, 4, 80, 28),
            diff_scrollbar: Rect::new(119, 4, 1, 28),
        }
    }

    fn large_file_state(line_count: u32) -> AppState {
        use auditor_core::model::{AnalyzerKind, DiffHunk, DiffLine, DiffLineKind, RiskBand};

        let lines: Vec<DiffLine> = (1..=line_count)
            .map(|n| DiffLine {
                old_line: None,
                new_line: Some(n),
                kind: DiffLineKind::Added,
                content: format!("let value_{n} = {n};"),
            })
            .collect();

        let findings = vec![
            Finding {
                rule_id: "R-RS02".to_string(),
                severity: Severity::Critical,
                analyzer: AnalyzerKind::SynAst,
                line: Some(500),
                message: "critical finding".to_string(),
            },
            Finding {
                rule_id: "R-RS03".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::SynAst,
                line: Some(1500),
                message: "warning finding".to_string(),
            },
        ];

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 80,
            risk_band: RiskBand::High,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "big-crate".to_string(),
                old_version: None,
                new_version: "1.0.0".to_string(),
                dependency_path: vec!["root".to_string()],
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "build.rs".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: vec![DiffHunk {
                        header: format!("@@ -0,0 +1,{line_count} @@"),
                        lines,
                    }],
                    findings,
                }],
            }],
        };

        let mut state = AppState::new(report);
        state.layout = standard_layout();
        state
    }

    #[test]
    fn tree_mouse_scroll_burst_moves_single_row_and_respects_cooldown() {
        let mut state = cargo_state();
        state.layout = standard_layout();
        let t0 = Instant::now();

        assert!(state.handle_mouse_at(mouse(MouseEventKind::ScrollDown, 10, 10), t0));
        assert_eq!(state.selected_row, 2);

        // Rapid same-direction burst within 15ms should be coalesced to the first tick.
        for ms in [3, 6, 9, 12] {
            assert!(!state.handle_mouse_at(
                mouse(MouseEventKind::ScrollDown, 10, 10),
                t0 + Duration::from_millis(ms),
            ));
        }
        assert_eq!(state.selected_row, 2);

        // After the 45ms cooldown expires, the next tick advances exactly 1 row.
        assert!(state.handle_mouse_at(
            mouse(MouseEventKind::ScrollDown, 10, 10),
            t0 + Duration::from_millis(50),
        ));
        assert_eq!(state.selected_row, 3);

        // Direction reversal bypasses cooldown immediately.
        assert!(state.handle_mouse_at(
            mouse(MouseEventKind::ScrollUp, 10, 10),
            t0 + Duration::from_millis(55),
        ));
        assert_eq!(state.selected_row, 2);
    }

    #[test]
    fn diff_mouse_scroll_moves_three_rows_and_clamps_to_viewport() {
        let mut state = large_file_state(40);
        let t0 = Instant::now();

        assert!(state.handle_mouse_at(mouse(MouseEventKind::ScrollDown, 60, 10), t0));
        assert_eq!(state.active_pane, ActivePane::Diff);
        assert_eq!(state.diff_scroll_offset(), usize::from(DIFF_SCROLL_LINES));

        let max_scroll = state.max_diff_scroll_usize();
        for _ in 0..20 {
            state.handle_mouse_at(mouse(MouseEventKind::ScrollDown, 60, 10), t0);
        }
        assert_eq!(state.diff_scroll_offset(), max_scroll);

        assert!(state.handle_mouse_at(mouse(MouseEventKind::ScrollUp, 60, 10), t0));
        assert_eq!(
            state.diff_scroll_offset(),
            max_scroll - usize::from(DIFF_SCROLL_LINES)
        );
    }

    #[test]
    fn hover_switches_pane_on_boundary_crossing_without_fighting_tab() {
        let mut state = cargo_state();
        state.layout = standard_layout();
        let t0 = Instant::now();

        // Crossing into the diff pane highlights and focuses it.
        assert!(state.handle_mouse_at(mouse(MouseEventKind::Moved, 60, 10), t0));
        assert_eq!(state.active_pane, ActivePane::Diff);
        assert_eq!(state.hovered_pane, Some(ActivePane::Diff));

        // Moving inside the same pane does not trigger a redraw.
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::Moved, 65, 12), t0));

        // Tab switches focus to Tree; jitter inside Diff must not steal focus back.
        state.handle_key(key(KeyCode::Tab));
        assert_eq!(state.active_pane, ActivePane::Tree);
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::Moved, 70, 14), t0));
        assert_eq!(state.active_pane, ActivePane::Tree);

        // Moving to header leaves focus untouched and resets hovered_pane.
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::Moved, 60, 1), t0));
        assert_eq!(state.hovered_pane, None);
        assert_eq!(state.active_pane, ActivePane::Tree);

        // Crossing back into Diff focuses Diff again.
        assert!(state.handle_mouse_at(mouse(MouseEventKind::Moved, 60, 10), t0));
        assert_eq!(state.active_pane, ActivePane::Diff);
    }

    #[test]
    fn scrollbar_click_jumps_to_finding_marker_and_drag_scrubs_large_file() {
        let mut state = large_file_state(2000);
        let sb = state.layout.diff_scrollbar;
        let t0 = Instant::now();

        let crit_marker = state.diff_cache.markers[0];
        let crit_track_y = state
            .diff_cache
            .scrollbar_row_for_diff_row(crit_marker.row, sb.height);

        // Clicking on the forgiving inner-adjacent column (sb.x - 1) jumps straight to the finding.
        assert!(state.handle_mouse_at(
            mouse(
                MouseEventKind::Down(MouseButton::Left),
                sb.x - 1,
                sb.y + crit_track_y
            ),
            t0,
        ));
        assert_eq!(state.active_pane, ActivePane::Diff);
        assert!(state.dragging_scrollbar);
        assert_eq!(state.selected_finding, Some(0));
        // Viewport height is 28 and finding block is 4 rows -> upper-third margin is (28 - 4) / 3 = 8.
        assert_eq!(
            state.diff_scroll_offset(),
            crit_marker.row.saturating_sub(8)
        );

        // Dragging to the bottom row scrubs cleanly to max scroll even outside scrollbar x.
        assert!(state.handle_mouse_at(
            mouse(
                MouseEventKind::Drag(MouseButton::Left),
                80,
                sb.y + sb.height - 1
            ),
            t0,
        ));
        assert_eq!(state.diff_scroll_offset(), state.max_diff_scroll_usize());

        // Dragging to the top row returns cleanly to 0.
        assert!(
            state.handle_mouse_at(mouse(MouseEventKind::Drag(MouseButton::Left), 80, sb.y), t0,)
        );
        assert_eq!(state.diff_scroll_offset(), 0);

        state.handle_mouse_at(mouse(MouseEventKind::Up(MouseButton::Left), 80, sb.y), t0);
        assert!(!state.dragging_scrollbar);
    }

    #[test]
    fn jump_finding_centers_target_in_viewport_and_clamps_near_edges() {
        use auditor_core::model::{AnalyzerKind, DiffHunk, DiffLine, DiffLineKind, RiskBand};

        let line_count = 2000u32;
        let lines: Vec<DiffLine> = (1..=line_count)
            .map(|n| DiffLine {
                old_line: None,
                new_line: Some(n),
                kind: DiffLineKind::Added,
                content: format!("let value_{n} = {n};"),
            })
            .collect();

        let findings = vec![
            Finding {
                rule_id: "R-RS01".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::SynAst,
                line: Some(2),
                message: "top edge".to_string(),
            },
            Finding {
                rule_id: "R-RS02".to_string(),
                severity: Severity::Critical,
                analyzer: AnalyzerKind::SynAst,
                line: Some(500),
                message: "middle-a".to_string(),
            },
            Finding {
                rule_id: "R-RS03".to_string(),
                severity: Severity::Warn,
                analyzer: AnalyzerKind::SynAst,
                line: Some(1500),
                message: "middle-b".to_string(),
            },
            Finding {
                rule_id: "R-RS04".to_string(),
                severity: Severity::Critical,
                analyzer: AnalyzerKind::SynAst,
                line: Some(1998),
                message: "bottom edge".to_string(),
            },
        ];

        let report = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 80,
            risk_band: RiskBand::High,
            decision: Decision::Pending,
            packages: vec![PackageAudit {
                name: "big-crate".to_string(),
                old_version: None,
                new_version: "1.0.0".to_string(),
                dependency_path: vec!["root".to_string()],
                status_note: None,
                decision: Decision::Pending,
                files: vec![FileAudit {
                    path: "build.rs".to_string(),
                    is_new: true,
                    analyzer: AnalyzerKind::SynAst,
                    hunks: vec![DiffHunk {
                        header: format!("@@ -0,0 +1,{line_count} @@"),
                        lines,
                    }],
                    findings,
                }],
            }],
        };

        let mut state = AppState::new(report);
        state.layout = standard_layout();
        let offsets: Vec<usize> = state.diff_cache.markers.iter().map(|m| m.row).collect();

        // Finding 0 (line 2): clamped to top edge 0.
        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(0));
        assert_eq!(state.diff_scroll_offset(), 0);

        // Finding 1 (line 500): placed in upper third with 8-row top margin.
        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(1));
        assert_eq!(state.diff_scroll_offset(), offsets[1].saturating_sub(8));

        // Finding 2 (line 1500): placed in upper third with 8-row top margin.
        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(2));
        assert_eq!(state.diff_scroll_offset(), offsets[2].saturating_sub(8));

        // Finding 3 (line 1998): clamped to bottom edge max_diff_scroll.
        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.selected_finding, Some(3));
        assert_eq!(state.diff_scroll_offset(), state.max_diff_scroll_usize());
    }

    #[test]
    fn tree_click_selects_row_accounting_for_multiline_expanded_package_and_toggles_on_reclick() {
        let mut state = cargo_state();
        state.layout = standard_layout();
        let y0 = state.layout.tree_inner.y;
        let t0 = Instant::now();

        // Package 0 is expanded with a dependency_path, so it spans y0 and y0+1;
        // row 1 (build.rs) is at y0+2 and row 2 (Cargo.toml) is at y0+3.
        assert!(state.handle_mouse_at(
            mouse(MouseEventKind::Down(MouseButton::Left), 5, y0 + 3),
            t0,
        ));
        assert_eq!(state.selected_row, 2);
        assert_eq!(
            state.active_file().map(|f| f.path.as_str()),
            Some("Cargo.toml")
        );

        // First click on package 0 selects it without collapsing.
        assert!(state.handle_mouse_at(
            mouse(MouseEventKind::Down(MouseButton::Left), 5, y0 + 1),
            t0,
        ));
        assert_eq!(state.selected_row, 0);
        assert!(state.expanded[0]);

        // Second click on already-selected package 0 collapses it.
        assert!(state.handle_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), 5, y0), t0,));
        assert!(!state.expanded[0]);
    }

    #[test]
    fn page_and_home_end_keys_navigate_large_diff_and_tree() {
        let mut state = large_file_state(200);
        state.active_pane = ActivePane::Diff;

        state.handle_key(key(KeyCode::PageDown));
        assert_eq!(state.diff_scroll_offset(), 14);

        state.handle_key(KeyEvent::new(KeyCode::Char('d'), KeyModifiers::CONTROL));
        assert_eq!(state.diff_scroll_offset(), 28);

        state.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(state.diff_scroll_offset(), 14);

        state.handle_key(key(KeyCode::PageUp));
        assert_eq!(state.diff_scroll_offset(), 0);

        state.handle_key(key(KeyCode::Char('G')));
        assert_eq!(state.diff_scroll_offset(), state.max_diff_scroll_usize());

        state.handle_key(key(KeyCode::Char('g')));
        assert_eq!(state.diff_scroll_offset(), 0);

        let mut tree = cargo_state();
        tree.handle_key(key(KeyCode::End));
        assert_eq!(tree.selected_row, tree.visible_rows().len() - 1);
        tree.handle_key(key(KeyCode::Home));
        assert_eq!(tree.selected_row, 0);
    }

    #[test]
    fn quarantine_toggle_persists_to_disk_and_blocks_approve() {
        use auditor_core::config::load_quarantine_from_path;

        let dir = TestTempDir::new("app-q-toggle");
        let path = dir.path().join("quarantine.toml");

        let mut state = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ))
        .with_quarantine(QuarantineList::default(), Some(path.clone()));

        // Select `macro-magic` (non-critical) and quarantine it.
        state.selected_row = 3;
        state.handle_key(key(KeyCode::Char('Q')));
        assert_eq!(state.report.packages[1].decision, Decision::Quarantined);
        assert_eq!(state.status_kind, StatusKind::Warn);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("saved to quarantine.toml"))
        );

        let saved = load_quarantine_from_path(&path).expect("quarantine.toml saved");
        assert!(saved.is_quarantined(AuditMode::Cargo, "macro-magic"));

        // Approving a quarantined package must be blocked until unquarantined.
        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(state.report.packages[1].decision, Decision::Quarantined);
        assert_eq!(state.status_kind, StatusKind::Error);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("is quarantined"))
        );

        // Pressing `Q` again unquarantines and persists the removal.
        state.handle_key(key(KeyCode::Char('Q')));
        assert_eq!(state.report.packages[1].decision, Decision::Pending);
        assert_eq!(state.status_kind, StatusKind::Info);
        let updated = load_quarantine_from_path(&path).expect("quarantine.toml updated");
        assert!(!updated.is_quarantined(AuditMode::Cargo, "macro-magic"));
    }

    #[test]
    fn with_quarantine_and_apply_report_restore_quarantined_status() {
        let mut list = QuarantineList::default();
        list.add(AuditMode::Cargo, "macro-magic");

        let placeholder = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo --dry-run".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(placeholder).with_quarantine(list, None);

        let loaded =
            demo::build_report(AuditMode::Cargo, "audit cargo --dry-run".to_string(), true);
        state.apply_report(loaded);

        assert_eq!(state.report.packages[1].decision, Decision::Quarantined);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("1 quarantined"))
        );
    }

    #[test]
    fn quarantine_save_failure_rolls_back_in_memory_state() {
        // Pointing at an existing directory forces atomic rename to fail cross-platform.
        let dir = TestTempDir::new("app-q-err");
        let dir_as_file = dir.path().join("blocking");
        fs::create_dir_all(&dir_as_file).expect("create blocking directory");

        let mut state = AppState::new(demo::build_report(
            AuditMode::Cargo,
            "--demo cargo".to_string(),
            true,
        ))
        .with_quarantine(QuarantineList::default(), Some(dir_as_file));

        state.selected_row = 3;
        state.handle_key(key(KeyCode::Char('Q')));

        assert_eq!(state.report.packages[1].decision, Decision::Pending);
        assert!(state.quarantine.is_empty());
        assert_eq!(state.status_kind, StatusKind::Error);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("Failed to save quarantine.toml"))
        );
    }

    #[test]
    fn apply_report_uses_packages_wording_in_aur_mode() {
        let placeholder = AuditReport {
            mode: AuditMode::Aur,
            command: "audit aur --dry-run".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(placeholder);
        let loaded = demo::build_report(AuditMode::Aur, "audit aur --dry-run".to_string(), true);

        state.apply_report(loaded);

        assert_eq!(state.status_kind, StatusKind::Info);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("5 packages scanned"))
        );
    }

    #[test]
    fn toggle_expand_from_second_file_resets_diff_view_and_updates_tree_state() {
        let mut state = cargo_state();
        // Move from `build.rs` (row 1) to `Cargo.toml` (row 2), then scroll & select finding.
        state.selected_row = 2;
        state.tree_state.select(Some(2));
        state.set_diff_scroll(3);
        state.selected_finding = Some(0);

        state.toggle_expand();

        assert!(!state.expanded[0]);
        assert_eq!(state.selected_row, 0);
        assert_eq!(state.tree_state.selected(), Some(0));
        assert_eq!(state.diff_scroll_offset(), 0);
        assert_eq!(state.selected_finding, None);
    }

    #[test]
    fn format_utc_timestamp_handles_epoch_and_leap_day() {
        assert_eq!(format_utc_timestamp(UNIX_EPOCH), "19700101-000000Z");

        // 2024-02-29 23:59:59 UTC (19,782 days after epoch + 86,399 seconds).
        let leap_day = UNIX_EPOCH + Duration::from_secs(19_782 * 86_400 + 86_399);
        assert_eq!(format_utc_timestamp(leap_day), "20240229-235959Z");
    }

    #[test]
    fn export_report_writes_timestamped_json_and_markdown_without_quitting() {
        let dir = TestTempDir::new("app-export");

        let mut state = cargo_state().with_export_dir(Some(dir.path().to_path_buf()));
        let fixed_time = UNIX_EPOCH + Duration::from_secs(19_782 * 86_400 + 3_661);
        state.export_report_at(fixed_time);

        assert!(!state.should_quit);
        assert_eq!(state.status_kind, StatusKind::Info);

        let json_path = dir.path().join("audit-cargo-20240229-010101Z.json");
        let md_path = dir.path().join("audit-cargo-20240229-010101Z.md");
        assert!(json_path.is_file());
        assert!(md_path.is_file());

        let json_text = fs::read_to_string(&json_path).expect("read exported json");
        assert!(json_text.contains("\"mode\": \"cargo\""));
        assert!(json_text.contains("\"command\": \"--demo cargo\""));

        let md_text = fs::read_to_string(&md_path).expect("read exported markdown");
        assert!(md_text.contains("# Supply-Chain Audit Report"));
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("audit-cargo-20240229-010101Z.json"))
        );
    }

    #[test]
    fn export_key_handles_missing_dir_and_write_errors_without_quitting() {
        let mut unconfigured = cargo_state();
        unconfigured.handle_key(key(KeyCode::Char('e')));
        assert!(!unconfigured.should_quit);
        assert_eq!(unconfigured.status_kind, StatusKind::Warn);
        assert_eq!(
            unconfigured.status_message.as_deref(),
            Some("Export directory unavailable")
        );

        // Existing file as export_dir forces create_dir_all to fail cross-platform.
        let dir = TestTempDir::new("app-export-err");
        let blocking_file = dir.path().join("not-a-dir");
        fs::write(&blocking_file, "not a directory").expect("create blocking file");

        let mut failing = cargo_state().with_export_dir(Some(blocking_file));
        failing.handle_key(key(KeyCode::Char('e')));
        assert!(!failing.should_quit);
        assert_eq!(failing.status_kind, StatusKind::Error);
        assert!(
            failing
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("Failed to export audit report"))
        );
    }

    #[test]
    fn help_modal_toggles_and_blocks_background_input() {
        let mut state = cargo_state();
        state.layout = standard_layout();
        let initial_row = state.selected_row;
        let t0 = Instant::now();

        state.handle_key(key(KeyCode::Char('?')));
        assert_eq!(state.active_modal, Some(ActiveModal::Help));

        // Background navigation, actions, and mouse events are swallowed while Help is open.
        for code in [
            KeyCode::Char('j'),
            KeyCode::Char('k'),
            KeyCode::Char('a'),
            KeyCode::Char('Q'),
            KeyCode::Char('e'),
            KeyCode::Tab,
        ] {
            state.handle_key(key(code));
        }
        assert_eq!(state.selected_row, initial_row);
        assert_eq!(state.active_pane, ActivePane::Tree);
        assert_eq!(state.report.packages[0].decision, Decision::Pending);
        assert!(!state.should_quit);
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), 60, 10), t0));
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::ScrollDown, 10, 10), t0));

        // Pressing `x` closes Help instead of aborting the audit.
        state.handle_key(key(KeyCode::Char('x')));
        assert_eq!(state.active_modal, None);
        assert!(!state.should_quit);

        // `?`, `Esc`, and `q` also dismiss it, while `Ctrl+C` still aborts.
        state.handle_key(key(KeyCode::Char('?')));
        state.handle_key(key(KeyCode::Esc));
        assert_eq!(state.active_modal, None);

        state.handle_key(key(KeyCode::Char('?')));
        state.handle_key(key(KeyCode::Char('q')));
        assert_eq!(state.active_modal, None);

        state.handle_key(key(KeyCode::Char('?')));
        state.handle_key(KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL));
        assert!(state.should_quit);
        assert_eq!(state.report.decision, Decision::Aborted);
    }

    #[test]
    fn search_mode_filters_by_name_and_rule_id_and_supports_editing() {
        let mut state = cargo_state();
        state.active_pane = ActivePane::Diff;

        // Pressing `/` enters search mode and switches focus to the tree pane.
        state.handle_key(key(KeyCode::Char('/')));
        assert!(state.search_active);
        assert_eq!(state.active_pane, ActivePane::Tree);

        // Type "macro" -> filters down to `macro-magic` and resets selection/diff state.
        for ch in "macro".chars() {
            state.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(state.search_query, "macro");
        assert_eq!(state.matching_package_count(), 1);
        assert_eq!(
            state.active_package().map(|pkg| pkg.name.as_str()),
            Some("macro-magic")
        );

        // `Enter` confirms the filter so normal actions run against the filtered package.
        state.handle_key(key(KeyCode::Enter));
        assert!(!state.search_active);
        assert!(state.has_active_filter());

        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(state.report.packages[1].decision, Decision::Approved);

        // Re-open search, clear with Ctrl+U, and match by rule ID case-insensitively.
        state.handle_key(key(KeyCode::Char('/')));
        state.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::CONTROL));
        assert_eq!(state.matching_package_count(), 5);

        for ch in "r-rs02".chars() {
            state.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(state.matching_package_count(), 1);
        assert_eq!(
            state.active_package().map(|pkg| pkg.name.as_str()),
            Some("fast-serde-ext")
        );

        // `Backspace` edits the query; `Esc` while typing clears and exits without aborting.
        state.handle_key(key(KeyCode::Backspace));
        assert_eq!(state.search_query, "r-rs0");
        state.handle_key(key(KeyCode::Esc));
        assert!(!state.search_active);
        assert!(!state.has_active_filter());
        assert!(!state.should_quit);
        assert_eq!(state.matching_package_count(), 5);
    }

    #[test]
    fn search_empty_matches_and_esc_clears_confirmed_filter_before_aborting() {
        let mut state = cargo_state();

        state.handle_key(key(KeyCode::Char('/')));
        for ch in "zzz-missing".chars() {
            state.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(state.matching_package_count(), 0);
        assert!(state.visible_rows().is_empty());
        assert_eq!(state.active_file(), None);

        // Confirm empty filter and ensure navigation/actions stay panic-free.
        state.handle_key(key(KeyCode::Enter));
        for code in [
            KeyCode::Char('j'),
            KeyCode::Char('k'),
            KeyCode::Char('a'),
            KeyCode::Char('Q'),
        ] {
            state.handle_key(key(code));
        }
        assert!(!state.should_quit);

        // First `Esc` clears the active filter; second `Esc` aborts the session.
        state.handle_key(key(KeyCode::Esc));
        assert!(!state.has_active_filter());
        assert!(!state.should_quit);
        assert_eq!(state.matching_package_count(), 5);

        state.handle_key(key(KeyCode::Esc));
        assert!(state.should_quit);
        assert_eq!(state.report.decision, Decision::Aborted);
    }

    #[test]
    fn critical_override_modal_confirms_with_y_and_cancels_with_n_or_esc() {
        let mut state = cargo_state();
        state.layout = standard_layout();
        let t0 = Instant::now();

        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(
            state.active_modal,
            Some(ActiveModal::ConfirmCriticalApprove { pkg_idx: 0 })
        );
        assert_eq!(state.report.packages[0].decision, Decision::Pending);

        // Accidental Enter/Space/a/Q or mouse events must not confirm or mutate state.
        for code in [
            KeyCode::Enter,
            KeyCode::Char(' '),
            KeyCode::Char('a'),
            KeyCode::Char('Q'),
        ] {
            state.handle_key(key(code));
        }
        assert!(!state.handle_mouse_at(mouse(MouseEventKind::Down(MouseButton::Left), 5, 5), t0));
        assert_eq!(
            state.active_modal,
            Some(ActiveModal::ConfirmCriticalApprove { pkg_idx: 0 })
        );
        assert_eq!(state.report.packages[0].decision, Decision::Pending);

        // Pressing `n` cancels without approving or quitting.
        state.handle_key(key(KeyCode::Char('n')));
        assert_eq!(state.active_modal, None);
        assert_eq!(state.report.packages[0].decision, Decision::Pending);
        assert_eq!(state.status_kind, StatusKind::Warn);
        assert!(!state.should_quit);

        // Re-open and confirm with `y` -> approves with warning banner.
        state.handle_key(key(KeyCode::Char('a')));
        state.handle_key(key(KeyCode::Char('y')));
        assert_eq!(state.active_modal, None);
        assert_eq!(state.report.packages[0].decision, Decision::Approved);
        assert_eq!(state.status_kind, StatusKind::Warn);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("overridden"))
        );

        // Pressing `a` again on an already-approved critical package does not re-prompt.
        state.handle_key(key(KeyCode::Char('a')));
        assert_eq!(state.active_modal, None);
        assert_eq!(state.status_kind, StatusKind::Info);
    }

    #[test]
    fn finish_session_blocks_unresolved_critical_and_exits_approved_once_resolved() {
        let mut state = cargo_state();

        // Package 0 has unresolved CRITICAL findings -> `f` must block and keep the TUI open.
        state.handle_key(key(KeyCode::Char('f')));
        assert!(!state.should_quit);
        assert_eq!(state.report.decision, Decision::Pending);
        assert_eq!(state.status_kind, StatusKind::Error);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("unresolved CRITICAL"))
        );

        // Quarantining package 0 resolves the critical blocker, allowing `f` to finish cleanly.
        state.handle_key(key(KeyCode::Char('Q')));
        state.handle_key(key(KeyCode::Char('f')));
        assert!(state.should_quit);
        assert_eq!(state.report.decision, Decision::Approved);
    }

    #[test]
    fn finish_session_is_blocked_while_scanning_and_unblocks_after_apply_report() {
        let placeholder = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(placeholder);
        state.start_scanning("Scanning Cargo dependencies...");

        assert!(state.scanning);
        assert_eq!(
            state.scan_status.as_deref(),
            Some("Scanning Cargo dependencies...")
        );

        // Pressing `f` while scanning must be ignored instead of approving an empty placeholder.
        state.handle_key(key(KeyCode::Char('f')));
        assert!(!state.should_quit);
        assert_eq!(state.report.decision, Decision::Pending);
        assert_eq!(state.status_kind, StatusKind::Warn);
        assert!(
            state
                .status_message
                .as_deref()
                .is_some_and(|msg| msg.contains("Scan still in progress"))
        );

        // Once the scan lands with a clean report, `scanning` clears and `f` finishes cleanly.
        let clean = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        state.apply_report(clean);
        assert!(!state.scanning);
        assert_eq!(state.scan_status, None);

        state.handle_key(key(KeyCode::Char('f')));
        assert!(state.should_quit);
        assert_eq!(state.report.decision, Decision::Approved);
    }

    fn repeat_key(code: KeyCode) -> KeyEvent {
        let mut ev = key(code);
        ev.kind = KeyEventKind::Repeat;
        ev
    }

    #[test]
    fn key_repeat_allows_navigation_and_search_editing_but_blocks_actions() {
        let mut state = cargo_state();

        // Navigation repeats move the tree cursor and scroll the diff pane smoothly.
        state.handle_key(repeat_key(KeyCode::Char('j')));
        assert_eq!(state.selected_row, 2);
        state.handle_key(repeat_key(KeyCode::Char('k')));
        assert_eq!(state.selected_row, 1);

        state.active_pane = ActivePane::Diff;
        state.handle_key(repeat_key(KeyCode::Down));
        assert_eq!(state.diff_scroll_offset(), 1);
        state.handle_key(repeat_key(KeyCode::Up));
        assert_eq!(state.diff_scroll_offset(), 0);

        // Destructive and toggle keys must ignore Repeat events.
        state.active_pane = ActivePane::Tree;
        state.selected_row = 3; // `macro-magic` (non-critical, normally 1-key approvable)
        for code in [
            KeyCode::Char('a'),
            KeyCode::Char('Q'),
            KeyCode::Char('x'),
            KeyCode::Char('f'),
            KeyCode::Enter,
            KeyCode::Char(' '),
            KeyCode::Tab,
            KeyCode::Char('?'),
            KeyCode::Esc,
        ] {
            state.handle_key(repeat_key(code));
        }
        assert_eq!(state.report.packages[1].decision, Decision::Pending);
        assert_eq!(state.report.decision, Decision::Pending);
        assert_eq!(state.active_pane, ActivePane::Tree);
        assert_eq!(state.active_modal, None);
        assert!(!state.should_quit);

        // Search editing allows Repeat for typing and Backspace, but keeps Esc/Enter Press-only.
        state.handle_key(key(KeyCode::Char('/')));
        state.handle_key(repeat_key(KeyCode::Char('a')));
        state.handle_key(repeat_key(KeyCode::Char('b')));
        assert_eq!(state.search_query, "ab");

        state.handle_key(repeat_key(KeyCode::Backspace));
        assert_eq!(state.search_query, "a");

        state.handle_key(repeat_key(KeyCode::Enter));
        state.handle_key(repeat_key(KeyCode::Esc));
        assert!(state.search_active);
        assert_eq!(state.search_query, "a");
        assert!(!state.should_quit);
    }

    #[test]
    fn diff_view_cache_rebuilds_only_on_file_switch_or_report_replace() {
        let mut state = cargo_state();
        state.layout = standard_layout();

        assert_eq!(state.diff_cache.rebuilds, 1);
        assert_eq!(state.diff_cache.line_num_width, 3);
        assert_eq!(state.diff_cache.markers.len(), 2);
        assert_eq!(state.diff_cache.total_rows(), 14);

        // Scrolling, finding jumps, and clamping on the same file must not rebuild the cache.
        state.active_pane = ActivePane::Diff;
        state.move_down();
        state.page_down();
        state.jump_finding(true);
        state.clamp_diff_scroll();
        assert_eq!(state.diff_cache.rebuilds, 1);

        // Switching to `Cargo.toml` invalidates and rebuilds once for the new file.
        state.active_pane = ActivePane::Tree;
        state.select_row(2);
        assert_eq!(state.diff_cache.rebuilds, 2);
        assert_eq!(state.diff_cache.scroll, 0);
        assert!(state.diff_cache.markers.is_empty());

        // Replacing the report forces a rebuild even if the active file indices match `(0, 0)`.
        let fresh = demo::build_report(AuditMode::Cargo, "--demo cargo".to_string(), true);
        state.apply_report(fresh);
        assert_eq!(state.diff_cache.rebuilds, 3);
        assert_eq!(state.diff_cache.markers.len(), 2);
    }

    #[test]
    fn diff_view_cache_supports_usize_scroll_beyond_u16_max() {
        let mut state = large_file_state(70_000);
        state.active_pane = ActivePane::Diff;

        let u16_cap = usize::from(u16::MAX);
        assert_eq!(state.diff_cache.line_num_width, 5);
        assert!(state.diff_cache.total_rows() > u16_cap);
        assert!(state.max_diff_scroll_usize() > u16_cap);

        state.jump_bottom();
        let bottom = state.max_diff_scroll_usize();
        assert_eq!(state.diff_scroll_offset(), bottom);
        assert!(state.diff_scroll_offset() > u16_cap);

        // Staying at bottom clamps cleanly, and stepping up moves by 1 in `usize` space.
        state.move_down();
        assert_eq!(state.diff_scroll_offset(), bottom);
        state.move_up();
        assert_eq!(state.diff_scroll_offset(), bottom - 1);

        // Dragging the scrollbar to the bottom track row scrubs all the way past `u16::MAX`.
        let sb = state.layout.diff_scrollbar;
        assert_eq!(
            state.diff_cache.scroll_for_scrollbar_y(
                sb.height - 1,
                sb.height,
                state.layout.diff_inner.height
            ),
            bottom
        );
    }

    #[test]
    fn tree_view_cache_rebuilds_only_on_report_filter_or_expand_changes() {
        let mut state = cargo_state();

        assert_eq!(state.tree_cache.rebuilds, 1);
        assert_eq!(state.severity_counts(), (1, 1, 3));
        assert_eq!(state.matching_package_count(), 5);
        assert_eq!(state.visible_rows().len(), 7);

        // Navigation, pane switches, diff scrolling, and repeated reads must not rebuild.
        state.move_down();
        state.move_up();
        state.toggle_pane();
        state.move_down();
        state.jump_finding(true);
        state.ensure_tree_cache();
        let _ = (
            state.visible_rows().len(),
            state.matching_package_count(),
            state.severity_counts(),
        );
        assert_eq!(state.tree_cache.rebuilds, 1);

        // Collapse and re-expand each trigger one rebuild while keeping full severity counts.
        state.toggle_pane();
        state.handle_key(key(KeyCode::Enter));
        assert_eq!(state.tree_cache.rebuilds, 2);
        assert_eq!(state.visible_rows().len(), 5);
        assert_eq!(state.severity_counts(), (1, 1, 3));

        state.handle_key(key(KeyCode::Char(' ')));
        assert_eq!(state.tree_cache.rebuilds, 3);
        assert_eq!(state.visible_rows().len(), 7);

        // Search typing rebuilds per edit; header severity counts stay anchored to full report.
        state.handle_key(key(KeyCode::Char('/')));
        assert_eq!(state.tree_cache.rebuilds, 3);
        for ch in "macro".chars() {
            state.handle_key(key(KeyCode::Char(ch)));
        }
        assert_eq!(state.tree_cache.rebuilds, 8);
        assert_eq!(state.matching_package_count(), 1);
        assert_eq!(state.severity_counts(), (1, 1, 3));

        state.handle_key(key(KeyCode::Esc));
        assert_eq!(state.tree_cache.rebuilds, 9);
        assert_eq!(state.matching_package_count(), 5);

        // Replacing the report refreshes visible rows, match count, and severity counts together.
        let empty = AuditReport {
            mode: AuditMode::Cargo,
            command: "audit cargo".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        state.apply_report(empty);
        assert_eq!(state.tree_cache.rebuilds, 10);
        assert_eq!(state.severity_counts(), (0, 0, 0));
        assert_eq!(state.matching_package_count(), 0);
        assert!(state.visible_rows().is_empty());
    }

    #[test]
    fn update_scan_progress_updates_status_while_scanning_and_ignores_late_events() {
        let placeholder = AuditReport {
            mode: AuditMode::Aur,
            command: "audit aur".to_string(),
            dry_run: true,
            risk_score: 0,
            risk_band: auditor_core::model::RiskBand::Clean,
            decision: Decision::Pending,
            packages: Vec::new(),
        };
        let mut state = AppState::new(placeholder);
        state.start_scanning("Scanning AUR packages...");

        state.update_scan_progress("Scanning AUR packages (3/10): yay...");
        assert!(state.scanning);
        assert_eq!(
            state.scan_status.as_deref(),
            Some("Scanning AUR packages (3/10): yay...")
        );
        assert_eq!(
            state.status_message.as_deref(),
            Some("Scanning AUR packages (3/10): yay...")
        );

        let done = demo::build_report(AuditMode::Aur, "audit aur".to_string(), true);
        state.apply_report(done);
        let final_banner = state.status_message.clone();

        // Late progress messages arriving after completion must not clobber the finished state.
        state.update_scan_progress("Scanning AUR packages (10/10): late...");
        assert!(!state.scanning);
        assert_eq!(state.scan_status, None);
        assert_eq!(state.status_message, final_banner);
    }
}
