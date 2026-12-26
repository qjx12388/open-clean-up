//! Application state, background worker messages, and selection invariants for the `ratatui` TUI.

use ocu_core::analyzer::{DiskTree, FileCandidate};
use ocu_core::apps::{AppFootprint, InstalledApp, OrphanEntry};
use ocu_core::audit::{AuditRecord, RestoreReport, TransactionSummary};
use ocu_core::config::AppConfig;
use ocu_core::dupes::DuplicateReport;
use ocu_core::executor::ExecutionReport;
use ocu_core::rules::{ManualItem, ScanCandidate, ScanReport};
use ocu_core::scanner::ScanProgress;
use ocu_safety::{DeleteMode, RunningProcessSnapshot, SafetyTier};
use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

/// Tab to open when launching the TUI.
#[derive(Debug, Clone)]
pub enum InitialTab {
    SmartCleanup,
    Analyzer(PathBuf),
}

/// Top-level tabbed views (keys `1`–`5` or `Tab` / `Shift+Tab`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    SmartCleanup,
    AppsOrphans,
    DiskAnalyzer,
    LargeDupes,
    AuditRestore,
}

impl Tab {
    pub const ALL: &'static [Self] = &[
        Self::SmartCleanup,
        Self::AppsOrphans,
        Self::DiskAnalyzer,
        Self::LargeDupes,
        Self::AuditRestore,
    ];

    pub const fn index(self) -> usize {
        match self {
            Self::SmartCleanup => 0,
            Self::AppsOrphans => 1,
            Self::DiskAnalyzer => 2,
            Self::LargeDupes => 3,
            Self::AuditRestore => 4,
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            Self::SmartCleanup => "1 Smart Cleanup",
            Self::AppsOrphans => "2 Apps & Orphans",
            Self::DiskAnalyzer => "3 Disk Analyzer",
            Self::LargeDupes => "4 Large & Dupes",
            Self::AuditRestore => "5 Audit & Restore",
        }
    }

    pub fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub fn prev(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

/// Sub-view inside Tab 2 (`Apps & Orphans`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AppsSubView {
    Apps,
    Orphans,
}

/// Sub-view inside Tab 4 (`Large & Dupes`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LargeDupesSubView {
    Large,
    Dupes,
}

/// Unified row displayed in Smart Cleanup list.
#[derive(Debug, Clone, Copy)]
pub enum SmartRow {
    Candidate(usize),
    Manual(usize),
}

/// Flattened row displayed in Duplicate Groups list.
#[derive(Debug, Clone, Copy)]
pub enum DupRow {
    GroupHeader(usize),
    File { group_idx: usize, file_idx: usize },
}

/// Background worker events streamed over `crossbeam-channel`.
pub enum WorkerEvent {
    Progress(ScanProgress),
    SmartScanDone(Result<ScanReport, String>),
    AppsDone(Result<(Vec<InstalledApp>, Vec<OrphanEntry>, RunningProcessSnapshot), String>),
    FootprintDone {
        app_path: PathBuf,
        reset_only: bool,
        result: Result<AppFootprint, String>,
    },
    DiskTreeDone(Result<DiskTree, String>),
    LargeDone(Result<Vec<FileCandidate>, String>),
    DupesDone(Result<DuplicateReport, String>),
    TxRecordsDone {
        tx_id: String,
        result: Result<Vec<AuditRecord>, String>,
    },
    ExecutionDone {
        label: String,
        result: Result<ExecutionReport, String>,
    },
    RestoreDone(Result<RestoreReport, String>),
}

/// Staged mutation awaiting explicit confirmation modal approval.
#[derive(Debug, Clone)]
pub enum PendingAction {
    CleanCandidates {
        items: Vec<ScanCandidate>,
        mode: DeleteMode,
    },
    UninstallApp {
        footprint: Box<AppFootprint>,
        reset_only: bool,
        mode: DeleteMode,
    },
    RemoveOrphans {
        items: Vec<OrphanEntry>,
        mode: DeleteMode,
    },
    RemoveExplicitPaths {
        paths: Vec<(PathBuf, u64)>,
        rule_id: String,
        mode: DeleteMode,
    },
    RestoreTx {
        tx_id: String,
        restorable_count: u64,
    },
}

impl PendingAction {
    pub fn title(&self) -> String {
        match self {
            Self::CleanCandidates { mode, .. } => format!("Clean Selected ({})", mode_label(*mode)),
            Self::UninstallApp {
                footprint,
                reset_only,
                mode,
            } => {
                let verb = if *reset_only { "Reset" } else { "Uninstall" };
                format!("{verb} {} ({})", footprint.app.display_name, mode_label(*mode))
            }
            Self::RemoveOrphans { mode, .. } => {
                format!("Remove Orphans [RISKY] ({})", mode_label(*mode))
            }
            Self::RemoveExplicitPaths { rule_id, mode, .. } => {
                format!("Remove {rule_id} ({})", mode_label(*mode))
            }
            Self::RestoreTx { tx_id, .. } => format!("Restore Transaction {tx_id}"),
        }
    }

    pub fn mode_badge(&self) -> (&'static str, bool) {
        match self {
            Self::CleanCandidates { mode, .. }
            | Self::UninstallApp { mode, .. }
            | Self::RemoveOrphans { mode, .. }
            | Self::RemoveExplicitPaths { mode, .. } => match mode {
                DeleteMode::Trash => ("MOVE TO TRASH", false),
                DeleteMode::Permanent => ("PERMANENT DELETE", true),
            },
            Self::RestoreTx { .. } => ("RESTORE (RENAME_EXCL)", false),
        }
    }

    pub fn summary_counts(&self) -> (usize, u64) {
        match self {
            Self::CleanCandidates { items, .. } => (
                items.len(),
                items
                    .iter()
                    .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes)),
            ),
            Self::UninstallApp { footprint, .. } => {
                let deletable: Vec<_> = footprint
                    .items
                    .iter()
                    .filter(|i| i.tier != SafetyTier::Manual && i.tier != SafetyTier::Blocked)
                    .collect();
                (
                    deletable.len(),
                    deletable
                        .iter()
                        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes)),
                )
            }
            Self::RemoveOrphans { items, .. } => (
                items.len(),
                items
                    .iter()
                    .fold(0u64, |acc, o| acc.saturating_add(o.alloc_bytes)),
            ),
            Self::RemoveExplicitPaths { paths, .. } => (
                paths.len(),
                paths
                    .iter()
                    .fold(0u64, |acc, (_, b)| acc.saturating_add(*b)),
            ),
            Self::RestoreTx {
                restorable_count, ..
            } => (*restorable_count as usize, 0),
        }
    }

    pub fn is_permanent(&self) -> bool {
        matches!(
            self,
            Self::CleanCandidates {
                mode: DeleteMode::Permanent,
                ..
            } | Self::UninstallApp {
                mode: DeleteMode::Permanent,
                ..
            } | Self::RemoveOrphans {
                mode: DeleteMode::Permanent,
                ..
            } | Self::RemoveExplicitPaths {
                mode: DeleteMode::Permanent,
                ..
            }
        )
    }

    pub fn has_permanent_only(&self) -> bool {
        match self {
            Self::CleanCandidates { items, .. } => items.iter().any(|c| c.permanent_only),
            _ => false,
        }
    }

    pub fn toggle_mode(&mut self) -> Result<(), &'static str> {
        let toggle = |m: &mut DeleteMode| {
            *m = match *m {
                DeleteMode::Trash => DeleteMode::Permanent,
                DeleteMode::Permanent => DeleteMode::Trash,
            };
        };
        match self {
            Self::CleanCandidates { items, mode } => {
                if *mode == DeleteMode::Permanent && items.iter().any(|c| c.permanent_only) {
                    return Err("selection contains permanent-only item(s); cannot switch to Trash");
                }
                toggle(mode);
                Ok(())
            }
            Self::UninstallApp { mode, .. }
            | Self::RemoveOrphans { mode, .. }
            | Self::RemoveExplicitPaths { mode, .. } => {
                toggle(mode);
                Ok(())
            }
            Self::RestoreTx { .. } => Err("restore always uses RENAME_EXCL"),
        }
    }
}

pub fn mode_label(mode: DeleteMode) -> &'static str {
    match mode {
        DeleteMode::Trash => "MOVE TO TRASH",
        DeleteMode::Permanent => "PERMANENT DELETE",
    }
}

/// Confirmation modal overlay (default focus strictly on **Cancel**!).
#[derive(Debug, Clone)]
pub struct ConfirmModal {
    pub action: PendingAction,
    /// `false` = Cancel focused (default), `true` = Confirm focused.
    pub focus_confirm: bool,
    pub local_snapshot_count: usize,
}

/// Complete mutable UI state for the interactive TUI.
pub struct AppState {
    pub home: PathBuf,
    pub config: AppConfig,
    pub tab: Tab,
    pub should_quit: bool,
    pub show_help: bool,

    pub busy: bool,
    pub busy_label: String,
    pub active_cancel: Option<Arc<AtomicBool>>,
    pub last_progress: Option<ScanProgress>,
    pub status_msg: String,

    pub delete_mode: DeleteMode,
    pub modal: Option<ConfirmModal>,

    // Filter input for Large & Dupes tab
    pub filter_mode: bool,
    pub filter_text: String,

    // Tab 1: Smart Cleanup
    pub smart_report: Option<ScanReport>,
    pub smart_rows: Vec<SmartRow>,
    pub smart_cursor: usize,
    pub smart_selected: BTreeSet<usize>, // indices into smart_report.candidates

    // Tab 2: Apps & Orphans
    pub apps_subview: AppsSubView,
    pub apps: Vec<InstalledApp>,
    pub apps_cursor: usize,
    pub selected_footprint: Option<AppFootprint>,
    pub selected_footprint_reset: bool,
    pub orphans: Vec<OrphanEntry>,
    pub orphans_cursor: usize,
    pub orphans_selected: BTreeSet<usize>, // indices into orphans

    // Tab 3: Disk Analyzer (Space Lens)
    pub analyzer_root_path: PathBuf,
    pub disk_tree: Option<DiskTree>,
    pub analyzer_node_id: u32,
    pub analyzer_cursor: usize,

    // Tab 4: Large & Duplicates
    pub ld_subview: LargeDupesSubView,
    pub large_files: Vec<FileCandidate>,
    pub large_cursor: usize,
    pub large_selected: BTreeSet<PathBuf>,
    pub dup_report: Option<DuplicateReport>,
    pub dup_rows: Vec<DupRow>,
    pub dup_cursor: usize,
    pub dup_selected: BTreeSet<(usize, usize)>, // (group_idx, file_idx)

    // Tab 5: Audit & Restore
    pub transactions: Vec<TransactionSummary>,
    pub tx_cursor: usize,
    pub tx_records: Vec<AuditRecord>,
    pub tx_records_for: Option<String>,
}

impl AppState {
    pub fn new(home: PathBuf, config: AppConfig, initial_tab: &InitialTab) -> Self {
        let (tab, analyzer_root_path) = match initial_tab {
            InitialTab::SmartCleanup => (Tab::SmartCleanup, home.clone()),
            InitialTab::Analyzer(p) => (Tab::DiskAnalyzer, p.clone()),
        };

        Self {
            home,
            config,
            tab,
            should_quit: false,
            show_help: false,
            busy: false,
            busy_label: String::new(),
            active_cancel: None,
            last_progress: None,
            status_msg: "Ready. Press s to scan, ? for help, q to quit.".to_string(),
            delete_mode: DeleteMode::Trash,
            modal: None,
            filter_mode: false,
            filter_text: String::new(),
            smart_report: None,
            smart_rows: Vec::new(),
            smart_cursor: 0,
            smart_selected: BTreeSet::new(),
            apps_subview: AppsSubView::Apps,
            apps: Vec::new(),
            apps_cursor: 0,
            selected_footprint: None,
            selected_footprint_reset: false,
            orphans: Vec::new(),
            orphans_cursor: 0,
            orphans_selected: BTreeSet::new(),
            analyzer_root_path,
            disk_tree: None,
            analyzer_node_id: 0,
            analyzer_cursor: 0,
            ld_subview: LargeDupesSubView::Large,
            large_files: Vec::new(),
            large_cursor: 0,
            large_selected: BTreeSet::new(),
            dup_report: None,
            dup_rows: Vec::new(),
            dup_cursor: 0,
            dup_selected: BTreeSet::new(),
            transactions: Vec::new(),
            tx_cursor: 0,
            tx_records: Vec::new(),
            tx_records_for: None,
        }
    }

    pub fn set_smart_report(&mut self, report: ScanReport) {
        let mut rows = Vec::with_capacity(report.candidates.len() + report.manual_items.len());
        for i in 0..report.candidates.len() {
            rows.push(SmartRow::Candidate(i));
        }
        for i in 0..report.manual_items.len() {
            rows.push(SmartRow::Manual(i));
        }
        self.smart_rows = rows;
        self.smart_report = Some(report);
        self.smart_cursor = 0;
        self.smart_selected.clear();
    }

    pub fn current_smart_candidate(&self) -> Option<&ScanCandidate> {
        let report = self.smart_report.as_ref()?;
        match self.smart_rows.get(self.smart_cursor)? {
            SmartRow::Candidate(i) => report.candidates.get(*i),
            SmartRow::Manual(_) => None,
        }
    }

    pub fn current_smart_manual(&self) -> Option<&ManualItem> {
        let report = self.smart_report.as_ref()?;
        match self.smart_rows.get(self.smart_cursor)? {
            SmartRow::Manual(i) => report.manual_items.get(*i),
            SmartRow::Candidate(_) => None,
        }
    }

    pub fn rebuild_dup_rows(&mut self) {
        self.dup_rows.clear();
        let needle = self.filter_text.trim().to_ascii_lowercase();
        if let Some(report) = &self.dup_report {
            for (g_idx, group) in report.groups.iter().enumerate() {
                let group_matches = needle.is_empty()
                    || group
                        .files
                        .iter()
                        .any(|f| f.path.to_string_lossy().to_ascii_lowercase().contains(&needle));
                if !group_matches {
                    continue;
                }
                self.dup_rows.push(DupRow::GroupHeader(g_idx));
                for f_idx in 0..group.files.len() {
                    self.dup_rows.push(DupRow::File {
                        group_idx: g_idx,
                        file_idx: f_idx,
                    });
                }
            }
        }
        if self.dup_cursor >= self.dup_rows.len() {
            self.dup_cursor = self.dup_rows.len().saturating_sub(1);
        }
    }

    pub fn filtered_large_indices(&self) -> Vec<usize> {
        let needle = self.filter_text.trim().to_ascii_lowercase();
        self.large_files
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                needle.is_empty() || f.path.to_string_lossy().to_ascii_lowercase().contains(&needle)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Toggle duplicate file selection while strictly enforcing `>= 1` kept copy in every group.
    pub fn toggle_dup_selection(&mut self, group_idx: usize, file_idx: usize) {
        let Some(report) = &self.dup_report else {
            return;
        };
        let Some(group) = report.groups.get(group_idx) else {
            return;
        };
        if file_idx >= group.files.len() {
            return;
        }
        let key = (group_idx, file_idx);
        if self.dup_selected.contains(&key) {
            self.dup_selected.remove(&key);
            return;
        }
        let selected_in_group = (0..group.files.len())
            .filter(|&i| self.dup_selected.contains(&(group_idx, i)))
            .count();
        if selected_in_group + 1 >= group.files.len() {
            self.status_msg =
                "Blocked: at least 1 copy must be kept in every duplicate group.".to_string();
            return;
        }
        self.dup_selected.insert(key);
        self.status_msg = format!(
            "Selected duplicate copy ({} copy/copies remain kept in group).",
            group.files.len() - selected_in_group - 1
        );
    }

    pub fn local_snapshot_count(&self) -> usize {
        self.smart_report
            .as_ref()
            .map(|r| r.local_snapshots.len())
            .unwrap_or(0)
    }
}
