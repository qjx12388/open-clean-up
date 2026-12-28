//! Pure GPUI-independent application state, selection invariants, confirmation staging,
//! and display formatters for the `open-clean-up` macOS desktop GUI.

use crate::i18n::Locale;
use crate::workers::WorkerMessage;
use ocu_core::analyzer::{DirNode, DiskTree, FileCandidate};
use ocu_core::apps::{AppFootprint, FootprintKind, InstalledApp, OrphanEntry};
use ocu_core::audit::{AuditRecord, RestoreReport, TransactionSummary};
use ocu_core::config::AppConfig;
use ocu_core::dupes::{DuplicateFile, DuplicateReport};
use ocu_core::executor::{ExecutionMode, ExecutionReport};
use ocu_core::maintenance::{
    DoctorReport, LaunchAgentItem, LaunchAgentScope, MaintenanceAction, MaintenanceResult,
    preview_toggle_launch_agent,
};
use ocu_core::monitor::{AlertSeverity, MonitorReport, ProcessAnomalyKind};
use ocu_core::rules::{RuleCategory, ScanCandidate, ScanReport};
use ocu_core::scanner::ScanProgress;
use ocu_safety::SafetyTier;
use ocu_sys::constants::EF_MAY_SHARE_BLOCKS;
use ocu_sys::fs_ops::current_uid;
use rustc_hash::FxHashSet;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_CONFIRM_PREVIEW_PATHS: usize = 8;

/// Top-level sidebar navigation sections in the desktop GUI (7 CleanMyMac-inspired modules).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavSection {
    SmartCare,
    Cleanup,
    Performance,
    Applications,
    MyClutter,
    SpaceLens,
    RestoreSafety,
}

impl NavSection {
    pub const ALL: &'static [Self] = &[
        Self::SmartCare,
        Self::Cleanup,
        Self::Performance,
        Self::Applications,
        Self::MyClutter,
        Self::SpaceLens,
        Self::RestoreSafety,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::SmartCare => "Smart Care",
            Self::Cleanup => "Cleanup",
            Self::Performance => "Performance",
            Self::Applications => "Applications",
            Self::MyClutter => "My Clutter",
            Self::SpaceLens => "Space Lens",
            Self::RestoreSafety => "Restore & Safety",
        }
    }

    pub const fn description(self) -> &'static str {
        match self {
            Self::SmartCare => "Unified health scan across system junk, optimization, apps, clutter, and safety",
            Self::Cleanup => "Scan regenerable caches, logs, developer artifacts, and browser caches",
            Self::Performance => "Inspect login LaunchAgents and run safe, modern macOS maintenance tasks",
            Self::Applications => "Inspect complete app footprints, uninstall cleanly, and remove orphaned leftovers",
            Self::MyClutter => "Find large & old files and 4-stage BLAKE3 duplicates with APFS clone protection",
            Self::SpaceLens => "Explore APFS storage visually with interactive bubbles and directory drill-down",
            Self::RestoreSafety => "Undo Trash transactions safely via RENAME_EXCL and inspect macOS host health",
        }
    }
}

/// Active sub-tab inside [`NavSection::Performance`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PerformanceSubTab {
    Monitor,
    LaunchAgents,
}

/// Active sub-tab inside [`NavSection::Applications`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppsSubTab {
    InstalledApps,
    Orphans,
}

impl AppsSubTab {
    pub const fn label(self) -> &'static str {
        match self {
            Self::InstalledApps => "Installed Apps",
            Self::Orphans => "Orphaned Leftovers",
        }
    }
}

/// Filter chip for installed applications inside [`NavSection::Applications`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AppsFilter {
    All,
    User,
    Running,
    System,
}

impl AppsFilter {
    pub const ALL: &'static [Self] = &[Self::All, Self::User, Self::Running, Self::System];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::User => "User Apps",
            Self::Running => "Running",
            Self::System => "System",
        }
    }

    pub fn matches(self, app: &InstalledApp) -> bool {
        match self {
            Self::All => true,
            Self::User => !app.is_system_or_restricted,
            Self::Running => app.is_running,
            Self::System => app.is_system_or_restricted,
        }
    }
}

/// Active sub-tab inside [`NavSection::MyClutter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ClutterSubTab {
    LargeFiles,
    Duplicates,
}

impl ClutterSubTab {
    pub const ALL: &'static [Self] = &[Self::LargeFiles, Self::Duplicates];

    pub const fn label(self) -> &'static str {
        match self {
            Self::LargeFiles => "Large & Old Files",
            Self::Duplicates => "Duplicates",
        }
    }
}

/// Sort order for large/old files inside [`NavSection::MyClutter`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LargeSortOrder {
    LargestFirst,
    OldestFirst,
}

impl LargeSortOrder {
    pub const ALL: &'static [Self] = &[Self::LargestFirst, Self::OldestFirst];

    pub const fn label(self) -> &'static str {
        match self {
            Self::LargestFirst => "Largest First",
            Self::OldestFirst => "Oldest First",
        }
    }
}

/// Display layout mode inside [`NavSection::SpaceLens`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpaceViewMode {
    Split,
    Bubbles,
    List,
}

impl SpaceViewMode {
    pub const ALL: &'static [Self] = &[Self::Split, Self::Bubbles, Self::List];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Split => "Split",
            Self::Bubbles => "Bubbles",
            Self::List => "List",
        }
    }
}

/// Category filter chips for [`NavSection::SmartCleanup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SmartCategoryFilter {
    All,
    SystemUserJunk,
    Developer,
    Browsers,
    Trash,
}

impl SmartCategoryFilter {
    pub const ALL: &'static [Self] = &[
        Self::All,
        Self::SystemUserJunk,
        Self::Developer,
        Self::Browsers,
        Self::Trash,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::SystemUserJunk => "System & User",
            Self::Developer => "Developer",
            Self::Browsers => "Browsers",
            Self::Trash => "Trash",
        }
    }

    pub const fn matches(self, category: RuleCategory) -> bool {
        match self {
            Self::All => true,
            Self::SystemUserJunk => matches!(category, RuleCategory::SystemUserJunk),
            Self::Developer => matches!(category, RuleCategory::Developer),
            Self::Browsers => matches!(category, RuleCategory::Browsers),
            Self::Trash => matches!(category, RuleCategory::Trash),
        }
    }
}

/// Concrete mutation action staged behind a [`PendingConfirmation`] modal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuiAction {
    CleanSmart(Vec<usize>),
    UninstallApp { app_index: usize, reset_only: bool },
    CleanOrphans(Vec<usize>),
    TrashSpaceLensDir(u32),
    TrashLargeFiles(Vec<usize>),
    TrashDuplicates(Vec<(usize, usize)>),
    RestoreTransaction(String),
    RunMaintenance(MaintenanceAction),
    ToggleLaunchAgent {
        label: String,
        plist_path: PathBuf,
        enable: bool,
    },
    TerminateProcess {
        pid: i32,
        name: String,
        force: bool,
    },
}

/// Modal confirmation descriptor shown before any mutating operation runs.
///
/// The UI must always treat **Cancel** as the default action and only execute
/// [`Self::action`] when the user explicitly confirms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingConfirmation {
    pub title: String,
    pub summary: String,
    pub mode: ExecutionMode,
    pub item_count: usize,
    pub total_alloc_bytes: u64,
    pub preview_paths: Vec<PathBuf>,
    pub has_snapshots: bool,
    pub action: GuiAction,
}

impl PendingConfirmation {
    pub const fn is_permanent(&self) -> bool {
        matches!(self.mode, ExecutionMode::Permanent)
    }

    pub const fn mode_badge(&self) -> &'static str {
        match self.action {
            GuiAction::RestoreTransaction(_) => "RESTORE (RENAME_EXCL)",
            GuiAction::RunMaintenance(_) => "SYSTEM MAINTENANCE",
            GuiAction::ToggleLaunchAgent { .. } => "LAUNCH AGENT",
            GuiAction::TerminateProcess { force: true, .. } => "FORCE QUIT",
            GuiAction::TerminateProcess { force: false, .. } => "QUIT PROCESS",
            _ => match self.mode {
                ExecutionMode::DryRun => "DRY RUN (NO CHANGES)",
                ExecutionMode::Trash => "MOVE TO TRASH",
                ExecutionMode::Permanent => "PERMANENT DELETE",
            },
        }
    }
}

/// Optional follow-up background refresh recommended after [`GuiState::apply_worker_message`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RefreshHint {
    Cleanup,
    Applications,
    SpaceLens,
    LargeFiles,
    Duplicates,
    Transactions,
    Doctor,
    LaunchAgents,
    Monitor,
}

/// Complete GPUI-independent application state for `open-clean-up-gui`.
pub struct GuiState {
    pub home: PathBuf,
    pub config: AppConfig,
    pub locale: Locale,
    pub active_section: NavSection,
    pub busy: bool,
    pub busy_label: String,
    pub status_message: String,
    pub error_banner: Option<String>,
    pub last_progress: Option<ScanProgress>,

    // Smart Care coordination
    pub smart_care_has_run: bool,
    pub smart_care_pending: usize,

    // Smart Cleanup
    pub smart_report: Option<ScanReport>,
    pub smart_category: SmartCategoryFilter,
    pub smart_max_tier: SafetyTier,
    pub smart_selected: FxHashSet<usize>,
    pub smart_focused: Option<usize>,
    pub delete_mode: ExecutionMode,

    // Performance & LaunchAgents
    // Performance (Monitor + LaunchAgents)
    pub perf_sub_tab: PerformanceSubTab,
    pub monitor_report: Option<MonitorReport>,
    pub monitor_loading: bool,
    pub monitor_auto_refresh: bool,
    pub launch_agents: Vec<LaunchAgentItem>,

    // Applications & Orphans
    pub apps_sub_tab: AppsSubTab,
    pub apps_filter: AppsFilter,
    pub installed_apps: Vec<InstalledApp>,
    pub app_search: String,
    pub selected_app: Option<usize>,
    pub active_footprint: Option<AppFootprint>,
    pub footprint_loading: bool,
    pub footprint_owns_busy: bool,
    pub orphans: Vec<OrphanEntry>,
    pub orphan_selected: FxHashSet<usize>,

    // Space Lens
    pub space_root: PathBuf,
    pub space_view_mode: SpaceViewMode,
    pub disk_tree: Option<DiskTree>,
    pub current_dir_id: u32,
    pub space_selected_node: Option<u32>,

    // My Clutter (Large & Old Files + Duplicates)
    pub clutter_sub_tab: ClutterSubTab,
    pub large_root: PathBuf,
    pub large_min_mb: u64,
    pub large_older_days: Option<u64>,
    pub large_sort: LargeSortOrder,
    pub large_files: Vec<FileCandidate>,
    pub large_selected: FxHashSet<usize>,

    pub dupes_root: PathBuf,
    pub dupes_min_mb: u64,
    pub dupes_report: Option<DuplicateReport>,
    pub dupes_selected: FxHashSet<(usize, usize)>,

    // Restore & Doctor
    pub transactions: Vec<TransactionSummary>,
    pub selected_tx: Option<String>,
    pub selected_tx_records: Vec<AuditRecord>,
    pub doctor_report: Option<DoctorReport>,

    // Last operation reports for banners / summary cards
    pub last_execution_report: Option<ExecutionReport>,
    pub last_restore_report: Option<RestoreReport>,
    pub last_maintenance_result: Option<MaintenanceResult>,

    // Explicit confirmation modal (Cancel is always default)
    pub confirm_modal: Option<PendingConfirmation>,
}

impl GuiState {
    /// Construct initial GUI state anchored at `home` with user `config`.
    ///
    /// Safety defaults:
    /// - `delete_mode` is ALWAYS [`ExecutionMode::Trash`] (never `Permanent`).
    /// - `smart_max_tier` defaults to [`SafetyTier::Safe`].
    /// - All selections start empty and `confirm_modal` starts `None`.
    pub fn new(home: PathBuf, config: AppConfig) -> Self {
        let locale = config
            .language
            .as_deref()
            .and_then(Locale::from_code)
            .unwrap_or(Locale::En);
        let large_min_mb = config.default_min_large_mb.max(1);
        Self {
            space_root: home.clone(),
            large_root: home.clone(),
            dupes_root: home.clone(),
            home,
            config,
            locale,
            active_section: NavSection::SmartCare,
            busy: false,
            busy_label: String::new(),
            status_message: locale.t().status_ready.to_string(),
            error_banner: None,
            last_progress: None,

            smart_care_has_run: false,
            smart_care_pending: 0,

            smart_report: None,
            smart_category: SmartCategoryFilter::All,
            smart_max_tier: SafetyTier::Safe,
            smart_selected: FxHashSet::default(),
            smart_focused: None,
            delete_mode: ExecutionMode::Trash,

            perf_sub_tab: PerformanceSubTab::Monitor,
            monitor_report: None,
            monitor_loading: false,
            monitor_auto_refresh: true,
            launch_agents: Vec::new(),

            apps_sub_tab: AppsSubTab::InstalledApps,
            apps_filter: AppsFilter::All,
            installed_apps: Vec::new(),
            app_search: String::new(),
            selected_app: None,
            active_footprint: None,
            footprint_loading: false,
            footprint_owns_busy: false,
            orphans: Vec::new(),
            orphan_selected: FxHashSet::default(),

            space_view_mode: SpaceViewMode::Split,
            disk_tree: None,
            current_dir_id: 0,
            space_selected_node: None,

            clutter_sub_tab: ClutterSubTab::LargeFiles,
            large_min_mb,
            large_older_days: None,
            large_sort: LargeSortOrder::LargestFirst,
            large_files: Vec::new(),
            large_selected: FxHashSet::default(),

            dupes_min_mb: 1,
            dupes_report: None,
            dupes_selected: FxHashSet::default(),

            transactions: Vec::new(),
            selected_tx: None,
            selected_tx_records: Vec::new(),
            doctor_report: None,

            last_execution_report: None,
            last_restore_report: None,
            last_maintenance_result: None,

            confirm_modal: None,
        }
    }

    /// Mark an asynchronous background task as active.
    pub fn begin_busy(&mut self, label: impl Into<String>) {
        self.busy = true;
        self.busy_label = label.into();
        self.last_progress = None;
        self.error_banner = None;
        self.footprint_owns_busy = false;
    }

    /// Mark an application footprint scan as owning the active `busy` indicator
    /// independently of localized `busy_label` text.
    pub fn begin_footprint_busy(&mut self, label: impl Into<String>) {
        self.begin_busy(label);
        self.footprint_loading = true;
        self.footprint_owns_busy = true;
    }

    /// Update the active display language in memory (caller persists to `config.toml` and rebuilds menus).
    pub fn set_locale(&mut self, locale: Locale) {
        self.locale = locale;
    }

    /// Begin a coordinated multi-task Smart Care scan that remains busy until all `pending_tasks`
    /// sub-scans complete.
    pub fn begin_smart_care(&mut self, pending_tasks: usize) {
        self.smart_care_pending = pending_tasks;
        if pending_tasks > 0 {
            let label = self.locale.t().busy_smart_care;
            self.begin_busy(label);
        } else {
            self.smart_care_has_run = true;
        }
    }

    /// Cancel any active foreground or coordinated Smart Care scan state cleanly.
    pub fn cancel_busy(&mut self) {
        self.smart_care_pending = 0;
        self.footprint_loading = false;
        self.footprint_owns_busy = false;
        self.finish_busy();
    }

    /// Dismiss any visible error banner.
    pub fn clear_error(&mut self) {
        self.error_banner = None;
    }

    /// Compute `(used_bytes, strict_free_bytes, total_bytes, used_ratio)` from `doctor_report`.
    pub fn disk_usage_stats(&self) -> Option<(u64, u64, u64, f32)> {
        let doc = self.doctor_report.as_ref()?;
        let total = doc.total_disk_bytes?;
        if total == 0 {
            return None;
        }
        let strict_free = doc.strict_free_bytes?;
        let used = total.saturating_sub(strict_free);
        let used_ratio = ((used as f64) / (total as f64)).clamp(0.0, 1.0) as f32;
        Some((used, strict_free, total, used_ratio))
    }

    /// Per-category candidate counts and APFS bytes within `smart_max_tier` for Cleanup / Smart Care cards.
    pub fn smart_category_summaries(&self) -> [(SmartCategoryFilter, usize, u64); 4] {
        let mut counts = [0usize; 4];
        let mut bytes = [0u64; 4];
        if let Some(report) = &self.smart_report {
            for c in &report.candidates {
                if c.tier > self.smart_max_tier
                    || matches!(c.tier, SafetyTier::Manual | SafetyTier::Blocked)
                {
                    continue;
                }
                let slot = match c.category {
                    RuleCategory::SystemUserJunk => 0,
                    RuleCategory::Developer => 1,
                    RuleCategory::Browsers => 2,
                    RuleCategory::Trash => 3,
                };
                counts[slot] += 1;
                bytes[slot] = bytes[slot].saturating_add(c.alloc_bytes);
            }
        }
        [
            (SmartCategoryFilter::SystemUserJunk, counts[0], bytes[0]),
            (SmartCategoryFilter::Developer, counts[1], bytes[1]),
            (SmartCategoryFilter::Browsers, counts[2], bytes[2]),
            (SmartCategoryFilter::Trash, counts[3], bytes[3]),
        ]
    }

    /// Return `true` if any known scan or doctor report detected APFS local snapshots.
    pub fn has_local_snapshots(&self) -> bool {
        self.smart_report
            .as_ref()
            .is_some_and(|r| !r.local_snapshots.is_empty())
            || self
                .doctor_report
                .as_ref()
                .is_some_and(|d| !d.local_snapshots.is_empty())
    }

    // =========================================================================
    // Smart Cleanup filtering & selection
    // =========================================================================

    /// Update the active Smart Cleanup category filter.
    pub fn set_smart_category(&mut self, category: SmartCategoryFilter) {
        self.smart_category = category;
        self.sync_smart_focus();
    }

    /// Update the maximum visible/selectable Smart Cleanup tier (clamped to `Safe..=Risky`).
    ///
    /// Automatically prunes any selected candidates above the new tier so hidden higher-risk
    /// items can never be silently cleaned.
    pub fn set_smart_max_tier(&mut self, tier: SafetyTier) {
        let clamped = match tier {
            SafetyTier::Safe | SafetyTier::Moderate | SafetyTier::Risky => tier,
            SafetyTier::Manual | SafetyTier::Blocked => SafetyTier::Risky,
        };
        self.smart_max_tier = clamped;
        if let Some(report) = &self.smart_report {
            self.smart_selected.retain(|&idx| {
                report
                    .candidates
                    .get(idx)
                    .is_some_and(|c| c.tier <= clamped)
            });
        }
        self.sync_smart_focus();
    }

    /// Change deletion execution mode (`Trash`, `Permanent`, or `DryRun`).
    pub fn set_delete_mode(&mut self, mode: ExecutionMode) {
        self.delete_mode = mode;
    }

    /// Indices into `smart_report.candidates` matching the current category and tier filters.
    pub fn filtered_smart_candidate_indices(&self) -> Vec<usize> {
        let Some(report) = &self.smart_report else {
            return Vec::new();
        };
        report
            .candidates
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                self.smart_category.matches(c.category)
                    && c.tier <= self.smart_max_tier
                    && !matches!(c.tier, SafetyTier::Manual | SafetyTier::Blocked)
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Indices into `smart_report.manual_items` matching the current category filter.
    pub fn filtered_smart_manual_indices(&self) -> Vec<usize> {
        let Some(report) = &self.smart_report else {
            return Vec::new();
        };
        report
            .manual_items
            .iter()
            .enumerate()
            .filter(|(_, m)| self.smart_category.matches(m.category))
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Toggle selection of a Smart Cleanup candidate index if valid and within `smart_max_tier`.
    pub fn toggle_smart_candidate(&mut self, idx: usize) {
        let valid = self.smart_report.as_ref().is_some_and(|r| {
            r.candidates.get(idx).is_some_and(|c| {
                c.tier <= self.smart_max_tier
                    && !matches!(c.tier, SafetyTier::Manual | SafetyTier::Blocked)
            })
        });
        if !valid {
            return;
        }
        if !self.smart_selected.remove(&idx) {
            self.smart_selected.insert(idx);
        }
        self.smart_focused = Some(idx);
    }

    /// Select all `Safe`-tier candidates in the current category filter.
    ///
    /// In `Trash` mode, skips `permanent_only` entries (e.g. `/private/tmp`) so the user sees
    /// an honest selection total.
    pub fn select_all_safe_smart(&mut self) -> usize {
        let Some(report) = &self.smart_report else {
            return 0;
        };
        let trash_mode = self.delete_mode == ExecutionMode::Trash;
        for (idx, c) in report.candidates.iter().enumerate() {
            if c.tier == SafetyTier::Safe
                && self.smart_category.matches(c.category)
                && !(trash_mode && c.permanent_only)
            {
                self.smart_selected.insert(idx);
            }
        }
        self.smart_selected.len()
    }

    /// Select all currently visible candidates matching `smart_category` and `smart_max_tier`.
    pub fn select_all_visible_smart(&mut self) -> usize {
        let trash_mode = self.delete_mode == ExecutionMode::Trash;
        let indices = self.filtered_smart_candidate_indices();
        if let Some(report) = &self.smart_report {
            for idx in indices {
                if let Some(c) = report.candidates.get(idx)
                    && !(trash_mode && c.permanent_only)
                {
                    self.smart_selected.insert(idx);
                }
            }
        }
        self.smart_selected.len()
    }

    /// Clear all Smart Cleanup selections.
    pub fn clear_smart_selection(&mut self) {
        self.smart_selected.clear();
    }

    /// Return sorted valid Smart Cleanup candidate indices currently selected.
    pub fn selected_smart_indices(&self) -> Vec<usize> {
        let Some(report) = &self.smart_report else {
            return Vec::new();
        };
        let mut out: Vec<usize> = self
            .smart_selected
            .iter()
            .copied()
            .filter(|&idx| {
                report.candidates.get(idx).is_some_and(|c| {
                    c.tier <= self.smart_max_tier
                        && !matches!(c.tier, SafetyTier::Manual | SafetyTier::Blocked)
                })
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// Total physical APFS bytes of selected Smart Cleanup candidates.
    pub fn selected_smart_alloc_bytes(&self) -> u64 {
        let Some(report) = &self.smart_report else {
            return 0;
        };
        self.selected_smart_indices()
            .into_iter()
            .filter_map(|idx| report.candidates.get(idx))
            .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes))
    }

    /// Total physical APFS bytes of all currently visible Smart Cleanup candidates.
    pub fn visible_smart_alloc_bytes(&self) -> u64 {
        let Some(report) = &self.smart_report else {
            return 0;
        };
        self.filtered_smart_candidate_indices()
            .into_iter()
            .filter_map(|idx| report.candidates.get(idx))
            .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes))
    }

    /// Count of selected Smart Cleanup items that require Permanent mode while Trash mode is active.
    pub fn smart_selected_permanent_only_count(&self) -> usize {
        if self.delete_mode != ExecutionMode::Trash {
            return 0;
        }
        let Some(report) = &self.smart_report else {
            return 0;
        };
        self.selected_smart_indices()
            .into_iter()
            .filter_map(|idx| report.candidates.get(idx))
            .filter(|c| c.permanent_only)
            .count()
    }

    /// Return the currently focused [`ScanCandidate`], if any.
    pub fn focused_smart_candidate(&self) -> Option<&ScanCandidate> {
        let idx = self.smart_focused?;
        self.smart_report.as_ref()?.candidates.get(idx)
    }

    fn sync_smart_focus(&mut self) {
        let visible = self.filtered_smart_candidate_indices();
        if let Some(focused) = self.smart_focused
            && visible.contains(&focused)
        {
            return;
        }
        self.smart_focused = visible.first().copied();
    }

    // =========================================================================
    // Apps & Orphans helpers
    // =========================================================================

    /// Indices into `installed_apps` matching `apps_filter` AND `app_search` (case-insensitive substring).
    pub fn filtered_app_indices(&self) -> Vec<usize> {
        let needle = self.app_search.trim().to_ascii_lowercase();
        self.installed_apps
            .iter()
            .enumerate()
            .filter(|(_, app)| {
                self.apps_filter.matches(app)
                    && (needle.is_empty()
                        || app.display_name.to_ascii_lowercase().contains(&needle)
                        || app.name.to_ascii_lowercase().contains(&needle)
                        || app.bundle_id.to_ascii_lowercase().contains(&needle)
                        || app
                            .path
                            .to_string_lossy()
                            .to_ascii_lowercase()
                            .contains(&needle))
            })
            .map(|(idx, _)| idx)
            .collect()
    }

    /// Return the currently selected [`InstalledApp`], if any.
    pub fn selected_app_ref(&self) -> Option<&InstalledApp> {
        self.selected_app.and_then(|i| self.installed_apps.get(i))
    }

    /// Toggle an orphan leftover entry if `gate_deletable == true`.
    pub fn toggle_orphan(&mut self, idx: usize) {
        let deletable = self.orphans.get(idx).is_some_and(|o| o.gate_deletable);
        if !deletable {
            return;
        }
        if !self.orphan_selected.remove(&idx) {
            self.orphan_selected.insert(idx);
        }
    }

    /// Select all gate-deletable orphaned leftovers.
    pub fn select_all_deletable_orphans(&mut self) -> usize {
        for (idx, o) in self.orphans.iter().enumerate() {
            if o.gate_deletable {
                self.orphan_selected.insert(idx);
            }
        }
        self.orphan_selected.len()
    }

    /// Clear orphan leftover selections.
    pub fn clear_orphan_selection(&mut self) {
        self.orphan_selected.clear();
    }

    /// Return sorted valid selected orphan indices.
    pub fn selected_orphan_indices(&self) -> Vec<usize> {
        let mut out: Vec<usize> = self
            .orphan_selected
            .iter()
            .copied()
            .filter(|&i| self.orphans.get(i).is_some_and(|o| o.gate_deletable))
            .collect();
        out.sort_unstable();
        out
    }

    /// Total physical APFS bytes of selected orphaned leftovers.
    pub fn selected_orphan_alloc_bytes(&self) -> u64 {
        self.selected_orphan_indices()
            .into_iter()
            .filter_map(|i| self.orphans.get(i))
            .fold(0u64, |acc, o| acc.saturating_add(o.alloc_bytes))
    }

    // =========================================================================
    // Space Lens helpers
    // =========================================================================

    /// Immediate children of `current_dir_id` sorted descending by physical `alloc_bytes`.
    pub fn current_space_children(&self) -> Vec<&DirNode> {
        self.disk_tree
            .as_ref()
            .map(|t| t.children_sorted(self.current_dir_id))
            .unwrap_or_default()
    }

    /// Breadcrumb trail `(node_id, label)` from Space Lens root (`0`) down to `current_dir_id`.
    pub fn space_breadcrumbs(&self) -> Vec<(u32, String)> {
        let Some(tree) = &self.disk_tree else {
            return Vec::new();
        };
        let mut crumbs = Vec::new();
        let mut cur = self.current_dir_id;
        while let Some(node) = tree.node(cur) {
            crumbs.push((node.id, node.name.clone()));
            match node.parent {
                Some(pid) => cur = pid,
                None => break,
            }
        }
        crumbs.reverse();
        crumbs
    }

    /// Navigate Space Lens to `node_id` if present in `disk_tree`.
    pub fn navigate_space_to(&mut self, node_id: u32) {
        if self.disk_tree.as_ref().and_then(|t| t.node(node_id)).is_some() {
            self.current_dir_id = node_id;
            self.space_selected_node = self
                .disk_tree
                .as_ref()
                .and_then(|t| t.children_sorted(node_id).first().map(|n| n.id));
        }
    }

    /// Navigate Space Lens up to the parent directory. Returns `true` if moved.
    pub fn navigate_space_up(&mut self) -> bool {
        let Some(parent_id) = self
            .disk_tree
            .as_ref()
            .and_then(|t| t.node(self.current_dir_id))
            .and_then(|n| n.parent)
        else {
            return false;
        };
        let previous = self.current_dir_id;
        self.current_dir_id = parent_id;
        self.space_selected_node = Some(previous);
        true
    }

    // =========================================================================
    // Large & Old Files helpers
    // =========================================================================

    /// Indices into `large_files` ordered according to `self.large_sort`.
    pub fn sorted_large_file_indices(&self) -> Vec<usize> {
        let mut indices: Vec<usize> = (0..self.large_files.len()).collect();
        match self.large_sort {
            LargeSortOrder::LargestFirst => {
                indices.sort_by(|&a, &b| {
                    let fa = &self.large_files[a];
                    let fb = &self.large_files[b];
                    fb.alloc_bytes
                        .cmp(&fa.alloc_bytes)
                        .then_with(|| fa.mtime_secs.cmp(&fb.mtime_secs))
                        .then_with(|| fa.path.cmp(&fb.path))
                });
            }
            LargeSortOrder::OldestFirst => {
                indices.sort_by(|&a, &b| {
                    let fa = &self.large_files[a];
                    let fb = &self.large_files[b];
                    fa.mtime_secs
                        .cmp(&fb.mtime_secs)
                        .then_with(|| fb.alloc_bytes.cmp(&fa.alloc_bytes))
                        .then_with(|| fa.path.cmp(&fb.path))
                });
            }
        }
        indices
    }

    /// Toggle selection of a large-file candidate index.
    pub fn toggle_large_file(&mut self, idx: usize) {
        if idx >= self.large_files.len() {
            return;
        }
        if !self.large_selected.remove(&idx) {
            self.large_selected.insert(idx);
        }
    }

    /// Clear large-file selections.
    pub fn clear_large_selection(&mut self) {
        self.large_selected.clear();
    }

    /// Return sorted valid selected large-file indices.
    pub fn selected_large_indices(&self) -> Vec<usize> {
        let mut out: Vec<usize> = self
            .large_selected
            .iter()
            .copied()
            .filter(|&i| i < self.large_files.len())
            .collect();
        out.sort_unstable();
        out
    }

    /// Total physical APFS bytes of selected large files.
    pub fn selected_large_alloc_bytes(&self) -> u64 {
        self.selected_large_indices()
            .into_iter()
            .filter_map(|i| self.large_files.get(i))
            .fold(0u64, |acc, f| acc.saturating_add(f.alloc_bytes))
    }

    // =========================================================================
    // Duplicates helpers (strict >= 1 kept copy invariant)
    // =========================================================================

    /// Toggle duplicate copy `(group_idx, file_idx)` while strictly enforcing that at least
    /// **1 copy remains unselected (kept)** in every duplicate group.
    ///
    /// Returns `Ok(true)` if newly selected, `Ok(false)` if deselected, or `Err(&'static str)`
    /// if selecting this copy would leave zero copies in the group.
    pub fn toggle_duplicate(
        &mut self,
        group_idx: usize,
        file_idx: usize,
    ) -> Result<bool, &'static str> {
        let Some(report) = &self.dupes_report else {
            return Err("No duplicate scan report loaded.");
        };
        let Some(group) = report.groups.get(group_idx) else {
            return Err("Duplicate group index out of bounds.");
        };
        if file_idx >= group.files.len() {
            return Err("Duplicate file index out of bounds.");
        }

        let key = (group_idx, file_idx);
        if self.dupes_selected.remove(&key) {
            return Ok(false);
        }

        let selected_in_group = (0..group.files.len())
            .filter(|&i| self.dupes_selected.contains(&(group_idx, i)))
            .count();

        if selected_in_group + 1 >= group.files.len() {
            return Err("At least 1 copy must be kept in every duplicate group.");
        }

        self.dupes_selected.insert(key);
        Ok(true)
    }

    /// Automatically select all extra copies in every duplicate group while keeping the
    /// **newest** copy (highest `mtime_secs`, tie-broken deterministically by path) unselected.
    ///
    /// Returns the total number of duplicate copies selected.
    pub fn select_duplicate_extras_keep_newest(&mut self) -> usize {
        self.dupes_selected.clear();
        let Some(report) = &self.dupes_report else {
            return 0;
        };

        for (g_idx, group) in report.groups.iter().enumerate() {
            if group.files.len() < 2 {
                continue;
            }
            // Pick the newest file (maximum mtime_secs; tie-break lexicographically smallest path).
            let keep_idx = group
                .files
                .iter()
                .enumerate()
                .max_by(|(_, a), (_, b)| {
                    a.mtime_secs
                        .cmp(&b.mtime_secs)
                        .then_with(|| b.path.cmp(&a.path))
                })
                .map(|(idx, _)| idx)
                .unwrap_or(0);

            for f_idx in 0..group.files.len() {
                if f_idx != keep_idx {
                    self.dupes_selected.insert((g_idx, f_idx));
                }
            }
        }
        self.dupes_selected.len()
    }

    /// Clear all duplicate selections.
    pub fn clear_dupes_selection(&mut self) {
        self.dupes_selected.clear();
    }

    /// Return sorted valid selected `(group_idx, file_idx)` pairs.
    pub fn selected_dupes_pairs(&self) -> Vec<(usize, usize)> {
        let Some(report) = &self.dupes_report else {
            return Vec::new();
        };
        let mut out: Vec<(usize, usize)> = self
            .dupes_selected
            .iter()
            .copied()
            .filter(|&(g, f)| report.groups.get(g).is_some_and(|grp| f < grp.files.len()))
            .collect();
        out.sort_unstable();
        out
    }

    /// APFS clone-aware estimated reclaimable bytes for the currently selected duplicate copies.
    ///
    /// If a selected copy shares an APFS `clone_id` with a kept copy (or with another already-counted
    /// selected copy), removing it does not free those shared physical blocks.
    pub fn selected_dupes_alloc_bytes(&self) -> u64 {
        let Some(report) = &self.dupes_report else {
            return 0;
        };
        let mut by_group: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (g, f) in self.selected_dupes_pairs() {
            by_group.entry(g).or_default().push(f);
        }

        let mut total = 0u64;
        for (g_idx, sel_files) in by_group {
            let Some(group) = report.groups.get(g_idx) else {
                continue;
            };
            let mut kept_clones: FxHashSet<(i32, u64)> = FxHashSet::default();
            for (f_idx, f) in group.files.iter().enumerate() {
                if !self.dupes_selected.contains(&(g_idx, f_idx)) && is_shared_clone(f) {
                    kept_clones.insert((f.real_dev, f.clone_id));
                }
            }
            let mut counted_selected_clones: FxHashSet<(i32, u64)> = FxHashSet::default();
            for f_idx in sel_files {
                let Some(f) = group.files.get(f_idx) else {
                    continue;
                };
                if is_shared_clone(f) {
                    let key = (f.real_dev, f.clone_id);
                    if kept_clones.contains(&key) || !counted_selected_clones.insert(key) {
                        continue;
                    }
                }
                total = total.saturating_add(f.alloc_bytes);
            }
        }
        total
    }

    // =========================================================================
    // Confirmation modal staging (explicit Cancel default)
    // =========================================================================

    /// Dismiss any staged confirmation modal without performing mutations.
    pub fn cancel_confirmation(&mut self) {
        if self.confirm_modal.take().is_some() {
            self.status_message = self.locale.t().status_cancelled.to_string();
        }
    }

    /// Consume the staged confirmation after explicit user approval.
    pub fn take_confirmed_action(&mut self) -> Option<PendingConfirmation> {
        self.confirm_modal.take()
    }

    /// Stage a confirmation modal for selected Smart Cleanup candidates.
    ///
    /// In `Trash` mode, `permanent_only` candidates (such as `~/.Trash` or `/private/tmp`) are
    /// honestly excluded rather than silently escalated to permanent deletion.
    pub fn stage_smart_cleanup_confirmation(&mut self) -> Result<&PendingConfirmation, &'static str> {
        let Some(report) = &self.smart_report else {
            return Err("Run a Smart Cleanup scan first.");
        };
        let selected = self.selected_smart_indices();
        if selected.is_empty() {
            return Err("Select one or more items first.");
        }

        let mut eligible = Vec::with_capacity(selected.len());
        let mut skipped_perm_only = 0usize;
        for idx in selected {
            let Some(cand) = report.candidates.get(idx) else {
                continue;
            };
            if self.delete_mode == ExecutionMode::Trash && cand.permanent_only {
                skipped_perm_only += 1;
                continue;
            }
            eligible.push(idx);
        }

        if eligible.is_empty() {
            return Err(
                "Selected item(s) require Permanent Delete (cannot be moved to Trash). Switch mode to Permanent if intended.",
            );
        }

        let total_alloc_bytes = eligible
            .iter()
            .filter_map(|&idx| report.candidates.get(idx))
            .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes));
        let preview_paths: Vec<PathBuf> = eligible
            .iter()
            .take(MAX_CONFIRM_PREVIEW_PATHS)
            .filter_map(|&idx| report.candidates.get(idx).map(|c| c.path.clone()))
            .collect();

        let summary = self.locale.fmt_confirm_summary_smart(
            self.delete_mode,
            eligible.len(),
            &format_bytes(total_alloc_bytes),
            skipped_perm_only,
        );

        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_title_smart(self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: eligible.len(),
            total_alloc_bytes,
            preview_paths,
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::CleanSmart(eligible),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal to uninstall or reset the currently selected application.
    pub fn stage_uninstall_app_confirmation(
        &mut self,
        reset_only: bool,
    ) -> Result<&PendingConfirmation, &'static str> {
        let Some(app_index) = self.selected_app else {
            return Err("Select an installed application first.");
        };
        let Some(app) = self.installed_apps.get(app_index) else {
            return Err("Selected application is no longer valid.");
        };
        if app.is_system_or_restricted {
            return Err("System or SIP-restricted applications cannot be uninstalled or reset.");
        }
        if app.is_running {
            return Err("Quit the running application before uninstalling or resetting.");
        }
        let Some(footprint) = &self.active_footprint else {
            return Err("Wait for the application footprint to finish loading.");
        };
        if footprint.app.path != app.path {
            return Err("Application footprint is out of date; reload before continuing.");
        }

        let uid = current_uid();
        let deletable: Vec<_> = footprint
            .items
            .iter()
            .filter(|i| {
                i.tier != SafetyTier::Manual
                    && i.tier != SafetyTier::Blocked
                    && !(reset_only && i.kind == FootprintKind::AppBundle)
                    && (!i.requires_root || uid == 0)
            })
            .collect();
        if deletable.is_empty() {
            return Err("No deletable footprint items were found for this application.");
        }

        let total_alloc_bytes = deletable
            .iter()
            .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));
        let preview_paths: Vec<PathBuf> = deletable
            .iter()
            .take(MAX_CONFIRM_PREVIEW_PATHS)
            .map(|i| i.path.clone())
            .collect();
        let summary = self.locale.fmt_confirm_app_summary(
            reset_only,
            &app.display_name,
            deletable.len(),
            &format_bytes(total_alloc_bytes),
            footprint.shared_group_containers_kept.len(),
        );

        self.confirm_modal = Some(PendingConfirmation {
            title: self
                .locale
                .fmt_confirm_app_title(reset_only, &app.display_name, self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: deletable.len(),
            total_alloc_bytes,
            preview_paths,
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::UninstallApp {
                app_index,
                reset_only,
            },
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal for selected orphaned leftovers.
    pub fn stage_clean_orphans_confirmation(
        &mut self,
    ) -> Result<&PendingConfirmation, &'static str> {
        let selected = self.selected_orphan_indices();
        if selected.is_empty() {
            return Err("Select one or more orphaned leftovers first.");
        }
        let total_alloc_bytes = self.selected_orphan_alloc_bytes();
        let preview_paths: Vec<PathBuf> = selected
            .iter()
            .take(MAX_CONFIRM_PREVIEW_PATHS)
            .filter_map(|&idx| self.orphans.get(idx).map(|o| o.path.clone()))
            .collect();
        let summary = self
            .locale
            .fmt_confirm_orphans_summary(selected.len(), &format_bytes(total_alloc_bytes));
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_orphans_title(self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: selected.len(),
            total_alloc_bytes,
            preview_paths,
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::CleanOrphans(selected),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal to trash/delete a non-root directory node in Space Lens.
    pub fn stage_trash_space_lens_dir_confirmation(
        &mut self,
        node_id: u32,
    ) -> Result<&PendingConfirmation, &'static str> {
        if node_id == 0 {
            return Err("Refusing to remove the Space Lens root directory itself.");
        }
        let Some(tree) = &self.disk_tree else {
            return Err("Run Space Lens analysis first.");
        };
        let Some(node) = tree.node(node_id) else {
            return Err("Selected directory node no longer exists in the disk tree.");
        };
        let full_path = tree.full_path(node_id);
        let alloc_bytes = node.alloc_bytes;
        let disp = display_path(&full_path, Some(&self.home));
        let summary = self.locale.fmt_confirm_space_summary(
            &disp,
            &format_bytes(alloc_bytes),
            node.file_count,
        );
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_space_title(self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: 1,
            total_alloc_bytes: alloc_bytes,
            preview_paths: vec![full_path],
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::TrashSpaceLensDir(node_id),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal for selected large/old files.
    pub fn stage_trash_large_files_confirmation(
        &mut self,
    ) -> Result<&PendingConfirmation, &'static str> {
        let selected = self.selected_large_indices();
        if selected.is_empty() {
            return Err("Select one or more large files first.");
        }
        let total_alloc_bytes = self.selected_large_alloc_bytes();
        let preview_paths: Vec<PathBuf> = selected
            .iter()
            .take(MAX_CONFIRM_PREVIEW_PATHS)
            .filter_map(|&idx| self.large_files.get(idx).map(|f| f.path.clone()))
            .collect();
        let summary = self
            .locale
            .fmt_confirm_large_summary(selected.len(), &format_bytes(total_alloc_bytes));
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_large_title(self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: selected.len(),
            total_alloc_bytes,
            preview_paths,
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::TrashLargeFiles(selected),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal for selected duplicate copies while re-verifying the
    /// `>= 1` copy kept per group invariant.
    pub fn stage_trash_duplicates_confirmation(
        &mut self,
    ) -> Result<&PendingConfirmation, &'static str> {
        let Some(report) = &self.dupes_report else {
            return Err("Run a duplicate scan first.");
        };
        let pairs = self.selected_dupes_pairs();
        if pairs.is_empty() {
            return Err("Select duplicate copies first (at least 1 copy is always kept per group).");
        }

        // Defense-in-depth: re-verify >= 1 kept copy in every touched group.
        let mut counts: BTreeMap<usize, usize> = BTreeMap::new();
        for &(g, _) in &pairs {
            *counts.entry(g).or_default() += 1;
        }
        for (g, sel_count) in counts {
            let Some(group) = report.groups.get(g) else {
                return Err("Duplicate group index out of bounds.");
            };
            if sel_count >= group.files.len() {
                return Err("Blocked: at least 1 copy must be kept in every duplicate group.");
            }
        }

        let total_alloc_bytes = self.selected_dupes_alloc_bytes();
        let preview_paths: Vec<PathBuf> = pairs
            .iter()
            .take(MAX_CONFIRM_PREVIEW_PATHS)
            .filter_map(|&(g, f)| report.groups.get(g)?.files.get(f).map(|d| d.path.clone()))
            .collect();
        let summary = self
            .locale
            .fmt_confirm_dupes_summary(pairs.len(), &format_bytes(total_alloc_bytes));
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_dupes_title(self.delete_mode),
            summary,
            mode: self.delete_mode,
            item_count: pairs.len(),
            total_alloc_bytes,
            preview_paths,
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::TrashDuplicates(pairs),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal to restore a trashed transaction via `RENAME_EXCL`.
    pub fn stage_restore_transaction_confirmation(
        &mut self,
        tx_id: String,
    ) -> Result<&PendingConfirmation, &'static str> {
        let Some(summary_rec) = self.transactions.iter().find(|t| t.tx_id == tx_id) else {
            return Err("Selected transaction was not found.");
        };
        if summary_rec.restorable_count == 0 {
            return Err("No items in this transaction are currently present in Trash.");
        }
        let preview_paths: Vec<PathBuf> = if self.selected_tx.as_deref() == Some(tx_id.as_str()) {
            self.selected_tx_records
                .iter()
                .filter(|r| r.outcome == "trashed")
                .take(MAX_CONFIRM_PREVIEW_PATHS)
                .map(|r| r.original_path.clone())
                .collect()
        } else {
            Vec::new()
        };
        let item_count = summary_rec.restorable_count as usize;
        let summary = self.locale.fmt_confirm_restore_summary(item_count, &tx_id);
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_restore_title(&tx_id),
            summary,
            mode: ExecutionMode::Trash,
            item_count,
            total_alloc_bytes: summary_rec.reclaimed_alloc_bytes,
            preview_paths,
            has_snapshots: false,
            action: GuiAction::RestoreTransaction(tx_id),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a confirmation modal for an opt-in macOS maintenance action.
    pub fn stage_maintenance_confirmation(
        &mut self,
        action: MaintenanceAction,
    ) -> Result<&PendingConfirmation, &'static str> {
        let needs_admin = action.requires_root() && current_uid() != 0;
        let summary = self.locale.fmt_confirm_maint_summary(action, needs_admin);
        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_maint_title(),
            summary,
            mode: ExecutionMode::Trash,
            item_count: 1,
            total_alloc_bytes: 0,
            preview_paths: Vec::new(),
            has_snapshots: self.has_local_snapshots(),
            action: GuiAction::RunMaintenance(action),
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a Cancel-default confirmation modal to toggle a per-user third-party LaunchAgent.
    ///
    /// Rejects Apple agents (`is_apple`) and machine-wide agents (`scope != LaunchAgentScope::User`).
    pub fn stage_toggle_launch_agent_confirmation(
        &mut self,
        idx: usize,
    ) -> Result<&PendingConfirmation, &'static str> {
        let Some(item) = self.launch_agents.get(idx) else {
            return Err("Selected LaunchAgent was not found.");
        };
        if item.is_apple {
            return Err("Apple system LaunchAgents cannot be toggled.");
        }
        if item.scope != LaunchAgentScope::User {
            return Err("Only per-user ~/Library/LaunchAgents items can be toggled safely.");
        }

        let enable = item.disabled;
        let cmd = preview_toggle_launch_agent(&item.label, &item.plist_path, enable);
        let summary = self
            .locale
            .fmt_confirm_toggle_agent_summary(enable, &item.label, &cmd);

        self.confirm_modal = Some(PendingConfirmation {
            title: self.locale.fmt_confirm_toggle_agent_title(enable),
            summary,
            mode: ExecutionMode::Trash,
            item_count: 1,
            total_alloc_bytes: 0,
            preview_paths: vec![item.plist_path.clone()],
            has_snapshots: false,
            action: GuiAction::ToggleLaunchAgent {
                label: item.label.clone(),
                plist_path: item.plist_path.clone(),
                enable,
            },
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Stage a Cancel-default confirmation modal to quit (`SIGTERM`) or force-quit (`SIGKILL`)
    /// a non-protected user process reported by the monitor.
    pub fn stage_terminate_process_confirmation(
        &mut self,
        proc_idx: usize,
        force: bool,
    ) -> Result<&PendingConfirmation, &'static str> {
        let Some(proc_info) = self
            .monitor_report
            .as_ref()
            .and_then(|r| r.abnormal_processes.get(proc_idx))
        else {
            return Err("Selected process is no longer in the monitor snapshot.");
        };
        if proc_info.is_system_protected {
            return Err("Protected macOS system or self processes cannot be terminated.");
        }
        if proc_info.anomaly == ProcessAnomalyKind::Zombie || proc_info.state.starts_with('Z') {
            return Err("Zombie processes have already exited; restart the parent app instead.");
        }

        let display = proc_info.app_name.as_deref().unwrap_or(&proc_info.name);
        let preview_paths = proc_info
            .executable_path
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let detail = self.locale.fmt_mon_process_summary(proc_info);
        let title = self.locale.fmt_confirm_terminate_title(force, display);
        let summary =
            self.locale
                .fmt_confirm_terminate_summary(force, display, proc_info.pid, &detail);

        self.confirm_modal = Some(PendingConfirmation {
            title,
            summary,
            mode: if force {
                ExecutionMode::Permanent
            } else {
                ExecutionMode::Trash
            },
            item_count: 1,
            total_alloc_bytes: proc_info.rss_bytes,
            preview_paths,
            has_snapshots: false,
            action: GuiAction::TerminateProcess {
                pid: proc_info.pid,
                name: proc_info.name.clone(),
                force,
            },
        });
        Ok(self.confirm_modal.as_ref().expect("just set"))
    }

    /// Total count of abnormal processes plus Warning/Critical error log entries.
    pub fn monitor_alert_count(&self) -> usize {
        self.monitor_report
            .as_ref()
            .map(|r| {
                r.abnormal_processes.len()
                    + r.error_logs
                        .iter()
                        .filter(|e| matches!(e.severity, AlertSeverity::Warning | AlertSeverity::Critical))
                        .count()
            })
            .unwrap_or(0)
    }

    // =========================================================================
    // WorkerMessage reducer
    // =========================================================================

    /// Apply a completed or streaming [`WorkerMessage`] to `GuiState`.
    ///
    /// Returns an optional [`RefreshHint`] telling the GPUI shell to schedule a follow-up refresh
    /// (for example reloading Smart Cleanup or Transactions after a mutation completes).
    pub fn apply_worker_message(&mut self, msg: WorkerMessage) -> Option<RefreshHint> {
        match msg {
            WorkerMessage::Progress(progress) => {
                self.last_progress = Some(progress);
                None
            }
            WorkerMessage::SmartScanDone(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.complete_foreground_task();
                match res {
                    Ok(report) => {
                        let cands = report.candidates.len();
                        let bytes = report.total_reclaimable_alloc_bytes;
                        let elapsed = report.elapsed_ms;
                        let running = report.skipped_running.len();
                        let perms = report.skipped_permission_denied.len();
                        self.smart_selected.clear();
                        self.smart_report = Some(report);
                        self.sync_smart_focus();
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_smart_scan_done(
                                cands,
                                &format_bytes(bytes),
                                elapsed,
                                running,
                                perms,
                            );
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Smart Scan failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::AppsLoaded(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.complete_foreground_task();
                match res {
                    Ok((apps, orphans)) => {
                        let app_count = apps.len();
                        let orphan_count = orphans.len();
                        self.installed_apps = apps;
                        self.orphans = orphans;
                        self.selected_app = None;
                        self.active_footprint = None;
                        self.footprint_loading = false;
                        self.orphan_selected.clear();
                        if !self.busy {
                            self.status_message =
                                self.locale.fmt_status_apps_loaded(app_count, orphan_count);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Failed to load apps & orphans: {err}"));
                    }
                }
                None
            }
            WorkerMessage::FootprintLoaded {
                app_path,
                reset_only: _,
                result,
            } => {
                if let Err(err) = &result
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.footprint_loading = false;
                if self.footprint_owns_busy {
                    self.finish_busy();
                }
                let still_selected = self
                    .selected_app_ref()
                    .is_some_and(|a| a.path == app_path);
                match result {
                    Ok(footprint) => {
                        if still_selected {
                            let count = footprint.items.len();
                            let bytes = footprint.deletable_alloc_bytes;
                            let name = footprint.app.display_name.clone();
                            self.active_footprint = Some(footprint);
                            self.status_message = self.locale.fmt_status_footprint_loaded(
                                &name,
                                count,
                                &format_bytes(bytes),
                            );
                        }
                    }
                    Err(err) => {
                        if still_selected {
                            self.active_footprint = None;
                            self.set_error(format!("Footprint scan failed: {err}"));
                        }
                    }
                }
                None
            }
            WorkerMessage::DiskAnalyzed(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.complete_foreground_task();
                match res {
                    Ok(tree) => {
                        let total = tree.root().alloc_bytes;
                        let dirs = tree.nodes.len();
                        let elapsed = tree.elapsed_ms;
                        let first_child = tree.children_sorted(0).first().map(|n| n.id);
                        self.space_root = tree.root_path.clone();
                        self.disk_tree = Some(tree);
                        self.current_dir_id = 0;
                        self.space_selected_node = first_child;
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_disk_analyzed(
                                &format_bytes(total),
                                dirs as u64,
                                elapsed,
                            );
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Space Lens failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::LargeFilesDone(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.complete_foreground_task();
                match res {
                    Ok(files) => {
                        let count = files.len();
                        let total: u64 = files
                            .iter()
                            .fold(0u64, |acc, f| acc.saturating_add(f.alloc_bytes));
                        self.large_files = files;
                        self.large_selected.clear();
                        if !self.busy {
                            self.status_message = self
                                .locale
                                .fmt_status_large_done(count, &format_bytes(total));
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Large file scan failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::DupesDone(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.complete_foreground_task();
                match res {
                    Ok(report) => {
                        let groups = report.groups.len();
                        let extra = report.total_duplicate_files;
                        let reclaim = report.total_reclaimable_bytes;
                        let elapsed = report.elapsed_ms;
                        self.dupes_selected.clear();
                        self.dupes_report = Some(report);
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_dupes_done(
                                groups,
                                extra,
                                &format_bytes(reclaim),
                                elapsed,
                            );
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Duplicate scan failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::ExecutionDone {
                action_label,
                refresh_section,
                skipped_permanent_only,
                skipped_blocked,
                result,
            } => {
                self.finish_busy();
                match result {
                    Ok(report) => {
                        let is_dry_run = report.mode == ExecutionMode::DryRun;
                        self.status_message = self.locale.fmt_status_execution_done(
                            &action_label,
                            report.mode,
                            &format_bytes(report.reclaimed_alloc_bytes),
                            report.results.len(),
                            report.errors,
                            &report.tx_id,
                            skipped_permanent_only,
                            skipped_blocked,
                        );
                        self.last_execution_report = Some(report);

                        if !is_dry_run {
                            match refresh_section {
                                NavSection::SmartCare | NavSection::Cleanup => {
                                    self.smart_selected.clear();
                                    return Some(RefreshHint::Cleanup);
                                }
                                NavSection::Performance => {
                                    return Some(RefreshHint::LaunchAgents);
                                }
                                NavSection::Applications => {
                                    self.orphan_selected.clear();
                                    self.active_footprint = None;
                                    return Some(RefreshHint::Applications);
                                }
                                NavSection::SpaceLens => {
                                    return Some(RefreshHint::SpaceLens);
                                }
                                NavSection::MyClutter => {
                                    if action_label.to_ascii_lowercase().contains("duplicate") {
                                        self.dupes_selected.clear();
                                        return Some(RefreshHint::Duplicates);
                                    }
                                    self.large_selected.clear();
                                    return Some(RefreshHint::LargeFiles);
                                }
                                NavSection::RestoreSafety => {
                                    return Some(RefreshHint::Transactions);
                                }
                            }
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("{action_label} failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::TransactionsLoaded(res) => {
                // Lightweight read-only load runs concurrently without `begin_busy()`;
                // do not clear an active foreground scan's busy/progress state.
                match res {
                    Ok(list) => {
                        let count = list.len();
                        self.transactions = list;
                        if let Some(sel) = &self.selected_tx
                            && !self.transactions.iter().any(|t| &t.tx_id == sel)
                        {
                            self.selected_tx = None;
                            self.selected_tx_records.clear();
                        }
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_tx_loaded(count);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Failed to load transactions: {err}"));
                    }
                }
                None
            }
            WorkerMessage::TxRecordsLoaded { tx_id, result } => {
                // Lightweight read-only load runs concurrently without `begin_busy()`;
                // do not clear an active foreground scan's busy/progress state.
                match result {
                    Ok(records) => {
                        let count = records.len();
                        self.selected_tx = Some(tx_id.clone());
                        self.selected_tx_records = records;
                        if !self.busy {
                            self.status_message =
                                self.locale.fmt_status_tx_records_loaded(count, &tx_id);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Failed to read {tx_id}: {err}"));
                    }
                }
                None
            }
            WorkerMessage::RestoreDone(res) => {
                self.finish_busy();
                match res {
                    Ok(report) => {
                        let dry = report.dry_run;
                        self.status_message = self.locale.fmt_status_restore_done(
                            dry,
                            &report.tx_id,
                            report.restored,
                            report.skipped,
                            report.failed,
                        );
                        self.last_restore_report = Some(report);
                        if !dry {
                            return Some(RefreshHint::Transactions);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Restore failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::DoctorDone(res) => {
                // Read-only doctor probe runs concurrently without `begin_busy()`;
                // only clears busy when completing the final task of a Smart Care scan.
                self.complete_smart_care_background_task();
                match res {
                    Ok(report) => {
                        let snaps = report.local_snapshots.len();
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_doctor_done(
                                &report.macos_version,
                                &report.arch,
                                report.fda_granted,
                                snaps,
                            );
                        }
                        self.doctor_report = Some(report);
                    }
                    Err(err) => {
                        self.set_error(format!("Doctor diagnostics failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::LaunchAgentsLoaded(res) => {
                // Read-only LaunchAgents load runs concurrently without `begin_busy()`;
                // only clears busy when completing the final task of a Smart Care scan.
                self.complete_smart_care_background_task();
                match res {
                    Ok(agents) => {
                        let count = agents.len();
                        self.launch_agents = agents;
                        if !self.busy {
                            self.status_message = self.locale.fmt_status_agents_loaded(count);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Failed to load LaunchAgents: {err}"));
                    }
                }
                None
            }
            WorkerMessage::LaunchAgentToggled {
                label,
                enable,
                result,
            } => {
                self.finish_busy();
                let verb = if enable { "Enable" } else { "Disable" };
                match result {
                    Ok(msg) => {
                        self.status_message = msg;
                        return Some(RefreshHint::LaunchAgents);
                    }
                    Err(err) => {
                        self.set_error(format!("{verb} LaunchAgent `{label}` failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::MonitorLoaded(res) => {
                if let Err(err) = &res
                    && is_cancelled_error(err)
                {
                    return None;
                }
                self.monitor_loading = false;
                self.complete_smart_care_background_task();
                match res {
                    Ok(report) => {
                        let proc_n = report.abnormal_processes.len();
                        let log_n = report.error_logs.len();
                        let ms = report.elapsed_ms;
                        self.monitor_report = Some(report);
                        if !self.busy {
                            self.status_message =
                                self.locale.fmt_status_monitor_done(proc_n, log_n, ms);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Monitor failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::ProcessTerminated {
                pid,
                name,
                force,
                result,
            } => {
                self.finish_busy();
                match result {
                    Ok(_) => {
                        self.status_message =
                            self.locale.fmt_status_process_terminated(force, &name, pid);
                        return Some(RefreshHint::Monitor);
                    }
                    Err(err) => {
                        self.set_error(format!("Terminate `{name}` (PID {pid}) failed: {err}"));
                    }
                }
                None
            }
            WorkerMessage::MaintenanceDone(res) => {
                self.finish_busy();
                match res {
                    Ok(result) => {
                        let applied = result.applied;
                        if result.success {
                            self.status_message =
                                self.locale.fmt_status_maintenance_done(applied, &result.command);
                        } else {
                            self.set_error(format!(
                                "Maintenance command failed (`{}`): {}",
                                result.command, result.stderr
                            ));
                        }
                        self.last_maintenance_result = Some(result);
                        if applied {
                            return Some(RefreshHint::Doctor);
                        }
                    }
                    Err(err) => {
                        self.set_error(format!("Maintenance failed: {err}"));
                    }
                }
                None
            }
        }
    }

    fn complete_foreground_task(&mut self) {
        if self.smart_care_pending > 0 {
            self.smart_care_pending -= 1;
            if self.smart_care_pending == 0 {
                self.smart_care_has_run = true;
                self.finish_busy();
            }
        } else {
            self.finish_busy();
        }
    }

    fn complete_smart_care_background_task(&mut self) {
        if self.smart_care_pending > 0 {
            self.smart_care_pending -= 1;
            if self.smart_care_pending == 0 {
                self.smart_care_has_run = true;
                self.finish_busy();
            }
        }
    }

    fn finish_busy(&mut self) {
        self.busy = false;
        self.footprint_owns_busy = false;
        self.busy_label.clear();
        self.last_progress = None;
    }

    fn set_error(&mut self, msg: String) {
        self.status_message = msg.clone();
        self.error_banner = Some(msg);
    }
}

fn is_cancelled_error(err: &str) -> bool {
    err.eq_ignore_ascii_case("operation cancelled")
}

fn is_shared_clone(file: &DuplicateFile) -> bool {
    (file.ext_flags & EF_MAY_SHARE_BLOCKS) != 0 && file.clone_id != 0
}

// =============================================================================
// Display formatters
// =============================================================================

/// Format bytes using compact binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

/// Format an age in seconds as a concise human-readable duration (`45s`, `12m`, `3h`, `14d`).
pub fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Format a UNIX timestamp (seconds) as relative age (`12d ago`) or `unknown`.
pub fn format_unix_age(ts_secs: i64) -> String {
    if ts_secs <= 0 {
        return "unknown".to_string();
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if now <= ts_secs {
        "just now".to_string()
    } else {
        format!("{} ago", format_age((now - ts_secs) as u64))
    }
}

/// Format an integer count with ASCII thousands separators (e.g. `66_151` -> `"66,151"`).
pub fn format_count(n: u64) -> String {
    let digits = n.to_string();
    let len = digits.len();
    if len <= 3 {
        return digits;
    }
    let mut out = String::with_capacity(len + (len - 1) / 3);
    for (idx, ch) in digits.chars().enumerate() {
        if idx > 0 && (len - idx).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

/// Format an integer count with thousands separators and singular/plural noun
/// (e.g. `1` -> `"1 file"`, `66_151` -> `"66,151 files"`).
pub fn format_plural(n: u64, singular: &str, plural: &str) -> String {
    let noun = if n == 1 { singular } else { plural };
    format!("{} {noun}", format_count(n))
}

/// Format a UNIX timestamp (seconds) as a UTC calendar string (`YYYY-MM-DD HH:MM:SS UTC`).
///
/// Uses Howard Hinnant's exact civil-from-days integer algorithm (zero external date crates).
pub fn format_timestamp(ts_unix_secs: u64) -> String {
    if ts_unix_secs == 0 {
        return "unknown".to_string();
    }
    let days = (ts_unix_secs / 86_400) as i64;
    let secs_of_day = ts_unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64; // [0, 146096]
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365; // [0, 399]
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100); // [0, 365]
    let mp = (5 * doy + 2) / 153; // [0, 11]
    let d = doy - (153 * mp + 2) / 5 + 1; // [1, 31]
    let m = if mp < 10 { mp + 3 } else { mp - 9 }; // [1, 12]
    let year = y + i64::from(m <= 2);

    format!("{year:04}-{m:02}-{d:02} {hour:02}:{minute:02}:{second:02} UTC")
}

/// Shorten `$HOME/...` prefixes to `~/...` for display readability.
pub fn display_path(path: &Path, home: Option<&Path>) -> String {
    if let Some(h) = home
        && let Ok(rel) = path.strip_prefix(h)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    path.display().to_string()
}

/// Compact badge label for a [`SafetyTier`].
pub const fn tier_badge(tier: SafetyTier) -> &'static str {
    match tier {
        SafetyTier::Safe => "SAFE",
        SafetyTier::Moderate => "MOD",
        SafetyTier::Risky => "RISKY",
        SafetyTier::Manual => "INFO",
        SafetyTier::Blocked => "BLOCK",
    }
}

/// Human-readable label for a [`FootprintKind`].
pub const fn footprint_kind_label(kind: FootprintKind) -> &'static str {
    match kind {
        FootprintKind::AppBundle => "App Bundle",
        FootprintKind::ApplicationSupport => "Application Support",
        FootprintKind::Caches => "Caches",
        FootprintKind::Preferences => "Preferences",
        FootprintKind::PreferencesByHost => "Preferences/ByHost",
        FootprintKind::SavedApplicationState => "Saved State",
        FootprintKind::Containers => "Containers",
        FootprintKind::GroupContainers => "Group Containers",
        FootprintKind::ApplicationScripts => "Application Scripts",
        FootprintKind::HttpStorages => "HTTPStorages",
        FootprintKind::WebKit => "WebKit",
        FootprintKind::Cookies => "Cookies",
        FootprintKind::Logs => "Logs",
        FootprintKind::LaunchAgents => "LaunchAgents",
        FootprintKind::LaunchDaemons => "LaunchDaemons",
        FootprintKind::PrivilegedHelperTools => "PrivilegedHelperTools",
        FootprintKind::Receipts => "Receipts",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ocu_core::dupes::DuplicateGroup;
    use ocu_safety::{AllowlistScope, DeleteScope, FileKind, RelativeNoDotDot, ScanEntry};

    fn dummy_scan_entry(rel: &str, ino: u64, alloc_bytes: u64) -> ScanEntry {
        ScanEntry {
            rel_path: RelativeNoDotDot::new(rel).unwrap(),
            st_dev: 1,
            real_dev: 1,
            ino,
            gen_count: 1,
            kind: FileKind::Regular,
            flags: 0,
            ext_flags: 0,
            nlink: 1,
            owner_uid: 501,
            size_bytes: alloc_bytes,
            alloc_bytes,
            mtime_secs: 0,
            owner_bundle: None,
            owner_app_name: None,
        }
    }

    fn dummy_candidate(
        rule_id: &str,
        category: RuleCategory,
        tier: SafetyTier,
        alloc_bytes: u64,
        permanent_only: bool,
    ) -> ScanCandidate {
        let name = format!("{rule_id}.cache");
        ScanCandidate {
            rule_id: rule_id.to_string(),
            rule_name: rule_id.to_string(),
            category,
            tier,
            path: PathBuf::from("/Users/test/Library/Caches").join(&name),
            anchor_root: PathBuf::from("/Users/test/Library/Caches"),
            rel_path: RelativeNoDotDot::single(&name).unwrap(),
            allowlist_scope: AllowlistScope::CacheOrLog,
            delete_scope: DeleteScope::AutomatedJunk,
            alloc_bytes,
            logical_bytes: alloc_bytes,
            file_count: 1,
            running_app_warning: None,
            fda_required: false,
            manual_hint: None,
            chmod_readonly: false,
            permanent_only,
            age_secs: None,
            is_broken_plist_or_dangling: false,
            scan_entry: dummy_scan_entry(&name, 100, alloc_bytes),
        }
    }

    fn dummy_dup_file(name: &str, ino: u64, mtime_secs: i64, alloc_bytes: u64) -> DuplicateFile {
        DuplicateFile {
            path: PathBuf::from("/Users/test/Downloads").join(name),
            rel_path: RelativeNoDotDot::single(name).unwrap(),
            alloc_bytes,
            logical_bytes: alloc_bytes,
            mtime_secs,
            real_dev: 1,
            ino,
            nlink: 1,
            clone_id: 0,
            ext_flags: 0,
            scan_entry: dummy_scan_entry(name, ino, alloc_bytes),
        }
    }

    #[test]
    fn test_default_state_is_trash_and_safe_tier() {
        let state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        assert_eq!(state.delete_mode, ExecutionMode::Trash);
        assert_eq!(state.smart_max_tier, SafetyTier::Safe);
        assert_eq!(state.active_section, NavSection::SmartCare);
        assert_eq!(state.clutter_sub_tab, ClutterSubTab::LargeFiles);
        assert_eq!(state.large_sort, LargeSortOrder::LargestFirst);
        assert_eq!(state.apps_filter, AppsFilter::All);
        assert_eq!(state.space_view_mode, SpaceViewMode::Split);
        assert!(!state.smart_care_has_run);
        assert_eq!(state.smart_care_pending, 0);
        assert!(state.confirm_modal.is_none());
        assert!(state.smart_selected.is_empty());
        assert!(state.dupes_selected.is_empty());
    }

    #[test]
    fn test_smart_category_and_tier_filtering_prunes_higher_tier_selections() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.smart_report = Some(ScanReport {
            candidates: vec![
                dummy_candidate("user-caches", RuleCategory::SystemUserJunk, SafetyTier::Safe, 4096, false),
                dummy_candidate("xcode-dev-support", RuleCategory::Developer, SafetyTier::Moderate, 8192, false),
                dummy_candidate("xcode-archives", RuleCategory::Developer, SafetyTier::Risky, 16384, false),
                dummy_candidate("chrome-cache", RuleCategory::Browsers, SafetyTier::Safe, 2048, false),
            ],
            ..Default::default()
        });

        // Default max_tier = Safe -> only indices 0 and 3 visible.
        assert_eq!(state.filtered_smart_candidate_indices(), vec![0, 3]);
        assert_eq!(state.visible_smart_alloc_bytes(), 4096 + 2048);

        // Raise tier to Risky & filter Developer -> indices 1 and 2.
        state.set_smart_max_tier(SafetyTier::Risky);
        state.set_smart_category(SmartCategoryFilter::Developer);
        assert_eq!(state.filtered_smart_candidate_indices(), vec![1, 2]);

        // Select Moderate (1) and Risky (2), plus Safe (0) via All.
        state.set_smart_category(SmartCategoryFilter::All);
        state.toggle_smart_candidate(0);
        state.toggle_smart_candidate(1);
        state.toggle_smart_candidate(2);
        assert_eq!(state.selected_smart_indices(), vec![0, 1, 2]);

        // Lowering max_tier back to Safe MUST prune Moderate & Risky selections!
        state.set_smart_max_tier(SafetyTier::Safe);
        assert_eq!(state.selected_smart_indices(), vec![0]);
        assert_eq!(state.selected_smart_alloc_bytes(), 4096);
    }

    #[test]
    fn test_duplicate_last_copy_guard_and_keep_newest_helper() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.dupes_report = Some(DuplicateReport {
            groups: vec![
                DuplicateGroup {
                    hash: "aaa".to_string(),
                    size_bytes: 10_000,
                    reclaimable_bytes: 20_000,
                    has_shared_clones: false,
                    files: vec![
                        dummy_dup_file("old.bin", 1, 1000, 12_288),
                        dummy_dup_file("mid.bin", 2, 2000, 12_288),
                        dummy_dup_file("newest.bin", 3, 3000, 12_288),
                    ],
                },
                DuplicateGroup {
                    hash: "bbb".to_string(),
                    size_bytes: 5_000,
                    reclaimable_bytes: 5_000,
                    has_shared_clones: false,
                    files: vec![
                        dummy_dup_file("a_tie.bin", 4, 5000, 8_192),
                        dummy_dup_file("b_tie.bin", 5, 5000, 8_192),
                    ],
                },
            ],
            total_duplicate_files: 3,
            total_reclaimable_bytes: 25_000,
            ..Default::default()
        });

        // Manual toggles in group 0 (3 copies): can select 2, 3rd MUST be refused!
        assert_eq!(state.toggle_duplicate(0, 0), Ok(true));
        assert_eq!(state.toggle_duplicate(0, 1), Ok(true));
        assert!(state.toggle_duplicate(0, 2).is_err());
        assert!(!state.dupes_selected.contains(&(0, 2)));

        // Deselecting works.
        assert_eq!(state.toggle_duplicate(0, 0), Ok(false));
        assert_eq!(state.toggle_duplicate(0, 2), Ok(true));

        // Keep-newest selects (0,0), (0,1) keeping newest (0,2); and in group 1 tie-breaks
        // keeping lexicographically smallest path ("a_tie.bin" = idx 0) and selecting (1,1).
        let count = state.select_duplicate_extras_keep_newest();
        assert_eq!(count, 3);
        assert!(!state.dupes_selected.contains(&(0, 2)));
        assert!(state.dupes_selected.contains(&(0, 0)));
        assert!(state.dupes_selected.contains(&(0, 1)));
        assert!(!state.dupes_selected.contains(&(1, 0)));
        assert!(state.dupes_selected.contains(&(1, 1)));
        assert_eq!(state.selected_dupes_alloc_bytes(), 12_288 * 2 + 8_192);
    }

    #[test]
    fn test_confirmation_staging_permanent_only_and_cancel_behavior() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.smart_report = Some(ScanReport {
            candidates: vec![
                dummy_candidate("user-caches", RuleCategory::SystemUserJunk, SafetyTier::Safe, 4096, false),
                dummy_candidate("system-tmp", RuleCategory::SystemUserJunk, SafetyTier::Safe, 8192, true),
            ],
            local_snapshots: vec!["com.apple.TimeMachine.2026-12-27-000000.local".to_string()],
            ..Default::default()
        });

        // Selecting only permanent-only item in Trash mode MUST refuse to stage silently.
        state.toggle_smart_candidate(1);
        assert!(state.stage_smart_cleanup_confirmation().is_err());
        assert!(state.confirm_modal.is_none());

        // Adding a trashable item stages only the trashable one and flags snapshots.
        state.toggle_smart_candidate(0);
        let modal = state.stage_smart_cleanup_confirmation().unwrap();
        assert_eq!(modal.mode, ExecutionMode::Trash);
        assert_eq!(modal.item_count, 1);
        assert_eq!(modal.total_alloc_bytes, 4096);
        assert!(modal.has_snapshots);
        assert_eq!(modal.action, GuiAction::CleanSmart(vec![0]));
        assert!(modal.summary.contains("Skipping 1 permanent-only"));

        // Explicit Cancel dismisses modal without executing.
        state.cancel_confirmation();
        assert!(state.confirm_modal.is_none());
        assert_eq!(state.status_message, "Action cancelled.");

        // Re-staging and taking confirmed action consumes modal once.
        assert!(state.stage_smart_cleanup_confirmation().is_ok());
        assert!(state.take_confirmed_action().is_some());
        assert!(state.confirm_modal.is_none());
    }

    #[test]
    fn test_formatters_bytes_age_and_timestamp() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(2048), "2.0 KiB");
        assert_eq!(format_bytes(1024 * 1024), "1.0 MiB");
        assert_eq!(format_age(42), "42s");
        assert_eq!(format_age(125), "2m");
        assert_eq!(format_age(7200), "2h");
        assert_eq!(format_age(172_800), "2d");
        assert_eq!(format_timestamp(0), "unknown");
        // 2026-12-27 00:00:00 UTC = 1_798_329_600? Let's verify known epoch 1970-01-01 00:00:01 & 2024-02-29 12:34:56 UTC (leap day!)
        assert_eq!(format_timestamp(1), "1970-01-01 00:00:01 UTC");
        // 2024-02-29 12:34:56 UTC = 1709210096
        assert_eq!(format_timestamp(1_709_210_096), "2024-02-29 12:34:56 UTC");
    }

    #[test]
    fn test_background_doctor_and_transactions_preserve_active_busy_scan() {
        use ocu_core::maintenance::MacOsCapsReport;

        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.begin_busy("Scanning caches…");
        state.apply_worker_message(WorkerMessage::Progress(ScanProgress {
            entries_scanned: 123,
            alloc_bytes: 4096,
            ..Default::default()
        }));
        assert!(state.busy);
        assert_eq!(state.busy_label, "Scanning caches…");
        assert!(state.last_progress.is_some());

        // Concurrent TransactionsLoaded must NOT clear busy/progress state.
        state.apply_worker_message(WorkerMessage::TransactionsLoaded(Ok(Vec::new())));
        assert!(state.busy);
        assert_eq!(state.busy_label, "Scanning caches…");
        assert!(state.last_progress.is_some());

        // Concurrent TxRecordsLoaded must NOT clear busy/progress state.
        state.apply_worker_message(WorkerMessage::TxRecordsLoaded {
            tx_id: "tx-1".to_string(),
            result: Ok(Vec::new()),
        });
        assert!(state.busy);
        assert_eq!(state.busy_label, "Scanning caches…");
        assert!(state.last_progress.is_some());

        // Concurrent DoctorDone must NOT clear busy/progress state.
        state.apply_worker_message(WorkerMessage::DoctorDone(Ok(DoctorReport {
            platform: std::env::consts::OS.to_string(),
            macos_version: "15.0".to_string(),
            arch: "aarch64".to_string(),
            sip_enabled: Some(true),
            fda_granted: false,
            nofile_limit: Some(4096),
            p_cores: 8,
            caps: MacOsCapsReport {
                resolve_beneath: true,
                nofollow_any: true,
                at_realdev: true,
                at_symlink_nofollow_any: true,
                at_resolve_beneath: true,
                at_nodeletebusy: true,
                at_unique: true,
            },
            ssv_real_dev: Some(1),
            data_real_dev: Some(2),
            local_snapshots: Vec::new(),
            strict_free_bytes: Some(1024),
            total_disk_bytes: Some(4096),
            important_available_bytes: Some(2048),
            config_path: None,
            config_ok: true,
            config_error: None,
            audit_dir: PathBuf::from("/Users/test/audit"),
        })));
        assert!(state.busy);
        assert_eq!(state.busy_label, "Scanning caches…");
        assert!(state.last_progress.is_some());
        assert!(state.doctor_report.is_some());

        // SmartScanDone DOES finish the active scan.
        state.apply_worker_message(WorkerMessage::SmartScanDone(Ok(ScanReport::default())));
        assert!(!state.busy);
        assert!(state.busy_label.is_empty());
        assert!(state.last_progress.is_none());
    }

    #[test]
    fn test_format_count_and_format_plural() {
        assert_eq!(format_count(0), "0");
        assert_eq!(format_count(1), "1");
        assert_eq!(format_count(999), "999");
        assert_eq!(format_count(1_000), "1,000");
        assert_eq!(format_count(66_151), "66,151");
        assert_eq!(format_count(1_234_567), "1,234,567");

        assert_eq!(format_plural(0, "file", "files"), "0 files");
        assert_eq!(format_plural(1, "file", "files"), "1 file");
        assert_eq!(format_plural(2, "file", "files"), "2 files");
        assert_eq!(format_plural(66_151, "file", "files"), "66,151 files");
        assert_eq!(format_plural(1_234_567, "entry", "entries"), "1,234,567 entries");
    }

    #[test]
    fn test_apps_filter_and_search() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        let make_app = |name: &str, bid: &str, sys: bool, running: bool| InstalledApp {
            name: name.to_string(),
            display_name: name.to_string(),
            bundle_id: bid.to_string(),
            version: Some("1.0".to_string()),
            executable: None,
            team_id: None,
            path: PathBuf::from(format!("/Applications/{name}.app")),
            app_bytes: 0,
            is_system_or_restricted: sys,
            is_running: running,
            helper_bundle_ids: Vec::new(),
        };
        state.installed_apps = vec![
            make_app("Blender", "org.blenderfoundation.blender", false, false),
            make_app("Zed", "dev.zed.Zed", false, true),
            make_app("Safari", "com.apple.Safari", true, true),
        ];

        assert_eq!(state.filtered_app_indices(), vec![0, 1, 2]);
        state.apps_filter = AppsFilter::User;
        assert_eq!(state.filtered_app_indices(), vec![0, 1]);
        state.apps_filter = AppsFilter::Running;
        assert_eq!(state.filtered_app_indices(), vec![1, 2]);
        state.apps_filter = AppsFilter::System;
        assert_eq!(state.filtered_app_indices(), vec![2]);

        // Combined filter + search.
        state.apps_filter = AppsFilter::Running;
        state.app_search = "zed".to_string();
        assert_eq!(state.filtered_app_indices(), vec![1]);
    }

    #[test]
    fn test_large_sort_order_indices() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.large_files = vec![
            FileCandidate {
                path: PathBuf::from("/Users/test/mid.bin"),
                alloc_bytes: 500,
                logical_bytes: 500,
                mtime_secs: 200,
                real_dev: 1,
                ino: 1,
                nlink: 1,
                ext_flags: 0,
            },
            FileCandidate {
                path: PathBuf::from("/Users/test/big_new.bin"),
                alloc_bytes: 1000,
                logical_bytes: 1000,
                mtime_secs: 900,
                real_dev: 1,
                ino: 2,
                nlink: 1,
                ext_flags: 0,
            },
            FileCandidate {
                path: PathBuf::from("/Users/test/small_old.bin"),
                alloc_bytes: 200,
                logical_bytes: 200,
                mtime_secs: 100,
                real_dev: 1,
                ino: 3,
                nlink: 1,
                ext_flags: 0,
            },
        ];

        state.large_sort = LargeSortOrder::LargestFirst;
        assert_eq!(state.sorted_large_file_indices(), vec![1, 0, 2]);

        state.large_sort = LargeSortOrder::OldestFirst;
        assert_eq!(state.sorted_large_file_indices(), vec![2, 0, 1]);
    }

    #[test]
    fn test_smart_category_summaries_and_disk_usage_stats() {
        use ocu_core::maintenance::MacOsCapsReport;

        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        assert!(state.disk_usage_stats().is_none());

        state.smart_report = Some(ScanReport {
            candidates: vec![
                dummy_candidate("junk1", RuleCategory::SystemUserJunk, SafetyTier::Safe, 1000, false),
                dummy_candidate("dev_safe", RuleCategory::Developer, SafetyTier::Safe, 2000, false),
                dummy_candidate("dev_risky", RuleCategory::Developer, SafetyTier::Risky, 9000, false),
                dummy_candidate("browser1", RuleCategory::Browsers, SafetyTier::Safe, 3000, false),
                dummy_candidate("trash1", RuleCategory::Trash, SafetyTier::Risky, 4000, true),
            ],
            ..Default::default()
        });

        // Default max_tier = Safe excludes Risky items.
        assert_eq!(
            state.smart_category_summaries(),
            [
                (SmartCategoryFilter::SystemUserJunk, 1, 1000),
                (SmartCategoryFilter::Developer, 1, 2000),
                (SmartCategoryFilter::Browsers, 1, 3000),
                (SmartCategoryFilter::Trash, 0, 0),
            ]
        );

        state.set_smart_max_tier(SafetyTier::Risky);
        assert_eq!(
            state.smart_category_summaries(),
            [
                (SmartCategoryFilter::SystemUserJunk, 1, 1000),
                (SmartCategoryFilter::Developer, 2, 11000),
                (SmartCategoryFilter::Browsers, 1, 3000),
                (SmartCategoryFilter::Trash, 1, 4000),
            ]
        );

        state.doctor_report = Some(DoctorReport {
            platform: std::env::consts::OS.to_string(),
            macos_version: "15.0".to_string(),
            arch: "aarch64".to_string(),
            sip_enabled: Some(true),
            fda_granted: true,
            nofile_limit: Some(4096),
            p_cores: 8,
            caps: MacOsCapsReport {
                resolve_beneath: true,
                nofollow_any: true,
                at_realdev: true,
                at_symlink_nofollow_any: true,
                at_resolve_beneath: true,
                at_nodeletebusy: true,
                at_unique: true,
            },
            ssv_real_dev: Some(1),
            data_real_dev: Some(2),
            local_snapshots: Vec::new(),
            strict_free_bytes: Some(250),
            total_disk_bytes: Some(1000),
            important_available_bytes: Some(300),
            config_path: None,
            config_ok: true,
            config_error: None,
            audit_dir: PathBuf::from("/Users/test/audit"),
        });

        let (used, free, total, ratio) = state.disk_usage_stats().unwrap();
        assert_eq!((used, free, total), (750, 250, 1000));
        assert!((ratio - 0.75).abs() < 1e-5);
    }

    #[test]
    fn test_smart_care_pending_keeps_busy_until_all_subscans_finish() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.begin_smart_care(3);
        assert!(state.busy);
        assert_eq!(state.smart_care_pending, 3);
        assert!(!state.smart_care_has_run);

        // Task 1: LaunchAgentsLoaded -> pending 2, still busy.
        state.apply_worker_message(WorkerMessage::LaunchAgentsLoaded(Ok(Vec::new())));
        assert!(state.busy);
        assert_eq!(state.smart_care_pending, 2);

        // Task 2: SmartScanDone -> pending 1, still busy.
        state.apply_worker_message(WorkerMessage::SmartScanDone(Ok(ScanReport::default())));
        assert!(state.busy);
        assert_eq!(state.smart_care_pending, 1);

        // Task 3: AppsLoaded -> pending 0, clears busy and sets smart_care_has_run.
        state.apply_worker_message(WorkerMessage::AppsLoaded(Ok((Vec::new(), Vec::new()))));
        assert!(!state.busy);
        assert_eq!(state.smart_care_pending, 0);
        assert!(state.smart_care_has_run);
    }

    #[test]
    fn test_stage_toggle_launch_agent_confirmation_guards() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.launch_agents = vec![
            LaunchAgentItem {
                label: "com.apple.system.agent".to_string(),
                program: Some("/usr/bin/true".to_string()),
                plist_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.apple.system.agent.plist"),
                scope: LaunchAgentScope::User,
                run_at_load: true,
                keep_alive: false,
                disabled: false,
                is_apple: true,
            },
            LaunchAgentItem {
                label: "com.vendor.global".to_string(),
                program: Some("/usr/local/bin/global".to_string()),
                plist_path: PathBuf::from("/Library/LaunchAgents/com.vendor.global.plist"),
                scope: LaunchAgentScope::Global,
                run_at_load: true,
                keep_alive: false,
                disabled: false,
                is_apple: false,
            },
            LaunchAgentItem {
                label: "com.vendor.sync".to_string(),
                program: Some("/usr/local/bin/sync".to_string()),
                plist_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.vendor.sync.plist"),
                scope: LaunchAgentScope::User,
                run_at_load: true,
                keep_alive: false,
                disabled: false,
                is_apple: false,
            },
            LaunchAgentItem {
                label: "com.vendor.paused".to_string(),
                program: Some("/usr/local/bin/paused".to_string()),
                plist_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.vendor.paused.plist"),
                scope: LaunchAgentScope::User,
                run_at_load: false,
                keep_alive: false,
                disabled: true,
                is_apple: false,
            },
        ];

        // Apple & Global agents MUST be refused.
        assert!(state.stage_toggle_launch_agent_confirmation(0).is_err());
        assert!(state.stage_toggle_launch_agent_confirmation(1).is_err());
        assert!(state.stage_toggle_launch_agent_confirmation(99).is_err());
        assert!(state.confirm_modal.is_none());

        // Active user agent stages a Disable confirmation.
        let expected_disable = if cfg!(target_os = "macos") {
            "/bin/launchctl disable gui/"
        } else if cfg!(target_os = "linux") {
            "set Hidden=true"
        } else {
            "0x03 (disabled)"
        };
        let modal_disable = state.stage_toggle_launch_agent_confirmation(2).unwrap();
        assert_eq!(modal_disable.mode_badge(), "LAUNCH AGENT");
        assert!(
            modal_disable.summary.contains(expected_disable),
            "unexpected disable summary: {}",
            modal_disable.summary
        );
        assert_eq!(
            modal_disable.action,
            GuiAction::ToggleLaunchAgent {
                label: "com.vendor.sync".to_string(),
                plist_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.vendor.sync.plist"),
                enable: false,
            }
        );

        // Disabled user agent stages an Enable confirmation.
        let expected_enable = if cfg!(target_os = "macos") {
            "/bin/launchctl enable gui/"
        } else if cfg!(target_os = "linux") {
            "set Hidden=false"
        } else {
            "0x02 (enabled)"
        };
        let modal_enable = state.stage_toggle_launch_agent_confirmation(3).unwrap();
        assert_eq!(modal_enable.mode_badge(), "LAUNCH AGENT");
        assert!(
            modal_enable.summary.contains(expected_enable),
            "unexpected enable summary: {}",
            modal_enable.summary
        );
        assert_eq!(
            modal_enable.action,
            GuiAction::ToggleLaunchAgent {
                label: "com.vendor.paused".to_string(),
                plist_path: PathBuf::from("/Users/test/Library/LaunchAgents/com.vendor.paused.plist"),
                enable: true,
            }
        );
    }

    #[test]
    fn test_cancelled_scan_preserves_superseding_busy_scan_without_error_banner() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.begin_busy("Analyzing ~/Library/Caches…");
        state.footprint_loading = true;

        // Cancelled error from a superseded Space Lens / Smart / Apps / Large / Dupes / Footprint
        // scan must neither clear `busy`/`footprint_loading` nor show a red error banner.
        for msg in [
            WorkerMessage::DiskAnalyzed(Err("operation cancelled".to_string())),
            WorkerMessage::SmartScanDone(Err("Operation Cancelled".to_string())),
            WorkerMessage::AppsLoaded(Err("operation cancelled".to_string())),
            WorkerMessage::LargeFilesDone(Err("operation cancelled".to_string())),
            WorkerMessage::DupesDone(Err("operation cancelled".to_string())),
            WorkerMessage::FootprintLoaded {
                app_path: PathBuf::from("/Applications/Demo.app"),
                reset_only: false,
                result: Err("operation cancelled".to_string()),
            },
        ] {
            assert!(state.apply_worker_message(msg).is_none());
            assert!(state.busy, "cancelled scan must not clear superseding busy state");
            assert!(state.footprint_loading, "cancelled footprint must not clear superseding load");
            assert!(
                state.error_banner.is_none(),
                "cancelled scan must not flash error banner"
            );
        }

        // Explicit cancel_busy() clears both busy and footprint_loading.
        state.cancel_busy();
        assert!(!state.busy);
        assert!(!state.footprint_loading);
        assert!(!state.footprint_owns_busy);
    }

    #[test]
    fn test_footprint_loaded_clears_busy_in_non_english_locale() {
        let app_path = PathBuf::from("/Applications/Demo.app");
        let app = InstalledApp {
            name: "Demo".to_string(),
            display_name: "Demo".to_string(),
            bundle_id: "com.example.demo".to_string(),
            version: Some("1.0".to_string()),
            executable: None,
            team_id: None,
            path: app_path.clone(),
            app_bytes: 1024,
            is_system_or_restricted: false,
            is_running: false,
            helper_bundle_ids: Vec::new(),
        };
        let footprint = AppFootprint {
            app: app.clone(),
            items: Vec::new(),
            total_alloc_bytes: 0,
            deletable_alloc_bytes: 0,
            shared_group_containers_kept: Vec::new(),
        };

        for loc in [Locale::ZhCn, Locale::Ja, Locale::Ko, Locale::Es] {
            let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
            state.set_locale(loc);
            state.installed_apps = vec![app.clone()];
            state.selected_app = Some(0);
            state.begin_footprint_busy(loc.fmt_status_loading_footprint(&app.display_name));
            assert!(state.busy && state.footprint_loading && state.footprint_owns_busy);

            state.apply_worker_message(WorkerMessage::FootprintLoaded {
                app_path: app_path.clone(),
                reset_only: false,
                result: Ok(footprint.clone()),
            });
            assert!(!state.busy, "FootprintLoaded must clear busy for {loc:?}");
            assert!(!state.footprint_loading);
            assert!(!state.footprint_owns_busy);
            assert!(state.active_footprint.is_some());
        }

        // A superseding foreground scan clears footprint_owns_busy so a stale FootprintLoaded
        // cannot prematurely clear the superseding scan's busy state.
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.set_locale(Locale::ZhCn);
        state.begin_footprint_busy("正在读取 Demo 的占用明细…");
        state.begin_busy("正在分析 ~/Library/Caches…");
        assert!(!state.footprint_owns_busy);
        state.apply_worker_message(WorkerMessage::FootprintLoaded {
            app_path,
            reset_only: false,
            result: Ok(footprint),
        });
        assert!(state.busy);
        assert!(!state.footprint_loading);
    }

    #[test]
    fn test_all_confirmation_modals_localize_in_non_english_locale() {
        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.set_locale(Locale::ZhCn);

        state.orphans.push(OrphanEntry {
            path: PathBuf::from("/Users/test/Library/Caches/com.old.app"),
            anchor_root: PathBuf::from("/Users/test/Library/Caches"),
            rel_path: RelativeNoDotDot::new(Path::new("com.old.app")).unwrap(),
            identifier: "com.old.app".to_string(),
            location_kind: FootprintKind::Caches,
            alloc_bytes: 4096,
            logical_bytes: 4096,
            file_count: 1,
            tier: SafetyTier::Risky,
            gate_deletable: true,
            scan_entry: None,
        });
        state.orphan_selected.insert(0);
        let m = state.stage_clean_orphans_confirmation().unwrap();
        assert!(m.title.contains("残留"));
        assert!(m.summary.contains("残留"));
        state.cancel_confirmation();

        state.disk_tree = Some(DiskTree {
            root_path: PathBuf::from("/Users/test/Library/Caches"),
            nodes: vec![
                DirNode {
                    id: 0,
                    parent: None,
                    name: "Caches".to_string(),
                    alloc_bytes: 100,
                    logical_bytes: 100,
                    file_count: 1,
                    dir_count: 1,
                    children: vec![1],
                },
                DirNode {
                    id: 1,
                    parent: Some(0),
                    name: "sub".to_string(),
                    alloc_bytes: 100,
                    logical_bytes: 100,
                    file_count: 1,
                    dir_count: 0,
                    children: vec![],
                },
            ],
            summary: ocu_core::scanner::SubtreeSummary::default(),
            elapsed_ms: 1,
        });
        let m = state.stage_trash_space_lens_dir_confirmation(1).unwrap();
        assert!(m.title.contains("空间透镜"));
        state.cancel_confirmation();

        state.large_files.push(FileCandidate {
            path: PathBuf::from("/Users/test/Downloads/big.iso"),
            alloc_bytes: 2048,
            logical_bytes: 2048,
            mtime_secs: 100,
            real_dev: 1,
            ino: 1,
            nlink: 1,
            ext_flags: 0,
        });
        state.large_selected.insert(0);
        let m = state.stage_trash_large_files_confirmation().unwrap();
        assert!(m.title.contains("大文件"));
        state.cancel_confirmation();

        state.transactions.push(TransactionSummary {
            tx_id: "tx-1".to_string(),
            ts_unix_secs: 1_700_000_000,
            mode: "trash".to_string(),
            item_count: 1,
            succeeded: 1,
            failed: 0,
            restorable_count: 1,
            reclaimed_alloc_bytes: 4096,
        });
        let m = state
            .stage_restore_transaction_confirmation("tx-1".to_string())
            .unwrap();
        assert!(m.title.contains("恢复事务"));
        state.cancel_confirmation();

        let m = state
            .stage_maintenance_confirmation(MaintenanceAction::FlushDns)
            .unwrap();
        assert!(m.title.contains("维护"));
        assert!(m.summary.contains("DNS"));
        state.cancel_confirmation();
    }

    #[test]
    fn test_monitor_loaded_and_terminate_confirmation_guards() {
        use ocu_core::monitor::{
            AbnormalProcess, LogEventKind, MonitorReport, ProcessAnomalyKind, Recommendation,
            RecommendationId,
        };

        let mut state = GuiState::new(PathBuf::from("/Users/test"), AppConfig::default());
        state.set_locale(Locale::ZhCn);
        state.monitor_loading = true;
        let report = MonitorReport {
            sampled_at_epoch: 1_700_000_000,
            total_ram_bytes: 16 * 1024 * 1024 * 1024,
            cpu_cores: 8,
            total_processes_scanned: 120,
            abnormal_processes: vec![
                AbnormalProcess {
                    pid: 414,
                    ppid: 1,
                    uid: 88,
                    name: "WindowServer".to_string(),
                    app_name: None,
                    executable_path: Some(PathBuf::from("/System/Library/WindowServer")),
                    state: "Rs".to_string(),
                    cpu_percent: 95.0,
                    rss_bytes: 200 * 1024 * 1024,
                    memory_percent: 1.2,
                    elapsed: "10:00".to_string(),
                    is_system_protected: true,
                    anomaly: ProcessAnomalyKind::HighCpu,
                    severity: AlertSeverity::Warning,
                    recent_error_count: 0,
                    recent_crash_count: 0,
                    summary: "CPU 95.0%".to_string(),
                    recommendation: Recommendation {
                        id: RecommendationId::InspectSystemDaemonErrorBurst,
                        title: "Inspect".to_string(),
                        steps: "Steps".to_string(),
                        command_hint: None,
                    },
                },
                AbnormalProcess {
                    pid: 4242,
                    ppid: 1,
                    uid: 501,
                    name: "RunawayApp".to_string(),
                    app_name: Some("RunawayApp".to_string()),
                    executable_path: Some(PathBuf::from("/Applications/RunawayApp.app/Contents/MacOS/RunawayApp")),
                    state: "R".to_string(),
                    cpu_percent: 185.0,
                    rss_bytes: 900 * 1024 * 1024,
                    memory_percent: 5.5,
                    elapsed: "01:12".to_string(),
                    is_system_protected: false,
                    anomaly: ProcessAnomalyKind::ErrorStorm,
                    severity: AlertSeverity::Critical,
                    recent_error_count: 10,
                    recent_crash_count: 0,
                    summary: "10 recent error/fault log(s)".to_string(),
                    recommendation: Recommendation {
                        id: RecommendationId::InspectOrQuitHighCpu,
                        title: "Quit".to_string(),
                        steps: "Steps".to_string(),
                        command_hint: None,
                    },
                },
                AbnormalProcess {
                    pid: 5151,
                    ppid: 100,
                    uid: 501,
                    name: "<defunct>".to_string(),
                    app_name: None,
                    executable_path: None,
                    state: "Z".to_string(),
                    cpu_percent: 0.0,
                    rss_bytes: 0,
                    memory_percent: 0.0,
                    elapsed: "00:10".to_string(),
                    is_system_protected: false,
                    anomaly: ProcessAnomalyKind::Zombie,
                    severity: AlertSeverity::Warning,
                    recent_error_count: 0,
                    recent_crash_count: 0,
                    summary: "Zombie state (Z) waiting on parent PID 100".to_string(),
                    recommendation: Recommendation {
                        id: RecommendationId::InspectZombieParent,
                        title: "Restart parent".to_string(),
                        steps: "Steps".to_string(),
                        command_hint: None,
                    },
                },
            ],
            error_logs: vec![ocu_core::monitor::ErrorLogEntry {
                id: "diag:crashy:Crash".to_string(),
                source: "DiagnosticReports".to_string(),
                kind: LogEventKind::Crash,
                severity: AlertSeverity::Critical,
                process_name: "Crashy".to_string(),
                app_name: None,
                pid: None,
                count: 2,
                fault_count: 2,
                timestamp: "2026-12-27 10:00:00".to_string(),
                timestamp_epoch: 1_700_000_000,
                report_path: None,
                subsystem: None,
                message: "boom".to_string(),
                recommendation: Recommendation {
                    id: RecommendationId::CheckCrashLogsAndUpdateApp,
                    title: "Update".to_string(),
                    steps: "Steps".to_string(),
                    command_hint: None,
                },
            }],
            critical_count: 2,
            warning_count: 2,
            diag_reports_scanned: 2,
            unified_log_events_scanned: 10,
            unified_log_window_mins: 10,
            elapsed_ms: 42,
            warnings: Vec::new(),
        };

        state.apply_worker_message(WorkerMessage::MonitorLoaded(Ok(report.clone())));
        assert!(!state.monitor_loading);
        assert_eq!(state.monitor_alert_count(), 4);
        assert!(state.stage_terminate_process_confirmation(0, false).is_err());
        assert!(state.stage_terminate_process_confirmation(2, false).is_err());

        let modal = state.stage_terminate_process_confirmation(1, true).unwrap();
        assert_eq!(modal.mode, ExecutionMode::Permanent);
        assert!(modal.title.contains("强制退出"));
        assert!(modal.summary.contains("4242"));
        assert!(modal.summary.contains("条近期错误/故障日志"));
        assert!(!modal.summary.contains("recent error"));

        state.begin_smart_care(5);
        state.monitor_loading = true;
        state.status_message = "BUSY_SENTINEL".to_string();
        state.apply_worker_message(WorkerMessage::MonitorLoaded(Err(
            "Operation cancelled".to_string(),
        )));
        assert!(state.monitor_loading);
        assert_eq!(state.smart_care_pending, 5);
        assert!(state.error_banner.is_none());

        state.apply_worker_message(WorkerMessage::MonitorLoaded(Ok(report)));
        assert!(!state.monitor_loading);
        assert_eq!(state.smart_care_pending, 4);
        assert_eq!(state.status_message, "BUSY_SENTINEL");
    }
}
