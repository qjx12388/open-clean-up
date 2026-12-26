//! Interactive `ratatui` TUI runtime, RAII terminal restoration guard, and background workers.

mod render;
pub mod state;

pub use state::{AppState, InitialTab, Tab};

use crate::format::format_bytes;
use crossbeam_channel::{Receiver, Sender, unbounded};
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ocu_core::analyzer::{LargeFileQuery, analyze_disk, find_large_old_files};
use ocu_core::apps::{
    authorize_footprint_item, authorize_orphan, enrich_running_processes, find_app_footprint,
    find_orphans, index_installed_apps, prepare_roots_for_footprint, prepare_roots_for_orphans,
    unload_user_launch_agent,
};
use ocu_core::audit::AuditLog;
use ocu_core::config::AppConfig;
use ocu_core::dupes::find_duplicates;
use ocu_core::executor::{ExecutableTarget, ExecutionMode, execute_targets};
use ocu_core::rules::{
    RuleFilter, authorize_candidate, prepare_roots_for_candidates, scan_rules,
};
use ocu_safety::{
    AllowlistScope, DeleteMode, DeleteScope, RelativeNoDotDot, SafetyGate, SafetyTier, ScanEntry,
    VerifiedRootDir,
};
use ocu_sys::fs_ops::fstatat_realdev;
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use state::{
    AppsSubView, ConfirmModal, DupRow, LargeDupesSubView, PendingAction, SmartRow, WorkerEvent,
};
use std::io::{self, Stdout};
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

/// RAII guard ensuring terminal raw mode, alternate screen, and cursor visibility are ALWAYS
/// restored on exit, error, or panic.
struct TerminalGuard {
    terminal: Terminal<CrosstermBackend<Stdout>>,
}

impl TerminalGuard {
    fn init() -> io::Result<Self> {
        enable_raw_mode()?;
        let mut stdout = io::stdout();
        if let Err(err) = execute!(stdout, EnterAlternateScreen) {
            let _ = disable_raw_mode();
            return Err(err);
        }
        let backend = CrosstermBackend::new(stdout);
        match Terminal::new(backend) {
            Ok(terminal) => Ok(Self { terminal }),
            Err(err) => {
                let mut stdout = io::stdout();
                let _ = execute!(stdout, LeaveAlternateScreen);
                let _ = disable_raw_mode();
                Err(err)
            }
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(self.terminal.backend_mut(), LeaveAlternateScreen);
        let _ = self.terminal.show_cursor();
    }
}

fn install_panic_restore_hook() {
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
        prev(info);
    }));
}

fn open_audit_log(config: &AppConfig, home: &std::path::Path) -> Result<AuditLog, String> {
    if config.audit_dir.is_some() {
        Ok(AuditLog::new(config.resolved_audit_dir(home)))
    } else {
        AuditLog::open_default().map_err(|e| format!("failed to open audit log: {e}"))
    }
}

/// Launch the interactive 5-tab `ratatui` TUI event loop.
pub fn run_tui(gate: SafetyGate, config: AppConfig, initial_tab: InitialTab) -> Result<(), String> {
    install_panic_restore_hook();
    let home = gate.roots().home().to_path_buf();
    let gate = Arc::new(RwLock::new(gate));
    let mut state = AppState::new(home.clone(), config, &initial_tab);

    let (tx, rx): (Sender<WorkerEvent>, Receiver<WorkerEvent>) = unbounded();
    let mut guard = TerminalGuard::init().map_err(|e| format!("failed to init terminal: {e}"))?;

    // Kick off initial data load for the landing tab (plus audit list).
    refresh_transactions(&mut state);
    match &initial_tab {
        InitialTab::SmartCleanup => spawn_smart_scan(&mut state, &gate, &tx),
        InitialTab::Analyzer(p) => spawn_disk_analysis(&mut state, &gate, &tx, p.clone()),
    }

    while !state.should_quit {
        // Drain all queued background worker messages without blocking.
        while let Ok(evt) = rx.try_recv() {
            handle_worker_event(&mut state, &gate, evt);
        }

        guard
            .terminal
            .draw(|f| render::draw(f, &state))
            .map_err(|e| format!("terminal render error: {e}"))?;

        if event::poll(Duration::from_millis(60)).map_err(|e| format!("event poll error: {e}"))?
            && let Event::Key(key) = event::read().map_err(|e| format!("event read error: {e}"))?
            && key.kind == KeyEventKind::Press
        {
            handle_key(&mut state, &gate, &tx, key);
        }
    }

    if let Some(cancel) = &state.active_cancel {
        cancel.store(true, Ordering::Relaxed);
    }

    drop(guard);
    Ok(())
}

fn handle_worker_event(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    evt: WorkerEvent,
) {
    match evt {
        WorkerEvent::Progress(p) => {
            state.last_progress = Some(p);
        }
        WorkerEvent::SmartScanDone(res) => {
            state.busy = false;
            state.active_cancel = None;
            state.last_progress = None;
            match res {
                Ok(report) => {
                    state.status_msg = format!(
                        "Smart Scan done in {} ms: {} candidate(s), {} APFS allocated.",
                        report.elapsed_ms,
                        report.candidates.len(),
                        format_bytes(report.total_reclaimable_alloc_bytes)
                    );
                    state.set_smart_report(report);
                }
                Err(msg) => state.status_msg = format!("Smart Scan: {msg}"),
            }
        }
        WorkerEvent::AppsDone(res) => {
            state.busy = false;
            state.active_cancel = None;
            state.last_progress = None;
            match res {
                Ok((apps, orphans, enriched_procs)) => {
                    if let Ok(mut g) = gate.write() {
                        g.set_running_processes(enriched_procs);
                    }
                    state.status_msg = format!(
                        "Indexed {} installed app(s) and {} orphan candidate(s).",
                        apps.len(),
                        orphans.len()
                    );
                    state.apps = apps;
                    state.orphans = orphans;
                    state.apps_cursor = 0;
                    state.orphans_cursor = 0;
                    state.orphans_selected.clear();
                    state.selected_footprint = None;
                }
                Err(msg) => state.status_msg = format!("Apps/Orphans scan: {msg}"),
            }
        }
        WorkerEvent::FootprintDone {
            app_path: _,
            reset_only,
            result,
        } => {
            state.busy = false;
            state.active_cancel = None;
            match result {
                Ok(fp) => {
                    state.status_msg = format!(
                        "{} footprint for {}: {} deletable ({} total).",
                        if reset_only { "Reset" } else { "Uninstall" },
                        fp.app.display_name,
                        format_bytes(fp.deletable_alloc_bytes),
                        format_bytes(fp.total_alloc_bytes)
                    );
                    state.selected_footprint = Some(fp);
                    state.selected_footprint_reset = reset_only;
                }
                Err(msg) => state.status_msg = format!("Footprint failed: {msg}"),
            }
        }
        WorkerEvent::DiskTreeDone(res) => {
            state.busy = false;
            state.active_cancel = None;
            state.last_progress = None;
            match res {
                Ok(tree) => {
                    state.status_msg = format!(
                        "Space Lens ready in {} ms: {} allocated across {} files.",
                        tree.elapsed_ms,
                        format_bytes(tree.root().alloc_bytes),
                        tree.root().file_count
                    );
                    state.analyzer_node_id = 0;
                    state.analyzer_cursor = 0;
                    state.disk_tree = Some(tree);
                }
                Err(msg) => state.status_msg = format!("Disk Analyzer: {msg}"),
            }
        }
        WorkerEvent::LargeDone(res) => {
            state.busy = false;
            state.active_cancel = None;
            state.last_progress = None;
            match res {
                Ok(files) => {
                    state.status_msg = format!("Found {} large/old file(s).", files.len());
                    state.large_files = files;
                    state.large_cursor = 0;
                    state.large_selected.clear();
                }
                Err(msg) => state.status_msg = format!("Large file scan: {msg}"),
            }
        }
        WorkerEvent::DupesDone(res) => {
            state.busy = false;
            state.active_cancel = None;
            state.last_progress = None;
            match res {
                Ok(report) => {
                    state.status_msg = format!(
                        "Found {} duplicate group(s), {} reclaimable.",
                        report.groups.len(),
                        format_bytes(report.total_reclaimable_bytes)
                    );
                    state.dup_report = Some(report);
                    state.dup_selected.clear();
                    state.dup_cursor = 0;
                    state.rebuild_dup_rows();
                }
                Err(msg) => state.status_msg = format!("Duplicate scan: {msg}"),
            }
        }
        WorkerEvent::TxRecordsDone { tx_id, result } => {
            state.busy = false;
            match result {
                Ok(records) => {
                    state.tx_records = records;
                    state.tx_records_for = Some(tx_id.clone());
                    state.status_msg = format!("Loaded {} record(s) for {tx_id}.", state.tx_records.len());
                }
                Err(msg) => state.status_msg = format!("Failed to read {tx_id}: {msg}"),
            }
        }
        WorkerEvent::ExecutionDone { label, result } => {
            state.busy = false;
            state.active_cancel = None;
            match result {
                Ok(rep) => {
                    state.status_msg = format!(
                        "{label}: tx={} | {} item(s), {} | {} error(s).",
                        rep.tx_id,
                        rep.results.len(),
                        format_bytes(rep.reclaimed_alloc_bytes),
                        rep.errors
                    );
                    state.smart_selected.clear();
                    state.orphans_selected.clear();
                    state.large_selected.clear();
                    state.dup_selected.clear();
                    refresh_transactions(state);
                }
                Err(msg) => state.status_msg = format!("{label} failed: {msg}"),
            }
        }
        WorkerEvent::RestoreDone(res) => {
            state.busy = false;
            match res {
                Ok(rep) => {
                    let verb = if rep.dry_run { "Dry-run restore" } else { "Restore" };
                    state.status_msg = format!(
                        "{verb} {}: {} restored, {} skipped, {} failed.",
                        rep.tx_id, rep.restored, rep.skipped, rep.failed
                    );
                    if !rep.dry_run {
                        refresh_transactions(state);
                    }
                }
                Err(msg) => state.status_msg = format!("Restore failed: {msg}"),
            }
        }
    }
}

/// Result of pure (non-spawning) key handling, suitable for both the live event loop and tests.
#[derive(Debug)]
pub enum PureKeyOutcome {
    /// Key was not handled by pure state logic (may require I/O or background thread spawn).
    NotHandled,
    /// Key was fully handled by mutating [`AppState`].
    Handled,
    /// Global tab switch occurred; caller should run tab-entry background loads.
    TabChanged,
    /// User explicitly confirmed a staged [`PendingAction`] inside the confirmation modal.
    Confirmed(PendingAction),
}

/// Render a single TUI frame into any `ratatui` backend (including `TestBackend` in tests).
pub fn render_frame(frame: &mut ratatui::Frame<'_>, state: &AppState) {
    render::draw(frame, state);
}

/// Apply all pure, state-only key transitions without spawning background threads or touching disk.
pub fn handle_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    // Ctrl+C always quits cleanly (TerminalGuard Drop restores terminal).
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        state.should_quit = true;
        return PureKeyOutcome::Handled;
    }

    // 1. Confirmation modal captures all keys.
    if state.modal.is_some() {
        return handle_modal_key_pure(state, key);
    }

    // 2. Help overlay closes on ? or Esc.
    if state.show_help {
        if matches!(key.code, KeyCode::Char('?') | KeyCode::Esc | KeyCode::Char('q')) {
            state.show_help = false;
        }
        return PureKeyOutcome::Handled;
    }

    // 3. Text filter input mode inside Large & Dupes tab.
    if state.filter_mode {
        match key.code {
            KeyCode::Esc | KeyCode::Enter => {
                state.filter_mode = false;
                state.rebuild_dup_rows();
                state.large_cursor = 0;
            }
            KeyCode::Backspace => {
                state.filter_text.pop();
                state.rebuild_dup_rows();
                state.large_cursor = 0;
            }
            KeyCode::Char(ch) => {
                state.filter_text.push(ch);
                state.rebuild_dup_rows();
                state.large_cursor = 0;
            }
            _ => {}
        }
        return PureKeyOutcome::Handled;
    }

    // 4. Cancel active background scan via Esc or 'c'.
    if state.busy && matches!(key.code, KeyCode::Esc | KeyCode::Char('c')) {
        if let Some(cancel) = &state.active_cancel {
            cancel.store(true, Ordering::Relaxed);
            state.status_msg = "Cancelling active scan…".to_string();
        }
        return PureKeyOutcome::Handled;
    }

    // 5. Global navigation keys.
    match key.code {
        KeyCode::Char('q') => {
            state.should_quit = true;
            return PureKeyOutcome::Handled;
        }
        KeyCode::Char('?') => {
            state.show_help = true;
            return PureKeyOutcome::Handled;
        }
        KeyCode::Tab => {
            state.tab = state.tab.next();
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::BackTab => {
            state.tab = state.tab.prev();
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('1') => {
            state.tab = Tab::SmartCleanup;
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('2') => {
            state.tab = Tab::AppsOrphans;
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('3') => {
            state.tab = Tab::DiskAnalyzer;
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('4') => {
            state.tab = Tab::LargeDupes;
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('5') => {
            state.tab = Tab::AuditRestore;
            return PureKeyOutcome::TabChanged;
        }
        KeyCode::Char('m') => {
            state.delete_mode = match state.delete_mode {
                DeleteMode::Trash => DeleteMode::Permanent,
                DeleteMode::Permanent => DeleteMode::Trash,
            };
            state.status_msg = match state.delete_mode {
                DeleteMode::Trash => "Delete mode set to MOVE TO TRASH (reversible).".to_string(),
                DeleteMode::Permanent => {
                    "Delete mode set to PERMANENT DELETE (irreversible!).".to_string()
                }
            };
            return PureKeyOutcome::Handled;
        }
        _ => {}
    }

    // 6. Pure tab-specific keys.
    match state.tab {
        Tab::SmartCleanup => handle_smart_key_pure(state, key),
        Tab::AppsOrphans => handle_apps_key_pure(state, key),
        Tab::DiskAnalyzer => handle_analyzer_key_pure(state, key),
        Tab::LargeDupes => handle_large_dupes_key_pure(state, key),
        Tab::AuditRestore => handle_audit_key_pure(state, key),
    }
}

fn handle_key(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    key: KeyEvent,
) {
    match handle_key_pure(state, key) {
        PureKeyOutcome::Handled => return,
        PureKeyOutcome::TabChanged => {
            on_tab_entered(state, gate, tx);
            return;
        }
        PureKeyOutcome::Confirmed(action) => {
            spawn_confirmed_action(state, gate, tx, action);
            return;
        }
        PureKeyOutcome::NotHandled => {}
    }

    // Remaining keys require I/O, SafetyGate authorization, or background worker spawning.
    match state.tab {
        Tab::SmartCleanup if key.code == KeyCode::Char('s') && !state.busy => {
            spawn_smart_scan(state, gate, tx);
        }
        Tab::AppsOrphans => handle_apps_key_io(state, gate, tx, key),
        Tab::DiskAnalyzer => handle_analyzer_key_io(state, gate, tx, key),
        Tab::LargeDupes if key.code == KeyCode::Char('s') && !state.busy => match state.ld_subview {
            LargeDupesSubView::Large => spawn_large_scan(state, gate, tx),
            LargeDupesSubView::Dupes => spawn_dupes_scan(state, gate, tx),
        },
        Tab::AuditRestore => handle_audit_key_io(state, gate, tx, key),
        _ => {}
    }
}

fn on_tab_entered(state: &mut AppState, gate: &Arc<RwLock<SafetyGate>>, tx: &Sender<WorkerEvent>) {
    match state.tab {
        Tab::AuditRestore => refresh_transactions(state),
        Tab::AppsOrphans if state.apps.is_empty() && !state.busy => {
            spawn_apps_and_orphans_scan(state, gate, tx);
        }
        Tab::DiskAnalyzer if state.disk_tree.is_none() && !state.busy => {
            spawn_disk_analysis(state, gate, tx, state.analyzer_root_path.clone());
        }
        _ => {}
    }
}

fn handle_modal_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Esc | KeyCode::Char('n') | KeyCode::Char('N') => {
            state.modal = None;
            state.status_msg = "Cancelled. No files were modified.".to_string();
        }
        KeyCode::Left
        | KeyCode::Right
        | KeyCode::Tab
        | KeyCode::BackTab
        | KeyCode::Char('h')
        | KeyCode::Char('l') => {
            if let Some(m) = &mut state.modal {
                m.focus_confirm = !m.focus_confirm;
            }
        }
        KeyCode::Char('m') => {
            if let Some(m) = &mut state.modal
                && let Err(msg) = m.action.toggle_mode()
            {
                state.status_msg = msg.to_string();
            }
        }
        KeyCode::Char('y') | KeyCode::Char('Y') => {
            if let Some(m) = state.modal.take() {
                return PureKeyOutcome::Confirmed(m.action);
            }
        }
        KeyCode::Enter => {
            if let Some(m) = state.modal.take() {
                if m.focus_confirm {
                    return PureKeyOutcome::Confirmed(m.action);
                }
                state.status_msg = "Cancelled. No files were modified.".to_string();
            }
        }
        _ => {}
    }
    PureKeyOutcome::Handled
}

fn handle_smart_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if state.smart_cursor + 1 < state.smart_rows.len() {
                state.smart_cursor += 1;
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.smart_cursor = state.smart_cursor.saturating_sub(1);
            PureKeyOutcome::Handled
        }
        KeyCode::Char(' ') => {
            if let Some(SmartRow::Candidate(idx)) = state.smart_rows.get(state.smart_cursor).copied()
            {
                let perm_only = state
                    .smart_report
                    .as_ref()
                    .and_then(|r| r.candidates.get(idx))
                    .is_some_and(|c| c.permanent_only);
                if perm_only && state.delete_mode == DeleteMode::Trash {
                    state.status_msg =
                        "Item requires PERMANENT mode (press 'm' to toggle Trash/Permanent)."
                            .to_string();
                } else if !state.smart_selected.remove(&idx) {
                    state.smart_selected.insert(idx);
                }
            } else {
                state.status_msg =
                    "INFO/Manual items are read-only and cannot be selected.".to_string();
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char('a') | KeyCode::Enter if !state.busy => {
            let Some(report) = &state.smart_report else {
                return PureKeyOutcome::Handled;
            };
            let mut items: Vec<_> = state
                .smart_selected
                .iter()
                .filter_map(|&idx| report.candidates.get(idx).cloned())
                .collect();
            if items.is_empty() {
                if let Some(c) = state.current_smart_candidate() {
                    items.push(c.clone());
                } else {
                    state.status_msg =
                        "Select one or more cleanable candidates first (Space).".to_string();
                    return PureKeyOutcome::Handled;
                }
            }
            if state.delete_mode == DeleteMode::Trash && items.iter().any(|c| c.permanent_only) {
                state.status_msg =
                    "Selection includes permanent-only item(s); press 'm' to switch to PERMANENT or deselect them."
                        .to_string();
                return PureKeyOutcome::Handled;
            }
            state.modal = Some(ConfirmModal {
                action: PendingAction::CleanCandidates {
                    items,
                    mode: state.delete_mode,
                },
                focus_confirm: false, // Default focus strictly on Cancel!
                local_snapshot_count: state.local_snapshot_count(),
            });
            PureKeyOutcome::Handled
        }
        _ => PureKeyOutcome::NotHandled,
    }
}

fn handle_apps_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Char('t') => {
            state.apps_subview = match state.apps_subview {
                AppsSubView::Apps => AppsSubView::Orphans,
                AppsSubView::Orphans => AppsSubView::Apps,
            };
            PureKeyOutcome::Handled
        }
        KeyCode::Down | KeyCode::Char('j') => {
            match state.apps_subview {
                AppsSubView::Apps => {
                    if state.apps_cursor + 1 < state.apps.len() {
                        state.apps_cursor += 1;
                        state.selected_footprint = None;
                    }
                }
                AppsSubView::Orphans => {
                    if state.orphans_cursor + 1 < state.orphans.len() {
                        state.orphans_cursor += 1;
                    }
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Up | KeyCode::Char('k') => {
            match state.apps_subview {
                AppsSubView::Apps => {
                    state.apps_cursor = state.apps_cursor.saturating_sub(1);
                    state.selected_footprint = None;
                }
                AppsSubView::Orphans => {
                    state.orphans_cursor = state.orphans_cursor.saturating_sub(1);
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char('u') | KeyCode::Char('R')
            if state.apps_subview == AppsSubView::Apps && !state.busy =>
        {
            let reset_only = key.code == KeyCode::Char('R');
            if let Some(fp) = &state.selected_footprint
                && state.selected_footprint_reset == reset_only
            {
                if fp.app.is_running {
                    state.status_msg =
                        format!("Quit {} before uninstalling/resetting.", fp.app.display_name);
                    return PureKeyOutcome::Handled;
                }
                state.modal = Some(ConfirmModal {
                    action: PendingAction::UninstallApp {
                        footprint: Box::new(fp.clone()),
                        reset_only,
                        mode: state.delete_mode,
                    },
                    focus_confirm: false,
                    local_snapshot_count: state.local_snapshot_count(),
                });
            } else {
                state.status_msg = if reset_only {
                    "Press 'r' first to preview the Reset footprint.".to_string()
                } else {
                    "Press Enter first to preview the Uninstall footprint.".to_string()
                };
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char(' ') if state.apps_subview == AppsSubView::Orphans => {
            if let Some(o) = state.orphans.get(state.orphans_cursor) {
                if !o.gate_deletable {
                    state.status_msg =
                        "Protected read-only orphan entry (cannot delete via SafetyGate)."
                            .to_string();
                } else if !state.orphans_selected.remove(&state.orphans_cursor) {
                    state.orphans_selected.insert(state.orphans_cursor);
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char('a') | KeyCode::Enter
            if state.apps_subview == AppsSubView::Orphans && !state.busy =>
        {
            let items: Vec<_> = state
                .orphans_selected
                .iter()
                .filter_map(|&idx| state.orphans.get(idx).cloned())
                .filter(|o| o.gate_deletable)
                .collect();
            if items.is_empty() {
                state.status_msg = "Select one or more deletable orphans first (Space).".to_string();
                return PureKeyOutcome::Handled;
            }
            state.modal = Some(ConfirmModal {
                action: PendingAction::RemoveOrphans {
                    items,
                    mode: state.delete_mode,
                },
                focus_confirm: false,
                local_snapshot_count: state.local_snapshot_count(),
            });
            PureKeyOutcome::Handled
        }
        _ => PureKeyOutcome::NotHandled,
    }
}

fn handle_apps_key_io(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Char('s') if !state.busy => spawn_apps_and_orphans_scan(state, gate, tx),
        KeyCode::Enter if state.apps_subview == AppsSubView::Apps && !state.busy => {
            if let Some(app) = state.apps.get(state.apps_cursor).cloned() {
                spawn_footprint(state, gate, tx, app, false);
            }
        }
        KeyCode::Char('r') if state.apps_subview == AppsSubView::Apps && !state.busy => {
            if let Some(app) = state.apps.get(state.apps_cursor).cloned() {
                spawn_footprint(state, gate, tx, app, true);
            }
        }
        _ => {}
    }
}

fn handle_analyzer_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if let Some(tree) = &state.disk_tree {
                let len = tree.children_sorted(state.analyzer_node_id).len();
                if state.analyzer_cursor + 1 < len {
                    state.analyzer_cursor += 1;
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.analyzer_cursor = state.analyzer_cursor.saturating_sub(1);
            PureKeyOutcome::Handled
        }
        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => {
            if let Some(tree) = &state.disk_tree {
                let kids = tree.children_sorted(state.analyzer_node_id);
                if let Some(child) = kids.get(state.analyzer_cursor) {
                    state.analyzer_node_id = child.id;
                    state.analyzer_cursor = 0;
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
            if let Some(tree) = &state.disk_tree
                && let Some(node) = tree.node(state.analyzer_node_id)
                && let Some(parent) = node.parent
            {
                state.analyzer_node_id = parent;
                state.analyzer_cursor = 0;
            }
            PureKeyOutcome::Handled
        }
        _ => PureKeyOutcome::NotHandled,
    }
}

fn handle_analyzer_key_io(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Char('s') if !state.busy => {
            spawn_disk_analysis(state, gate, tx, state.analyzer_root_path.clone());
        }
        KeyCode::Char('o') => {
            if let Some(tree) = &state.disk_tree {
                let kids = tree.children_sorted(state.analyzer_node_id);
                if let Some(child) = kids.get(state.analyzer_cursor) {
                    let path = tree.full_path(child.id);
                    let _ = Command::new("/usr/bin/open").arg("-R").arg(&path).spawn();
                    state.status_msg = format!("Revealed {} in Finder.", path.display());
                }
            }
        }
        KeyCode::Char('d') if !state.busy => {
            let Some(tree) = &state.disk_tree else { return };
            let kids = tree.children_sorted(state.analyzer_node_id);
            let Some(child) = kids.get(state.analyzer_cursor) else { return };
            let target_path = tree.full_path(child.id);
            let alloc = child.alloc_bytes;

            // Pre-check SafetyGate before staging modal so blocked paths show exact reason immediately.
            let check = gate.read().ok().and_then(|g| {
                let parent = target_path.parent()?;
                let name = target_path.file_name()?;
                let root = VerifiedRootDir::open(parent, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string());
                let root = match root {
                    Ok(r) => r,
                    Err(e) => return Some(Err(e)),
                };
                let rel = match RelativeNoDotDot::single(name) {
                    Ok(r) => r,
                    Err(e) => return Some(Err(e.to_string())),
                };
                let st = match fstatat_realdev(root.as_fd(), name) {
                    Ok(s) => s,
                    Err(e) => return Some(Err(e.to_string())),
                };
                let entry = ScanEntry::from_real_stat(rel, &st, 0, None, None);
                Some(
                    g.authorize(
                        &root,
                        entry,
                        DeleteMode::Trash,
                        SafetyTier::Risky,
                        DeleteScope::UserExplicitFile,
                        false,
                    )
                    .map(|_| ())
                    .map_err(|b| b.to_string()),
                )
            });

            match check {
                Some(Ok(())) => {
                    state.modal = Some(ConfirmModal {
                        action: PendingAction::RemoveExplicitPaths {
                            paths: vec![(target_path, alloc)],
                            rule_id: "space-lens".to_string(),
                            mode: DeleteMode::Trash,
                        },
                        focus_confirm: false,
                        local_snapshot_count: state.local_snapshot_count(),
                    });
                }
                Some(Err(reason)) => {
                    state.status_msg = format!("Blocked by SafetyGate: {reason}");
                }
                None => {
                    state.status_msg = "Cannot authorize path.".to_string();
                }
            }
        }
        _ => {}
    }
}

fn handle_large_dupes_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Char('t') => {
            state.ld_subview = match state.ld_subview {
                LargeDupesSubView::Large => LargeDupesSubView::Dupes,
                LargeDupesSubView::Dupes => LargeDupesSubView::Large,
            };
            PureKeyOutcome::Handled
        }
        KeyCode::Char('/') => {
            state.filter_mode = true;
            PureKeyOutcome::Handled
        }
        KeyCode::Down | KeyCode::Char('j') => {
            match state.ld_subview {
                LargeDupesSubView::Large => {
                    let len = state.filtered_large_indices().len();
                    if state.large_cursor + 1 < len {
                        state.large_cursor += 1;
                    }
                }
                LargeDupesSubView::Dupes => {
                    if state.dup_cursor + 1 < state.dup_rows.len() {
                        state.dup_cursor += 1;
                    }
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Up | KeyCode::Char('k') => {
            match state.ld_subview {
                LargeDupesSubView::Large => {
                    state.large_cursor = state.large_cursor.saturating_sub(1);
                }
                LargeDupesSubView::Dupes => state.dup_cursor = state.dup_cursor.saturating_sub(1),
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char(' ') => {
            match state.ld_subview {
                LargeDupesSubView::Large => {
                    let indices = state.filtered_large_indices();
                    if let Some(&idx) = indices.get(state.large_cursor) {
                        let path = state.large_files[idx].path.clone();
                        if !state.large_selected.remove(&path) {
                            state.large_selected.insert(path);
                        }
                    }
                }
                LargeDupesSubView::Dupes => {
                    if let Some(DupRow::File {
                        group_idx,
                        file_idx,
                    }) = state.dup_rows.get(state.dup_cursor).copied()
                    {
                        state.toggle_dup_selection(group_idx, file_idx);
                    }
                }
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Char('a') | KeyCode::Enter if !state.busy => {
            match state.ld_subview {
                LargeDupesSubView::Large => {
                    let paths: Vec<(PathBuf, u64)> = state
                        .large_files
                        .iter()
                        .filter(|f| state.large_selected.contains(&f.path))
                        .map(|f| (f.path.clone(), f.alloc_bytes))
                        .collect();
                    if paths.is_empty() {
                        state.status_msg = "Select one or more files first (Space).".to_string();
                        return PureKeyOutcome::Handled;
                    }
                    state.modal = Some(ConfirmModal {
                        action: PendingAction::RemoveExplicitPaths {
                            paths,
                            rule_id: "large-files".to_string(),
                            mode: state.delete_mode,
                        },
                        focus_confirm: false,
                        local_snapshot_count: state.local_snapshot_count(),
                    });
                }
                LargeDupesSubView::Dupes => {
                    let Some(report) = &state.dup_report else {
                        return PureKeyOutcome::Handled;
                    };
                    let paths: Vec<(PathBuf, u64)> = state
                        .dup_selected
                        .iter()
                        .filter_map(|&(g, f)| {
                            let file = report.groups.get(g)?.files.get(f)?;
                            Some((file.path.clone(), file.alloc_bytes))
                        })
                        .collect();
                    if paths.is_empty() {
                        state.status_msg =
                            "Select duplicate copies first (Space; keeps >=1 per group)."
                                .to_string();
                        return PureKeyOutcome::Handled;
                    }
                    state.modal = Some(ConfirmModal {
                        action: PendingAction::RemoveExplicitPaths {
                            paths,
                            rule_id: "duplicates".to_string(),
                            mode: state.delete_mode,
                        },
                        focus_confirm: false,
                        local_snapshot_count: state.local_snapshot_count(),
                    });
                }
            }
            PureKeyOutcome::Handled
        }
        _ => PureKeyOutcome::NotHandled,
    }
}

fn handle_audit_key_pure(state: &mut AppState, key: KeyEvent) -> PureKeyOutcome {
    match key.code {
        KeyCode::Down | KeyCode::Char('j') => {
            if state.tx_cursor + 1 < state.transactions.len() {
                state.tx_cursor += 1;
                state.tx_records_for = None;
            }
            PureKeyOutcome::Handled
        }
        KeyCode::Up | KeyCode::Char('k') => {
            state.tx_cursor = state.tx_cursor.saturating_sub(1);
            state.tx_records_for = None;
            PureKeyOutcome::Handled
        }
        KeyCode::Char('r') if !state.busy => {
            if let Some(summary) = state.transactions.get(state.tx_cursor) {
                state.modal = Some(ConfirmModal {
                    action: PendingAction::RestoreTx {
                        tx_id: summary.tx_id.clone(),
                        restorable_count: summary.restorable_count,
                    },
                    focus_confirm: false,
                    local_snapshot_count: 0,
                });
            }
            PureKeyOutcome::Handled
        }
        _ => PureKeyOutcome::NotHandled,
    }
}

fn handle_audit_key_io(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    key: KeyEvent,
) {
    match key.code {
        KeyCode::Char('s') => refresh_transactions(state),
        KeyCode::Enter if !state.busy => {
            if let Some(summary) = state.transactions.get(state.tx_cursor) {
                let tx_id = summary.tx_id.clone();
                let cfg = state.config.clone();
                let home = state.home.clone();
                let sender = tx.clone();
                state.busy = true;
                state.busy_label = format!("Loading {tx_id}");
                std::thread::spawn(move || {
                    let res = open_audit_log(&cfg, &home)
                        .and_then(|log| log.read_transaction(&tx_id).map_err(|e| e.to_string()));
                    let _ = sender.send(WorkerEvent::TxRecordsDone { tx_id, result: res });
                });
            }
        }
        KeyCode::Char('v') if !state.busy => {
            if let Some(summary) = state.transactions.get(state.tx_cursor) {
                let tx_id = summary.tx_id.clone();
                let cfg = state.config.clone();
                let home = state.home.clone();
                let gate = Arc::clone(gate);
                let sender = tx.clone();
                state.busy = true;
                state.busy_label = format!("Dry-run restore {tx_id}");
                std::thread::spawn(move || {
                    let res = open_audit_log(&cfg, &home).and_then(|log| {
                        let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                        log.restore_transaction(&tx_id, true, &g)
                            .map_err(|e| e.to_string())
                    });
                    let _ = sender.send(WorkerEvent::RestoreDone(res));
                });
            }
        }
        _ => {}
    }
}

fn refresh_transactions(state: &mut AppState) {
    match open_audit_log(&state.config, &state.home).and_then(|log| {
        log.list_transactions().map_err(|e| e.to_string())
    }) {
        Ok(list) => {
            state.transactions = list;
            if state.tx_cursor >= state.transactions.len() {
                state.tx_cursor = state.transactions.len().saturating_sub(1);
            }
        }
        Err(msg) => {
            state.status_msg = format!("Audit log unavailable: {msg}");
        }
    }
}

fn start_busy(state: &mut AppState, label: impl Into<String>) -> Arc<AtomicBool> {
    let cancel = Arc::new(AtomicBool::new(false));
    state.busy = true;
    state.busy_label = label.into();
    state.last_progress = None;
    state.active_cancel = Some(Arc::clone(&cancel));
    cancel
}

fn make_progress_bridge(tx: &Sender<WorkerEvent>) -> (Sender<ocu_core::scanner::ScanProgress>, std::thread::JoinHandle<()>) {
    let (ptx, prx) = unbounded();
    let out = tx.clone();
    let handle = std::thread::spawn(move || {
        while let Ok(p) = prx.recv() {
            let _ = out.send(WorkerEvent::Progress(p));
        }
    });
    (ptx, handle)
}

fn spawn_smart_scan(state: &mut AppState, gate: &Arc<RwLock<SafetyGate>>, tx: &Sender<WorkerEvent>) {
    let cancel = start_busy(state, "Smart Cleanup Scan");
    let gate = Arc::clone(gate);
    let cfg = state.config.clone();
    let sender = tx.clone();
    std::thread::spawn(move || {
        let (ptx, pbridge) = make_progress_bridge(&sender);
        let filter = RuleFilter {
            categories: Vec::new(),
            rule_ids: Vec::new(),
            max_tier: Some(SafetyTier::Risky),
            include_manual: true,
            include_root_rules: false,
        };
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                scan_rules(&g, g.roots(), &cfg, &filter, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = pbridge.join();
        let _ = sender.send(WorkerEvent::SmartScanDone(res));
    });
}

fn spawn_apps_and_orphans_scan(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
) {
    let cancel = start_busy(state, "Indexing Apps & Orphans");
    let gate = Arc::clone(gate);
    let sender = tx.clone();
    std::thread::spawn(move || {
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                let apps = index_installed_apps(g.roots(), g.running_processes(), &cancel)
                    .map_err(|e| e.to_string())?;
                let mut procs = g.running_processes().clone();
                enrich_running_processes(&mut procs, &apps);
                let orphans = find_orphans(&apps, g.roots(), &g, &procs, &cancel)
                    .map_err(|e| e.to_string())?;
                Ok((apps, orphans, procs))
            });
        let _ = sender.send(WorkerEvent::AppsDone(res));
    });
}

fn spawn_footprint(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    app: ocu_core::apps::InstalledApp,
    reset_only: bool,
) {
    let verb = if reset_only { "Reset" } else { "Uninstall" };
    let cancel = start_busy(state, format!("Computing {verb} footprint for {}", app.display_name));
    let all_apps = state.apps.clone();
    let app_path = app.path.clone();
    let gate = Arc::clone(gate);
    let sender = tx.clone();
    std::thread::spawn(move || {
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                find_app_footprint(&app, &all_apps, g.roots(), &g, reset_only, &cancel)
                    .map_err(|e| e.to_string())
            });
        let _ = sender.send(WorkerEvent::FootprintDone {
            app_path,
            reset_only,
            result: res,
        });
    });
}

fn spawn_disk_analysis(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    target_path: PathBuf,
) {
    state.analyzer_root_path = target_path.clone();
    let cancel = start_busy(state, format!("Analyzing {}", target_path.display()));
    let gate = Arc::clone(gate);
    let sender = tx.clone();
    std::thread::spawn(move || {
        let (ptx, pbridge) = make_progress_bridge(&sender);
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                analyze_disk(&root, &g, &cancel, Some(&ptx)).map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = pbridge.join();
        let _ = sender.send(WorkerEvent::DiskTreeDone(res));
    });
}

fn spawn_large_scan(state: &mut AppState, gate: &Arc<RwLock<SafetyGate>>, tx: &Sender<WorkerEvent>) {
    let target_path = state.analyzer_root_path.clone();
    let min_bytes = state.config.default_min_large_mb.saturating_mul(1024 * 1024);
    let older_than_days = (state.config.default_old_days > 0).then_some(state.config.default_old_days);
    let cancel = start_busy(state, format!("Scanning large files in {}", target_path.display()));
    let gate = Arc::clone(gate);
    let sender = tx.clone();
    std::thread::spawn(move || {
        let (ptx, pbridge) = make_progress_bridge(&sender);
        let query = LargeFileQuery {
            min_bytes,
            older_than_days,
            limit: 200,
        };
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                find_large_old_files(&root, &g, &query, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = pbridge.join();
        let _ = sender.send(WorkerEvent::LargeDone(res));
    });
}

fn spawn_dupes_scan(state: &mut AppState, gate: &Arc<RwLock<SafetyGate>>, tx: &Sender<WorkerEvent>) {
    let target_path = state.analyzer_root_path.clone();
    let cancel = start_busy(state, format!("Scanning duplicates in {}", target_path.display()));
    let gate = Arc::clone(gate);
    let sender = tx.clone();
    std::thread::spawn(move || {
        let (ptx, pbridge) = make_progress_bridge(&sender);
        let res = gate
            .read()
            .map_err(|_| "gate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                find_duplicates(&root, &g, 1024 * 1024, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = pbridge.join();
        let _ = sender.send(WorkerEvent::DupesDone(res));
    });
}

fn spawn_confirmed_action(
    state: &mut AppState,
    gate: &Arc<RwLock<SafetyGate>>,
    tx: &Sender<WorkerEvent>,
    action: PendingAction,
) {
    let cancel = start_busy(state, action.title());
    let gate = Arc::clone(gate);
    let cfg = state.config.clone();
    let home = state.home.clone();
    let sender = tx.clone();

    std::thread::spawn(move || match action {
        PendingAction::RestoreTx { tx_id, .. } => {
            let res = open_audit_log(&cfg, &home).and_then(|log| {
                let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                log.restore_transaction(&tx_id, false, &g)
                    .map_err(|e| e.to_string())
            });
            let _ = sender.send(WorkerEvent::RestoreDone(res));
        }
        PendingAction::CleanCandidates { items, mode } => {
            let exec_mode = exec_mode_from(mode);
            let res = open_audit_log(&cfg, &home).and_then(|log| {
                let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                let (cache, _) = prepare_roots_for_candidates(&items, &g);
                let mut targets = Vec::new();
                for c in &items {
                    if let Ok(permit) = authorize_candidate(&cache, c, &g, mode) {
                        targets.push(
                            ExecutableTarget::new(permit, c.rule_id.clone(), c.chmod_readonly)
                                .with_estimated_alloc_bytes(c.alloc_bytes),
                        );
                    }
                }
                execute_targets(&targets, exec_mode, &g, Some(&log), &cancel)
                    .map_err(|e| e.to_string())
            });
            let _ = sender.send(WorkerEvent::ExecutionDone {
                label: "Cleanup".to_string(),
                result: res,
            });
        }
        PendingAction::UninstallApp {
            footprint,
            reset_only,
            mode,
        } => {
            let exec_mode = exec_mode_from(mode);
            let label = if reset_only { "Reset" } else { "Uninstall" }.to_string();
            let res = open_audit_log(&cfg, &home).and_then(|log| {
                let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                let (cache, _) = prepare_roots_for_footprint(&footprint, &g);
                let mut targets = Vec::new();
                let mut launch_agents = Vec::new();
                for item in &footprint.items {
                    if item.tier == SafetyTier::Manual
                        || item.tier == SafetyTier::Blocked
                        || (item.requires_root && ocu_sys::fs_ops::current_uid() != 0)
                    {
                        continue;
                    }
                    if let Ok(permit) = authorize_footprint_item(&cache, item, &g, mode) {
                        if item.is_launch_agent && !item.requires_root {
                            launch_agents.push(item.path.clone());
                        }
                        targets.push(
                            ExecutableTarget::new(permit, format!("{label}:{}", footprint.app.name), false)
                                .with_estimated_alloc_bytes(item.alloc_bytes),
                        );
                    }
                }
                for plist in &launch_agents {
                    let _ = unload_user_launch_agent(plist);
                }
                execute_targets(&targets, exec_mode, &g, Some(&log), &cancel)
                    .map_err(|e| e.to_string())
            });
            let _ = sender.send(WorkerEvent::ExecutionDone { label, result: res });
        }
        PendingAction::RemoveOrphans { items, mode } => {
            let exec_mode = exec_mode_from(mode);
            let res = open_audit_log(&cfg, &home).and_then(|log| {
                let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                let (cache, _) = prepare_roots_for_orphans(&items, &g);
                let mut targets = Vec::new();
                for o in &items {
                    if let Ok(permit) = authorize_orphan(&cache, o, &g, mode) {
                        targets.push(
                            ExecutableTarget::new(permit, format!("orphan:{}", o.identifier), false)
                                .with_estimated_alloc_bytes(o.alloc_bytes),
                        );
                    }
                }
                execute_targets(&targets, exec_mode, &g, Some(&log), &cancel)
                    .map_err(|e| e.to_string())
            });
            let _ = sender.send(WorkerEvent::ExecutionDone {
                label: "Orphans".to_string(),
                result: res,
            });
        }
        PendingAction::RemoveExplicitPaths {
            paths,
            rule_id,
            mode,
        } => {
            let exec_mode = exec_mode_from(mode);
            let res = open_audit_log(&cfg, &home).and_then(|log| {
                let g = gate.read().map_err(|_| "gate lock poisoned".to_string())?;
                // Keep opened VerifiedRootDirs alive in a Vec/Map while permits borrow them.
                let mut root_map: std::collections::HashMap<PathBuf, VerifiedRootDir> =
                    std::collections::HashMap::new();
                let mut meta: Vec<(PathBuf, std::ffi::OsString, u64)> = Vec::new();
                for (path, alloc) in &paths {
                    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                        continue;
                    };
                    if !root_map.contains_key(parent)
                        && let Ok(vr) = VerifiedRootDir::open(parent, AllowlistScope::UserAnalysisRoot, &g)
                    {
                        root_map.insert(parent.to_path_buf(), vr);
                    }
                    if root_map.contains_key(parent) {
                        meta.push((parent.to_path_buf(), name.to_os_string(), *alloc));
                    }
                }

                let mut targets = Vec::new();
                for (parent, name, alloc) in &meta {
                    let Some(root) = root_map.get(parent) else { continue };
                    let Ok(rel) = RelativeNoDotDot::single(name) else { continue };
                    let Ok(st) = fstatat_realdev(root.as_fd(), name) else { continue };
                    let entry = ScanEntry::from_real_stat(rel, &st, 0, None, None);
                    if let Ok(permit) = g.authorize(
                        root,
                        entry,
                        mode,
                        SafetyTier::Risky,
                        DeleteScope::UserExplicitFile,
                        false,
                    ) {
                        targets.push(
                            ExecutableTarget::new(permit, rule_id.clone(), false)
                                .with_estimated_alloc_bytes(*alloc),
                        );
                    }
                }
                execute_targets(&targets, exec_mode, &g, Some(&log), &cancel)
                    .map_err(|e| e.to_string())
            });
            let _ = sender.send(WorkerEvent::ExecutionDone {
                label: rule_id,
                result: res,
            });
        }
    });
}

fn exec_mode_from(mode: DeleteMode) -> ExecutionMode {
    match mode {
        DeleteMode::Trash => ExecutionMode::Trash,
        DeleteMode::Permanent => ExecutionMode::Permanent,
    }
}
