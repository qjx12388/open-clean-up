//! Non-blocking background scan, execution, audit restore, and diagnostics workers for `ocu-gui`.
//!
//! Safety guarantees:
//! - Every filesystem mutation passes strictly through `ocu_safety::SafetyGate::authorize()` ->
//!   `DeletionPermit` -> `ocu_core::executor::execute_targets`.
//! - `permanent_only` rules are honestly skipped when `ExecutionMode::Trash` is active (never
//!   silently escalated to permanent deletion).
//! - `unload_user_launch_agent` is called ONLY for authorized non-root `LaunchAgents` during
//!   real (`!DryRun`) app uninstall/reset execution.
//! - Duplicate deletions enforce `>= 1` kept copy per group AND `SafetyGate::check_duplicate_pair`
//!   even inside the worker thread (defense in depth).
//! - `AuditLog` always honors `AppConfig::resolved_audit_dir`.

use crate::state::NavSection;
use crossbeam_channel::{Sender, unbounded};
use ocu_core::analyzer::{DiskTree, FileCandidate, LargeFileQuery, analyze_disk, find_large_old_files};
use ocu_core::apps::{
    AppFootprint, FootprintKind, InstalledApp, OrphanEntry, authorize_footprint_item,
    authorize_orphan, enrich_running_processes, find_app_footprint, find_orphans,
    index_installed_apps, prepare_roots_for_footprint, prepare_roots_for_orphans,
    unload_user_launch_agent,
};
use ocu_core::audit::{AuditLog, AuditRecord, RestoreReport, TransactionSummary};
use ocu_core::config::AppConfig;
use ocu_core::dupes::{DuplicateGroup, DuplicateReport, find_duplicates};
use ocu_core::executor::{ExecutableTarget, ExecutionMode, ExecutionReport, execute_targets};
use ocu_core::maintenance::{
    DoctorReport, LaunchAgentItem, MaintenanceAction, MaintenanceResult, list_launch_agents,
    run_doctor, run_maintenance, toggle_user_launch_agent,
};
use ocu_core::monitor::{MonitorConfig, MonitorReport, run_monitor, terminate_user_process};
use ocu_core::rules::{
    RuleFilter, ScanCandidate, ScanReport, authorize_candidate, prepare_roots_for_candidates,
    scan_rules,
};
use ocu_core::scanner::ScanProgress;
use ocu_safety::{
    AllowlistScope, DeleteMode, DeleteScope, PolicyRoots, RelativeNoDotDot, SafetyGate,
    SafetyTier, ScanEntry, VerifiedRootDir,
};
use ocu_sys::fs_ops::{current_uid, fstatat_realdev};
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

/// Messages streamed from background worker threads back to the GPUI thread.
#[derive(Debug)]
pub enum WorkerMessage {
    Progress(ScanProgress),
    SmartScanDone(Result<ScanReport, String>),
    AppsLoaded(Result<(Vec<InstalledApp>, Vec<OrphanEntry>), String>),
    FootprintLoaded {
        app_path: PathBuf,
        reset_only: bool,
        result: Result<AppFootprint, String>,
    },
    DiskAnalyzed(Result<DiskTree, String>),
    LargeFilesDone(Result<Vec<FileCandidate>, String>),
    DupesDone(Result<DuplicateReport, String>),
    ExecutionDone {
        action_label: String,
        refresh_section: NavSection,
        skipped_permanent_only: usize,
        skipped_blocked: usize,
        result: Result<ExecutionReport, String>,
    },
    TransactionsLoaded(Result<Vec<TransactionSummary>, String>),
    TxRecordsLoaded {
        tx_id: String,
        result: Result<Vec<AuditRecord>, String>,
    },
    RestoreDone(Result<RestoreReport, String>),
    DoctorDone(Result<DoctorReport, String>),
    MaintenanceDone(Result<MaintenanceResult, String>),
    LaunchAgentsLoaded(Result<Vec<LaunchAgentItem>, String>),
    LaunchAgentToggled {
        label: String,
        enable: bool,
        result: Result<String, String>,
    },
    MonitorLoaded(Result<MonitorReport, String>),
    ProcessTerminated {
        pid: i32,
        name: String,
        force: bool,
        result: Result<String, String>,
    },
}

/// Initialize the live-host [`SafetyGate`] wrapped in `Arc<RwLock<_>>` using `config`.
pub fn init_live_safety_gate(
    config: &AppConfig,
) -> Result<(PathBuf, Arc<RwLock<SafetyGate>>), String> {
    let home_raw = std::env::var_os("HOME").ok_or_else(|| "HOME environment variable is not set".to_string())?;
    let home_hint = PathBuf::from(home_raw);
    let extra = config.effective_extra_protected(&[], Some(&home_hint));
    let roots = PolicyRoots::from_live_host(extra).map_err(|e| e.to_string())?;
    let canonical_home = roots.home().to_path_buf();
    let gate = SafetyGate::new(roots).map_err(|e| e.to_string())?;
    Ok((canonical_home, Arc::new(RwLock::new(gate))))
}

/// Cancel any currently active worker token and mint a fresh `Arc<AtomicBool>` cancellation token.
pub fn replace_cancel_token(slot: &mut Option<Arc<AtomicBool>>) -> Arc<AtomicBool> {
    if let Some(prev) = slot.take() {
        prev.store(true, Ordering::Relaxed);
    }
    let next = Arc::new(AtomicBool::new(false));
    *slot = Some(Arc::clone(&next));
    next
}

/// Reveal an existing file or directory in macOS Finder via `/usr/bin/open -R`.
pub fn reveal_in_finder(path: &Path) -> Result<(), String> {
    if std::fs::symlink_metadata(path).is_err() {
        return Err(format!("Path does not exist: {}", path.display()));
    }
    let status = Command::new("/usr/bin/open")
        .arg("-R")
        .arg(path)
        .status()
        .map_err(|e| format!("Failed to spawn /usr/bin/open: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!(
            "/usr/bin/open -R exited with status {:?}",
            status.code()
        ))
    }
}

fn open_audit_log(config: &AppConfig, home: &Path) -> AuditLog {
    AuditLog::new(config.resolved_audit_dir(home))
}

fn make_progress_bridge(
    tx: &Sender<WorkerMessage>,
) -> (Sender<ScanProgress>, thread::JoinHandle<()>) {
    let (ptx, prx) = unbounded();
    let out = tx.clone();
    let handle = thread::spawn(move || {
        while let Ok(progress) = prx.recv() {
            let _ = out.send(WorkerMessage::Progress(progress));
        }
    });
    (ptx, handle)
}

const fn delete_mode_for_execution(mode: ExecutionMode) -> DeleteMode {
    match mode {
        ExecutionMode::DryRun | ExecutionMode::Trash => DeleteMode::Trash,
        ExecutionMode::Permanent => DeleteMode::Permanent,
    }
}

/// Spawn a non-blocking Smart Cleanup scan covering `Safe`, `Moderate`, `Risky`, and `Manual`
/// rules so client-side category/tier filtering in `GuiState` is instantaneous.
pub fn spawn_smart_scan(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let (ptx, bridge) = make_progress_bridge(&tx);
        let filter = RuleFilter {
            categories: Vec::new(),
            rule_ids: Vec::new(),
            max_tier: Some(SafetyTier::Risky),
            include_manual: true,
            include_root_rules: false,
        };
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                scan_rules(&g, g.roots(), &config, &filter, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = bridge.join();
        let _ = tx.send(WorkerMessage::SmartScanDone(res));
    });
}

/// Spawn a non-blocking worker that indexes installed `.app` bundles, enriches `SafetyGate`'s
/// running-process snapshot with binary-plist bundle IDs, and discovers orphaned leftovers.
pub fn spawn_load_apps_and_orphans(
    gate: Arc<RwLock<SafetyGate>>,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let step1 = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let apps = index_installed_apps(g.roots(), g.running_processes(), &cancel)
                    .map_err(|e| e.to_string())?;
                let mut procs = g.running_processes().clone();
                enrich_running_processes(&mut procs, &apps);
                Ok((apps, procs))
            });

        let res = step1.and_then(|(apps, procs)| {
            if let Ok(mut g) = gate.write() {
                g.set_running_processes(procs.clone());
            }
            let g = gate
                .read()
                .map_err(|_| "SafetyGate lock poisoned".to_string())?;
            let orphans = find_orphans(&apps, g.roots(), &g, &procs, &cancel)
                .map_err(|e| e.to_string())?;
            Ok((apps, orphans))
        });

        let _ = tx.send(WorkerMessage::AppsLoaded(res));
    });
}

/// Spawn a non-blocking worker to compute the full macOS disk footprint for `app`.
pub fn spawn_load_footprint(
    gate: Arc<RwLock<SafetyGate>>,
    app: InstalledApp,
    all_apps: Vec<InstalledApp>,
    reset_only: bool,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    let app_path = app.path.clone();
    thread::spawn(move || {
        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                find_app_footprint(&app, &all_apps, g.roots(), &g, reset_only, &cancel)
                    .map_err(|e| e.to_string())
            });
        let _ = tx.send(WorkerMessage::FootprintLoaded {
            app_path,
            reset_only,
            result,
        });
    });
}

/// Spawn a non-blocking Space Lens APFS disk tree analysis anchored at `root_path`.
pub fn spawn_analyze_disk(
    gate: Arc<RwLock<SafetyGate>>,
    root_path: PathBuf,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let (ptx, bridge) = make_progress_bridge(&tx);
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&root_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                analyze_disk(&root, &g, &cancel, Some(&ptx)).map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = bridge.join();
        let _ = tx.send(WorkerMessage::DiskAnalyzed(res));
    });
}

/// Spawn a non-blocking Top-K large & old files scan anchored at `root_path`.
pub fn spawn_large_files_scan(
    gate: Arc<RwLock<SafetyGate>>,
    root_path: PathBuf,
    min_mb: u64,
    older_than_days: Option<u64>,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let (ptx, bridge) = make_progress_bridge(&tx);
        let query = LargeFileQuery {
            min_bytes: min_mb.max(1).saturating_mul(1024 * 1024),
            older_than_days,
            limit: 250,
        };
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&root_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                find_large_old_files(&root, &g, &query, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = bridge.join();
        let _ = tx.send(WorkerMessage::LargeFilesDone(res));
    });
}

/// Spawn a non-blocking 4-stage APFS-aware BLAKE3 duplicate file scan anchored at `root_path`.
pub fn spawn_dupes_scan(
    gate: Arc<RwLock<SafetyGate>>,
    root_path: PathBuf,
    min_mb: u64,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let (ptx, bridge) = make_progress_bridge(&tx);
        let min_bytes = min_mb.max(1).saturating_mul(1024 * 1024);
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let root = VerifiedRootDir::open(&root_path, AllowlistScope::UserAnalysisRoot, &g)
                    .map_err(|e| e.to_string())?;
                find_duplicates(&root, &g, min_bytes, &cancel, Some(&ptx))
                    .map_err(|e| e.to_string())
            });
        drop(ptx);
        let _ = bridge.join();
        let _ = tx.send(WorkerMessage::DupesDone(res));
    });
}

/// Authorize and execute selected Smart Cleanup candidates through `SafetyGate` -> `execute_targets`.
///
/// In `ExecutionMode::Trash`, candidates marked `permanent_only` are honestly skipped and reported
/// in `WorkerMessage::ExecutionDone::skipped_permanent_only` (never silently upgraded to Permanent).
pub fn spawn_execute_smart_cleanup(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    candidates: Vec<ScanCandidate>,
    mode: ExecutionMode,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let audit_log = open_audit_log(&config, &home);
        let mut skipped_permanent_only = 0usize;
        let mut skipped_blocked = 0usize;

        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let eligible: Vec<&ScanCandidate> = candidates
                    .iter()
                    .filter(|c| {
                        if mode == ExecutionMode::Trash && c.permanent_only {
                            skipped_permanent_only += 1;
                            return false;
                        }
                        true
                    })
                    .collect();

                let owned_eligible: Vec<ScanCandidate> =
                    eligible.into_iter().cloned().collect();
                let (cache, _) = prepare_roots_for_candidates(&owned_eligible, &g);

                let mut targets = Vec::with_capacity(owned_eligible.len());
                for c in &owned_eligible {
                    let permit_mode = match mode {
                        ExecutionMode::DryRun => {
                            if c.permanent_only {
                                DeleteMode::Permanent
                            } else {
                                DeleteMode::Trash
                            }
                        }
                        ExecutionMode::Trash => DeleteMode::Trash,
                        ExecutionMode::Permanent => DeleteMode::Permanent,
                    };
                    match authorize_candidate(&cache, c, &g, permit_mode) {
                        Ok(permit) => targets.push(
                            ExecutableTarget::new(permit, c.rule_id.clone(), c.chmod_readonly)
                                .with_estimated_alloc_bytes(c.alloc_bytes),
                        ),
                        Err(_) => skipped_blocked += 1,
                    }
                }
                execute_targets(&targets, mode, &g, Some(&audit_log), &cancel)
                    .map_err(|e| e.to_string())
            });

        let _ = tx.send(WorkerMessage::ExecutionDone {
            action_label: "Smart Cleanup".to_string(),
            refresh_section: NavSection::Cleanup,
            skipped_permanent_only,
            skipped_blocked,
            result,
        });
    });
}

/// Authorize and execute an application uninstall or reset through `SafetyGate` -> `execute_targets`.
///
/// Calls [`unload_user_launch_agent`] ONLY on authorized non-root `LaunchAgents` and ONLY when
/// `mode != ExecutionMode::DryRun`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_execute_uninstall_app(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    footprint: AppFootprint,
    reset_only: bool,
    mode: ExecutionMode,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let audit_log = open_audit_log(&config, &home);
        let del_mode = delete_mode_for_execution(mode);
        let action_label = if reset_only {
            format!("Reset {}", footprint.app.display_name)
        } else {
            format!("Uninstall {}", footprint.app.display_name)
        };
        let mut skipped_blocked = 0usize;

        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let uid = current_uid();
                let (cache, _) = prepare_roots_for_footprint(&footprint, &g);
                let mut targets = Vec::new();
                let mut authorized_launch_agents = Vec::new();
                let rule_prefix = if reset_only { "reset" } else { "uninstall" };

                for item in &footprint.items {
                    if item.tier == SafetyTier::Manual
                        || item.tier == SafetyTier::Blocked
                        || (reset_only && item.kind == FootprintKind::AppBundle)
                        || (item.requires_root && uid != 0)
                    {
                        continue;
                    }
                    match authorize_footprint_item(&cache, item, &g, del_mode) {
                        Ok(permit) => {
                            if item.is_launch_agent && !item.requires_root {
                                authorized_launch_agents.push(item.path.clone());
                            }
                            targets.push(
                                ExecutableTarget::new(
                                    permit,
                                    format!("{rule_prefix}:{}", footprint.app.name),
                                    false,
                                )
                                .with_estimated_alloc_bytes(item.alloc_bytes),
                            );
                        }
                        Err(_) => skipped_blocked += 1,
                    }
                }

                // Unload user LaunchAgents ONLY after authorization succeeds and never in DryRun.
                if mode != ExecutionMode::DryRun {
                    for plist in &authorized_launch_agents {
                        let _ = unload_user_launch_agent(plist);
                    }
                }

                execute_targets(&targets, mode, &g, Some(&audit_log), &cancel)
                    .map_err(|e| e.to_string())
            });

        let _ = tx.send(WorkerMessage::ExecutionDone {
            action_label,
            refresh_section: NavSection::Applications,
            skipped_permanent_only: 0,
            skipped_blocked,
            result,
        });
    });
}

/// Authorize and remove selected orphaned leftovers through `SafetyGate` -> `execute_targets`.
pub fn spawn_execute_clean_orphans(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    orphans: Vec<OrphanEntry>,
    mode: ExecutionMode,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let audit_log = open_audit_log(&config, &home);
        let del_mode = delete_mode_for_execution(mode);
        let mut skipped_blocked = 0usize;

        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let (cache, _) = prepare_roots_for_orphans(&orphans, &g);
                let mut targets = Vec::with_capacity(orphans.len());
                for orphan in &orphans {
                    match authorize_orphan(&cache, orphan, &g, del_mode) {
                        Ok(permit) => targets.push(
                            ExecutableTarget::new(
                                permit,
                                format!("orphan:{}", orphan.identifier),
                                false,
                            )
                            .with_estimated_alloc_bytes(orphan.alloc_bytes),
                        ),
                        Err(_) => skipped_blocked += 1,
                    }
                }
                execute_targets(&targets, mode, &g, Some(&audit_log), &cancel)
                    .map_err(|e| e.to_string())
            });

        let _ = tx.send(WorkerMessage::ExecutionDone {
            action_label: "Clean Orphans".to_string(),
            refresh_section: NavSection::Applications,
            skipped_permanent_only: 0,
            skipped_blocked,
            result,
        });
    });
}

/// Authorize and remove explicit user-selected paths (Space Lens directories or Large Files)
/// strictly through `VerifiedRootDir(UserAnalysisRoot)` -> `SafetyGate::authorize` -> `execute_targets`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_execute_explicit_paths(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    paths: Vec<(PathBuf, u64)>,
    rule_id: String,
    action_label: String,
    refresh_section: NavSection,
    mode: ExecutionMode,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let audit_log = open_audit_log(&config, &home);
        let del_mode = delete_mode_for_execution(mode);
        let mut skipped_blocked = 0usize;

        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let mut root_map: HashMap<PathBuf, VerifiedRootDir> = HashMap::new();
                let mut items: Vec<(PathBuf, OsString, u64)> = Vec::with_capacity(paths.len());

                for (path, alloc_bytes) in &paths {
                    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    if !root_map.contains_key(parent) {
                        match VerifiedRootDir::open(parent, AllowlistScope::UserAnalysisRoot, &g) {
                            Ok(vr) => {
                                root_map.insert(parent.to_path_buf(), vr);
                            }
                            Err(_) => {
                                skipped_blocked += 1;
                                continue;
                            }
                        }
                    }
                    items.push((parent.to_path_buf(), name.to_os_string(), *alloc_bytes));
                }

                let mut targets = Vec::with_capacity(items.len());
                for (parent, name, alloc_bytes) in &items {
                    let Some(root) = root_map.get(parent) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let Ok(rel) = RelativeNoDotDot::single(name) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let Ok(st) = fstatat_realdev(root.as_fd(), name) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let entry = ScanEntry::from_real_stat(rel, &st, 0, None, None);
                    match g.authorize(
                        root,
                        entry,
                        del_mode,
                        SafetyTier::Risky,
                        DeleteScope::UserExplicitFile,
                        false,
                    ) {
                        Ok(permit) => targets.push(
                            ExecutableTarget::new(permit, rule_id.clone(), false)
                                .with_estimated_alloc_bytes(*alloc_bytes),
                        ),
                        Err(_) => skipped_blocked += 1,
                    }
                }

                execute_targets(&targets, mode, &g, Some(&audit_log), &cancel)
                    .map_err(|e| e.to_string())
            });

        let _ = tx.send(WorkerMessage::ExecutionDone {
            action_label,
            refresh_section,
            skipped_permanent_only: 0,
            skipped_blocked,
            result,
        });
    });
}

/// Authorize and remove selected duplicate copies with defense-in-depth enforcement of:
/// 1. At least 1 unselected copy remains in every touched [`DuplicateGroup`].
/// 2. [`SafetyGate::check_duplicate_pair`] passes between a kept copy and each selected copy
///    (invariant `I11` same-inode hardlink protection).
/// 3. Every target is re-stat'd beneath a `VerifiedRootDir(UserAnalysisRoot)` and authorized
///    via `SafetyGate::authorize` -> `execute_targets`.
#[allow(clippy::too_many_arguments)]
pub fn spawn_execute_trash_duplicates(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    groups: Vec<DuplicateGroup>,
    selected_pairs: Vec<(usize, usize)>,
    mode: ExecutionMode,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let audit_log = open_audit_log(&config, &home);
        let del_mode = delete_mode_for_execution(mode);
        let mut skipped_blocked = 0usize;

        // Defense-in-depth: validate >= 1 kept copy per group BEFORE touching filesystem.
        let mut by_group: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (g_idx, f_idx) in selected_pairs {
            let list = by_group.entry(g_idx).or_default();
            if !list.contains(&f_idx) {
                list.push(f_idx);
            }
        }

        let mut verified_paths: Vec<(PathBuf, u64)> = Vec::new();
        for (g_idx, sel_indices) in by_group {
            let Some(group) = groups.get(g_idx) else {
                skipped_blocked += sel_indices.len();
                continue;
            };
            if sel_indices.len() >= group.files.len() {
                let _ = tx.send(WorkerMessage::ExecutionDone {
                    action_label: "Remove Duplicates".to_string(),
                    refresh_section: NavSection::MyClutter,
                    skipped_permanent_only: 0,
                    skipped_blocked: sel_indices.len(),
                    result: Err(
                        "Refused: at least 1 copy must be kept in every duplicate group."
                            .to_string(),
                    ),
                });
                return;
            }

            let Some(kept_file) = group
                .files
                .iter()
                .enumerate()
                .find(|(idx, _)| !sel_indices.contains(idx))
                .map(|(_, f)| f)
            else {
                skipped_blocked += sel_indices.len();
                continue;
            };

            for f_idx in sel_indices {
                let Some(cand) = group.files.get(f_idx) else {
                    skipped_blocked += 1;
                    continue;
                };
                if SafetyGate::check_duplicate_pair(&kept_file.scan_entry, &cand.scan_entry).is_err()
                {
                    skipped_blocked += 1;
                    continue;
                }
                verified_paths.push((cand.path.clone(), cand.alloc_bytes));
            }
        }

        let result = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                let mut root_map: HashMap<PathBuf, VerifiedRootDir> = HashMap::new();
                let mut items: Vec<(PathBuf, OsString, u64)> =
                    Vec::with_capacity(verified_paths.len());

                for (path, alloc_bytes) in &verified_paths {
                    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    if !root_map.contains_key(parent) {
                        match VerifiedRootDir::open(parent, AllowlistScope::UserAnalysisRoot, &g) {
                            Ok(vr) => {
                                root_map.insert(parent.to_path_buf(), vr);
                            }
                            Err(_) => {
                                skipped_blocked += 1;
                                continue;
                            }
                        }
                    }
                    items.push((parent.to_path_buf(), name.to_os_string(), *alloc_bytes));
                }

                let mut targets = Vec::with_capacity(items.len());
                for (parent, name, alloc_bytes) in &items {
                    let Some(root) = root_map.get(parent) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let Ok(rel) = RelativeNoDotDot::single(name) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let Ok(st) = fstatat_realdev(root.as_fd(), name) else {
                        skipped_blocked += 1;
                        continue;
                    };
                    let entry = ScanEntry::from_real_stat(rel, &st, 0, None, None);
                    match g.authorize(
                        root,
                        entry,
                        del_mode,
                        SafetyTier::Risky,
                        DeleteScope::UserExplicitFile,
                        false,
                    ) {
                        Ok(permit) => targets.push(
                            ExecutableTarget::new(permit, "duplicates", false)
                                .with_estimated_alloc_bytes(*alloc_bytes),
                        ),
                        Err(_) => skipped_blocked += 1,
                    }
                }

                execute_targets(&targets, mode, &g, Some(&audit_log), &cancel)
                    .map_err(|e| e.to_string())
            });

        let _ = tx.send(WorkerMessage::ExecutionDone {
            action_label: "Remove Duplicates".to_string(),
            refresh_section: NavSection::MyClutter,
            skipped_permanent_only: 0,
            skipped_blocked,
            result,
        });
    });
}

/// Spawn a non-blocking worker to list recorded audit transactions (honoring `config.audit_dir`).
pub fn spawn_load_transactions(
    config: AppConfig,
    home: PathBuf,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let log = open_audit_log(&config, &home);
        let res = log.list_transactions().map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::TransactionsLoaded(res));
    });
}

/// Spawn a non-blocking worker to load all JSONL records for `tx_id`.
pub fn spawn_load_tx_records(
    config: AppConfig,
    home: PathBuf,
    tx_id: String,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let log = open_audit_log(&config, &home);
        let result = log.read_transaction(&tx_id).map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::TxRecordsLoaded { tx_id, result });
    });
}

/// Spawn a non-blocking worker to dry-run or execute a `RENAME_EXCL` transaction restore.
pub fn spawn_restore_transaction(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    home: PathBuf,
    tx_id: String,
    dry_run: bool,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let log = open_audit_log(&config, &home);
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .and_then(|g| {
                log.restore_transaction(&tx_id, dry_run, &g)
                    .map_err(|e| e.to_string())
            });
        let _ = tx.send(WorkerMessage::RestoreDone(res));
    });
}

/// Spawn a strictly read-only macOS host diagnostic (`doctor`) worker.
pub fn spawn_run_doctor(
    gate: Arc<RwLock<SafetyGate>>,
    config: AppConfig,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let res = gate
            .read()
            .map_err(|_| "SafetyGate lock poisoned".to_string())
            .map(|g| run_doctor(g.roots(), &config));
        let _ = tx.send(WorkerMessage::DoctorDone(res));
    });
}

/// Spawn a worker to preview (`apply == false`) or execute (`apply == true`) a maintenance action.
pub fn spawn_run_maintenance(
    action: MaintenanceAction,
    apply: bool,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let res = run_maintenance(action, apply).map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::MaintenanceDone(res));
    });
}

/// Spawn a non-blocking read-only worker to inspect User and Global LaunchAgents.
pub fn spawn_load_launch_agents(home: PathBuf, tx: Sender<WorkerMessage>) {
    thread::spawn(move || {
        let items = list_launch_agents(&home);
        let _ = tx.send(WorkerMessage::LaunchAgentsLoaded(Ok(items)));
    });
}

/// Spawn a non-blocking worker to safely enable/disable a per-user third-party LaunchAgent
/// via fail-closed [`toggle_user_launch_agent`].
pub fn spawn_toggle_launch_agent(
    home: PathBuf,
    label: String,
    plist_path: PathBuf,
    enable: bool,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let result =
            toggle_user_launch_agent(&home, &label, &plist_path, enable).map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::LaunchAgentToggled {
            label,
            enable,
            result,
        });
    });
}

/// Spawn a non-blocking read-only worker to monitor abnormal processes, DiagnosticReports,
/// and Unified Log error/fault bursts.
pub fn spawn_monitor_scan(
    home: PathBuf,
    config: MonitorConfig,
    launch_agent_labels: Vec<String>,
    cancel: Arc<AtomicBool>,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let result = run_monitor(&home, &config, &launch_agent_labels, &cancel)
            .map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::MonitorLoaded(result));
    });
}

/// Spawn a guarded worker to terminate a non-protected user process (`SIGTERM` or `SIGKILL`).
pub fn spawn_terminate_process(
    pid: i32,
    name: String,
    force: bool,
    tx: Sender<WorkerMessage>,
) {
    thread::spawn(move || {
        let result = terminate_user_process(pid, &name, force).map_err(|e| e.to_string());
        let _ = tx.send(WorkerMessage::ProcessTerminated {
            pid,
            name,
            force,
            result,
        });
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use ocu_core::dupes::DuplicateFile;
    use ocu_core::rules::RuleCategory;
    use ocu_safety::RunningProcessSnapshot;
    use std::fs;

    fn make_sandbox() -> (tempfile::TempDir, PathBuf, AppConfig, Arc<RwLock<SafetyGate>>) {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let audit_dir = home.join("custom_audit");
        let cfg = AppConfig {
            audit_dir: Some(audit_dir),
            ..AppConfig::default()
        };
        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        (tmp, home, cfg, Arc::new(RwLock::new(gate)))
    }

    #[test]
    fn test_worker_skips_permanent_only_in_trash_mode_and_uses_custom_audit_dir() {
        let (_tmp, home, cfg, gate) = make_sandbox();
        let cache_root = home.join("Library/Caches");
        fs::create_dir_all(&cache_root).unwrap();
        let file_a = cache_root.join("trashable.tmp");
        let file_b = cache_root.join("perm_only.tmp");
        fs::write(&file_a, vec![0xAAu8; 4096]).unwrap();
        fs::write(&file_b, vec![0xBBu8; 4096]).unwrap();

        let make_cand = |name: &str, perm_only: bool| -> ScanCandidate {
            let g = gate.read().unwrap();
            let root = VerifiedRootDir::open(&cache_root, AllowlistScope::CacheOrLog, &g).unwrap();
            let st = fstatat_realdev(root.as_fd(), Path::new(name).as_os_str()).unwrap();
            let rel = RelativeNoDotDot::single(name).unwrap();
            let se = ScanEntry::from_real_stat(rel.clone(), &st, 0, None, None);
            ScanCandidate {
                rule_id: "test-rule".to_string(),
                rule_name: "Test Rule".to_string(),
                category: RuleCategory::SystemUserJunk,
                tier: SafetyTier::Safe,
                path: cache_root.join(name),
                anchor_root: cache_root.clone(),
                rel_path: rel,
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                alloc_bytes: st.alloc_bytes,
                logical_bytes: st.size,
                file_count: 1,
                running_app_warning: None,
                fda_required: false,
                manual_hint: None,
                chmod_readonly: false,
                permanent_only: perm_only,
                age_secs: None,
                is_broken_plist_or_dangling: false,
                scan_entry: se,
            }
        };

        let cands = vec![
            make_cand("trashable.tmp", false),
            make_cand("perm_only.tmp", true),
        ];

        // DryRun should simulate both without mutating either file.
        let (tx, rx) = unbounded();
        let cancel = Arc::new(AtomicBool::new(false));
        spawn_execute_smart_cleanup(
            Arc::clone(&gate),
            cfg.clone(),
            home.clone(),
            cands.clone(),
            ExecutionMode::DryRun,
            cancel,
            tx,
        );
        match rx.recv().unwrap() {
            WorkerMessage::ExecutionDone {
                skipped_permanent_only,
                result,
                ..
            } => {
                assert_eq!(skipped_permanent_only, 0);
                let rep = result.unwrap();
                assert_eq!(rep.results.len(), 2);
                assert!(file_a.exists() && file_b.exists());
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Trash mode with ONLY permanent_only candidate skips it honestly (zero mutations!).
        let (tx2, rx2) = unbounded();
        let cancel2 = Arc::new(AtomicBool::new(false));
        spawn_execute_smart_cleanup(
            Arc::clone(&gate),
            cfg.clone(),
            home.clone(),
            vec![cands[1].clone()],
            ExecutionMode::Trash,
            cancel2,
            tx2,
        );
        match rx2.recv().unwrap() {
            WorkerMessage::ExecutionDone {
                skipped_permanent_only,
                result,
                ..
            } => {
                assert_eq!(skipped_permanent_only, 1);
                let rep = result.unwrap();
                assert!(rep.results.is_empty());
                assert!(file_b.exists(), "permanent_only file must never be deleted in Trash mode");
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Transactions worker reads from custom audit_dir without error.
        let (tx3, rx3) = unbounded();
        spawn_load_transactions(cfg, home, tx3);
        match rx3.recv().unwrap() {
            WorkerMessage::TransactionsLoaded(Ok(list)) => assert!(list.is_empty()),
            other => panic!("unexpected message: {other:?}"),
        }
    }

    #[test]
    fn test_worker_duplicate_defense_in_depth_refuses_deleting_last_copy() {
        let (_tmp, home, cfg, gate) = make_sandbox();
        let dir = home.join("Files");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("a.bin"), vec![0x11u8; 8192]).unwrap();
        fs::write(dir.join("b.bin"), vec![0x11u8; 8192]).unwrap();

        let make_dup = |name: &str| -> DuplicateFile {
            let g = gate.read().unwrap();
            let root = VerifiedRootDir::open(&dir, AllowlistScope::UserAnalysisRoot, &g).unwrap();
            let st = fstatat_realdev(root.as_fd(), Path::new(name).as_os_str()).unwrap();
            let rel = RelativeNoDotDot::single(name).unwrap();
            let se = ScanEntry::from_real_stat(rel.clone(), &st, 0, None, None);
            DuplicateFile {
                path: dir.join(name),
                rel_path: rel,
                alloc_bytes: st.alloc_bytes,
                logical_bytes: st.size,
                mtime_secs: 1000,
                real_dev: st.real_dev,
                ino: st.ino,
                nlink: u32::from(st.nlink),
                clone_id: 0,
                ext_flags: 0,
                scan_entry: se,
            }
        };

        let group = DuplicateGroup {
            hash: "deadbeef".to_string(),
            size_bytes: 8192,
            reclaimable_bytes: 8192,
            has_shared_clones: false,
            files: vec![make_dup("a.bin"), make_dup("b.bin")],
        };

        // Attempting to select BOTH copies MUST be rejected by worker defense-in-depth!
        let (tx, rx) = unbounded();
        let cancel = Arc::new(AtomicBool::new(false));
        spawn_execute_trash_duplicates(
            Arc::clone(&gate),
            cfg.clone(),
            home.clone(),
            vec![group.clone()],
            vec![(0, 0), (0, 1)],
            ExecutionMode::DryRun,
            cancel,
            tx,
        );
        match rx.recv().unwrap() {
            WorkerMessage::ExecutionDone { result, .. } => {
                assert!(result.is_err(), "worker must refuse deleting all copies in a group");
            }
            other => panic!("unexpected message: {other:?}"),
        }

        // Selecting 1 of 2 copies passes DryRun cleanly via SafetyGate::authorize.
        let (tx2, rx2) = unbounded();
        let cancel2 = Arc::new(AtomicBool::new(false));
        spawn_execute_trash_duplicates(
            gate,
            cfg,
            home,
            vec![group],
            vec![(0, 1)],
            ExecutionMode::DryRun,
            cancel2,
            tx2,
        );
        match rx2.recv().unwrap() {
            WorkerMessage::ExecutionDone {
                skipped_blocked,
                result,
                ..
            } => {
                assert_eq!(skipped_blocked, 0);
                let rep = result.unwrap();
                assert_eq!(rep.results.len(), 1);
                assert_eq!(rep.results[0].path, dir.join("b.bin"));
            }
            other => panic!("unexpected message: {other:?}"),
        }
    }
}
