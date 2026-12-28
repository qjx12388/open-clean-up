//! Non-interactive CLI command handlers for `open-clean-up`.

use crate::cli::{
    AnalyzeArgs, CategoryArg, CleanArgs, DupesArgs, LargeArgs, MaintenanceActionArg,
    MaintenanceArgs, MonitorArgs, OrphansArgs, RestoreArgs, ScanArgs, SnapshotSubcommand,
    SnapshotsArgs, UninstallArgs,
};
use crate::format::{
    ConfirmOutcome, display_path, footprint_kind_label, format_bytes, format_unix_age,
    prompt_confirmation, render_ascii_bar, tier_badge, truncate_middle,
};
use ocu_core::analyzer::{DiskTree, LargeFileQuery, analyze_disk, find_large_old_files};
use ocu_core::apps::{
    authorize_footprint_item, authorize_orphan, enrich_running_processes, find_app_by_query,
    find_app_footprint, find_orphans, index_installed_apps, prepare_roots_for_footprint,
    prepare_roots_for_orphans, unload_user_launch_agent,
};
use ocu_core::audit::AuditLog;
use ocu_core::config::{AppConfig, expand_tilde_with_home};
use ocu_core::dupes::find_duplicates;
use ocu_core::executor::{ExecutableTarget, ExecutionMode, ExecutionReport, execute_targets};
use ocu_core::maintenance::{MaintenanceAction, list_launch_agents, run_doctor, run_maintenance};
use ocu_core::monitor::{AlertSeverity, MonitorConfig, run_monitor};
use ocu_core::rules::{
    RuleFilter, ScanCandidate, ScanReport, authorize_candidate, prepare_roots_for_candidates,
    scan_rules,
};
use ocu_safety::{AllowlistScope, DeleteMode, PolicyRoots, SafetyGate, SafetyTier, VerifiedRootDir};
use ocu_sys::fs_ops::current_uid;
use ocu_sys::snapshots::list_apfs_local_snapshots;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

/// Structured JSON output wrapper for `clean`.
#[derive(Debug, Serialize)]
pub struct CleanJsonOutput {
    pub report: ExecutionReport,
    pub skipped_permanent_only: Vec<SkippedPermanentOnly>,
    pub skipped_running: Vec<ocu_core::rules::SkippedRunning>,
    pub skipped_permission_denied: Vec<ocu_core::rules::SkippedPermission>,
    pub auth_errors: Vec<String>,
    pub local_snapshots: Vec<String>,
    pub aborted: bool,
}

#[derive(Debug, Serialize)]
pub struct SkippedPermanentOnly {
    pub rule_id: String,
    pub path: PathBuf,
    pub alloc_bytes: u64,
    pub reason: String,
}

#[derive(Debug, Serialize)]
struct UninstallJsonOutput {
    app: ocu_core::apps::InstalledApp,
    reset_only: bool,
    shared_group_containers_kept: Vec<PathBuf>,
    manual_items: Vec<ManualFootprintJson>,
    report: ExecutionReport,
    auth_errors: Vec<String>,
    launch_agent_warnings: Vec<String>,
    aborted: bool,
}

#[derive(Debug, Serialize)]
struct ManualFootprintJson {
    path: PathBuf,
    kind: ocu_core::apps::FootprintKind,
    alloc_bytes: u64,
    requires_root: bool,
}

#[derive(Debug, Serialize)]
struct OrphansJsonOutput {
    manual_orphans: Vec<ManualOrphanJson>,
    report: ExecutionReport,
    auth_errors: Vec<String>,
    aborted: bool,
}

#[derive(Debug, Serialize)]
struct ManualOrphanJson {
    identifier: String,
    path: PathBuf,
    location_kind: ocu_core::apps::FootprintKind,
    alloc_bytes: u64,
}

#[derive(Debug, Serialize)]
struct SnapshotsListJson {
    mount: String,
    snapshots: Vec<String>,
}

fn open_audit_log(config: &AppConfig, roots: &PolicyRoots) -> Result<AuditLog, String> {
    if config.audit_dir.is_some() {
        Ok(AuditLog::new(config.resolved_audit_dir(roots.home())))
    } else {
        AuditLog::open_default().map_err(|e| format!("failed to resolve audit directory: {e}"))
    }
}

fn print_json<T: Serialize>(value: &T) -> Result<(), String> {
    let text = serde_json::to_string_pretty(value)
        .map_err(|e| format!("failed to serialize JSON output: {e}"))?;
    let mut out = std::io::stdout().lock();
    writeln!(out, "{text}").map_err(|e| format!("failed to write stdout: {e}"))?;
    Ok(())
}

pub fn resolve_analysis_path(raw: Option<&Path>, home: &Path) -> Result<PathBuf, String> {
    let base = match raw {
        Some(p) => expand_tilde_with_home(p, Some(home)),
        None => home.to_path_buf(),
    };
    let abs = if base.is_absolute() {
        base
    } else {
        std::env::current_dir()
            .map_err(|e| format!("failed to determine current directory: {e}"))?
            .join(base)
    };
    // Strictly read-only analysis commands resolve `.`, `..`, and macOS `/var` -> `/private/var`.
    match std::fs::canonicalize(&abs) {
        Ok(canon) => Ok(canon),
        Err(e) => Err(format!("cannot access path {}: {e}", abs.display())),
    }
}

fn map_categories(cats: &[CategoryArg]) -> Vec<ocu_core::rules::RuleCategory> {
    cats.iter().map(|c| c.to_rule_category()).collect()
}

pub fn cmd_scan(
    args: &ScanArgs,
    gate: &SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    let filter = RuleFilter {
        categories: map_categories(&args.category),
        rule_ids: Vec::new(),
        max_tier: Some(args.tier.max_safety_tier()),
        include_manual: args.include_manual,
        include_root_rules: args.include_root,
    };

    let cancel = AtomicBool::new(false);
    let report = scan_rules(gate, gate.roots(), config, &filter, &cancel, None)
        .map_err(|e| format!("scan failed: {e}"))?;

    if json {
        print_json(&report)?;
        return Ok(0);
    }

    render_scan_report_text(&report, gate.roots().home());
    Ok(0)
}

fn render_scan_report_text(report: &ScanReport, home: &Path) {
    println!(
        "Scan complete in {} ms — {} candidate(s), {} APFS allocated ({} logical)",
        report.elapsed_ms,
        report.candidates.len(),
        format_bytes(report.total_reclaimable_alloc_bytes),
        format_bytes(report.total_reclaimable_logical_bytes),
    );

    if !report.local_snapshots.is_empty() {
        println!(
            "WARNING: {} local APFS snapshot(s) present; reclaimed space may stay Purgeable until snapshots expire or are thinned.",
            report.local_snapshots.len()
        );
    }

    if report.candidates.is_empty() {
        println!("\nNo cleanable items found matching the selected filters.");
    } else {
        println!();
        for c in &report.candidates {
            let perm_note = if c.permanent_only {
                " [requires --permanent]"
            } else {
                ""
            };
            let run_note = c
                .running_app_warning
                .as_deref()
                .map(|w| format!(" [running: {w}]"))
                .unwrap_or_default();
            println!(
                "  [{:<5}] {:>10}  {:<26}  {}{}{}",
                tier_badge(c.tier),
                format_bytes(c.alloc_bytes),
                c.rule_id,
                display_path(&c.path, Some(home)),
                perm_note,
                run_note,
            );
        }
    }

    if !report.manual_items.is_empty() {
        println!("\nManual / Informational Items (read-only, never auto-deleted):");
        for m in &report.manual_items {
            println!(
                "  [INFO ] {:>10}  {:<26}  {}",
                format_bytes(m.alloc_bytes),
                m.rule_id,
                display_path(&m.path, Some(home)),
            );
            if let Some(hint) = &m.command_hint {
                println!("          hint: {hint}");
            }
        }
    }

    if !report.skipped_running.is_empty() {
        println!(
            "\nSkipped {} running app/rule target(s):",
            report.skipped_running.len()
        );
        for s in &report.skipped_running {
            let where_str = s
                .path
                .as_deref()
                .map(|p| format!(" ({})", display_path(p, Some(home))))
                .unwrap_or_default();
            println!("  - {}{}: running {}", s.rule_id, where_str, s.running_app);
        }
    }

    if !report.skipped_permission_denied.is_empty() {
        println!(
            "\nSkipped {} path(s) due to permissions / Full Disk Access:",
            report.skipped_permission_denied.len()
        );
        for p in &report.skipped_permission_denied {
            let fda = if p.fda_hint { " (grant Full Disk Access)" } else { "" };
            println!("  - {}{fda}", display_path(&p.path, Some(home)));
        }
    }
}

pub fn cmd_clean(
    args: &CleanArgs,
    gate: &SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    if args.apply && !args.yes && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!(
            "Refusing to apply changes on non-interactive stdin without --yes. Re-run with --yes to confirm or omit --apply for a dry-run preview."
        );
        return Ok(2);
    }

    // If specific --rule IDs are supplied without an explicit --tier, allow up to Risky so
    // `clean --rule broken-plists` works intuitively; otherwise default strictly to Safe.
    let max_tier = match args.tier {
        Some(t) => t.to_safety_tier(),
        None if !args.rule.is_empty() => SafetyTier::Risky,
        None => SafetyTier::Safe,
    };

    let filter = RuleFilter {
        categories: map_categories(&args.category),
        rule_ids: args.rule.clone(),
        max_tier: Some(max_tier),
        include_manual: false,
        include_root_rules: args.include_root,
    };

    let cancel = AtomicBool::new(false);
    let scan = scan_rules(gate, gate.roots(), config, &filter, &cancel, None)
        .map_err(|e| format!("scan failed: {e}"))?;

    // Handle `permanent_only` candidates honestly: in Trash mode skip and report them rather
    // than silently downgrading to permanent delete or crashing.
    let mut eligible: Vec<ScanCandidate> = Vec::new();
    let mut skipped_permanent_only: Vec<SkippedPermanentOnly> = Vec::new();
    for c in scan.candidates {
        if c.permanent_only && !args.permanent {
            skipped_permanent_only.push(SkippedPermanentOnly {
                rule_id: c.rule_id,
                path: c.path,
                alloc_bytes: c.alloc_bytes,
                reason: "requires --permanent (cannot safely move to Trash)".to_string(),
            });
        } else {
            eligible.push(c);
        }
    }

    let delete_mode = if args.permanent {
        DeleteMode::Permanent
    } else {
        DeleteMode::Trash
    };
    let exec_mode = if !args.apply {
        ExecutionMode::DryRun
    } else if args.permanent {
        ExecutionMode::Permanent
    } else {
        ExecutionMode::Trash
    };

    let total_bytes: u64 = eligible
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes));

    // Confirmation gate when --apply is passed and there is actual work to do.
    if args.apply && !eligible.is_empty() {
        let mode_label = if args.permanent {
            "PERMANENT DELETE (IRREVERSIBLE)"
        } else {
            "MOVE TO TRASH"
        };
        let prompt = format!(
            "{mode_label}: {} item(s), {} APFS allocated?",
            eligible.len(),
            format_bytes(total_bytes)
        );
        match prompt_confirmation(args.yes, &prompt)
            .map_err(|e| format!("failed to read confirmation: {e}"))?
        {
            ConfirmOutcome::Confirmed => {}
            ConfirmOutcome::RefusedNonTty => {
                eprintln!(
                    "Refusing to apply changes on non-interactive stdin without --yes. Re-run with --yes to confirm or omit --apply for a dry-run preview."
                );
                return Ok(2);
            }
            ConfirmOutcome::Declined => {
                if json {
                    let out = CleanJsonOutput {
                        report: empty_execution_report(exec_mode),
                        skipped_permanent_only,
                        skipped_running: scan.skipped_running,
                        skipped_permission_denied: scan.skipped_permission_denied,
                        auth_errors: Vec::new(),
                        local_snapshots: scan.local_snapshots,
                        aborted: true,
                    };
                    print_json(&out)?;
                } else {
                    println!("Aborted. No files were modified.");
                }
                return Ok(0);
            }
        }
    }

    // Prepare VerifiedRootCache and authorize every eligible candidate into a DeletionPermit.
    let (cache, root_errs) = prepare_roots_for_candidates(&eligible, gate);
    let mut auth_errors: Vec<String> = root_errs
        .into_iter()
        .map(|(idx, e)| format!("{}: {e}", eligible[idx].path.display()))
        .collect();

    let mut targets: Vec<ExecutableTarget<'_>> = Vec::with_capacity(eligible.len());
    for cand in &eligible {
        match authorize_candidate(&cache, cand, gate, delete_mode) {
            Ok(permit) => {
                targets.push(
                    ExecutableTarget::new(permit, cand.rule_id.clone(), cand.chmod_readonly)
                        .with_estimated_alloc_bytes(cand.alloc_bytes),
                );
            }
            Err(reason) => {
                auth_errors.push(format!("{}: {reason}", cand.path.display()));
            }
        }
    }

    let audit = if args.apply {
        Some(open_audit_log(config, gate.roots())?)
    } else {
        None
    };

    let report = execute_targets(&targets, exec_mode, gate, audit.as_ref(), &cancel)
        .map_err(|e| format!("execution failed: {e}"))?;

    let had_errors = report.errors > 0;
    if json {
        let out = CleanJsonOutput {
            report,
            skipped_permanent_only,
            skipped_running: scan.skipped_running,
            skipped_permission_denied: scan.skipped_permission_denied,
            auth_errors,
            local_snapshots: scan.local_snapshots,
            aborted: false,
        };
        print_json(&out)?;
    } else {
        render_execution_report_text(
            &report,
            gate.roots().home(),
            &skipped_permanent_only,
            &auth_errors,
            &scan.skipped_running,
            &scan.local_snapshots,
        );
    }

    Ok(if had_errors { 1 } else { 0 })
}

fn empty_execution_report(mode: ExecutionMode) -> ExecutionReport {
    ExecutionReport {
        tx_id: AuditLog::new_tx_id(),
        mode,
        results: Vec::new(),
        reclaimed_alloc_bytes: 0,
        errors: 0,
        capacity_before: None,
        capacity_after: None,
        local_snapshots_warning: None,
        elapsed_ms: 0,
    }
}

fn render_execution_report_text(
    report: &ExecutionReport,
    home: &Path,
    skipped_permanent_only: &[SkippedPermanentOnly],
    auth_errors: &[String],
    skipped_running: &[ocu_core::rules::SkippedRunning],
    local_snapshots: &[String],
) {
    let header = match report.mode {
        ExecutionMode::DryRun => "DRY-RUN PREVIEW (no files modified; pass --apply to execute)",
        ExecutionMode::Trash => "MOVE TO TRASH COMPLETE",
        ExecutionMode::Permanent => "PERMANENT DELETE COMPLETE",
    };
    println!("{header}");
    println!(
        "Transaction: {} | Items: {} | Reclaimed/Previewed: {} | Errors: {} | Elapsed: {} ms",
        report.tx_id,
        report.results.len(),
        format_bytes(report.reclaimed_alloc_bytes),
        report.errors,
        report.elapsed_ms,
    );

    if let Some(warn) = &report.local_snapshots_warning {
        println!("WARNING: {warn}");
    } else if !local_snapshots.is_empty() {
        println!(
            "WARNING: {} APFS local snapshot(s) present; reclaimed space may remain Purgeable.",
            local_snapshots.len()
        );
    }

    if let (Some(before), Some(after)) = (report.capacity_before, report.capacity_after)
        && report.mode != ExecutionMode::DryRun
    {
        println!(
            "Volume free (strict): {} -> {} | Important available: {} -> {}",
            format_bytes(before.strict_free_bytes),
            format_bytes(after.strict_free_bytes),
            format_bytes(before.important_available_bytes),
            format_bytes(after.important_available_bytes),
        );
    }

    if !report.results.is_empty() {
        println!();
        for r in &report.results {
            let err_note = r
                .error
                .as_deref()
                .map(|e| format!(" — {e}"))
                .unwrap_or_default();
            println!(
                "  [{:<9}] {:>10}  {:<26}  {}{}",
                r.outcome.as_str(),
                format_bytes(r.alloc_bytes),
                r.rule_id,
                display_path(&r.path, Some(home)),
                err_note,
            );
        }
    }

    if !skipped_permanent_only.is_empty() {
        println!(
            "\nSkipped {} permanent-only item(s) (require --permanent):",
            skipped_permanent_only.len()
        );
        for s in skipped_permanent_only {
            println!(
                "  [SKIP-PERM] {:>10}  {:<26}  {} ({})",
                format_bytes(s.alloc_bytes),
                s.rule_id,
                display_path(&s.path, Some(home)),
                s.reason,
            );
        }
    }

    if !skipped_running.is_empty() {
        println!(
            "\nSkipped {} running app/rule target(s):",
            skipped_running.len()
        );
        for s in skipped_running {
            println!("  - {}: running {}", s.rule_id, s.running_app);
        }
    }

    if !auth_errors.is_empty() {
        println!("\nBlocked by SafetyGate ({}):", auth_errors.len());
        for err in auth_errors {
            println!("  - {err}");
        }
    }

    if report.mode == ExecutionMode::Trash && report.results.iter().any(|r| r.trashed_path.is_some()) {
        println!(
            "\nTo restore trashed items safely (RENAME_EXCL): open-clean-up restore {}",
            report.tx_id
        );
    }
}

pub fn cmd_uninstall(
    args: &UninstallArgs,
    gate: &mut SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    if args.apply && !args.yes && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!(
            "Refusing to apply uninstall on non-interactive stdin without --yes. Re-run with --yes or omit --apply for a dry-run preview."
        );
        return Ok(2);
    }

    let cancel = AtomicBool::new(false);
    let mut apps = index_installed_apps(gate.roots(), gate.running_processes(), &cancel)
        .map_err(|e| format!("failed to index installed apps: {e}"))?;

    // Enrich running processes with binary-plist CFBundleIdentifiers from all indexed apps.
    let mut procs = gate.running_processes().clone();
    enrich_running_processes(&mut procs, &apps);
    gate.set_running_processes(procs);

    // Refresh `is_running` flags after enrichment.
    for app in &mut apps {
        if gate
            .running_processes()
            .matched_running_app(
                if app.bundle_id.is_empty() {
                    None
                } else {
                    Some(app.bundle_id.as_str())
                },
                Some(app.name.as_str()),
                Some(&app.path),
            )
            .is_some()
        {
            app.is_running = true;
        }
    }

    let Some(app) = find_app_by_query(&apps, &args.target).cloned() else {
        return Err(format!(
            "application not found: {:?}. Try passing the exact app name, bundle ID, or .app path.",
            args.target
        ));
    };

    let footprint = find_app_footprint(&app, &apps, gate.roots(), gate, args.reset, &cancel)
        .map_err(|e| format!("failed to compute app footprint: {e}"))?;

    let mut deletable_items = Vec::new();
    let mut manual_items = Vec::new();
    for item in &footprint.items {
        if item.tier == SafetyTier::Manual
            || item.tier == SafetyTier::Blocked
            || (item.requires_root && current_uid() != 0)
        {
            manual_items.push(item);
        } else {
            deletable_items.push(item);
        }
    }

    let deletable_bytes: u64 = deletable_items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));

    let delete_mode = if args.permanent {
        DeleteMode::Permanent
    } else {
        DeleteMode::Trash
    };
    let exec_mode = if !args.apply {
        ExecutionMode::DryRun
    } else if args.permanent {
        ExecutionMode::Permanent
    } else {
        ExecutionMode::Trash
    };

    if args.apply && !deletable_items.is_empty() {
        let action_label = if args.reset { "RESET" } else { "UNINSTALL" };
        let mode_label = if args.permanent {
            "PERMANENT DELETE"
        } else {
            "MOVE TO TRASH"
        };
        let prompt = format!(
            "{action_label} {} via {mode_label}: {} item(s), {} APFS allocated?",
            app.display_name,
            deletable_items.len(),
            format_bytes(deletable_bytes)
        );
        match prompt_confirmation(args.yes, &prompt)
            .map_err(|e| format!("failed to read confirmation: {e}"))?
        {
            ConfirmOutcome::Confirmed => {}
            ConfirmOutcome::RefusedNonTty => {
                eprintln!(
                    "Refusing to apply uninstall on non-interactive stdin without --yes. Re-run with --yes or omit --apply for a dry-run preview."
                );
                return Ok(2);
            }
            ConfirmOutcome::Declined => {
                if json {
                    let out = UninstallJsonOutput {
                        app,
                        reset_only: args.reset,
                        shared_group_containers_kept: footprint.shared_group_containers_kept,
                        manual_items: manual_items
                            .into_iter()
                            .map(|i| ManualFootprintJson {
                                path: i.path.clone(),
                                kind: i.kind,
                                alloc_bytes: i.alloc_bytes,
                                requires_root: i.requires_root,
                            })
                            .collect(),
                        report: empty_execution_report(exec_mode),
                        auth_errors: Vec::new(),
                        launch_agent_warnings: Vec::new(),
                        aborted: true,
                    };
                    print_json(&out)?;
                } else {
                    println!("Aborted. No files were modified.");
                }
                return Ok(0);
            }
        }
    }

    let (cache, root_errs) = prepare_roots_for_footprint(&footprint, gate);
    let mut auth_errors: Vec<String> = root_errs
        .into_iter()
        .map(|(idx, e)| format!("{}: {e}", footprint.items[idx].path.display()))
        .collect();

    let mut targets = Vec::new();
    let mut authorized_launch_agents: Vec<PathBuf> = Vec::new();
    for item in &deletable_items {
        match authorize_footprint_item(&cache, item, gate, delete_mode) {
            Ok(permit) => {
                if item.is_launch_agent && !item.requires_root {
                    authorized_launch_agents.push(item.path.clone());
                }
                let rule_id = format!("uninstall:{}", footprint_kind_label(item.kind));
                targets.push(
                    ExecutableTarget::new(permit, rule_id, false)
                        .with_estimated_alloc_bytes(item.alloc_bytes),
                );
            }
            Err(reason) => {
                auth_errors.push(format!("{}: {reason}", item.path.display()));
            }
        }
    }

    // Unload user LaunchAgents ONLY when actually applying in non-dry-run mode, and ONLY for
    // authorized permits!
    let mut launch_agent_warnings = Vec::new();
    if args.apply {
        for plist in &authorized_launch_agents {
            if let Err(err) = unload_user_launch_agent(plist) {
                launch_agent_warnings.push(format!("{}: {err}", plist.display()));
            }
        }
    }

    let audit = if args.apply {
        Some(open_audit_log(config, gate.roots())?)
    } else {
        None
    };

    let report = execute_targets(&targets, exec_mode, gate, audit.as_ref(), &cancel)
        .map_err(|e| format!("uninstall execution failed: {e}"))?;

    let had_errors = report.errors > 0;
    if json {
        let out = UninstallJsonOutput {
            app,
            reset_only: args.reset,
            shared_group_containers_kept: footprint.shared_group_containers_kept,
            manual_items: manual_items
                .into_iter()
                .map(|i| ManualFootprintJson {
                    path: i.path.clone(),
                    kind: i.kind,
                    alloc_bytes: i.alloc_bytes,
                    requires_root: i.requires_root,
                })
                .collect(),
            report,
            auth_errors,
            launch_agent_warnings,
            aborted: false,
        };
        print_json(&out)?;
    } else {
        let home = gate.roots().home();
        println!(
            "{} — {} ({}) v{}  team={}",
            if args.reset { "RESET" } else { "UNINSTALL" },
            app.display_name,
            if app.bundle_id.is_empty() {
                "no bundle id"
            } else {
                &app.bundle_id
            },
            app.version.as_deref().unwrap_or("?"),
            app.team_id.as_deref().unwrap_or("none"),
        );
        if app.is_running {
            println!("WARNING: {} is currently running; quit it before uninstalling.", app.display_name);
        }
        render_execution_report_text(&report, home, &[], &auth_errors, &[], &[]);

        if !footprint.shared_group_containers_kept.is_empty() {
            println!(
                "\nPreserved shared Team-ID Group Container(s) ({}):",
                footprint.shared_group_containers_kept.len()
            );
            for p in &footprint.shared_group_containers_kept {
                println!("  [KEEP] {}", display_path(p, Some(home)));
            }
        }
        if !manual_items.is_empty() {
            println!(
                "\nManual / Protected / Root-only item(s) ({}, not modified):",
                manual_items.len()
            );
            for item in manual_items {
                let root_tag = if item.requires_root { " [root]" } else { "" };
                println!(
                    "  [INFO ] {:>10}  {:<22}  {}{root_tag}",
                    format_bytes(item.alloc_bytes),
                    footprint_kind_label(item.kind),
                    display_path(&item.path, Some(home)),
                );
            }
        }
        for w in &launch_agent_warnings {
            println!("WARNING: launchctl bootout failed for {w}");
        }
    }

    Ok(if had_errors { 1 } else { 0 })
}

pub fn cmd_orphans(
    args: &OrphansArgs,
    gate: &mut SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    if args.apply && !args.yes && !std::io::IsTerminal::is_terminal(&std::io::stdin()) {
        eprintln!(
            "Refusing to apply orphan removal on non-interactive stdin without --yes. Re-run with --yes or omit --apply for a dry-run preview."
        );
        return Ok(2);
    }

    let cancel = AtomicBool::new(false);
    let apps = index_installed_apps(gate.roots(), gate.running_processes(), &cancel)
        .map_err(|e| format!("failed to index installed apps: {e}"))?;

    let mut procs = gate.running_processes().clone();
    enrich_running_processes(&mut procs, &apps);
    gate.set_running_processes(procs);

    let orphans = find_orphans(&apps, gate.roots(), gate, gate.running_processes(), &cancel)
        .map_err(|e| format!("failed to scan orphans: {e}"))?;

    let deletable: Vec<_> = orphans.iter().filter(|o| o.gate_deletable).collect();
    let manual: Vec<_> = orphans.iter().filter(|o| !o.gate_deletable).collect();
    let total_bytes: u64 = deletable
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.alloc_bytes));

    let delete_mode = if args.permanent {
        DeleteMode::Permanent
    } else {
        DeleteMode::Trash
    };
    let exec_mode = if !args.apply {
        ExecutionMode::DryRun
    } else if args.permanent {
        ExecutionMode::Permanent
    } else {
        ExecutionMode::Trash
    };

    if args.apply && !deletable.is_empty() {
        let mode_label = if args.permanent {
            "PERMANENT DELETE"
        } else {
            "MOVE TO TRASH"
        };
        let prompt = format!(
            "REMOVE ORPHANS [RISKY] via {mode_label}: {} item(s), {} APFS allocated?",
            deletable.len(),
            format_bytes(total_bytes)
        );
        match prompt_confirmation(args.yes, &prompt)
            .map_err(|e| format!("failed to read confirmation: {e}"))?
        {
            ConfirmOutcome::Confirmed => {}
            ConfirmOutcome::RefusedNonTty => {
                eprintln!(
                    "Refusing to apply orphan removal on non-interactive stdin without --yes. Re-run with --yes or omit --apply for a dry-run preview."
                );
                return Ok(2);
            }
            ConfirmOutcome::Declined => {
                if json {
                    let out = OrphansJsonOutput {
                        manual_orphans: manual
                            .into_iter()
                            .map(|o| ManualOrphanJson {
                                identifier: o.identifier.clone(),
                                path: o.path.clone(),
                                location_kind: o.location_kind,
                                alloc_bytes: o.alloc_bytes,
                            })
                            .collect(),
                        report: empty_execution_report(exec_mode),
                        auth_errors: Vec::new(),
                        aborted: true,
                    };
                    print_json(&out)?;
                } else {
                    println!("Aborted. No files were modified.");
                }
                return Ok(0);
            }
        }
    }

    let (cache, root_errs) = prepare_roots_for_orphans(&orphans, gate);
    let mut auth_errors: Vec<String> = root_errs
        .into_iter()
        .map(|(idx, e)| format!("{}: {e}", orphans[idx].path.display()))
        .collect();

    let mut targets = Vec::new();
    for orphan in &deletable {
        match authorize_orphan(&cache, orphan, gate, delete_mode) {
            Ok(permit) => {
                targets.push(
                    ExecutableTarget::new(permit, format!("orphan:{}", orphan.identifier), false)
                        .with_estimated_alloc_bytes(orphan.alloc_bytes),
                );
            }
            Err(reason) => {
                auth_errors.push(format!("{}: {reason}", orphan.path.display()));
            }
        }
    }

    let audit = if args.apply {
        Some(open_audit_log(config, gate.roots())?)
    } else {
        None
    };

    let report = execute_targets(&targets, exec_mode, gate, audit.as_ref(), &cancel)
        .map_err(|e| format!("orphan cleanup failed: {e}"))?;

    let had_errors = report.errors > 0;
    if json {
        let out = OrphansJsonOutput {
            manual_orphans: manual
                .into_iter()
                .map(|o| ManualOrphanJson {
                    identifier: o.identifier.clone(),
                    path: o.path.clone(),
                    location_kind: o.location_kind,
                    alloc_bytes: o.alloc_bytes,
                })
                .collect(),
            report,
            auth_errors,
            aborted: false,
        };
        print_json(&out)?;
    } else {
        println!("[RISKY] Orphaned Application Leftovers (conservative reverse-DNS detection)");
        render_execution_report_text(&report, gate.roots().home(), &[], &auth_errors, &[], &[]);
        if !manual.is_empty() {
            println!(
                "\nRead-only / Protected Orphan Candidates ({}, never auto-deleted):",
                manual.len()
            );
            for o in manual {
                println!(
                    "  [INFO ] {:>10}  {:<26}  {}",
                    format_bytes(o.alloc_bytes),
                    o.identifier,
                    display_path(&o.path, Some(gate.roots().home())),
                );
            }
        }
    }

    Ok(if had_errors { 1 } else { 0 })
}

pub fn cmd_analyze_non_interactive(
    args: &AnalyzeArgs,
    gate: &SafetyGate,
    json: bool,
) -> Result<i32, String> {
    let target_path = resolve_analysis_path(args.path.as_deref(), gate.roots().home())?;
    let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, gate)
        .map_err(|e| format!("cannot analyze {}: {e}", target_path.display()))?;
    let cancel = AtomicBool::new(false);
    let tree = analyze_disk(&root, gate, &cancel, None)
        .map_err(|e| format!("disk analysis failed: {e}"))?;

    if json {
        print_json(&tree)?;
        return Ok(0);
    }

    render_disk_tree_text(&tree, gate.roots().home());
    Ok(0)
}

fn render_disk_tree_text(tree: &DiskTree, home: &Path) {
    let root = tree.root();
    println!(
        "Space Lens: {} — {} allocated ({} logical), {} files, {} dirs ({} ms)",
        display_path(&tree.root_path, Some(home)),
        format_bytes(root.alloc_bytes),
        format_bytes(root.logical_bytes),
        root.file_count,
        root.dir_count,
        tree.elapsed_ms,
    );
    if tree.summary.dataless_skipped > 0 || tree.summary.permission_denied > 0 {
        println!(
            "Skipped: {} dataless cloud item(s), {} permission-denied path(s)",
            tree.summary.dataless_skipped, tree.summary.permission_denied,
        );
    }

    let kids = tree.children_sorted(0);
    let max_bytes = kids.first().map(|n| n.alloc_bytes).unwrap_or(1).max(1);
    let total = root.alloc_bytes.max(1);
    println!();
    for child in kids.iter().take(30) {
        let pct = (child.alloc_bytes as f64 / total as f64) * 100.0;
        let bar = render_ascii_bar(child.alloc_bytes as f64 / max_bytes as f64, 18);
        println!(
            "  {:>10}  {:>5.1}%  {}  {}",
            format_bytes(child.alloc_bytes),
            pct,
            bar,
            child.name,
        );
    }
    if kids.len() > 30 {
        println!("  … and {} more subdirectories (use --json for full tree).", kids.len() - 30);
    }
}

pub fn cmd_large(
    args: &LargeArgs,
    gate: &SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    let target_path = resolve_analysis_path(args.path.as_deref(), gate.roots().home())?;
    let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, gate)
        .map_err(|e| format!("cannot scan {}: {e}", target_path.display()))?;

    let min_bytes = args
        .min_size
        .unwrap_or_else(|| config.default_min_large_mb.saturating_mul(1024 * 1024));
    let older_than_days = match args.older_than {
        Some(0) => None,
        Some(d) => Some(d),
        None if config.default_old_days > 0 => Some(config.default_old_days),
        None => None,
    };

    let query = LargeFileQuery {
        min_bytes,
        older_than_days,
        limit: args.limit,
    };

    let cancel = AtomicBool::new(false);
    let files = find_large_old_files(&root, gate, &query, &cancel, None)
        .map_err(|e| format!("large file scan failed: {e}"))?;

    if json {
        print_json(&files)?;
        return Ok(0);
    }

    let age_label = older_than_days
        .map(|d| format!(">= {d}d old"))
        .unwrap_or_else(|| "any age".to_string());
    println!(
        "Large & Old Files in {} (min: {}, age: {}, limit: {}): {} match(es)",
        display_path(&target_path, Some(gate.roots().home())),
        format_bytes(min_bytes),
        age_label,
        args.limit,
        files.len(),
    );
    if files.is_empty() {
        return Ok(0);
    }
    println!();
    for f in &files {
        println!(
            "  {:>10}  {:>10}  {}",
            format_bytes(f.alloc_bytes),
            format_unix_age(f.mtime_secs),
            display_path(&f.path, Some(gate.roots().home())),
        );
    }
    Ok(0)
}

pub fn cmd_dupes(args: &DupesArgs, gate: &SafetyGate, json: bool) -> Result<i32, String> {
    let target_path = resolve_analysis_path(args.path.as_deref(), gate.roots().home())?;
    let root = VerifiedRootDir::open(&target_path, AllowlistScope::UserAnalysisRoot, gate)
        .map_err(|e| format!("cannot scan {}: {e}", target_path.display()))?;

    let cancel = AtomicBool::new(false);
    let report = find_duplicates(&root, gate, args.min_size, &cancel, None)
        .map_err(|e| format!("duplicate scan failed: {e}"))?;

    if json {
        print_json(&report)?;
        return Ok(0);
    }

    println!(
        "Duplicates in {} (min: {}): {} group(s), {} extra copy/copies, {} reclaimable ({} ms)",
        display_path(&target_path, Some(gate.roots().home())),
        format_bytes(args.min_size),
        report.groups.len(),
        report.total_duplicate_files,
        format_bytes(report.total_reclaimable_bytes),
        report.elapsed_ms,
    );
    println!(
        "Examined: {} files | Partial hashed: {} | Full hashed: {} | Hardlinks ignored: {} | Dataless skipped: {}",
        report.files_examined,
        report.partial_hashed,
        report.full_hashed,
        report.hardlinks_ignored,
        report.dataless_skipped,
    );
    for (idx, g) in report.groups.iter().enumerate() {
        let clone_tag = if g.has_shared_clones { " [APFS CLONE]" } else { "" };
        let short_hash = &g.hash[..g.hash.len().min(12)];
        println!(
            "\nGroup {} ({short_hash}) — {} each, {} reclaimable{clone_tag}:",
            idx + 1,
            format_bytes(g.size_bytes),
            format_bytes(g.reclaimable_bytes),
        );
        for (i, f) in g.files.iter().enumerate() {
            let tag = if i == 0 { "KEEP" } else { "DUP " };
            println!(
                "  [{tag}] {:>10}  {}",
                format_bytes(f.alloc_bytes),
                display_path(&f.path, Some(gate.roots().home())),
            );
        }
    }
    Ok(0)
}

pub fn cmd_restore(
    args: &RestoreArgs,
    gate: &SafetyGate,
    config: &AppConfig,
    json: bool,
) -> Result<i32, String> {
    let audit = open_audit_log(config, gate.roots())?;
    if args.list || args.tx_id.is_none() {
        let txs = audit
            .list_transactions()
            .map_err(|e| format!("failed to list audit transactions: {e}"))?;
        if json {
            print_json(&txs)?;
            return Ok(0);
        }
        if txs.is_empty() {
            println!("No audit transactions found in {}.", audit.dir().display());
            return Ok(0);
        }
        println!("Audit transactions in {} (newest first):", audit.dir().display());
        for tx in &txs {
            println!(
                "  {:<28}  {:<9}  {:>4} ok / {:>2} fail  {:>10}  {} restorable  ({})",
                tx.tx_id,
                tx.mode,
                tx.succeeded,
                tx.failed,
                format_bytes(tx.reclaimed_alloc_bytes),
                tx.restorable_count,
                format_unix_age(tx.ts_unix_secs as i64),
            );
        }
        return Ok(0);
    }

    let tx_id = args.tx_id.as_deref().unwrap_or_default();
    let report = audit
        .restore_transaction(tx_id, args.dry_run, gate)
        .map_err(|e| format!("failed to restore transaction {tx_id:?}: {e}"))?;

    if json {
        print_json(&report)?;
    } else {
        let mode_str = if report.dry_run {
            "DRY-RUN RESTORE PREVIEW"
        } else {
            "RESTORE (RENAME_EXCL)"
        };
        println!(
            "{mode_str} for {}: {} restored/would-restore, {} skipped, {} failed",
            report.tx_id, report.restored, report.skipped, report.failed,
        );
        for item in &report.items {
            let err_note = item
                .error
                .as_deref()
                .map(|e| format!(" — {e}"))
                .unwrap_or_default();
            println!(
                "  [{:<24}] {}{}",
                item.outcome,
                truncate_middle(&display_path(&item.original_path, Some(gate.roots().home())), 64),
                err_note,
            );
        }
    }

    Ok(if !args.dry_run && report.failed > 0 {
        1
    } else {
        0
    })
}

pub fn cmd_snapshots(args: &SnapshotsArgs, json: bool) -> Result<i32, String> {
    match args.action.as_ref().unwrap_or(&SnapshotSubcommand::List) {
        SnapshotSubcommand::List => {
            #[cfg(target_os = "macos")]
            let mount = Path::new("/System/Volumes/Data");
            #[cfg(target_os = "linux")]
            let mount = Path::new("/");
            #[cfg(windows)]
            let mount = Path::new(r"C:\");
            let snaps = list_apfs_local_snapshots(mount)
                .map_err(|e| format!("failed to list APFS local snapshots: {e}"))?;
            if json {
                print_json(&SnapshotsListJson {
                    mount: mount.display().to_string(),
                    snapshots: snaps,
                })?;
                return Ok(0);
            }
            if snaps.is_empty() {
                println!("No APFS local snapshots present on {}.", mount.display());
            } else {
                println!("APFS local snapshots on {} ({}):", mount.display(), snaps.len());
                for s in snaps {
                    println!("  - {s}");
                }
            }
            Ok(0)
        }
        SnapshotSubcommand::Thin {
            bytes,
            urgency,
            apply,
        } => {
            let action = MaintenanceAction::ThinSnapshots {
                bytes: *bytes,
                urgency: *urgency,
            };
            let res = run_maintenance(action, *apply)
                .map_err(|e| format!("snapshot thinning failed: {e}"))?;
            if json {
                print_json(&res)?;
            } else {
                render_maintenance_result_text(&res, action.description(), action.requires_root());
            }
            Ok(if res.success { 0 } else { 1 })
        }
    }
}

pub fn cmd_maintenance(args: &MaintenanceArgs, json: bool) -> Result<i32, String> {
    let actions = match args.action {
        Some(MaintenanceActionArg::FlushDns) => vec![MaintenanceAction::FlushDns],
        Some(MaintenanceActionArg::ResetQuicklook) => vec![MaintenanceAction::ResetQuickLook],
        None => vec![
            MaintenanceAction::FlushDns,
            MaintenanceAction::ResetQuickLook,
        ],
    };

    let apply = args.apply && args.action.is_some();
    let mut results = Vec::with_capacity(actions.len());
    let mut any_failed = false;

    for action in actions {
        let res = run_maintenance(action, apply)
            .map_err(|e| format!("maintenance command failed: {e}"))?;
        if !res.success {
            any_failed = true;
        }
        results.push((action, res));
    }

    if json {
        let only_results: Vec<_> = results.into_iter().map(|(_, r)| r).collect();
        if args.action.is_some() && only_results.len() == 1 {
            print_json(&only_results[0])?;
        } else {
            print_json(&only_results)?;
        }
    } else {
        for (action, res) in &results {
            render_maintenance_result_text(res, action.description(), action.requires_root());
        }
        if args.action.is_none() && args.apply {
            eprintln!("Note: specify an action (`flush-dns` or `reset-quicklook`) to apply.");
        }
    }

    Ok(if any_failed { 1 } else { 0 })
}

fn render_maintenance_result_text(
    res: &ocu_core::maintenance::MaintenanceResult,
    description: &str,
    requires_root: bool,
) {
    let tag = if res.applied {
        if res.success { "APPLIED" } else { "FAILED" }
    } else {
        "DRY-RUN"
    };
    let root_note = if requires_root { " [requires sudo/root]" } else { "" };
    println!("[{tag}]{root_note} {description}");
    println!("  command: {}", res.command);
    if !res.stdout.is_empty() {
        println!("  stdout:  {}", res.stdout);
    }
    if !res.stderr.is_empty() {
        println!("  stderr:  {}", res.stderr);
    }
    if !res.applied {
        println!("  (pass --apply to execute)");
    }
}

pub fn cmd_doctor(gate: &SafetyGate, config: &AppConfig, json: bool) -> Result<i32, String> {
    let report = run_doctor(gate.roots(), config);
    if json {
        print_json(&report)?;
        return Ok(0);
    }

    println!("open-clean-up Doctor (strictly read-only)");
    println!("  OS:          {} ({})", report.platform, report.macos_version);
    println!("  Arch:        {}", report.arch);
    println!(
        "  SIP:         {}",
        match report.sip_enabled {
            Some(true) => "enabled",
            Some(false) => "disabled",
            None => "unknown",
        }
    );
    println!(
        "  FDA:         {}",
        if report.fda_granted {
            "granted"
        } else {
            "not granted (some app/Mail caches may be skipped)"
        }
    );
    println!(
        "  RLIMIT_NOFILE: {}",
        report
            .nofile_limit
            .map(|n| n.to_string())
            .unwrap_or_else(|| "unknown".to_string())
    );
    println!("  P-cores:     {}", report.p_cores);
    println!(
        "  Kernel caps: resolve_beneath={} nofollow_any={} at_realdev={} at_symlink_nofollow_any={} at_resolve_beneath={} at_nodeletebusy={} at_unique={}",
        report.caps.resolve_beneath,
        report.caps.nofollow_any,
        report.caps.at_realdev,
        report.caps.at_symlink_nofollow_any,
        report.caps.at_resolve_beneath,
        report.caps.at_nodeletebusy,
        report.caps.at_unique,
    );
    println!(
        "  real_dev:    SSV={:?}  Data={:?}",
        report.ssv_real_dev, report.data_real_dev
    );
    println!(
        "  Free space:  strict={} | important_available={}",
        report
            .strict_free_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string()),
        report
            .important_available_bytes
            .map(format_bytes)
            .unwrap_or_else(|| "unknown".to_string()),
    );
    println!("  Snapshots:   {}", report.local_snapshots.len());
    println!(
        "  Config:      {} ({})",
        report
            .config_path
            .as_deref()
            .map(|p| display_path(p, Some(gate.roots().home())))
            .unwrap_or_else(|| "none".to_string()),
        if report.config_ok { "ok" } else { "ERROR" },
    );
    if let Some(err) = &report.config_error {
        println!("               {err}");
    }
    println!(
        "  Audit dir:   {}",
        display_path(&report.audit_dir, Some(gate.roots().home()))
    );
    Ok(0)
}

/// Strictly read-only abnormal process & error log monitor (`monitor`).
pub fn cmd_monitor(
    args: &MonitorArgs,
    gate: &SafetyGate,
    json_mode: bool,
) -> Result<i32, String> {
    if !args.cpu_threshold.is_finite() || args.cpu_threshold <= 0.0 {
        return Err("--cpu-threshold must be a positive finite number".to_string());
    }
    if args.mem_threshold_mb == Some(0) {
        return Err("--mem-threshold-mb must be at least 1".to_string());
    }
    let cpu_warn = args.cpu_threshold;
    let mem_warn = args
        .mem_threshold_mb
        .map(|mb| mb.saturating_mul(1024 * 1024))
        .unwrap_or(0);
    let cfg = MonitorConfig {
        cpu_warn_pct: cpu_warn,
        cpu_crit_pct: (cpu_warn * 1.8).max(cpu_warn + 20.0),
        mem_warn_bytes: mem_warn,
        mem_crit_bytes: mem_warn.saturating_mul(2),
        unified_log_minutes: args.log_minutes.max(1),
        diag_lookback_days: args.diag_days,
        include_unified_log: !args.no_unified_log,
        ..MonitorConfig::default()
    };
    let agent_labels: Vec<String> = list_launch_agents(gate.roots().home())
        .into_iter()
        .map(|a| a.label)
        .collect();
    let cancel = AtomicBool::new(false);
    let report = run_monitor(gate.roots().home(), &cfg, &agent_labels, &cancel)
        .map_err(|e| e.to_string())?;

    if json_mode {
        let out = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
        println!("{out}");
        return Ok(0);
    }

    println!(
        "open-clean-up Monitor (read-only) — {} processes, {} diag reports, {} log events ({} ms)",
        report.total_processes_scanned,
        report.diag_reports_scanned,
        report.unified_log_events_scanned,
        report.elapsed_ms
    );
    println!(
        "  Host: {} cores | RAM {} | Alerts: {} critical, {} warning",
        report.cpu_cores,
        format_bytes(report.total_ram_bytes),
        report.critical_count,
        report.warning_count
    );

    println!("\nAbnormal Processes ({}):", report.abnormal_processes.len());
    if report.abnormal_processes.is_empty() {
        println!("  None — all scanned processes look healthy.");
    } else {
        for p in &report.abnormal_processes {
            let sev = match p.severity {
                AlertSeverity::Critical => "CRIT",
                AlertSeverity::Warning => "WARN",
                AlertSeverity::Info => "INFO",
            };
            let title = p.app_name.as_deref().unwrap_or(&p.name);
            let prot = if p.is_system_protected { " [protected]" } else { "" };
            println!(
                "  [{sev}] PID {:<6} {title}{prot} — {:?} | {}",
                p.pid, p.anomaly, p.summary
            );
            println!("         Fix: {}", p.recommendation.title);
            if let Some(cmd) = &p.recommendation.command_hint {
                println!("         Hint: {cmd}");
            }
        }
    }

    println!("\nError Logs & Diagnostic Reports ({}):", report.error_logs.len());
    if report.error_logs.is_empty() {
        println!("  None — no recent crashes or error bursts found.");
    } else {
        for e in &report.error_logs {
            let sev = match e.severity {
                AlertSeverity::Critical => "CRIT",
                AlertSeverity::Warning => "WARN",
                AlertSeverity::Info => "INFO",
            };
            let label = e.app_name.as_deref().unwrap_or(&e.process_name);
            println!(
                "  [{sev}] {:<12} {label} (x{}, {} fault) — {}",
                format!("{:?}", e.kind),
                e.count,
                e.fault_count,
                e.message
            );
            println!("         Fix: {}", e.recommendation.title);
            if let Some(path) = &e.report_path {
                println!("         Report: {}", display_path(path, Some(gate.roots().home())));
            }
        }
    }

    if !report.warnings.is_empty() {
        println!("\nWarnings:");
        for w in &report.warnings {
            println!("  - {w}");
        }
    }
    Ok(0)
}
