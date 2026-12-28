#![forbid(unsafe_code)]

use crossbeam_channel::unbounded;
use ocu_core::analyzer::{DirNode, DiskTree, FileCandidate};
use ocu_core::apps::{AppFootprint, FootprintItem, FootprintKind, InstalledApp, OrphanEntry};
use ocu_core::audit::{AuditLog, AuditRecord, TransactionSummary};
use ocu_core::config::AppConfig;
use ocu_core::dupes::{DuplicateFile, DuplicateGroup, DuplicateReport};
use ocu_core::executor::ExecutionMode;
use ocu_core::maintenance::{
    DoctorReport, LaunchAgentItem, LaunchAgentScope, MaintenanceAction,
};
use ocu_core::rules::{RuleCategory, ScanCandidate, ScanReport};
use ocu_core::scanner::SubtreeSummary;
use ocu_gui::state::{
    AppsFilter, AppsSubTab, ClutterSubTab, GuiAction, GuiState, LargeSortOrder, NavSection,
    RefreshHint, SmartCategoryFilter, SpaceViewMode,
};
use ocu_gui::workers::{
    WorkerMessage, spawn_execute_explicit_paths, spawn_execute_smart_cleanup,
    spawn_restore_transaction,
};
use ocu_safety::{
    AllowlistScope, DeleteScope, FileKind, PolicyRoots, RelativeNoDotDot, RunningProcessSnapshot,
    SafetyGate, SafetyTier, ScanEntry, VerifiedRootDir,
};
use ocu_sys::fs_ops::fstatat_realdev;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock};

fn sandbox() -> (tempfile::TempDir, PathBuf, AppConfig, Arc<RwLock<SafetyGate>>) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let raw_home = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let roots = PolicyRoots::for_sandbox(&raw_home, vec![]).expect("sandbox roots");
    let home = roots.home().to_path_buf();
    let audit_dir = home.join("audit");
    let cfg = AppConfig {
        audit_dir: Some(audit_dir),
        ..AppConfig::default()
    };
    let gate =
        SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).expect("sandbox gate");
    (tmp, home, cfg, Arc::new(RwLock::new(gate)))
}

fn mock_entry(name: &str, ino: u64, alloc: u64) -> ScanEntry {
    ScanEntry {
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        st_dev: 1,
        real_dev: 1,
        ino,
        gen_count: 1,
        kind: FileKind::Regular,
        owner_uid: 501,
        flags: 0,
        ext_flags: 0,
        nlink: 1,
        size_bytes: alloc,
        alloc_bytes: alloc,
        mtime_secs: 1_700_000_000,
        owner_bundle: None,
        owner_app_name: None,
    }
}

fn mock_cand(
    rule_id: &str,
    cat: RuleCategory,
    tier: SafetyTier,
    name: &str,
    alloc: u64,
    perm_only: bool,
    ino: u64,
) -> ScanCandidate {
    ScanCandidate {
        rule_id: rule_id.to_string(),
        rule_name: format!("Rule {rule_id}"),
        category: cat,
        tier,
        path: PathBuf::from(format!("/tmp/demo/Library/Caches/{name}")),
        anchor_root: PathBuf::from("/tmp/demo/Library/Caches"),
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        allowlist_scope: AllowlistScope::CacheOrLog,
        delete_scope: DeleteScope::AutomatedJunk,
        alloc_bytes: alloc,
        logical_bytes: alloc,
        file_count: 2,
        running_app_warning: None,
        fda_required: false,
        manual_hint: None,
        chmod_readonly: false,
        permanent_only: perm_only,
        age_secs: Some(3600),
        is_broken_plist_or_dangling: false,
        scan_entry: mock_entry(name, ino, alloc),
    }
}

#[test]
fn test_all_seven_modules_state_filters_and_confirmation_safety() {
    let mut state = GuiState::new(PathBuf::from("/tmp/demo"), AppConfig::default());
    assert_eq!(state.active_section, NavSection::SmartCare, "must land on SmartCare");
    assert_eq!(state.delete_mode, ExecutionMode::Trash, "default MUST be Trash");
    assert_eq!(state.smart_max_tier, SafetyTier::Safe, "default max tier MUST be Safe");
    assert_eq!(state.apps_filter, AppsFilter::All);
    assert_eq!(state.clutter_sub_tab, ClutterSubTab::LargeFiles);
    assert_eq!(state.large_sort, LargeSortOrder::LargestFirst);
    assert_eq!(state.space_view_mode, SpaceViewMode::Split);
    assert!(state.confirm_modal.is_none());

    // 1. Smart Care coordinated scan countdown & cancel_busy
    state.begin_smart_care(4);
    assert!(state.busy);
    assert_eq!(state.smart_care_pending, 4);
    assert!(!state.smart_care_has_run);

    let report = ScanReport {
        candidates: vec![
            mock_cand("c-safe", RuleCategory::Developer, SafetyTier::Safe, "a", 1000, false, 1),
            mock_cand("c-perm", RuleCategory::SystemUserJunk, SafetyTier::Safe, "b", 2000, true, 2),
            mock_cand("c-mod", RuleCategory::Developer, SafetyTier::Moderate, "c", 4000, false, 3),
            mock_cand("c-risky", RuleCategory::Trash, SafetyTier::Risky, "d", 8000, true, 4),
        ],
        local_snapshots: vec!["com.apple.TimeMachine.2026-12-27".to_string()],
        ..ScanReport::default()
    };
    state.apply_worker_message(WorkerMessage::SmartScanDone(Ok(report)));
    assert!(state.busy, "Smart Care remains busy until all 4 sub-tasks complete");
    assert_eq!(state.smart_care_pending, 3);

    // Verify category summaries within Safe tier
    let summaries = state.smart_category_summaries();
    assert_eq!(summaries[0], (SmartCategoryFilter::SystemUserJunk, 1, 2000));
    assert_eq!(summaries[1], (SmartCategoryFilter::Developer, 1, 1000));
    assert_eq!(summaries[2], (SmartCategoryFilter::Browsers, 0, 0));
    assert_eq!(summaries[3], (SmartCategoryFilter::Trash, 0, 0));

    // 2. Cleanup: filtering, tier clamping, permanent_only skip in Trash mode
    assert_eq!(state.filtered_smart_candidate_indices(), vec![0, 1]);

    state.set_smart_category(SmartCategoryFilter::Developer);
    assert_eq!(state.filtered_smart_candidate_indices(), vec![0]);
    state.set_smart_category(SmartCategoryFilter::All);

    // Select All Safe skips permanent_only in Trash mode
    assert_eq!(state.select_all_safe_smart(), 1);
    assert_eq!(state.selected_smart_indices(), vec![0]);
    assert_eq!(state.selected_smart_alloc_bytes(), 1000);

    // Manually selecting permanent_only in Trash mode still excludes it from staged modal
    state.toggle_smart_candidate(1);
    assert_eq!(state.smart_selected_permanent_only_count(), 1);
    let modal = state.stage_smart_cleanup_confirmation().unwrap();
    assert_eq!(modal.item_count, 1);
    assert!(modal.has_snapshots);
    assert_eq!(modal.action, GuiAction::CleanSmart(vec![0]));
    state.cancel_confirmation();
    assert!(state.confirm_modal.is_none());

    // Only permanent_only selected in Trash mode must refuse cleanly
    state.clear_smart_selection();
    state.toggle_smart_candidate(1);
    assert!(state.stage_smart_cleanup_confirmation().is_err());

    // Switching max tier down prunes higher-risk selections
    state.set_smart_max_tier(SafetyTier::Moderate);
    state.toggle_smart_candidate(2);
    assert!(state.smart_selected.contains(&2));
    state.set_smart_max_tier(SafetyTier::Safe);
    assert!(!state.smart_selected.contains(&2));

    // 3. Applications & Orphans (including AppsFilter)
    state.active_section = NavSection::Applications;
    state.apps_sub_tab = AppsSubTab::InstalledApps;
    let app = InstalledApp {
        name: "DemoApp".to_string(),
        display_name: "DemoApp".to_string(),
        bundle_id: "com.example.demo".to_string(),
        version: Some("1.0".to_string()),
        executable: Some("DemoApp".to_string()),
        team_id: Some("ABCDE12345".to_string()),
        helper_bundle_ids: Vec::new(),
        path: PathBuf::from("/Applications/DemoApp.app"),
        app_bytes: 5000,
        is_system_or_restricted: false,
        is_running: true,
    };
    let sys_app = InstalledApp {
        name: "Safari".to_string(),
        display_name: "Safari".to_string(),
        bundle_id: "com.apple.Safari".to_string(),
        path: PathBuf::from("/System/Applications/Safari.app"),
        is_system_or_restricted: true,
        is_running: false,
        ..app.clone()
    };
    let orphan_ok = OrphanEntry {
        path: PathBuf::from("/tmp/demo/Library/Caches/com.old.app"),
        anchor_root: PathBuf::from("/tmp/demo/Library/Caches"),
        rel_path: RelativeNoDotDot::new(Path::new("com.old.app")).unwrap(),
        identifier: "com.old.app".to_string(),
        location_kind: FootprintKind::Caches,
        alloc_bytes: 3000,
        logical_bytes: 3000,
        file_count: 1,
        tier: SafetyTier::Risky,
        gate_deletable: true,
        scan_entry: None,
    };
    let orphan_ro = OrphanEntry {
        identifier: "com.protected.app".to_string(),
        gate_deletable: false,
        ..orphan_ok.clone()
    };
    state.apply_worker_message(WorkerMessage::AppsLoaded(Ok((
        vec![app.clone(), sys_app],
        vec![orphan_ok, orphan_ro],
    ))));
    assert_eq!(state.smart_care_pending, 2);

    state.apps_filter = AppsFilter::Running;
    assert_eq!(state.filtered_app_indices(), vec![0]);
    state.apps_filter = AppsFilter::System;
    assert_eq!(state.filtered_app_indices(), vec![1]);
    state.apps_filter = AppsFilter::User;
    assert_eq!(state.filtered_app_indices(), vec![0]);
    state.apps_filter = AppsFilter::All;

    state.app_search = "demo".to_string();
    assert_eq!(state.filtered_app_indices(), vec![0]);
    state.installed_apps[0].is_running = false;

    state.selected_app = Some(1);
    assert!(state.stage_uninstall_app_confirmation(false).is_err(), "system app blocked");
    state.selected_app = Some(0);
    let fp = AppFootprint {
        app: app.clone(),
        items: vec![
            FootprintItem {
                path: app.path.clone(),
                anchor_root: PathBuf::from("/Applications"),
                rel_path: Some(RelativeNoDotDot::new(Path::new("DemoApp.app")).unwrap()),
                kind: FootprintKind::AppBundle,
                allowlist_scope: Some(AllowlistScope::ApplicationsDir),
                delete_scope: Some(DeleteScope::UninstallApp),
                alloc_bytes: 5000,
                logical_bytes: 5000,
                file_count: 1,
                tier: SafetyTier::Risky,
                requires_root: false,
                is_launch_agent: false,
                scan_entry: None,
            },
            FootprintItem {
                path: PathBuf::from("/tmp/demo/Library/Caches/com.example.demo"),
                anchor_root: PathBuf::from("/tmp/demo/Library/Caches"),
                rel_path: Some(RelativeNoDotDot::new(Path::new("com.example.demo")).unwrap()),
                kind: FootprintKind::Caches,
                allowlist_scope: Some(AllowlistScope::AppLeftoverRoot),
                delete_scope: Some(DeleteScope::AppLeftover),
                alloc_bytes: 1500,
                logical_bytes: 1500,
                file_count: 3,
                tier: SafetyTier::Risky,
                requires_root: false,
                is_launch_agent: false,
                scan_entry: None,
            },
        ],
        total_alloc_bytes: 6500,
        deletable_alloc_bytes: 6500,
        shared_group_containers_kept: vec![PathBuf::from(
            "/tmp/demo/Library/Group Containers/ABCDE12345.shared",
        )],
    };
    state.apply_worker_message(WorkerMessage::FootprintLoaded {
        app_path: app.path,
        reset_only: false,
        result: Ok(fp),
    });
    let reset_modal = state.stage_uninstall_app_confirmation(true).unwrap();
    assert_eq!(reset_modal.item_count, 1, "reset must exclude AppBundle");
    assert_eq!(reset_modal.total_alloc_bytes, 1500);
    state.cancel_confirmation();

    assert_eq!(state.select_all_deletable_orphans(), 1);
    assert_eq!(state.selected_orphan_alloc_bytes(), 3000);
    assert!(state.stage_clean_orphans_confirmation().is_ok());
    state.cancel_confirmation();

    // 4. Performance: LaunchAgents toggle guards & Smart Care completion
    let agents = vec![
        LaunchAgentItem {
            label: "com.example.helper".to_string(),
            program: Some("/Applications/Helper.app/Contents/MacOS/Helper".to_string()),
            plist_path: PathBuf::from("/tmp/demo/Library/LaunchAgents/com.example.helper.plist"),
            scope: LaunchAgentScope::User,
            run_at_load: true,
            keep_alive: false,
            disabled: false,
            is_apple: false,
        },
        LaunchAgentItem {
            label: "com.apple.systemagent".to_string(),
            program: Some("/usr/libexec/systemagent".to_string()),
            plist_path: PathBuf::from("/tmp/demo/Library/LaunchAgents/com.apple.systemagent.plist"),
            scope: LaunchAgentScope::User,
            run_at_load: true,
            keep_alive: false,
            disabled: false,
            is_apple: true,
        },
        LaunchAgentItem {
            label: "com.vendor.global".to_string(),
            program: Some("/Library/Application Support/Vendor/daemon".to_string()),
            plist_path: PathBuf::from("/Library/LaunchAgents/com.vendor.global.plist"),
            scope: LaunchAgentScope::Global,
            run_at_load: true,
            keep_alive: false,
            disabled: false,
            is_apple: false,
        },
    ];
    state.apply_worker_message(WorkerMessage::LaunchAgentsLoaded(Ok(agents)));
    assert_eq!(state.smart_care_pending, 1);

    assert!(
        state.stage_toggle_launch_agent_confirmation(1).is_err(),
        "Apple LaunchAgent must be refused"
    );
    assert!(
        state.stage_toggle_launch_agent_confirmation(2).is_err(),
        "Global LaunchAgent must be refused"
    );
    let la_modal = state.stage_toggle_launch_agent_confirmation(0).unwrap();
    assert_eq!(la_modal.mode_badge(), "LAUNCH AGENT");
    assert_eq!(
        la_modal.action,
        GuiAction::ToggleLaunchAgent {
            label: "com.example.helper".to_string(),
            plist_path: PathBuf::from("/tmp/demo/Library/LaunchAgents/com.example.helper.plist"),
            enable: false,
        }
    );
    state.cancel_confirmation();

    // Complete final Smart Care task via DoctorDone and verify disk_usage_stats()
    let doc = DoctorReport {
        platform: std::env::consts::OS.to_string(),
        macos_version: "27.3.1".to_string(),
        arch: "aarch64".to_string(),
        sip_enabled: Some(true),
        fda_granted: false,
        nofile_limit: Some(4096),
        p_cores: 8,
        caps: ocu_core::maintenance::MacOsCapsReport {
            resolve_beneath: true,
            nofollow_any: true,
            at_realdev: true,
            at_symlink_nofollow_any: true,
            at_resolve_beneath: true,
            at_nodeletebusy: true,
            at_unique: true,
        },
        ssv_real_dev: Some(0x100000d),
        data_real_dev: Some(0x100000e),
        local_snapshots: vec![],
        strict_free_bytes: Some(400),
        total_disk_bytes: Some(1000),
        important_available_bytes: Some(500),
        config_path: None,
        config_ok: true,
        config_error: None,
        audit_dir: PathBuf::from("/tmp/demo/.audit"),
    };
    state.apply_worker_message(WorkerMessage::DoctorDone(Ok(doc)));
    assert_eq!(state.smart_care_pending, 0);
    assert!(state.smart_care_has_run);
    assert!(!state.busy);

    let (used, free, total, ratio) = state.disk_usage_stats().unwrap();
    assert_eq!((used, free, total), (600, 400, 1000));
    assert!((ratio - 0.6).abs() < 1e-4);

    // Verify cancel_busy resets smart_care_pending cleanly
    state.begin_smart_care(3);
    state.cancel_busy();
    assert_eq!(state.smart_care_pending, 0);
    assert!(!state.busy);

    // 5. Space Lens navigation, SpaceViewMode & root guard
    let tree = DiskTree {
        root_path: PathBuf::from("/tmp/demo"),
        nodes: vec![
            DirNode { id: 0, parent: None, name: "demo".into(), alloc_bytes: 100, logical_bytes: 100, file_count: 2, dir_count: 1, children: vec![1] },
            DirNode { id: 1, parent: Some(0), name: "sub".into(), alloc_bytes: 100, logical_bytes: 100, file_count: 2, dir_count: 0, children: vec![] },
        ],
        summary: SubtreeSummary::default(),
        elapsed_ms: 5,
    };
    state.apply_worker_message(WorkerMessage::DiskAnalyzed(Ok(tree)));
    assert!(state.stage_trash_space_lens_dir_confirmation(0).is_err(), "root cannot be trashed");
    assert!(state.stage_trash_space_lens_dir_confirmation(1).is_ok());
    state.cancel_confirmation();
    state.navigate_space_to(1);
    assert_eq!(state.space_breadcrumbs().len(), 2);
    assert!(state.navigate_space_up());
    assert_eq!(state.current_dir_id, 0);
    state.space_view_mode = SpaceViewMode::Bubbles;
    assert_eq!(state.space_view_mode, SpaceViewMode::Bubbles);

    // 6. My Clutter: Large Files sorting + Duplicates strict >= 1 kept copy
    state.apply_worker_message(WorkerMessage::LargeFilesDone(Ok(vec![
        FileCandidate {
            path: PathBuf::from("/tmp/demo/smaller-older.iso"),
            alloc_bytes: 1000,
            logical_bytes: 1000,
            mtime_secs: 50,
            real_dev: 1,
            ino: 98,
            nlink: 1,
            ext_flags: 0,
        },
        FileCandidate {
            path: PathBuf::from("/tmp/demo/huge-newer.iso"),
            alloc_bytes: 9999,
            logical_bytes: 9999,
            mtime_secs: 500,
            real_dev: 1,
            ino: 99,
            nlink: 1,
            ext_flags: 0,
        },
    ])));
    assert_eq!(state.sorted_large_file_indices(), vec![1, 0]);
    state.large_sort = LargeSortOrder::OldestFirst;
    assert_eq!(state.sorted_large_file_indices(), vec![0, 1]);

    state.toggle_large_file(1);
    assert_eq!(state.selected_large_alloc_bytes(), 9999);
    assert!(state.stage_trash_large_files_confirmation().is_ok());
    state.cancel_confirmation();

    let mk_dup = |name: &str, ino: u64, mtime: i64| DuplicateFile {
        path: PathBuf::from(format!("/tmp/demo/{name}")),
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        alloc_bytes: 4096,
        logical_bytes: 4096,
        mtime_secs: mtime,
        real_dev: 1,
        ino,
        nlink: 1,
        clone_id: 0,
        ext_flags: 0,
        scan_entry: mock_entry(name, ino, 4096),
    };
    state.apply_worker_message(WorkerMessage::DupesDone(Ok(DuplicateReport {
        groups: vec![DuplicateGroup {
            hash: "abcdef123456".to_string(),
            size_bytes: 4096,
            reclaimable_bytes: 4096,
            has_shared_clones: false,
            files: vec![mk_dup("old.bin", 10, 100), mk_dup("new.bin", 11, 200)],
        }],
        total_duplicate_files: 1,
        total_reclaimable_bytes: 4096,
        ..DuplicateReport::default()
    })));
    assert_eq!(state.select_duplicate_extras_keep_newest(), 1);
    assert!(state.dupes_selected.contains(&(0, 0)), "older copy selected");
    assert!(!state.dupes_selected.contains(&(0, 1)), "newest copy kept");
    assert!(state.toggle_duplicate(0, 1).is_err(), "cannot select final remaining copy");
    assert!(state.stage_trash_duplicates_confirmation().is_ok());
    state.cancel_confirmation();

    // 7. Restore & Maintenance confirmation
    state.apply_worker_message(WorkerMessage::TransactionsLoaded(Ok(vec![TransactionSummary {
        tx_id: "tx-1".to_string(),
        ts_unix_secs: 1_700_000_000,
        mode: "trash".to_string(),
        item_count: 1,
        succeeded: 1,
        failed: 0,
        reclaimed_alloc_bytes: 4096,
        restorable_count: 1,
    }])));
    assert!(state.stage_restore_transaction_confirmation("tx-1".into()).is_ok());
    state.cancel_confirmation();
    assert!(state.stage_maintenance_confirmation(MaintenanceAction::ResetQuickLook).is_ok());
    state.cancel_confirmation();

    let hint = state.apply_worker_message(WorkerMessage::MaintenanceDone(Ok(
        ocu_core::maintenance::MaintenanceResult {
            action: MaintenanceAction::ResetQuickLook,
            applied: true,
            command: "/usr/bin/qlmanage -r cache".to_string(),
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        },
    )));
    assert_eq!(hint, Some(RefreshHint::Doctor));
}

#[test]
fn test_isolated_sandbox_workers_execute_and_restore_rename_excl() {
    let (_tmp, home, cfg, gate) = sandbox();
    let cache_dir = home.join("Library/Caches");
    let trash_dir = home.join(".Trash");
    fs::create_dir_all(&cache_dir).unwrap();
    fs::create_dir_all(&trash_dir).unwrap();

    // 1. spawn_execute_smart_cleanup in Permanent mode removes isolated sandbox cache item & logs audit
    let target_a = cache_dir.join("smart_item.bin");
    fs::write(&target_a, vec![0xABu8; 4096]).unwrap();
    let cand_a = {
        let g = gate.read().unwrap();
        let root = VerifiedRootDir::open(&cache_dir, AllowlistScope::CacheOrLog, &g).unwrap();
        let st = fstatat_realdev(root.as_fd(), Path::new("smart_item.bin").as_os_str()).unwrap();
        let rel = RelativeNoDotDot::single("smart_item.bin").unwrap();
        let se = ScanEntry::from_real_stat(rel.clone(), &st, 0, None, None);
        ScanCandidate {
            rule_id: "test-smart".to_string(),
            rule_name: "Test Smart".to_string(),
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            path: target_a.clone(),
            anchor_root: cache_dir.clone(),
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
            permanent_only: false,
            age_secs: None,
            is_broken_plist_or_dangling: false,
            scan_entry: se,
        }
    };

    let (tx, rx) = unbounded();
    spawn_execute_smart_cleanup(
        Arc::clone(&gate),
        cfg.clone(),
        home.clone(),
        vec![cand_a],
        ExecutionMode::Permanent,
        Arc::new(AtomicBool::new(false)),
        tx,
    );
    match rx.recv().unwrap() {
        WorkerMessage::ExecutionDone { result, .. } => {
            let rep = result.unwrap();
            assert_eq!(rep.results.len(), 1);
            assert_eq!(rep.results[0].outcome.as_str(), "deleted");
            assert!(!target_a.exists());
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 2. spawn_execute_explicit_paths in Permanent mode removes explicit file inside sandbox
    let work_file = home.join("Workspace/extra.tmp");
    fs::create_dir_all(work_file.parent().unwrap()).unwrap();
    fs::write(&work_file, vec![0xCDu8; 4096]).unwrap();

    let (tx2, rx2) = unbounded();
    spawn_execute_explicit_paths(
        Arc::clone(&gate),
        cfg.clone(),
        home.clone(),
        vec![(work_file.clone(), 4096)],
        "large-files".to_string(),
        "Remove Large Files".to_string(),
        NavSection::MyClutter,
        ExecutionMode::Permanent,
        Arc::new(AtomicBool::new(false)),
        tx2,
    );
    match rx2.recv().unwrap() {
        WorkerMessage::ExecutionDone { result, .. } => {
            let rep = result.unwrap();
            assert_eq!(rep.results.len(), 1);
            assert!(!work_file.exists());
        }
        other => panic!("unexpected: {other:?}"),
    }

    // 3. spawn_restore_transaction restores via RENAME_EXCL and refuses overwrite
    let ok_orig = cache_dir.join("restorable.bin");
    let ok_trash = trash_dir.join("restorable.bin");
    fs::write(&ok_trash, b"gui-restore-payload").unwrap();

    let clash_orig = cache_dir.join("clash.bin");
    let clash_trash = trash_dir.join("clash.bin");
    fs::write(&clash_trash, b"from-trash").unwrap();
    fs::write(&clash_orig, b"keep-existing").unwrap();

    let audit = AuditLog::new(cfg.resolved_audit_dir(&home));
    let tx_id = "tx-gui-restore-001".to_string();
    audit
        .record_batch(&[
            AuditRecord {
                tx_id: tx_id.clone(),
                ts_unix_secs: AuditLog::now_unix_secs(),
                mode: "trash".to_string(),
                rule_id: "test".to_string(),
                original_path: ok_orig.clone(),
                trashed_path: Some(ok_trash),
                real_dev: 1,
                file_id: 1,
                alloc_bytes: 4096,
                outcome: "trashed".to_string(),
                errno: None,
                error: None,
            },
            AuditRecord {
                tx_id: tx_id.clone(),
                ts_unix_secs: AuditLog::now_unix_secs(),
                mode: "trash".to_string(),
                rule_id: "test".to_string(),
                original_path: clash_orig.clone(),
                trashed_path: Some(clash_trash.clone()),
                real_dev: 1,
                file_id: 2,
                alloc_bytes: 4096,
                outcome: "trashed".to_string(),
                errno: None,
                error: None,
            },
        ])
        .unwrap();

    let (tx3, rx3) = unbounded();
    spawn_restore_transaction(gate, cfg, home, tx_id, false, tx3);
    match rx3.recv().unwrap() {
        WorkerMessage::RestoreDone(Ok(rep)) => {
            assert_eq!(rep.restored, 1);
            assert_eq!(rep.failed, 1);
            assert_eq!(fs::read(&ok_orig).unwrap(), b"gui-restore-payload");
            assert_eq!(fs::read(&clash_orig).unwrap(), b"keep-existing");
            assert!(clash_trash.exists());
        }
        other => panic!("unexpected: {other:?}"),
    }
}
