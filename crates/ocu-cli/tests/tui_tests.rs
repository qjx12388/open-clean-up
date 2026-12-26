#![forbid(unsafe_code)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ocu_cli::tui::state::{AppState, AppsSubView, InitialTab, LargeDupesSubView, Tab};
use ocu_cli::tui::{PureKeyOutcome, handle_key_pure, render_frame};
use ocu_core::analyzer::{DirNode, DiskTree, FileCandidate};
use ocu_core::apps::{
    AppFootprint, FootprintItem, FootprintKind, InstalledApp, OrphanEntry,
};
use ocu_core::audit::{AuditRecord, TransactionSummary};
use ocu_core::config::AppConfig;
use ocu_core::dupes::{DuplicateFile, DuplicateGroup, DuplicateReport};
use ocu_core::rules::{ManualItem, RuleCategory, ScanCandidate, ScanReport};
use ocu_core::scanner::SubtreeSummary;
use ocu_safety::{AllowlistScope, DeleteScope, FileKind, RelativeNoDotDot, SafetyTier, ScanEntry};
use ratatui::Terminal;
use ratatui::backend::TestBackend;
use std::path::{Path, PathBuf};

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn buffer_text(terminal: &Terminal<TestBackend>) -> String {
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_at(state: &AppState, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("TestBackend terminal");
    terminal.draw(|f| render_frame(f, state)).expect("draw frame");
    buffer_text(&terminal)
}

fn make_entry(name: &str, ino: u64, alloc: u64) -> ScanEntry {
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

fn make_candidate(rule_id: &str, name: &str, tier: SafetyTier, alloc: u64) -> ScanCandidate {
    ScanCandidate {
        rule_id: rule_id.to_string(),
        rule_name: format!("Rule {rule_id}"),
        category: RuleCategory::SystemUserJunk,
        tier,
        path: PathBuf::from(format!("/tmp/home/Library/Caches/{name}")),
        anchor_root: PathBuf::from("/tmp/home/Library/Caches"),
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        allowlist_scope: AllowlistScope::CacheOrLog,
        delete_scope: DeleteScope::AutomatedJunk,
        alloc_bytes: alloc,
        logical_bytes: alloc,
        file_count: 4,
        running_app_warning: None,
        fda_required: false,
        manual_hint: None,
        chmod_readonly: false,
        permanent_only: false,
        age_secs: Some(7200),
        is_broken_plist_or_dangling: false,
        scan_entry: make_entry(name, 100 + alloc % 97, alloc),
    }
}

fn build_populated_state() -> AppState {
    let mut state = AppState::new(
        PathBuf::from("/tmp/home"),
        AppConfig::default(),
        &InitialTab::SmartCleanup,
    );

    // Tab 1: Smart Cleanup with SAFE, MOD, RISKY, and INFO items
    let report = ScanReport {
        candidates: vec![
            make_candidate("user-app-caches", "com.example.safe", SafetyTier::Safe, 10 * 1024 * 1024),
            make_candidate("xcode-device-support", "17.5", SafetyTier::Moderate, 250 * 1024 * 1024),
            make_candidate("broken-plists", "com.old.broken.plist", SafetyTier::Risky, 4096),
        ],
        manual_items: vec![ManualItem {
            rule_id: "docker-disk".to_string(),
            rule_name: "Docker Desktop Data".to_string(),
            category: RuleCategory::Developer,
            path: PathBuf::from("/tmp/home/Library/Containers/com.docker.docker"),
            alloc_bytes: 4 * 1024 * 1024 * 1024,
            logical_bytes: 4 * 1024 * 1024 * 1024,
            file_count: 10,
            description: "Review inside Docker Desktop before pruning.".to_string(),
            command_hint: Some("docker system prune".to_string()),
        }],
        local_snapshots: vec!["com.apple.TimeMachine.2026-12-26".to_string()],
        elapsed_ms: 42,
        total_reclaimable_alloc_bytes: 260 * 1024 * 1024 + 4096,
        total_reclaimable_logical_bytes: 260 * 1024 * 1024 + 4096,
        ..ScanReport::default()
    };
    state.set_smart_report(report);

    // Tab 2: Apps & Orphans
    let app = InstalledApp {
        name: "MockApp".to_string(),
        display_name: "MockApp".to_string(),
        bundle_id: "com.example.mockapp".to_string(),
        version: Some("1.2.3".to_string()),
        executable: Some("MockApp".to_string()),
        team_id: Some("ABCDE12345".to_string()),
        helper_bundle_ids: Vec::new(),
        path: PathBuf::from("/Applications/MockApp.app"),
        app_bytes: 64 * 1024 * 1024,
        is_system_or_restricted: false,
        is_running: false,
    };
    state.apps = vec![app.clone()];
    state.selected_footprint = Some(AppFootprint {
        app,
        items: vec![FootprintItem {
            path: PathBuf::from("/tmp/home/Library/Caches/com.example.mockapp"),
            anchor_root: PathBuf::from("/tmp/home/Library/Caches"),
            rel_path: Some(RelativeNoDotDot::new(Path::new("com.example.mockapp")).unwrap()),
            kind: FootprintKind::Caches,
            allowlist_scope: Some(AllowlistScope::AppLeftoverRoot),
            delete_scope: Some(DeleteScope::AppLeftover),
            alloc_bytes: 8 * 1024 * 1024,
            logical_bytes: 8 * 1024 * 1024,
            file_count: 12,
            tier: SafetyTier::Risky,
            requires_root: false,
            is_launch_agent: false,
            scan_entry: None,
        }],
        total_alloc_bytes: 72 * 1024 * 1024,
        deletable_alloc_bytes: 72 * 1024 * 1024,
        shared_group_containers_kept: vec![PathBuf::from(
            "/tmp/home/Library/Group Containers/ABCDE12345.shared",
        )],
    });
    state.orphans = vec![OrphanEntry {
        path: PathBuf::from("/tmp/home/Library/Caches/com.gone.app"),
        anchor_root: PathBuf::from("/tmp/home/Library/Caches"),
        rel_path: RelativeNoDotDot::new(Path::new("com.gone.app")).unwrap(),
        identifier: "com.gone.app".to_string(),
        location_kind: FootprintKind::Caches,
        alloc_bytes: 2 * 1024 * 1024,
        logical_bytes: 2 * 1024 * 1024,
        file_count: 3,
        tier: SafetyTier::Risky,
        gate_deletable: true,
        scan_entry: None,
    }];

    // Tab 3: Disk Analyzer (root -> big -> nested)
    state.disk_tree = Some(DiskTree {
        root_path: PathBuf::from("/tmp/home"),
        nodes: vec![
            DirNode {
                id: 0,
                parent: None,
                name: "home".to_string(),
                alloc_bytes: 120 * 1024 * 1024,
                logical_bytes: 120 * 1024 * 1024,
                file_count: 50,
                dir_count: 3,
                children: vec![1, 2],
            },
            DirNode {
                id: 1,
                parent: Some(0),
                name: "big_dir".to_string(),
                alloc_bytes: 100 * 1024 * 1024,
                logical_bytes: 100 * 1024 * 1024,
                file_count: 40,
                dir_count: 1,
                children: vec![3],
            },
            DirNode {
                id: 2,
                parent: Some(0),
                name: "small_dir".to_string(),
                alloc_bytes: 20 * 1024 * 1024,
                logical_bytes: 20 * 1024 * 1024,
                file_count: 10,
                dir_count: 0,
                children: vec![],
            },
            DirNode {
                id: 3,
                parent: Some(1),
                name: "nested_cache".to_string(),
                alloc_bytes: 100 * 1024 * 1024,
                logical_bytes: 100 * 1024 * 1024,
                file_count: 40,
                dir_count: 0,
                children: vec![],
            },
        ],
        summary: SubtreeSummary::default(),
        elapsed_ms: 15,
    });

    // Tab 4: Large & Duplicates
    state.large_files = vec![FileCandidate {
        path: PathBuf::from("/tmp/home/Downloads/big-iso.dmg"),
        alloc_bytes: 900 * 1024 * 1024,
        logical_bytes: 900 * 1024 * 1024,
        mtime_secs: 1_700_000_000,
        real_dev: 1,
        ino: 55,
        nlink: 1,
        ext_flags: 0,
    }];
    let mk_dup = |name: &str, ino: u64| DuplicateFile {
        path: PathBuf::from(format!("/tmp/home/{name}")),
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        alloc_bytes: 4 * 1024 * 1024,
        logical_bytes: 4 * 1024 * 1024,
        mtime_secs: 1_700_000_000,
        real_dev: 1,
        ino,
        nlink: 1,
        clone_id: 0,
        ext_flags: 0,
        scan_entry: make_entry(name, ino, 4 * 1024 * 1024),
    };
    state.dup_report = Some(DuplicateReport {
        groups: vec![DuplicateGroup {
            hash: "0123456789abcdef".to_string(),
            size_bytes: 4 * 1024 * 1024,
            reclaimable_bytes: 4 * 1024 * 1024,
            has_shared_clones: false,
            files: vec![mk_dup("copy_a.bin", 200), mk_dup("copy_b.bin", 201)],
        }],
        total_duplicate_files: 1,
        total_reclaimable_bytes: 4 * 1024 * 1024,
        ..DuplicateReport::default()
    });
    state.rebuild_dup_rows();

    // Tab 5: Audit & Restore
    state.transactions = vec![TransactionSummary {
        tx_id: "tx-1700000-123-1".to_string(),
        ts_unix_secs: 1_700_000_000,
        mode: "trash".to_string(),
        item_count: 2,
        succeeded: 2,
        failed: 0,
        reclaimed_alloc_bytes: 12 * 1024 * 1024,
        restorable_count: 2,
    }];
    state.tx_records_for = Some("tx-1700000-123-1".to_string());
    state.tx_records = vec![AuditRecord {
        tx_id: "tx-1700000-123-1".to_string(),
        ts_unix_secs: 1_700_000_000,
        mode: "trash".to_string(),
        rule_id: "user-app-caches".to_string(),
        original_path: PathBuf::from("/tmp/home/Library/Caches/com.example.safe"),
        trashed_path: Some(PathBuf::from("/tmp/home/.Trash/com.example.safe")),
        real_dev: 1,
        file_id: 100,
        alloc_bytes: 10 * 1024 * 1024,
        outcome: "trashed".to_string(),
        errno: None,
        error: None,
    }];

    state
}

#[test]
fn test_render_all_five_tabs_empty_and_populated_standard_and_tiny() {
    let sizes = [(120u16, 40u16), (45u16, 14u16)];

    // 1. Empty state across all 5 tabs + subviews + help overlay
    for &(w, h) in &sizes {
        let mut empty = AppState::new(
            PathBuf::from("/tmp/home"),
            AppConfig::default(),
            &InitialTab::SmartCleanup,
        );
        for &tab in Tab::ALL {
            empty.tab = tab;
            let text = render_at(&empty, w, h);
            assert!(text.contains("open-clean-up"), "missing title at {w}x{h} on {tab:?}");
            assert!(
                text.contains("q: Quit") || text.contains("q:Quit"),
                "missing footer at {w}x{h} on {tab:?}:\n{text}"
            );
        }
        empty.apps_subview = AppsSubView::Orphans;
        empty.tab = Tab::AppsOrphans;
        let _ = render_at(&empty, w, h);
        empty.ld_subview = LargeDupesSubView::Dupes;
        empty.tab = Tab::LargeDupes;
        let _ = render_at(&empty, w, h);
        empty.show_help = true;
        let help = render_at(&empty, w, h);
        assert!(help.contains("Keybindings") || w < 50);
    }

    // 2. Populated state across all 5 tabs + subviews at 120x40 and 45x14
    for &(w, h) in &sizes {
        let mut state = build_populated_state();

        state.tab = Tab::SmartCleanup;
        let smart = render_at(&state, w, h);
        if w >= 80 {
            assert!(smart.contains("SAFE"), "missing SAFE badge:\n{smart}");
            assert!(smart.contains("MOD"), "missing MOD badge:\n{smart}");
            assert!(smart.contains("RISKY"), "missing RISKY badge:\n{smart}");
            assert!(smart.contains("INFO"), "missing INFO badge:\n{smart}");
            assert!(smart.contains("1 Smart Cleanup"));
            assert!(smart.contains("q: Quit"));
        }

        state.tab = Tab::AppsOrphans;
        state.apps_subview = AppsSubView::Apps;
        let apps_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(apps_txt.contains("MockApp"));
            assert!(apps_txt.contains("Shared") || apps_txt.contains("Preserved"));
        }
        state.apps_subview = AppsSubView::Orphans;
        let orph_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(orph_txt.contains("com.gone.app"));
        }

        state.tab = Tab::DiskAnalyzer;
        let an_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(an_txt.contains("big_dir/"));
            assert!(an_txt.contains("Space Lens:"));
        }

        state.tab = Tab::LargeDupes;
        state.ld_subview = LargeDupesSubView::Large;
        let lg_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(lg_txt.contains("big-iso.dmg"));
        }
        state.ld_subview = LargeDupesSubView::Dupes;
        let dp_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(dp_txt.contains("Group 1"));
            assert!(dp_txt.contains("copy_a.bin"));
        }

        state.tab = Tab::AuditRestore;
        let au_txt = render_at(&state, w, h);
        if w >= 80 {
            assert!(au_txt.contains("tx-1700000-123-1"));
            assert!(au_txt.contains("trashed"));
        }
    }
}

#[test]
fn test_interactive_flows_and_confirm_modal_defaults_to_cancel() {
    let mut state = build_populated_state();

    // Tab switching via Tab, BackTab, and 1-5
    assert_eq!(state.tab, Tab::SmartCleanup);
    assert!(matches!(handle_key_pure(&mut state, key(KeyCode::Tab)), PureKeyOutcome::TabChanged));
    assert_eq!(state.tab, Tab::AppsOrphans);
    assert!(matches!(handle_key_pure(&mut state, key(KeyCode::BackTab)), PureKeyOutcome::TabChanged));
    assert_eq!(state.tab, Tab::SmartCleanup);
    assert!(matches!(handle_key_pure(&mut state, key(KeyCode::Char('3'))), PureKeyOutcome::TabChanged));
    assert_eq!(state.tab, Tab::DiskAnalyzer);

    // Space Lens drill-in (Enter) & go-up (Backspace)
    assert_eq!(state.analyzer_node_id, 0);
    handle_key_pure(&mut state, key(KeyCode::Enter));
    assert_eq!(state.analyzer_node_id, 1, "should drill into big_dir");
    let drilled = render_at(&state, 120, 40);
    assert!(drilled.contains("nested_cache/"));
    handle_key_pure(&mut state, key(KeyCode::Backspace));
    assert_eq!(state.analyzer_node_id, 0, "should return to root");

    // Duplicate last-copy guard via Space key in Large & Dupes tab
    handle_key_pure(&mut state, key(KeyCode::Char('4')));
    assert_eq!(state.tab, Tab::LargeDupes);
    handle_key_pure(&mut state, key(KeyCode::Char('t')));
    assert_eq!(state.ld_subview, LargeDupesSubView::Dupes);
    // Row 0 is GroupHeader, Row 1 is copy_a.bin, Row 2 is copy_b.bin
    handle_key_pure(&mut state, key(KeyCode::Down));
    handle_key_pure(&mut state, key(KeyCode::Char(' ')));
    assert!(state.dup_selected.contains(&(0, 0)));
    handle_key_pure(&mut state, key(KeyCode::Down));
    handle_key_pure(&mut state, key(KeyCode::Char(' ')));
    assert!(!state.dup_selected.contains(&(0, 1)), "last copy must never be selectable");
    assert!(state.status_msg.contains("at least 1 copy"));

    // Smart Cleanup Space selection + Confirmation Modal default Cancel focus
    handle_key_pure(&mut state, key(KeyCode::Char('1')));
    handle_key_pure(&mut state, key(KeyCode::Char(' ')));
    assert!(state.smart_selected.contains(&0));
    handle_key_pure(&mut state, key(KeyCode::Char('a')));
    let modal = state.modal.as_ref().expect("confirmation modal must open");
    assert!(!modal.focus_confirm, "modal default focus MUST be Cancel");

    // Render modal at both 120x40 and 45x14
    let modal_txt = render_at(&state, 120, 40);
    assert!(modal_txt.contains("Confirmation Required"));
    assert!(modal_txt.contains("MOVE TO TRASH"));
    assert!(modal_txt.contains("Cancel (n / Esc)"));
    let tiny_modal = render_at(&state, 45, 14);
    assert!(
        tiny_modal.contains("Cancel (n)") && tiny_modal.contains("Confirm (y)"),
        "tiny modal must keep buttons visible:\n{tiny_modal}"
    );

    // Pressing Enter while Cancel is focused MUST cancel without emitting Confirmed
    let out = handle_key_pure(&mut state, key(KeyCode::Enter));
    assert!(matches!(out, PureKeyOutcome::Handled));
    assert!(state.modal.is_none());
    assert!(state.status_msg.contains("Cancelled"));

    // Re-open and verify 'n' and 'Esc' cancel without mutation
    handle_key_pure(&mut state, key(KeyCode::Char('a')));
    assert!(state.modal.is_some());
    assert!(matches!(handle_key_pure(&mut state, key(KeyCode::Char('n'))), PureKeyOutcome::Handled));
    assert!(state.modal.is_none());

    handle_key_pure(&mut state, key(KeyCode::Char('a')));
    assert!(state.modal.is_some());
    assert!(matches!(handle_key_pure(&mut state, key(KeyCode::Esc)), PureKeyOutcome::Handled));
    assert!(state.modal.is_none());

    // Re-open and verify 'y' returns PureKeyOutcome::Confirmed
    handle_key_pure(&mut state, key(KeyCode::Char('a')));
    assert!(matches!(
        handle_key_pure(&mut state, key(KeyCode::Char('y'))),
        PureKeyOutcome::Confirmed(_)
    ));
    assert!(state.modal.is_none());

    // Re-open, toggle focus to Confirm with Right arrow, then Enter confirms
    handle_key_pure(&mut state, key(KeyCode::Char('a')));
    handle_key_pure(&mut state, key(KeyCode::Right));
    assert!(state.modal.as_ref().unwrap().focus_confirm);
    assert!(matches!(
        handle_key_pure(&mut state, key(KeyCode::Enter)),
        PureKeyOutcome::Confirmed(_)
    ));
}
