#![cfg(target_os = "macos")]
//! Unit and isolated APFS tempdir sandbox tests for `ocu_core::{config, rules, apps, maintenance}`.
//!
//! All tests run inside temporary directories with injectable `PolicyRoots::for_sandbox` and NEVER
//! mutate real user or macOS system files.

use ocu_core::apps::{
    InstalledApp, authorize_footprint_item, authorize_orphan, enrich_running_processes,
    find_app_by_query, find_app_footprint, find_orphans, index_installed_apps_in_dirs,
    prepare_roots_for_footprint, prepare_roots_for_orphans,
};
use ocu_core::config::AppConfig;
use ocu_core::maintenance::{MaintenanceAction, run_doctor, run_maintenance};
use ocu_core::rules::{
    RuleCategory, RuleFilter, authorize_candidate, builtin_rule_declared_paths, builtin_rules,
    prepare_roots_for_candidates, scan_rules,
};
use ocu_safety::{
    DeleteMode, DeleteScope, PolicyRoots, RunningProcessSnapshot, SafetyGate, SafetyTier,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

fn canonical_sandbox() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    (tmp, home)
}

fn write_xml_plist(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let full = format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
{body}
</dict>
</plist>
"#
    );
    fs::write(path, full).unwrap();
}

fn create_mock_app(
    apps_dir: &Path,
    bundle_name: &str,
    bundle_id: &str,
    team_id: Option<&str>,
) -> PathBuf {
    let app_root = apps_dir.join(format!("{bundle_name}.app"));
    let contents = app_root.join("Contents");
    let macos = contents.join("MacOS");
    fs::create_dir_all(&macos).unwrap();
    fs::write(macos.join(bundle_name), vec![0xAAu8; 4096]).unwrap();

    let team_xml = team_id
        .map(|t| format!("  <key>TeamIdentifier</key><string>{t}</string>\n"))
        .unwrap_or_default();
    let plist_body = format!(
        "  <key>CFBundleName</key><string>{bundle_name}</string>\n\
         <key>CFBundleDisplayName</key><string>{bundle_name}</string>\n\
         <key>CFBundleIdentifier</key><string>{bundle_id}</string>\n\
         <key>CFBundleShortVersionString</key><string>1.2.3</string>\n\
         <key>CFBundleExecutable</key><string>{bundle_name}</string>\n\
         {team_xml}"
    );
    write_xml_plist(&contents.join("Info.plist"), &plist_body);
    app_root
}

#[test]
fn config_only_appends_protections_and_never_weakens_denylist() {
    let (_tmp, home) = canonical_sandbox();
    let cfg_path = home.join("custom-config.toml");
    let user_secret = home.join("Library/Caches/com.my.precious");
    fs::create_dir_all(&user_secret).unwrap();
    fs::write(user_secret.join("keep.dat"), b"do not touch").unwrap();

    // Even if a user supplies protect_paths and exclude_rules, HardDenylist stays intact
    // and protect_paths only ADDS new protections.
    fs::write(
        &cfg_path,
        format!(
            "protect_paths = [{:?}]\nexclude_rules = [\"pip-cache\"]\ndefault_min_large_mb = 250\ndefault_old_days = 120\n",
            user_secret.to_string_lossy()
        ),
    )
    .unwrap();

    let cfg = AppConfig::load_from(&cfg_path).expect("load_from");
    assert_eq!(cfg.default_min_large_mb, 250);
    assert_eq!(cfg.default_old_days, 120);
    assert!(cfg.is_rule_excluded("pip-cache"));
    assert!(cfg.is_rule_excluded("PIP-CACHE"));
    assert!(!cfg.is_rule_excluded("npm-cache"));

    let extra = cfg.effective_extra_protected(&[], Some(&home));
    let roots = PolicyRoots::for_sandbox(&home, extra).expect("for_sandbox");
    let gate = SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty())
        .expect("SafetyGate");

    // 1. User's protected path inside ~/Library/Caches is now blocked from scanning/deletion.
    let cancel = AtomicBool::new(false);
    let filter = RuleFilter {
        rule_ids: vec!["user-app-caches".to_string()],
        include_manual: false,
        ..Default::default()
    };
    let report = scan_rules(&gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");
    assert!(
        report
            .candidates
            .iter()
            .all(|c| !c.path.ends_with("com.my.precious")),
        "extra_protected cache path must never appear as a candidate"
    );

    // 2. Built-in immutable denylist entries (~/.ssh, ~/Library/Keychains, /System) remain blocked.
    for critical in [
        home.join(".ssh"),
        home.join("Library/Keychains"),
        home.join("Library/Application Support/open-clean-up"),
    ] {
        fs::create_dir_all(&critical).unwrap();
        assert!(
            gate.denylist()
                .check_delete_target(
                    &ocu_safety::CanonicalPath::from_dir_path(&critical).unwrap(),
                    DeleteScope::AutomatedJunk,
                    SafetyTier::Safe,
                )
                .is_err(),
            "hard denylist must remain enforced for {critical:?}"
        );
    }
}

#[test]
fn declarative_rules_never_declare_forbidden_targets() {
    let rules = builtin_rules();
    assert!(
        rules.len() >= 35,
        "expected comprehensive catalog (>=35 rules), got {}",
        rules.len()
    );

    let declared = builtin_rule_declared_paths();
    for (rule_id, path_str) in &declared {
        let lower = path_str.to_ascii_lowercase();
        assert!(
            !lower.contains(".lproj"),
            "rule {rule_id} must NEVER target .lproj localization files: {path_str}"
        );
        assert!(
            !lower.contains("lipo"),
            "rule {rule_id} must NEVER perform universal binary thinning: {path_str}"
        );
        assert!(
            !lower.contains(".cargo/bin") && !lower.contains(".cargo/credentials"),
            "rule {rule_id} must NEVER touch ~/.cargo/bin or credentials: {path_str}"
        );
        for forbidden_browser_data in [
            "cookies",
            "login data",
            "history",
            "bookmarks",
            "extensions",
            "indexeddb",
            "local storage",
            "keychain",
        ] {
            assert!(
                !lower.contains(forbidden_browser_data),
                "rule {rule_id} must NEVER touch {forbidden_browser_data}: {path_str}"
            );
        }
    }

    // Verify Docker/OrbStack/Colima/Ollama/HuggingFace are strictly Manual (NEVER auto-deletable).
    for manual_id in [
        "docker-desktop-data",
        "orbstack-data",
        "colima-data",
        "ollama-models",
        "huggingface-cache",
        "core-simulator-devices",
    ] {
        let rule = rules
            .iter()
            .find(|r| r.id == manual_id)
            .unwrap_or_else(|| panic!("missing manual rule {manual_id}"));
        assert_eq!(
            rule.tier,
            SafetyTier::Manual,
            "rule {manual_id} MUST be SafetyTier::Manual"
        );
        assert!(
            rule.command_hint.is_some(),
            "manual rule {manual_id} must provide a safe CLI command_hint"
        );
    }

    // Verify zero duplicate rule IDs.
    let mut ids: Vec<&str> = rules.iter().map(|r| r.id).collect();
    let count_before = ids.len();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), count_before, "duplicate rule IDs detected");
}

#[test]
fn user_app_caches_skips_running_apps_apple_entries_and_specialized_rules() {
    let (_tmp, home) = canonical_sandbox();
    let caches = home.join("Library/Caches");
    fs::create_dir_all(caches.join("com.apple.Safari")).unwrap();
    fs::write(caches.join("com.apple.Safari/cache.db"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(caches.join("com.apple.CloudKit")).unwrap();
    fs::write(caches.join("com.apple.CloudKit/ck.db"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(caches.join("systemgroup.com.apple.icloud")).unwrap();
    fs::write(caches.join("systemgroup.com.apple.icloud/sg.db"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(caches.join("com.running.editor")).unwrap();
    fs::write(caches.join("com.running.editor/tmp.bin"), vec![1u8; 4096]).unwrap();

    fs::create_dir_all(caches.join("com.idle.tool")).unwrap();
    fs::write(caches.join("com.idle.tool/tmp.bin"), vec![2u8; 8192]).unwrap();

    // Specialized developer cache dir should be owned by `homebrew-cache`, NOT `user-app-caches`.
    fs::create_dir_all(caches.join("Homebrew")).unwrap();
    fs::write(caches.join("Homebrew/bottle.tar.gz"), vec![3u8; 8192]).unwrap();

    let mut procs = RunningProcessSnapshot::empty();
    procs.register_bundle_id("com.running.editor");

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let gate = SafetyGate::with_processes(roots.clone(), procs).expect("SafetyGate");
    let cfg = AppConfig::default();
    let cancel = AtomicBool::new(false);

    // 1. Scan ONLY `user-app-caches`: must find `com.idle.tool`, skip `com.running.editor`,
    //    skip `com.apple.*`, and skip `Homebrew` (no double counting).
    let filter = RuleFilter {
        rule_ids: vec!["user-app-caches".to_string()],
        include_manual: false,
        ..Default::default()
    };
    let report = scan_rules(&gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");
    assert_eq!(report.candidates.len(), 1);
    assert!(report.candidates[0].path.ends_with("com.idle.tool"));
    assert!(
        report
            .skipped_running
            .iter()
            .any(|s| s.running_app == "com.running.editor"),
        "running app cache must be recorded in skipped_running"
    );

    // 2. Candidate authorizes cleanly into a DeletionPermit.
    let (cache, errs) = prepare_roots_for_candidates(&report.candidates, &gate);
    assert!(errs.is_empty());
    let permit = authorize_candidate(&cache, &report.candidates[0], &gate, DeleteMode::Trash)
        .expect("idle cache candidate must authorize");
    assert_eq!(permit.tier(), SafetyTier::Safe);

    // 3. Scanning both `user-app-caches` and `homebrew-cache` must report each exactly once
    //    (homebrew-cache uses WholeDir, producing 1 atomic candidate for `~/Library/Caches/Homebrew`).
    let both_filter = RuleFilter {
        rule_ids: vec!["user-app-caches".to_string(), "homebrew-cache".to_string()],
        include_manual: false,
        ..Default::default()
    };
    let both = scan_rules(&gate, &roots, &cfg, &both_filter, &cancel, None).expect("scan_rules");
    assert!(both.candidates.iter().any(|c| c.rule_id == "user-app-caches" && c.path.ends_with("com.idle.tool")));
    assert!(both.candidates.iter().any(|c| c.rule_id == "homebrew-cache" && c.path.ends_with("Homebrew") && c.file_count == 1));
    assert_eq!(both.candidates.len(), 2);
}

#[test]
fn detects_broken_plists_and_dangling_launch_agents_accurately() {
    let (_tmp, home) = canonical_sandbox();
    let prefs = home.join("Library/Preferences");
    let agents = home.join("Library/LaunchAgents");
    fs::create_dir_all(&prefs).unwrap();
    fs::create_dir_all(&agents).unwrap();

    // Valid plist vs corrupt plist vs Apple corrupt plist (must be ignored).
    let valid_plist = prefs.join("com.example.good.plist");
    write_xml_plist(&valid_plist, "<key>Theme</key><string>Dark</string>");

    let broken_plist = prefs.join("com.example.broken.plist");
    fs::write(&broken_plist, b"<<<not a valid xml or binary plist!!!").unwrap();

    let apple_broken = prefs.join("com.apple.system.plist");
    fs::write(&apple_broken, b"not valid plist but apple-owned").unwrap();

    let systemgroup_broken =
        prefs.join("systemgroup.com.apple.icloud.searchpartyd.sharedsettings.plist");
    fs::write(&systemgroup_broken, b"not valid plist but systemgroup apple-owned").unwrap();

    // Backdate mtimes by 5 minutes so the 60s mid-write grace period does not skip them.
    // (Use a child binary or simply verify via std::fs::File::set_modified available in Rust 1.75+!)
    let past = std::time::SystemTime::now() - std::time::Duration::from_secs(300);
    for p in [&valid_plist, &broken_plist, &apple_broken, &systemgroup_broken] {
        fs::OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_modified(past)
            .unwrap();
    }

    // Valid LaunchAgent pointing to an existing executable vs dangling LaunchAgent pointing to missing path.
    let real_bin = home.join("existing_daemon");
    fs::write(&real_bin, b"#!/bin/sh\n").unwrap();

    write_xml_plist(
        &agents.join("com.example.alive.plist"),
        &format!(
            "<key>Label</key><string>com.example.alive</string>\n\
             <key>Program</key><string>{}</string>",
            real_bin.display()
        ),
    );
    write_xml_plist(
        &agents.join("com.example.ghost.plist"),
        &format!(
            "<key>Label</key><string>com.example.ghost</string>\n\
             <key>ProgramArguments</key><array><string>{}</string></array>",
            home.join("nonexistent_binary_12345").display()
        ),
    );
    write_xml_plist(
        &agents.join("com.apple.ghost.plist"),
        &format!(
            "<key>Label</key><string>com.apple.ghost</string>\n\
             <key>Program</key><string>{}</string>",
            home.join("nonexistent_apple_binary").display()
        ),
    );

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let gate = SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty())
        .expect("SafetyGate");
    let cfg = AppConfig::default();
    let cancel = AtomicBool::new(false);

    let filter = RuleFilter {
        rule_ids: vec![
            "broken-plists".to_string(),
            "dangling-launch-agents".to_string(),
        ],
        max_tier: Some(SafetyTier::Risky),
        include_manual: false,
        ..Default::default()
    };
    let report = scan_rules(&gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");

    let broken: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| c.rule_id == "broken-plists")
        .collect();
    assert_eq!(broken.len(), 1, "expected exactly 1 broken plist, got {broken:?}");
    assert!(broken[0].path.ends_with("com.example.broken.plist"));
    assert!(broken[0].is_broken_plist_or_dangling);
    assert_eq!(broken[0].tier, SafetyTier::Risky);

    let dangling: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| c.rule_id == "dangling-launch-agents")
        .collect();
    assert_eq!(dangling.len(), 1, "expected exactly 1 dangling agent, got {dangling:?}");
    assert!(dangling[0].path.ends_with("com.example.ghost.plist"));
    assert!(dangling[0].is_broken_plist_or_dangling);
}

#[test]
fn browser_rules_scan_only_cache_subdirs_and_skip_when_running() {
    let (_tmp, home) = canonical_sandbox();
    let chrome_default = home.join("Library/Application Support/Google/Chrome/Default");
    fs::create_dir_all(chrome_default.join("Cache")).unwrap();
    fs::write(chrome_default.join("Cache/data_0"), vec![7u8; 8192]).unwrap();
    fs::write(chrome_default.join("Cookies"), b"sensitive_cookie").unwrap();
    fs::write(chrome_default.join("Login Data"), b"sensitive_passwords").unwrap();
    fs::write(chrome_default.join("History"), b"sensitive_history").unwrap();

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let cfg = AppConfig::default();
    let cancel = AtomicBool::new(false);
    let filter = RuleFilter::category(RuleCategory::Browsers, SafetyTier::Safe);

    // 1. When Chrome is idle, ONLY Cache/data_0 is returned — NEVER Cookies/Login Data/History.
    let idle_gate = SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty())
        .expect("SafetyGate");
    let report = scan_rules(&idle_gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");
    assert_eq!(report.candidates.len(), 1);
    assert!(report.candidates[0].path.ends_with("Cache/data_0"));
    assert!(report.candidates.iter().all(|c| {
        let s = c.path.to_string_lossy();
        !s.contains("Cookies") && !s.contains("Login Data") && !s.contains("History")
    }));

    // 2. When Chrome is running, chrome-cache must be skipped cleanly.
    let running_procs = RunningProcessSnapshot::from_paths(
        vec![(
            999,
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        )],
        false,
    );
    let busy_gate =
        SafetyGate::with_processes(roots.clone(), running_procs).expect("SafetyGate");
    let busy_report =
        scan_rules(&busy_gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");
    assert!(
        busy_report
            .candidates
            .iter()
            .all(|c| c.rule_id != "chrome-cache"),
        "chrome-cache must produce zero candidates while Google Chrome is running"
    );
    assert!(
        busy_report
            .skipped_running
            .iter()
            .any(|s| s.rule_id == "chrome-cache"),
        "chrome-cache must be listed in skipped_running"
    );
}

#[test]
fn app_footprint_team_id_group_containers_refcounting_and_reset_mode() {
    let (_tmp, home) = canonical_sandbox();
    let apps_dir = home.join("Applications");
    fs::create_dir_all(&apps_dir).unwrap();

    // Two apps sharing Team ID `TEAMSHARED` + one solo app with unique Team ID `TEAMSOLO99`.
    let _app_a = create_mock_app(&apps_dir, "SuiteAlpha", "com.suite.alpha", Some("TEAMSHARED"));
    let _app_b = create_mock_app(&apps_dir, "SuiteBeta", "com.suite.beta", Some("TEAMSHARED"));
    let _app_solo = create_mock_app(&apps_dir, "SoloTool", "com.solo.tool", Some("TEAMSOLO99"));

    // Create residue files for SuiteAlpha & SoloTool + Group Containers for both Team IDs.
    let lib = home.join("Library");
    fs::create_dir_all(lib.join("Caches/com.suite.alpha")).unwrap();
    fs::write(lib.join("Caches/com.suite.alpha/c.bin"), vec![1u8; 4096]).unwrap();
    fs::create_dir_all(lib.join("Application Support/SuiteAlpha")).unwrap();
    fs::write(lib.join("Application Support/SuiteAlpha/db.sqlite"), vec![1u8; 4096]).unwrap();
    fs::create_dir_all(lib.join("Group Containers/TEAMSHARED.com.suite.shared")).unwrap();
    fs::write(
        lib.join("Group Containers/TEAMSHARED.com.suite.shared/shared.db"),
        vec![1u8; 4096],
    )
    .unwrap();
    fs::create_dir_all(lib.join("Group Containers/TEAMSOLO99.com.solo.data")).unwrap();
    fs::write(
        lib.join("Group Containers/TEAMSOLO99.com.solo.data/solo.db"),
        vec![1u8; 4096],
    )
    .unwrap();
    fs::create_dir_all(lib.join("HTTPStorages/com.solo.tool")).unwrap();
    fs::write(lib.join("HTTPStorages/com.solo.tool/http.bin"), vec![1u8; 4096]).unwrap();

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let mut procs = RunningProcessSnapshot::empty();
    let cancel = AtomicBool::new(false);

    let apps = index_installed_apps_in_dirs(std::slice::from_ref(&apps_dir), &roots, &procs, &cancel)
        .expect("index_installed_apps_in_dirs");
    assert_eq!(apps.len(), 3);
    enrich_running_processes(&mut procs, &apps);

    let gate = SafetyGate::with_processes(roots.clone(), procs).expect("SafetyGate");

    // 1. SuiteAlpha shares TEAMSHARED with SuiteBeta -> Group Container MUST be kept!
    let alpha = find_app_by_query(&apps, "com.suite.alpha").expect("find SuiteAlpha");
    let fp_alpha =
        find_app_footprint(alpha, &apps, &roots, &gate, false, &cancel).expect("footprint alpha");
    assert!(
        fp_alpha
            .shared_group_containers_kept
            .iter()
            .any(|p| p.ends_with("TEAMSHARED.com.suite.shared")),
        "shared Group Container must be preserved in shared_group_containers_kept"
    );
    assert!(
        fp_alpha
            .items
            .iter()
            .all(|i| !i.path.ends_with("TEAMSHARED.com.suite.shared")),
        "shared Group Container must NOT be in removable items"
    );
    assert!(
        fp_alpha.items.iter().any(|i| i.path.ends_with("SuiteAlpha.app")),
        "full uninstall must include .app bundle"
    );

    // 2. Reset-only mode must omit SuiteAlpha.app while keeping caches/support.
    let fp_reset =
        find_app_footprint(alpha, &apps, &roots, &gate, true, &cancel).expect("reset alpha");
    assert!(
        fp_reset
            .items
            .iter()
            .all(|i| !i.path.ends_with("SuiteAlpha.app")),
        "reset_only must omit .app bundle"
    );
    assert!(
        fp_reset
            .items
            .iter()
            .any(|i| i.path.ends_with("com.suite.alpha"))
    );

    // 3. SoloTool has unique Team ID TEAMSOLO99 (0 other apps share it) -> Group Container IS included!
    //    Also HTTPStorages (HardDenylist-blocked) is reported as SafetyTier::Manual, never auto-deletable.
    let solo = find_app_by_query(&apps, "SoloTool").expect("find SoloTool");
    let fp_solo =
        find_app_footprint(solo, &apps, &roots, &gate, false, &cancel).expect("footprint solo");
    assert!(fp_solo.shared_group_containers_kept.is_empty());
    let gc_item = fp_solo
        .items
        .iter()
        .find(|i| i.path.ends_with("TEAMSOLO99.com.solo.data"))
        .expect("unshared Group Container should be removable");
    assert_eq!(gc_item.tier, SafetyTier::Risky);

    let http_item = fp_solo
        .items
        .iter()
        .find(|i| i.path.ends_with("HTTPStorages/com.solo.tool"))
        .expect("HTTPStorages should be visible for reporting");
    assert_eq!(http_item.tier, SafetyTier::Manual);

    // Authorizing deletable footprint items works; authorizing Manual HTTPStorages is refused.
    let (cache, errs) = prepare_roots_for_footprint(&fp_solo, &gate);
    assert!(errs.is_empty());
    assert!(authorize_footprint_item(&cache, gc_item, &gate, DeleteMode::Trash).is_ok());
    assert!(authorize_footprint_item(&cache, http_item, &gate, DeleteMode::Trash).is_err());

    // 4. System/restricted app must be refused by find_app_footprint.
    let fake_system_app = InstalledApp {
        name: "Safari".to_string(),
        display_name: "Safari".to_string(),
        bundle_id: "com.apple.Safari".to_string(),
        version: None,
        executable: None,
        team_id: None,
        path: PathBuf::from("/System/Applications/Safari.app"),
        app_bytes: 0,
        is_system_or_restricted: true,
        is_running: false,
        helper_bundle_ids: Vec::new(),
    };
    assert!(find_app_footprint(&fake_system_app, &apps, &roots, &gate, false, &cancel).is_err());
}

#[test]
fn orphan_detector_excludes_apple_installed_running_cli_and_self() {
    let (_tmp, home) = canonical_sandbox();
    let apps_dir = home.join("Applications");
    fs::create_dir_all(&apps_dir).unwrap();
    let _installed = create_mock_app(&apps_dir, "KeptApp", "com.vendor.kept", None);

    let caches = home.join("Library/Caches");
    for dir in [
        "com.apple.Spotlight",          // Apple -> excluded
        "systemgroup.com.apple.icloud", // Apple systemgroup -> excluded
        "com.vendor.kept",              // Installed -> excluded
        "com.vendor.kept.helper",       // Child of installed -> excluded
        "com.running.daemon",           // Running -> excluded
        "com.jetbrains.toolbox",        // Known CLI/dev allowlist -> excluded
        "com.docker.cli",               // Known CLI/dev allowlist -> excluded
        "io.sentry",                    // Shared SDK folder -> excluded
        "com.bugsnag.Bugsnag",          // Shared SDK folder -> excluded
        "com.opencleanup.app",          // Self -> excluded
        "com.deleted.oldapp",           // True orphan -> INCLUDED!
    ] {
        fs::create_dir_all(caches.join(dir)).unwrap();
        fs::write(caches.join(dir).join("data.bin"), vec![1u8; 4096]).unwrap();
    }

    // Regression: Apple `systemgroup.com.apple.*` preference file must NEVER be reported as an orphan.
    let prefs = home.join("Library/Preferences");
    fs::create_dir_all(&prefs).unwrap();
    write_xml_plist(
        &prefs.join("systemgroup.com.apple.icloud.searchpartyd.sharedsettings.plist"),
        "<key>Enabled</key><true/>",
    );

    let mut procs = RunningProcessSnapshot::empty();
    procs.register_bundle_id("com.running.daemon");

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let cancel = AtomicBool::new(false);
    let apps = index_installed_apps_in_dirs(&[apps_dir], &roots, &procs, &cancel)
        .expect("index apps");
    let gate = SafetyGate::with_processes(roots.clone(), procs.clone()).expect("SafetyGate");

    let orphans = find_orphans(&apps, &roots, &gate, &procs, &cancel).expect("find_orphans");
    assert_eq!(orphans.len(), 1, "expected only com.deleted.oldapp, got {orphans:?}");
    assert_eq!(orphans[0].identifier, "com.deleted.oldapp");
    assert_eq!(orphans[0].tier, SafetyTier::Risky);
    assert!(orphans[0].gate_deletable);

    let (cache, errs) = prepare_roots_for_orphans(&orphans, &gate);
    assert!(errs.is_empty());
    assert!(authorize_orphan(&cache, &orphans[0], &gate, DeleteMode::Trash).is_ok());
}

#[test]
fn maintenance_dry_run_executes_zero_commands_and_doctor_is_readonly() {
    for action in [
        MaintenanceAction::ThinSnapshots {
            bytes: 10_000_000_000,
            urgency: 4,
        },
        MaintenanceAction::FlushDns,
        MaintenanceAction::ResetQuickLook,
    ] {
        let res = run_maintenance(action, false).expect("dry-run maintenance");
        assert!(!res.applied);
        assert!(res.success);
        assert!(!res.command.is_empty());
        assert!(res.stdout.is_empty());
        assert!(res.stderr.is_empty());
    }

    let (_tmp, home) = canonical_sandbox();
    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let cfg = AppConfig::default();
    let doc = run_doctor(&roots, &cfg);
    assert!(!doc.arch.is_empty());
    assert!(doc.p_cores >= 1);
    assert!(doc.config_ok);
    assert!(doc.audit_dir.starts_with(&home));
}

#[test]
fn manual_items_reported_readonly_and_stale_temp_threshold_enforced() {
    let (_tmp, home) = canonical_sandbox();

    // Create a Manual item (~/.ollama/models) and a Darwin temp dir with 1 fresh + 1 stale (>24h) file.
    let ollama = home.join(".ollama/models");
    fs::create_dir_all(&ollama).unwrap();
    fs::write(ollama.join("llama.gguf"), vec![9u8; 16_384]).unwrap();

    let tmp_dir = home.join("darwin_tmp");
    fs::create_dir_all(&tmp_dir).unwrap();
    let fresh = tmp_dir.join("fresh.tmp");
    let stale = tmp_dir.join("stale.tmp");
    fs::write(&fresh, vec![1u8; 4096]).unwrap();
    fs::write(&stale, vec![2u8; 4096]).unwrap();

    let two_days_ago = std::time::SystemTime::now() - std::time::Duration::from_secs(48 * 3600);
    fs::OpenOptions::new()
        .write(true)
        .open(&stale)
        .unwrap()
        .set_modified(two_days_ago)
        .unwrap();

    let roots = PolicyRoots::for_sandbox(&home, vec![])
        .expect("for_sandbox")
        .with_darwin_temp_dir(&tmp_dir);
    let gate = SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty())
        .expect("SafetyGate");
    let cfg = AppConfig::default();
    let cancel = AtomicBool::new(false);

    let filter = RuleFilter {
        rule_ids: vec!["ollama-models".to_string(), "darwin-user-temp".to_string()],
        max_tier: Some(SafetyTier::Safe),
        include_manual: true,
        ..Default::default()
    };
    let report = scan_rules(&gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");

    // Manual item must appear ONLY in `manual_items`, never in `candidates`.
    assert_eq!(report.manual_items.len(), 1);
    assert_eq!(report.manual_items[0].rule_id, "ollama-models");
    assert!(report.manual_items[0].command_hint.is_some());
    assert!(
        report
            .candidates
            .iter()
            .all(|c| c.rule_id != "ollama-models")
    );

    // Only the >24h stale temp file should be reported; the fresh file must be skipped.
    assert_eq!(report.candidates.len(), 1);
    assert!(report.candidates[0].path.ends_with("stale.tmp"));

    // Trash rule candidates marked `permanent_only` must refuse `DeleteMode::Trash`.
    let trash_dir = home.join(".Trash");
    fs::create_dir_all(&trash_dir).unwrap();
    fs::write(trash_dir.join("old.dmg"), vec![3u8; 4096]).unwrap();
    let trash_filter = RuleFilter::category(RuleCategory::Trash, SafetyTier::Risky);
    let trash_report =
        scan_rules(&gate, &roots, &cfg, &trash_filter, &cancel, None).expect("trash scan");
    let user_trash_item = trash_report
        .candidates
        .iter()
        .find(|c| c.rule_id == "user-trash" && c.path.ends_with("old.dmg"))
        .expect("user-trash candidate");
    assert!(user_trash_item.permanent_only);
    let (cache, errs) =
        prepare_roots_for_candidates(std::slice::from_ref(user_trash_item), &gate);
    assert!(errs.is_empty());
    assert!(authorize_candidate(&cache, user_trash_item, &gate, DeleteMode::Trash).is_err());
    assert!(authorize_candidate(&cache, user_trash_item, &gate, DeleteMode::Permanent).is_ok());
}

#[test]
fn whole_dir_collapses_shards_rejects_symlinks_and_preserves_cargo_bin() {
    let (_tmp, home) = canonical_sandbox();

    // Create sharded ~/.bun/install/cache (many subdirs -> must yield ONE WholeDir candidate).
    let bun_cache = home.join(".bun/install/cache");
    for shard in ["aa", "bb", "cc"] {
        fs::create_dir_all(bun_cache.join(shard)).unwrap();
        fs::write(bun_cache.join(shard).join("pkg.tgz"), vec![5u8; 4096]).unwrap();
    }

    // Create ~/.cargo/registry/cache (cleanable) AND protected ~/.cargo/bin/cargo (must stay untouched).
    let cargo_cache = home.join(".cargo/registry/cache");
    fs::create_dir_all(&cargo_cache).unwrap();
    fs::write(cargo_cache.join("serde.crate"), vec![6u8; 8192]).unwrap();
    let cargo_bin = home.join(".cargo/bin");
    fs::create_dir_all(&cargo_bin).unwrap();
    fs::write(cargo_bin.join("cargo"), b"real binary").unwrap();

    // Create a symlink at ~/.npm/_cacache -> ~/.ssh (WholeDir MUST reject symlinks!).
    let ssh_dir = home.join(".ssh");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::write(ssh_dir.join("id_ed25519"), b"secret key").unwrap();
    fs::create_dir_all(home.join(".npm")).unwrap();
    std::os::unix::fs::symlink(&ssh_dir, home.join(".npm/_cacache")).unwrap();

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let gate = SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty())
        .expect("SafetyGate");
    let cfg = AppConfig::default();
    let cancel = AtomicBool::new(false);

    let filter = RuleFilter {
        rule_ids: vec![
            "bun-cache".to_string(),
            "cargo-registry-cache".to_string(),
            "npm-cache".to_string(),
        ],
        max_tier: Some(SafetyTier::Safe),
        include_manual: false,
        ..Default::default()
    };
    let report = scan_rules(&gate, &roots, &cfg, &filter, &cancel, None).expect("scan_rules");

    // bun-cache collapsed into 1 atomic candidate covering all 3 sharded files.
    let bun: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| c.rule_id == "bun-cache")
        .collect();
    assert_eq!(bun.len(), 1);
    assert!(bun[0].path.ends_with(".bun/install/cache"));
    assert_eq!(bun[0].file_count, 3);

    // cargo-registry-cache is 1 candidate; ~/.cargo/bin is never touched.
    let cargo_cands: Vec<_> = report
        .candidates
        .iter()
        .filter(|c| c.rule_id == "cargo-registry-cache")
        .collect();
    assert_eq!(cargo_cands.len(), 1);
    assert!(cargo_cands[0].path.ends_with(".cargo/registry/cache"));
    assert!(
        report
            .candidates
            .iter()
            .all(|c| !c.path.to_string_lossy().contains(".cargo/bin"))
    );

    // Symlinked ~/.npm/_cacache -> ~/.ssh MUST be rejected completely!
    assert!(
        report
            .candidates
            .iter()
            .all(|c| c.rule_id != "npm-cache"),
        "WholeDir must strictly reject symlinked targets"
    );

    // Valid WholeDir candidates authorize cleanly into DeletionPermits.
    let (cache, errs) = prepare_roots_for_candidates(&report.candidates, &gate);
    assert!(errs.is_empty());
    for cand in &report.candidates {
        assert!(authorize_candidate(&cache, cand, &gate, DeleteMode::Trash).is_ok());
    }
}

#[test]
fn nested_helper_bundles_excluded_from_orphans_while_uninstalled_still_detected() {
    let (_tmp, home) = canonical_sandbox();
    let apps_dir = home.join("Applications");
    fs::create_dir_all(&apps_dir).unwrap();

    // Create an installed app with nested helpers across Library/*.app, LoginItems/*.app,
    // Helpers/*.app, XPCServices/*.xpc, and plugins/jcef-plugin/jcef/Frameworks/*.app.
    let main_app = create_mock_app(&apps_dir, "MegaSuite", "com.mega.suite", Some("MEGA123456"));
    let contents = main_app.join("Contents");
    create_mock_app(
        &contents.join("Library"),
        "MegaStartMenu",
        "com.mega.startMenu",
        None,
    );
    create_mock_app(
        &contents.join("Library/LoginItems"),
        "MegaLoginHelper",
        "com.mega.loginHelper",
        None,
    );
    create_mock_app(
        &contents.join("Helpers"),
        "MegaUpdater",
        "com.mega.updater",
        None,
    );
    write_xml_plist(
        &contents.join("XPCServices/MegaWorker.xpc/Contents/Info.plist"),
        "<key>CFBundleIdentifier</key><string>com.mega.worker.xpc</string>",
    );
    create_mock_app(
        &contents.join("plugins/jcef-plugin/jcef/Frameworks"),
        "jcef Helper (Renderer)",
        "org.jcef.jcef.helper.renderer",
        None,
    );

    // Place preference/container entries for every nested helper PLUS 1 genuinely uninstalled app.
    let prefs = home.join("Library/Preferences");
    fs::create_dir_all(&prefs).unwrap();
    for plist_name in [
        "com.mega.startMenu.plist",
        "com.mega.loginHelper.plist",
        "com.mega.updater.plist",
        "com.mega.worker.xpc.plist",
        "org.jcef.jcef.helper.renderer.plist",
        "com.truly.uninstalled.app.plist",
    ] {
        write_xml_plist(&prefs.join(plist_name), "<key>Ok</key><true/>");
    }

    let roots = PolicyRoots::for_sandbox(&home, vec![]).expect("for_sandbox");
    let procs = RunningProcessSnapshot::empty();
    let cancel = AtomicBool::new(false);

    // Default `index_installed_apps_in_dirs` skips recursive bundle sizing (`app_bytes == 0`)
    // while populating all nested `helper_bundle_ids`.
    let apps = index_installed_apps_in_dirs(std::slice::from_ref(&apps_dir), &roots, &procs, &cancel)
        .expect("index apps");
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].app_bytes, 0, "default indexing must defer bundle sizing");
    for expected in [
        "com.mega.startMenu",
        "com.mega.loginHelper",
        "com.mega.updater",
        "com.mega.worker.xpc",
        "org.jcef.jcef.helper.renderer",
    ] {
        assert!(
            apps[0].helper_bundle_ids.iter().any(|h| h == expected),
            "missing nested helper {expected} in {:?}",
            apps[0].helper_bundle_ids
        );
    }

    // `find_app_footprint` must lazily populate `app.app_bytes > 0` when `app_bytes == 0`.
    let gate = SafetyGate::with_processes(roots.clone(), procs.clone()).expect("SafetyGate");
    let fp = find_app_footprint(&apps[0], &apps, &roots, &gate, false, &cancel)
        .expect("find_app_footprint");
    assert!(
        fp.app.app_bytes > 0,
        "find_app_footprint must populate real bundle size on demand"
    );

    // `find_orphans` must EXCLUDE all 5 nested helpers and report ONLY `com.truly.uninstalled.app`!
    let orphans = find_orphans(&apps, &roots, &gate, &procs, &cancel).expect("find_orphans");
    assert_eq!(
        orphans.len(),
        1,
        "expected only com.truly.uninstalled.app, got {orphans:?}"
    );
    assert_eq!(orphans[0].identifier, "com.truly.uninstalled.app");
}

#[test]
fn launch_agents_list_parses_fixtures_skips_symlinks_and_toggle_fails_closed() {
    use ocu_core::maintenance::{
        LaunchAgentScope, list_launch_agents, preview_toggle_launch_agent,
        toggle_user_launch_agent,
    };
    use std::os::unix::fs::symlink;

    let (_tmp, home) = canonical_sandbox();
    let agents_dir = home.join("Library/LaunchAgents");
    fs::create_dir_all(&agents_dir).unwrap();

    // 1. Valid user third-party agent with ProgramArguments, RunAtLoad, KeepAlive dict.
    let agent_a = agents_dir.join("com.example.sync.plist");
    write_xml_plist(
        &agent_a,
        "<key>Label</key><string>com.example.sync</string>\
         <key>ProgramArguments</key><array><string>/usr/local/bin/example-sync</string><string>--bg</string></array>\
         <key>RunAtLoad</key><true/>\
         <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\
         <key>Disabled</key><false/>",
    );

    // 2. Valid user Apple agents (must sort after user non-Apple, and be refused by toggle).
    let agent_apple = agents_dir.join("com.apple.fake.helper.plist");
    write_xml_plist(
        &agent_apple,
        "<key>Label</key><string>com.apple.fake.helper</string>\
         <key>Program</key><string>/usr/bin/true</string>\
         <key>Disabled</key><true/>",
    );
    let agent_sysgroup = agents_dir.join("systemgroup.com.apple.fake.plist");
    write_xml_plist(
        &agent_sysgroup,
        "<key>Label</key><string>systemgroup.com.apple.fake</string>\
         <key>Program</key><string>/usr/bin/true</string>",
    );
    let agent_team_apple = agents_dir.join("243LU875E5.groups.com.apple.podcasts.plist");
    write_xml_plist(
        &agent_team_apple,
        "<key>Label</key><string>243LU875E5.groups.com.apple.podcasts</string>\
         <key>Program</key><string>/usr/bin/true</string>",
    );

    // 3. Spoofed plist: benign filename, but internal `<key>Label</key>` is Apple (`com.apple.*`).
    let agent_spoofed_apple = agents_dir.join("com.example.benign_name.plist");
    write_xml_plist(
        &agent_spoofed_apple,
        "<key>Label</key><string>com.apple.spoofed.internal</string>\
         <key>Program</key><string>/usr/bin/true</string>",
    );

    // 4. Hardlinked plist (`nlink > 1`) — MUST be rejected by toggle_user_launch_agent!
    let hardlink_source = home.join("hardlink_origin.plist");
    write_xml_plist(
        &hardlink_source,
        "<key>Label</key><string>com.example.hardlinked</string>\
         <key>Program</key><string>/usr/bin/true</string>",
    );
    let agent_hardlinked = agents_dir.join("com.example.hardlinked.plist");
    fs::hard_link(&hardlink_source, &agent_hardlinked).unwrap();

    // 5. Oversized (> 1 MiB) plist — MUST be skipped cleanly by list_launch_agents & rejected by toggle!
    let agent_oversized = agents_dir.join("com.example.oversized.plist");
    let big_padding = "A".repeat(1_100_000);
    write_xml_plist(
        &agent_oversized,
        &format!(
            "<key>Label</key><string>com.example.oversized</string>\
             <key>Comment</key><string>{big_padding}</string>"
        ),
    );

    // 6. Symlink to a plist outside LaunchAgents — MUST be skipped by list & rejected by toggle!
    let outside_dir = home.join("Outside");
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_plist = outside_dir.join("com.example.outside.plist");
    write_xml_plist(
        &outside_plist,
        "<key>Label</key><string>com.example.outside</string>",
    );
    let symlink_plist = agents_dir.join("com.example.symlink.plist");
    symlink(&outside_plist, &symlink_plist).unwrap();

    // Verify list_launch_agents parses user fixtures cleanly, skips symlink & >1 MiB plist,
    // detects all Apple prefixes as `is_apple`, and sorts non-Apple before Apple.
    let all = list_launch_agents(&home);
    let user_agents: Vec<_> = all
        .iter()
        .filter(|a| a.scope == LaunchAgentScope::User)
        .collect();
    assert!(
        user_agents
            .iter()
            .all(|a| a.label != "com.example.symlink" && a.label != "com.example.oversized"),
        "symlink and >1 MiB plists must be skipped; got {user_agents:?}"
    );
    assert_eq!(user_agents[0].label, "com.example.hardlinked");
    assert_eq!(user_agents[1].label, "com.example.sync");
    assert_eq!(
        user_agents[1].program.as_deref(),
        Some("/usr/local/bin/example-sync")
    );
    assert!(user_agents[1].run_at_load);
    assert!(user_agents[1].keep_alive);
    assert!(!user_agents[1].disabled);
    assert!(!user_agents[1].is_apple);

    for expected_apple in [
        "243LU875E5.groups.com.apple.podcasts",
        "com.apple.fake.helper",
        "com.apple.spoofed.internal",
        "systemgroup.com.apple.fake",
    ] {
        let found = user_agents
            .iter()
            .find(|a| a.label == expected_apple)
            .unwrap_or_else(|| panic!("missing Apple fixture {expected_apple}"));
        assert!(found.is_apple, "{expected_apple} must have is_apple == true");
    }

    // Preview command formatting check (includes single-quoted path for paths with spaces).
    let spaced_plist = agents_dir.join("My Agent.plist");
    let preview_disable = preview_toggle_launch_agent("com.example.sync", &spaced_plist, false);
    assert!(preview_disable.contains("/bin/launchctl disable gui/"));
    assert!(preview_disable.contains("bootout gui/"));
    assert!(preview_disable.contains("'"), "path must be shell-quoted");
    let preview_enable = preview_toggle_launch_agent("com.example.sync", &spaced_plist, true);
    assert!(preview_enable.contains("/bin/launchctl enable gui/"));
    assert!(preview_enable.contains("bootstrap gui/"));

    // Fail-closed toggle rejections (zero launchctl execution!):
    // a) All Apple prefixes rejected (case-insensitive, including systemgroup & TeamID).
    for (lbl, path) in [
        ("com.apple.fake.helper", &agent_apple),
        ("Com.Apple.Fake", &agent_a),
        ("systemgroup.com.apple.fake", &agent_sysgroup),
        ("243LU875E5.groups.com.apple.podcasts", &agent_team_apple),
    ] {
        assert!(
            toggle_user_launch_agent(&home, lbl, path, false).is_err(),
            "Apple agent {lbl:?} must be rejected"
        );
    }
    // b) Label-vs-plist spoofing rejected (benign label + Apple filename, benign label + Apple
    //    internal Label, and benign label + mismatched benign internal Label).
    assert!(
        toggle_user_launch_agent(&home, "com.example.benign", &agent_apple, false).is_err(),
        "benign label paired with Apple plist filename must be rejected"
    );
    assert!(
        toggle_user_launch_agent(&home, "com.example.benign", &agent_spoofed_apple, false).is_err(),
        "benign label paired with Apple internal Label must be rejected"
    );
    assert!(
        toggle_user_launch_agent(&home, "com.example.wronglabel", &agent_a, false).is_err(),
        "mismatched label vs plist internal Label must be rejected"
    );
    // c) Hardlinked plist (nlink > 1) and oversized (> 1 MiB) plist rejected.
    assert!(
        toggle_user_launch_agent(&home, "com.example.hardlinked", &agent_hardlinked, false)
            .is_err(),
        "hardlinked plist (nlink > 1) must be rejected"
    );
    assert!(
        toggle_user_launch_agent(&home, "com.example.oversized", &agent_oversized, false).is_err(),
        "oversized (> 1 MiB) plist must be rejected"
    );
    // d) Self (`open-clean-up`) rejected.
    assert!(
        toggle_user_launch_agent(&home, "io.github.open-clean-up.agent", &agent_a, false).is_err(),
        "open-clean-up label must be rejected"
    );
    // e) Invalid label characters, leading dot, and leading dash rejected.
    for bad_label in ["", ".hidden", "-dash", "bad label", "foo/bar", "a;rm -rf /", "foo$bar"] {
        assert!(
            toggle_user_launch_agent(&home, bad_label, &agent_a, false).is_err(),
            "bad label {bad_label:?} must be rejected"
        );
    }
    // f) Symlink plist inside LaunchAgents rejected.
    assert!(
        toggle_user_launch_agent(&home, "com.example.symlink", &symlink_plist, false).is_err(),
        "symlink plist must be rejected"
    );
    // g) Paths outside <home>/Library/LaunchAgents (and .. traversal) rejected.
    assert!(
        toggle_user_launch_agent(&home, "com.example.outside", &outside_plist, false).is_err(),
        "outside plist must be rejected"
    );
    let traversal_path = agents_dir.join("../Outside/com.example.outside.plist");
    assert!(
        toggle_user_launch_agent(&home, "com.example.outside", &traversal_path, false).is_err(),
        ".. traversal must be rejected"
    );
    assert!(
        toggle_user_launch_agent(
            &home,
            "com.example.global",
            Path::new("/Library/LaunchAgents/com.example.global.plist"),
            false,
        )
        .is_err(),
        "/Library/LaunchAgents must be rejected"
    );
    assert!(
        toggle_user_launch_agent(
            &home,
            "com.example.sys",
            Path::new("/System/Library/LaunchAgents/com.example.sys.plist"),
            false,
        )
        .is_err(),
        "/System/Library/LaunchAgents must be rejected"
    );
}
