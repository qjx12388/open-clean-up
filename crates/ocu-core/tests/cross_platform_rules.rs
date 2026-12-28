//! Cross-platform smoke, deletion, Trash/restore, startup-toggle & safety-policy tests for
//! `ocu-core` (runs natively on macOS, Linux, and Windows).

use ocu_core::audit::AuditLog;
use ocu_core::config::AppConfig;
use ocu_core::executor::{ExecutableTarget, ExecutionMode, ItemOutcome, execute_targets};
use ocu_core::maintenance::{MaintenanceAction, run_doctor, run_maintenance};
use ocu_core::rules::{builtin_rule_declared_paths, builtin_rules};
use ocu_core::scanner::scan_dir_entries_for_target;
use ocu_safety::{
    AllowlistScope, DeleteMode, DeleteScope, PolicyRoots, RunningProcessSnapshot, SafetyGate,
    SafetyTier, VerifiedRootDir,
};
use std::collections::HashSet;
use std::fs;
use std::sync::atomic::AtomicBool;

#[test]
fn builtin_rules_non_empty_unique_and_safe() {
    let rules = builtin_rules();
    assert!(!rules.is_empty(), "builtin_rules() must not be empty");
    let mut ids = HashSet::new();
    for rule in &rules {
        assert!(ids.insert(rule.id), "duplicate rule id: {}", rule.id);
    }

    let declared = builtin_rule_declared_paths();
    assert!(!declared.is_empty());
    let forbidden_substrings = [
        ".ssh",
        ".gnupg",
        ".aws",
        "keychains",
        "cargo/bin",
        "cargo/credentials",
        "credentials",
        "cookies",
        "login data",
    ];
    for (rule_id, path) in declared {
        let lower = path.to_ascii_lowercase();
        for bad in forbidden_substrings {
            assert!(
                !lower.contains(bad),
                "rule {rule_id} must never declare forbidden path {path:?} (matched {bad})"
            );
        }
        // Guard against the XDG_DATA_HOME / LOCALAPPDATA root bugs!
        assert!(
            !lower.ends_with("$xdg_data_home (fallback ~/.local/share)"),
            "rule {rule_id} must include Trash/files suffix, got {path}"
        );
        assert!(
            !lower.ends_with("$localappdata (fallback ~/appdata/local)"),
            "rule {rule_id} must include Temp/cache suffix, got {path}"
        );
    }
}

#[test]
fn doctor_and_maintenance_dry_run_are_safe() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let roots = PolicyRoots::for_sandbox(tmp.path(), vec![]).expect("for_sandbox");
    let cfg = AppConfig::default();
    let doc = run_doctor(&roots, &cfg);
    assert!(!doc.platform.is_empty());
    assert!(!doc.arch.is_empty());

    let actions = MaintenanceAction::available_for_platform();
    assert!(!actions.is_empty());
    for action in actions {
        let res = run_maintenance(*action, false).expect("dry-run maintenance");
        assert!(!res.applied);
        assert!(res.success);
        assert!(!res.command.is_empty());
    }
}

#[test]
fn cross_platform_scan_and_permanent_delete_files_dirs_readonly_and_symlinks() {
    let tmp = tempfile::tempdir().expect("tempdir");
    let roots = PolicyRoots::for_sandbox(tmp.path(), vec![]).expect("for_sandbox");
    let home = roots.home().to_path_buf();

    #[cfg(target_os = "macos")]
    let cache_rel = "Library/Caches/OcuTest";
    #[cfg(target_os = "linux")]
    let cache_rel = ".cache/ocu-test";
    #[cfg(windows)]
    let cache_rel = "AppData/Local/OcuTest";

    let cache_dir = home.join(cache_rel);
    let pkg_dir = cache_dir.join("pkg_dir");
    let sub_dir = pkg_dir.join("sub");
    fs::create_dir_all(&sub_dir).expect("create sub_dir");

    let loose_file = cache_dir.join("loose.tmp");
    let ro_file = sub_dir.join("mod.go");
    fs::write(&loose_file, vec![0x42u8; 8192]).expect("write loose");
    fs::write(&ro_file, vec![0x61u8; 8192]).expect("write ro_file");

    #[cfg(unix)]
    let outside_sentinel = {
        let keep = home.join("outside_keep.txt");
        fs::write(&keep, b"must survive").expect("write outside sentinel");
        std::os::unix::fs::symlink(&keep, pkg_dir.join("internal_link"))
            .expect("create internal symlink");
        keep
    };

    let mut perms = fs::metadata(&ro_file).expect("stat ro_file").permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_file, perms).expect("set ro_file readonly");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&sub_dir, fs::Permissions::from_mode(0o555))
            .expect("set sub_dir 0555");
    }

    let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).expect("gate");
    let verified =
        VerifiedRootDir::open(&cache_dir, AllowlistScope::CacheOrLog, &gate).expect("verified");
    let cancel = AtomicBool::new(false);
    let audit = AuditLog::new(home.join("audit"));

    let entries =
        scan_dir_entries_for_target(&verified, &gate, &cancel, None).expect("scan entries");
    assert_eq!(entries.len(), 2, "expected loose.tmp and pkg_dir, got {entries:?}");

    // 1. Dry-run leaves everything untouched.
    let dry_permits: Vec<_> = entries
        .iter()
        .map(|e| {
            gate.authorize(
                &verified,
                e.clone(),
                DeleteMode::Trash,
                SafetyTier::Moderate,
                DeleteScope::AutomatedJunk,
                false,
            )
            .expect("authorize dry")
        })
        .collect();
    let dry_targets: Vec<_> = dry_permits
        .into_iter()
        .map(|p| ExecutableTarget::new(p, "ocu_test", true))
        .collect();
    let dry_report = execute_targets(
        &dry_targets,
        ExecutionMode::DryRun,
        &gate,
        Some(&audit),
        &cancel,
    )
    .expect("dry run");
    assert_eq!(dry_report.errors, 0, "dry run errors: {dry_report:?}");
    assert!(loose_file.exists());
    assert!(ro_file.exists());

    // 2. Permanent removal deletes both loose file and nested read-only directory tree.
    let perm_permits: Vec<_> = entries
        .into_iter()
        .map(|e| {
            gate.authorize(
                &verified,
                e,
                DeleteMode::Permanent,
                SafetyTier::Moderate,
                DeleteScope::AutomatedJunk,
                false,
            )
            .expect("authorize permanent")
        })
        .collect();
    let perm_targets: Vec<_> = perm_permits
        .into_iter()
        .map(|p| ExecutableTarget::new(p, "ocu_test", true))
        .collect();
    let perm_report = execute_targets(
        &perm_targets,
        ExecutionMode::Permanent,
        &gate,
        Some(&audit),
        &cancel,
    )
    .expect("permanent execute");
    assert_eq!(
        perm_report.errors, 0,
        "unexpected permanent delete errors: {perm_report:?}"
    );
    assert!(
        perm_report
            .results
            .iter()
            .all(|r| r.outcome == ItemOutcome::Deleted),
        "expected all items Deleted: {perm_report:?}"
    );
    assert!(!loose_file.exists());
    assert!(!pkg_dir.exists());
    assert!(
        perm_report.reclaimed_alloc_bytes >= 16384,
        "expected >= 16384 reclaimed bytes, got {}",
        perm_report.reclaimed_alloc_bytes
    );

    #[cfg(unix)]
    assert_eq!(
        fs::read(&outside_sentinel).expect("read sentinel"),
        b"must survive",
        "symlink target outside cache directory must never be modified or deleted"
    );

    let txs = audit.list_transactions().expect("list transactions");
    assert_eq!(txs.len(), 1);
    assert_eq!(txs[0].succeeded, 2);
}

#[cfg(target_os = "linux")]
#[test]
fn linux_autostart_and_trash_restore_e2e() {
    use ocu_core::maintenance::{list_launch_agents, toggle_user_launch_agent};
    use std::path::{Path, PathBuf};

    // 1. Autostart .desktop listing, toggle, and outside-directory rejection.
    let tmp = tempfile::tempdir().expect("tempdir");
    let roots = PolicyRoots::for_sandbox(tmp.path(), vec![]).expect("for_sandbox");
    let home = roots.home().to_path_buf();
    let autostart_dir = home.join(".config/autostart");
    fs::create_dir_all(&autostart_dir).expect("create autostart dir");
    let desktop_path = autostart_dir.join("demo.desktop");
    fs::write(
        &desktop_path,
        "[Desktop Entry]\nType=Application\nName=Demo App\nExec=/usr/bin/true\n",
    )
    .expect("write desktop entry");

    let items = list_launch_agents(&home);
    let demo = items
        .iter()
        .find(|i| i.label == "Demo App")
        .expect("demo autostart listed");
    assert!(!demo.disabled);
    assert!(!demo.is_apple);

    toggle_user_launch_agent(&home, "Demo App", &desktop_path, false).expect("disable");
    assert!(
        list_launch_agents(&home)
            .iter()
            .find(|i| i.label == "Demo App")
            .expect("listed after disable")
            .disabled
    );
    toggle_user_launch_agent(&home, "Demo App", &desktop_path, true).expect("enable");
    assert!(
        !list_launch_agents(&home)
            .iter()
            .find(|i| i.label == "Demo App")
            .expect("listed after enable")
            .disabled
    );
    assert!(
        toggle_user_launch_agent(
            &home,
            "Demo App",
            Path::new("/etc/xdg/autostart/demo.desktop"),
            false
        )
        .is_err(),
        "must reject autostart path outside ~/.config/autostart"
    );

    // 2. FreeDesktop Trash + .trashinfo + restore_transaction E2E on the same filesystem.
    let trash_base = std::env::var_os("XDG_DATA_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/share")))
        .expect("XDG_DATA_HOME or HOME must be set");
    fs::create_dir_all(&trash_base).expect("create trash base");
    let same_fs_tmp = tempfile::tempdir_in(&trash_base).expect("tempdir in trash_base");
    let t_roots = PolicyRoots::for_sandbox(same_fs_tmp.path(), vec![]).expect("trash sandbox");
    let t_home = t_roots.home().to_path_buf();
    let cache_dir = t_home.join(".cache/ocu-trash-e2e");
    fs::create_dir_all(&cache_dir).expect("create cache dir");
    let victim = cache_dir.join("ocu-restore-check.txt");
    let payload = b"freedesktop trash round-trip payload";
    fs::write(&victim, payload).expect("write victim");

    let gate = SafetyGate::with_processes(t_roots, RunningProcessSnapshot::empty()).expect("gate");
    let verified =
        VerifiedRootDir::open(&cache_dir, AllowlistScope::CacheOrLog, &gate).expect("verified");
    let cancel = AtomicBool::new(false);
    let audit = AuditLog::new(t_home.join("audit"));
    let entries =
        scan_dir_entries_for_target(&verified, &gate, &cancel, None).expect("scan victim");
    assert_eq!(entries.len(), 1);

    let permit = gate
        .authorize(
            &verified,
            entries[0].clone(),
            DeleteMode::Trash,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .expect("authorize trash");
    let targets = [ExecutableTarget::new(permit, "xdg_cache_e2e", false)];
    let report = execute_targets(&targets, ExecutionMode::Trash, &gate, Some(&audit), &cancel)
        .expect("execute trash");
    assert_eq!(report.errors, 0, "trash errors: {report:?}");
    let trashed_path = report.results[0]
        .trashed_path
        .clone()
        .expect("trashed_path recorded");
    assert!(!victim.exists(), "original should be moved to Trash");
    assert!(trashed_path.exists(), "trashed file should exist in Trash/files");

    let trash_info = trashed_path
        .parent()
        .and_then(|p| p.parent())
        .expect("trash root")
        .join("info")
        .join(format!(
            "{}.trashinfo",
            trashed_path.file_name().expect("file name").to_string_lossy()
        ));
    assert!(trash_info.exists(), "matching .trashinfo must be created");

    let restore = audit
        .restore_transaction(&report.tx_id, false, &gate)
        .expect("restore transaction");
    assert_eq!(restore.restored, 1, "restore failed: {restore:?}");
    assert_eq!(restore.failed, 0);
    assert_eq!(fs::read(&victim).expect("read restored"), payload);
    assert!(!trash_info.exists(), ".trashinfo must be cleaned up on restore");
}

#[cfg(windows)]
#[test]
fn windows_rules_and_denylist_e2e() {
    use ocu_core::monitor::{MonitorConfig, run_monitor};
    use std::path::Path;

    let tmp = tempfile::tempdir().expect("tempdir");
    let roots = PolicyRoots::for_sandbox(tmp.path(), vec![]).expect("for_sandbox");
    let home = roots.home().to_path_buf();

    let pip_dir = home.join("AppData/Local/pip");
    let pip_cache = pip_dir.join("Cache");
    fs::create_dir_all(&pip_cache).expect("create pip cache");
    fs::write(pip_cache.join("wheel.whl"), vec![0x55u8; 8192]).expect("write wheel");

    let creds_dir = home.join("AppData/Roaming/Microsoft/Credentials");
    fs::create_dir_all(&creds_dir).expect("create creds dir");
    fs::write(creds_dir.join("secret.dat"), b"secret").expect("write secret");

    let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).expect("gate");
    assert!(
        VerifiedRootDir::open(&home.join("AppData/Local"), AllowlistScope::CacheOrLog, &gate)
            .is_err(),
        "AppData/Local mixed-state anchor must be blocked under CacheOrLog"
    );
    assert!(
        VerifiedRootDir::open(Path::new(r"C:\Windows\System32"), AllowlistScope::CacheOrLog, &gate)
            .is_err(),
        "C:\\Windows\\System32 must be blocked"
    );
    assert!(
        VerifiedRootDir::open(&creds_dir, AllowlistScope::AppLeftoverRoot, &gate).is_err(),
        "Credentials directory must be blocked"
    );

    let verified =
        VerifiedRootDir::open(&pip_dir, AllowlistScope::CacheOrLog, &gate).expect("open pip dir");
    let cancel = AtomicBool::new(false);
    let entries =
        scan_dir_entries_for_target(&verified, &gate, &cancel, None).expect("scan pip dir");
    assert_eq!(entries.len(), 1);

    let permit = gate
        .authorize(
            &verified,
            entries[0].clone(),
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .expect("authorize pip cache");
    let targets = [ExecutableTarget::new(permit, "pip-cache-win", false)];
    let report = execute_targets(&targets, ExecutionMode::Permanent, &gate, None, &cancel)
        .expect("delete pip cache");
    assert_eq!(report.errors, 0, "unexpected errors: {report:?}");
    assert!(!pip_cache.exists());

    let mon = run_monitor(
        &home,
        &MonitorConfig {
            include_unified_log: false,
            ..Default::default()
        },
        &[],
        &cancel,
    )
    .expect("run_monitor");
    assert!(mon.total_processes_scanned > 0);
}
