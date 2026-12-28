#![forbid(unsafe_code)]

use clap::Parser;
use ocu_cli::cli::{Cli, Command, parse_duration_days, parse_duration_secs, parse_human_size};
use ocu_cli::tui::state::{AppState, InitialTab};
#[cfg(target_os = "macos")]
use ocu_core::audit::{AuditLog, AuditRecord};
use ocu_core::config::AppConfig;
use ocu_core::dupes::{DuplicateFile, DuplicateGroup, DuplicateReport};
use ocu_safety::{FileKind, RelativeNoDotDot, ScanEntry};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command as ProcCommand, Stdio};

fn bin() -> &'static str {
    env!("CARGO_BIN_EXE_open-clean-up")
}

fn setup_sandbox() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let raw_base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let base_s = raw_base.to_string_lossy();
    let base = if let Some(rest) = base_s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        raw_base
    };
    let home = base.join("home");
    let xdg = base.join("xdg");
    let audit = base.join("audit");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(xdg.join("open-clean-up")).unwrap();
    fs::create_dir_all(&audit).unwrap();

    let cfg = format!("audit_dir = {:?}\n", audit.display().to_string());
    fs::write(xdg.join("open-clean-up/config.toml"), cfg).unwrap();

    (tmp, home, xdg, audit)
}

#[test]
fn test_human_size_and_duration_parsers() {
    assert_eq!(parse_human_size("0").unwrap(), 0);
    assert_eq!(parse_human_size("512").unwrap(), 512);
    assert_eq!(parse_human_size("512B").unwrap(), 512);
    assert_eq!(parse_human_size("512K").unwrap(), 512 * 1024);
    assert_eq!(parse_human_size("512KiB").unwrap(), 512 * 1024);
    assert_eq!(parse_human_size("512KB").unwrap(), 512_000);
    assert_eq!(parse_human_size("10M").unwrap(), 10 * 1024 * 1024);
    assert_eq!(parse_human_size("10MB").unwrap(), 10_000_000);
    assert_eq!(
        parse_human_size("1.5G").unwrap(),
        (3 * 1024 * 1024 * 1024) / 2
    );
    assert_eq!(parse_human_size("1.5GB").unwrap(), 1_500_000_000);
    assert_eq!(parse_human_size("2T").unwrap(), 2 * 1024_u64.pow(4));
    assert!(parse_human_size("").is_err());
    assert!(parse_human_size("-5M").is_err());
    assert!(parse_human_size("10Z").is_err());
    assert!(parse_human_size("1.2.3M").is_err());
    assert!(parse_human_size("999999999999999T").is_err());

    assert_eq!(parse_duration_secs("0d").unwrap(), 0);
    assert_eq!(parse_duration_secs("60s").unwrap(), 60);
    assert_eq!(parse_duration_secs("30m").unwrap(), 1_800);
    assert_eq!(parse_duration_secs("24h").unwrap(), 86_400);
    assert_eq!(parse_duration_secs("90d").unwrap(), 90 * 86_400);
    assert_eq!(parse_duration_secs("2w").unwrap(), 14 * 86_400);
    assert_eq!(parse_duration_days("0d").unwrap(), 0);
    assert_eq!(parse_duration_days("12h").unwrap(), 1);
    assert_eq!(parse_duration_days("48h").unwrap(), 2);
    assert_eq!(parse_duration_days("90d").unwrap(), 90);
    assert!(parse_duration_secs("").is_err());
    assert!(parse_duration_secs("-1d").is_err());
    assert!(parse_duration_secs("5y").is_err());
}

#[test]
fn test_clap_subcommand_parsing() {
    let c = Cli::try_parse_from(["open-clean-up", "scan", "--tier", "safe", "--category", "dev", "--json"])
        .unwrap();
    assert!(c.json);
    assert!(matches!(c.command, Some(Command::Scan(_))));

    let c = Cli::try_parse_from([
        "open-clean-up",
        "--json",
        "clean",
        "--tier",
        "moderate",
        "--rule",
        "user-app-caches",
        "--apply",
        "--permanent",
        "--yes",
    ])
    .unwrap();
    assert!(c.json);
    match c.command {
        Some(Command::Clean(a)) => {
            assert!(a.apply && a.permanent && a.yes);
            assert_eq!(a.rule, vec!["user-app-caches"]);
        }
        other => panic!("expected Clean, got {other:?}"),
    }

    let c = Cli::try_parse_from([
        "open-clean-up",
        "large",
        "/tmp",
        "--min-size",
        "1.5G",
        "--older-than",
        "90d",
        "--limit",
        "25",
    ])
    .unwrap();
    match c.command {
        Some(Command::Large(a)) => {
            assert_eq!(a.min_size, Some((3 * 1024 * 1024 * 1024) / 2));
            assert_eq!(a.older_than, Some(90));
            assert_eq!(a.limit, 25);
        }
        other => panic!("expected Large, got {other:?}"),
    }

    // Invalid urgency outside 1..=4 must fail clap validation.
    assert!(
        Cli::try_parse_from(["open-clean-up", "snapshots", "thin", "--urgency", "9"]).is_err()
    );

    let c = Cli::try_parse_from([
        "open-clean-up",
        "monitor",
        "--cpu-threshold",
        "90",
        "--log-minutes",
        "5",
        "--no-unified-log",
    ])
    .unwrap();
    match c.command {
        Some(Command::Monitor(a)) => {
            assert!((a.cpu_threshold - 90.0).abs() < 0.01);
            assert_eq!(a.log_minutes, 5);
            assert!(a.no_unified_log);
        }
        other => panic!("expected Monitor, got {other:?}"),
    }
}

#[test]
fn test_no_subcommand_non_tty_prints_help() {
    let out = ProcCommand::new(bin())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
        .expect("run binary");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("Usage: open-clean-up"));
    assert!(stdout.contains("scan"));
    assert!(stdout.contains("doctor"));
}

#[test]
fn test_doctor_json_is_valid_and_clean() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    let out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor --json");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(!stdout.contains('\x1b'), "JSON output must contain zero ANSI escapes");
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid JSON");
    assert!(v.get("macos_version").is_some());
    assert!(v.get("caps").and_then(|c| c.get("at_realdev")).is_some());
    assert_eq!(v.get("config_ok").and_then(|b| b.as_bool()), Some(true));
}

#[test]
fn test_malformed_config_fails_loudly() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    fs::write(xdg.join("open-clean-up/config.toml"), "protect_paths = [unclosed").unwrap();

    let out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["doctor", "--json"])
        .output()
        .expect("run doctor with malformed config");
    assert!(!out.status.success(), "malformed config must exit non-zero");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("protect_paths"), "stderr should mention protect_paths: {stderr}");
}

#[test]
#[cfg(target_os = "macos")]
fn test_clean_dry_run_default_and_non_tty_apply_refused() {
    let (_tmp, home, xdg, audit) = setup_sandbox();
    let cache_dir = home.join("Library/Caches/com.example.TestCache");
    fs::create_dir_all(&cache_dir).unwrap();
    let file = cache_dir.join("payload.bin");
    fs::write(&file, vec![0xABu8; 8192]).unwrap();

    // 1. Default `clean` is DRY-RUN and leaves files completely untouched.
    let dry = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["clean", "--rule", "user-app-caches", "--json"])
        .output()
        .expect("run clean dry-run");
    assert!(dry.status.success(), "stderr: {}", String::from_utf8_lossy(&dry.stderr));
    let v: serde_json::Value = serde_json::from_slice(&dry.stdout).expect("valid clean JSON");
    assert_eq!(v["report"]["mode"], "dry_run");
    assert!(file.exists(), "dry-run must never delete files");
    assert_eq!(
        v["report"]["results"].as_array().map(|a| a.len()),
        Some(1),
        "expected TestCache candidate: {v}"
    );
    assert_eq!(v["report"]["results"][0]["outcome"], "simulated");

    // 2. Non-TTY `--apply` without `--yes` MUST be refused with non-zero exit code.
    let refused = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .stdin(Stdio::null())
        .args(["clean", "--rule", "user-app-caches", "--apply"])
        .output()
        .expect("run clean --apply without --yes");
    assert_eq!(refused.status.code(), Some(2), "expected exit code 2");
    assert!(file.exists(), "refused --apply must leave file intact");

    // 3. Explicit `--apply --permanent --yes` deletes isolated sandbox item and logs audit JSONL.
    let applied = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args([
            "clean",
            "--rule",
            "user-app-caches",
            "--apply",
            "--permanent",
            "--yes",
            "--json",
        ])
        .output()
        .expect("run clean --apply --permanent --yes");
    assert!(
        applied.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&applied.stderr)
    );
    let v2: serde_json::Value = serde_json::from_slice(&applied.stdout).expect("valid JSON");
    assert_eq!(v2["report"]["mode"], "permanent");
    assert_eq!(v2["report"]["results"][0]["outcome"], "deleted");
    assert!(!cache_dir.exists(), "isolated cache dir should be permanently removed");

    let txs = AuditLog::new(audit).list_transactions().unwrap();
    assert_eq!(txs.len(), 1, "expected 1 audit transaction JSONL file");
}

#[test]
#[cfg(target_os = "macos")]
fn test_permanent_only_rule_skipped_in_trash_mode() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    let trash_dir = home.join(".Trash");
    fs::create_dir_all(&trash_dir).unwrap();
    let trashed_item = trash_dir.join("old_artifact.bin");
    fs::write(&trashed_item, vec![0xCDu8; 4096]).unwrap();

    let out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["clean", "--rule", "user-trash", "--tier", "risky", "--json"])
        .output()
        .expect("run clean user-trash in Trash mode");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid JSON");
    assert!(trashed_item.exists());
    assert_eq!(v["report"]["results"].as_array().map(|a| a.len()), Some(0));
    assert_eq!(
        v["skipped_permanent_only"].as_array().map(|a| a.len()),
        Some(1),
        "permanent-only item must be reported in skipped_permanent_only: {v}"
    );
}

#[test]
#[cfg(target_os = "macos")]
fn test_restore_end_to_end_isolated_tempdir() {
    let (_tmp, home, xdg, audit_dir) = setup_sandbox();
    let trash_dir = home.join(".Trash");
    let target_dir = home.join("Library/Caches/RestoreTest");
    fs::create_dir_all(&trash_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    let trashed_ok = trash_dir.join("ok.bin");
    let orig_ok = target_dir.join("ok.bin");
    fs::write(&trashed_ok, b"restore-me").unwrap();

    let trashed_clash = trash_dir.join("clash.bin");
    let orig_clash = target_dir.join("clash.bin");
    fs::write(&trashed_clash, b"from-trash").unwrap();
    fs::write(&orig_clash, b"existing-keep").unwrap();

    let tx_id = "tx-test-restore-001".to_string();
    AuditLog::new(audit_dir)
        .record_batch(&[
            AuditRecord {
                tx_id: tx_id.clone(),
                ts_unix_secs: AuditLog::now_unix_secs(),
                mode: "trash".to_string(),
                rule_id: "user-app-caches".to_string(),
                original_path: orig_ok.clone(),
                trashed_path: Some(trashed_ok.clone()),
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
                rule_id: "user-app-caches".to_string(),
                original_path: orig_clash.clone(),
                trashed_path: Some(trashed_clash.clone()),
                real_dev: 1,
                file_id: 2,
                alloc_bytes: 4096,
                outcome: "trashed".to_string(),
                errno: None,
                error: None,
            },
        ])
        .unwrap();

    // 1. List
    let list = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["restore", "--list", "--json"])
        .output()
        .unwrap();
    assert!(list.status.success());
    let list_v: serde_json::Value = serde_json::from_slice(&list.stdout).unwrap();
    assert_eq!(list_v[0]["tx_id"], tx_id);

    // 2. Dry-run
    let dry = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["restore", &tx_id, "--dry-run", "--json"])
        .output()
        .unwrap();
    assert!(dry.status.success());
    let dry_v: serde_json::Value = serde_json::from_slice(&dry.stdout).unwrap();
    assert_eq!(dry_v["restored"], 1);
    assert_eq!(dry_v["failed"], 1);
    assert!(!orig_ok.exists());

    // 3. Live restore (RENAME_EXCL restores ok.bin and refuses to overwrite clash.bin)
    let live = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["restore", &tx_id, "--json"])
        .output()
        .unwrap();
    assert_eq!(live.status.code(), Some(1), "partial RENAME_EXCL refusal exits 1");
    let live_v: serde_json::Value = serde_json::from_slice(&live.stdout).unwrap();
    assert_eq!(live_v["restored"], 1);
    assert_eq!(live_v["failed"], 1);
    assert_eq!(fs::read(&orig_ok).unwrap(), b"restore-me");
    assert_eq!(fs::read(&orig_clash).unwrap(), b"existing-keep");
    assert!(trashed_clash.exists());
}

#[test]
fn test_analyze_large_dupes_snapshots_and_maintenance_json() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    let work = home.join("Workspace");
    fs::create_dir_all(work.join("sub")).unwrap();
    let dup_payload = vec![0x5Au8; 16_384];
    fs::write(work.join("a.bin"), &dup_payload).unwrap();
    fs::write(work.join("sub/b.bin"), &dup_payload).unwrap();

    // analyze --json
    let an = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["analyze", work.to_str().unwrap(), "--json"])
        .output()
        .unwrap();
    assert!(an.status.success(), "stderr: {}", String::from_utf8_lossy(&an.stderr));
    let an_v: serde_json::Value = serde_json::from_slice(&an.stdout).unwrap();
    assert_eq!(an_v["nodes"][0]["file_count"], 2);

    // large --min-size 4K --older-than 0d --json
    let lg = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args([
            "large",
            work.to_str().unwrap(),
            "--min-size",
            "4K",
            "--older-than",
            "0d",
            "--json",
        ])
        .output()
        .unwrap();
    assert!(lg.status.success(), "stderr: {}", String::from_utf8_lossy(&lg.stderr));
    let lg_v: serde_json::Value = serde_json::from_slice(&lg.stdout).unwrap();
    assert_eq!(lg_v.as_array().map(|a| a.len()), Some(2));

    // dupes --min-size 4K --json
    let dp = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["dupes", work.to_str().unwrap(), "--min-size", "4K", "--json"])
        .output()
        .unwrap();
    assert!(dp.status.success(), "stderr: {}", String::from_utf8_lossy(&dp.stderr));
    let dp_v: serde_json::Value = serde_json::from_slice(&dp.stdout).unwrap();
    assert_eq!(dp_v["groups"].as_array().map(|a| a.len()), Some(1));

    // snapshots list & thin dry-run
    let sl = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["snapshots", "list", "--json"])
        .output()
        .unwrap();
    assert!(sl.status.success());
    let sl_v: serde_json::Value = serde_json::from_slice(&sl.stdout).unwrap();
    assert!(sl_v.get("snapshots").is_some());

    let st = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["snapshots", "thin", "--bytes", "5G", "--urgency", "3", "--json"])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_v: serde_json::Value = serde_json::from_slice(&st.stdout).unwrap();
    assert_eq!(st_v["applied"], false);
    #[cfg(target_os = "macos")]
    assert!(st_v["command"].as_str().unwrap().contains("tmutil thinlocalsnapshots"));

    // maintenance dry-run
    let mt = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["maintenance", "flush-dns", "--json"])
        .output()
        .unwrap();
    assert!(mt.status.success());
    let mt_v: serde_json::Value = serde_json::from_slice(&mt.stdout).unwrap();
    assert_eq!(mt_v["applied"], false);
    let expected_dns = if cfg!(target_os = "macos") {
        "dscacheutil"
    } else if cfg!(target_os = "linux") {
        "resolvectl"
    } else {
        "ipconfig"
    };
    assert!(
        mt_v["command"].as_str().unwrap().contains(expected_dns),
        "unexpected dns command: {mt_v}"
    );
}

#[test]
fn test_tui_duplicate_last_copy_guard() {
    let mut state = AppState::new(
        PathBuf::from("/tmp/home"),
        AppConfig::default(),
        &InitialTab::SmartCleanup,
    );
    let make_dup = |name: &str, ino: u64| DuplicateFile {
        path: PathBuf::from(format!("/tmp/home/{name}")),
        rel_path: RelativeNoDotDot::new(Path::new(name)).unwrap(),
        alloc_bytes: 4096,
        logical_bytes: 4096,
        mtime_secs: 1,
        real_dev: 1,
        ino,
        nlink: 1,
        clone_id: 0,
        ext_flags: 0,
        scan_entry: ScanEntry {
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
            size_bytes: 4096,
            alloc_bytes: 4096,
            mtime_secs: 1,
            owner_bundle: None,
            owner_app_name: None,
        },
    };
    state.dup_report = Some(DuplicateReport {
        groups: vec![DuplicateGroup {
            hash: "abc123def456".to_string(),
            size_bytes: 4096,
            reclaimable_bytes: 4096,
            has_shared_clones: false,
            files: vec![make_dup("a.bin", 10), make_dup("b.bin", 11)],
        }],
        ..DuplicateReport::default()
    });
    state.rebuild_dup_rows();

    // Selecting first copy succeeds.
    state.toggle_dup_selection(0, 0);
    assert!(state.dup_selected.contains(&(0, 0)));

    // Selecting the last remaining copy MUST be refused.
    state.toggle_dup_selection(0, 1);
    assert!(!state.dup_selected.contains(&(0, 1)));
    assert!(state.status_msg.contains("at least 1 copy"));
}

#[test]
#[cfg(target_os = "macos")]
fn test_real_e2e_trash_and_restore_via_binary() {
    use ocu_core::executor::{ExecutableTarget, ExecutionMode, execute_targets};
    use ocu_safety::{
        AllowlistScope, DeleteMode, DeleteScope, PolicyRoots, RunningProcessSnapshot, SafetyGate,
        SafetyTier, VerifiedRootDir,
    };
    use ocu_sys::fs_ops::fstatat_realdev;
    use std::ffi::OsStr;
    use std::sync::atomic::AtomicBool;

    struct TrashCleanupGuard(Option<PathBuf>);
    impl Drop for TrashCleanupGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take()
                && p.exists()
            {
                let _ = fs::remove_file(&p);
            }
        }
    }

    let tmp = tempfile::tempdir().expect("tempdir in host $TMPDIR");
    let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
    let xdg = base.join("xdg");
    let audit_dir = base.join("audit");
    fs::create_dir_all(xdg.join("open-clean-up")).unwrap();
    fs::create_dir_all(&audit_dir).unwrap();
    let cfg = format!("audit_dir = {:?}\n", audit_dir.display().to_string());
    fs::write(xdg.join("open-clean-up/config.toml"), cfg).unwrap();

    let payload = b"ocu-e2e-real-trash-and-restore-987654321".to_vec();
    let orig_name = "ocu_disposable_e2e_file.txt";
    let orig_path = base.join(orig_name);
    fs::write(&orig_path, &payload).unwrap();

    let roots = PolicyRoots::from_live_host(vec![]).expect("live host roots");
    let gate =
        SafetyGate::with_processes(roots.clone(), RunningProcessSnapshot::empty()).expect("gate");

    let root = VerifiedRootDir::open(&base, AllowlistScope::TempDir, &gate).expect("verified root");
    let st = fstatat_realdev(root.as_fd(), OsStr::new(orig_name)).expect("fstatat");
    let rel = RelativeNoDotDot::single(OsStr::new(orig_name)).expect("rel");
    let entry = ScanEntry::from_real_stat(rel, &st, 0, None, None);
    let permit = gate
        .authorize(
            &root,
            entry,
            DeleteMode::Trash,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .expect("authorize trash");

    let audit = AuditLog::new(audit_dir.clone());
    let targets = [ExecutableTarget::new(permit, "e2e-trash-restore", false)];
    let cancel = AtomicBool::new(false);
    let report = execute_targets(&targets, ExecutionMode::Trash, &gate, Some(&audit), &cancel)
        .expect("execute trash");

    assert_eq!(report.results.len(), 1);
    assert_eq!(report.results[0].outcome.as_str(), "trashed");
    let trashed_path = report.results[0]
        .trashed_path
        .clone()
        .expect("Trash resultingItemURL");
    let mut cleanup_guard = TrashCleanupGuard(Some(trashed_path.clone()));

    assert!(!orig_path.exists(), "file must be moved out of tempdir");
    assert!(trashed_path.exists(), "file must exist in real ~/.Trash");
    assert!(
        trashed_path.starts_with(roots.home().join(".Trash")),
        "expected trashed_path under real ~/.Trash, got {trashed_path:?}"
    );

    // Invoke compiled `open-clean-up restore <tx-id> --json` against real ~/.Trash.
    let out = ProcCommand::new(bin())
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["restore", &report.tx_id, "--json"])
        .output()
        .expect("run open-clean-up restore");
    assert!(
        out.status.success(),
        "restore failed (status {:?}): stderr={}\nstdout={}",
        out.status.code(),
        String::from_utf8_lossy(&out.stderr),
        String::from_utf8_lossy(&out.stdout),
    );
    let v: serde_json::Value = serde_json::from_slice(&out.stdout).expect("valid restore JSON");
    assert_eq!(v["restored"], 1, "restore report: {v}");
    assert_eq!(v["failed"], 0, "restore report: {v}");
    assert_eq!(v["skipped"], 0, "restore report: {v}");

    assert!(orig_path.exists(), "restored file must exist at original path");
    assert_eq!(fs::read(&orig_path).unwrap(), payload, "restored contents must match byte-for-byte");
    assert!(!trashed_path.exists(), "trashed copy must be gone from ~/.Trash");

    cleanup_guard.0 = None;
}

#[test]
fn test_monitor_json_schema() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    let out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["monitor", "--no-unified-log", "--json"])
        .output()
        .expect("run monitor --json");
    assert!(
        out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).expect("utf8");
    assert!(!stdout.contains('\x1b'));
    let v: serde_json::Value = serde_json::from_str(&stdout).expect("valid monitor JSON");
    assert!(v["total_processes_scanned"].as_u64().unwrap_or(0) > 0);
    assert!(v["abnormal_processes"].is_array());
    assert!(v["error_logs"].is_array());
}

#[test]
fn test_monitor_rejects_invalid_thresholds() {
    let (_tmp, home, xdg, _audit) = setup_sandbox();
    let cpu_out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["monitor", "--cpu-threshold", "0", "--no-unified-log"])
        .output()
        .expect("run monitor --cpu-threshold 0");
    assert!(!cpu_out.status.success());
    assert!(
        String::from_utf8_lossy(&cpu_out.stderr)
            .contains("--cpu-threshold must be a positive finite number")
    );

    let mem_out = ProcCommand::new(bin())
        .env("HOME", &home)
        .env("USERPROFILE", &home)
        .env("XDG_CONFIG_HOME", &xdg)
        .args(["monitor", "--mem-threshold-mb", "0", "--no-unified-log"])
        .output()
        .expect("run monitor --mem-threshold-mb 0");
    assert!(!mem_out.status.success());
    assert!(
        String::from_utf8_lossy(&mem_out.stderr)
            .contains("--mem-threshold-mb must be at least 1")
    );
}
