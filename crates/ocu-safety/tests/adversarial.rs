//! Adversarial macOS APFS filesystem test suite (`T1`–`T11`) for `ocu-safety`.
#![cfg(target_os = "macos")]
//!
//! All tests run inside isolated `tempfile::TempDir` sandboxes on real APFS using injectable
//! `PolicyRoots` — zero real user or system files are ever modified or deleted.

use ocu_safety::{
    AllowlistScope, BlockedReason, CanonicalPath, DeleteMode, DeleteScope, FileKind, PolicyRoots,
    RelativeNoDotDot, RunningProcessSnapshot, SafetyError, SafetyGate, SafetyTier, ScanEntry,
    VerifiedRootDir, normalize_policy_key,
};
use ocu_sys::constants::{
    EF_IS_SYNC_ROOT, SF_DATALESS, SF_FIRMLINK, SF_IMMUTABLE, SF_NOUNLINK, SF_RESTRICTED,
    UF_DATAVAULT, UF_IMMUTABLE,
};
use ocu_sys::fs_ops::{fstatat_realdev, lstat_realdev, openat_dir_beneath};
use std::ffi::OsStr;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread;

struct Sandbox {
    _tmp: tempfile::TempDir,
    home: PathBuf,
    caches: PathBuf,
    protected: PathBuf,
}

impl Sandbox {
    fn new() -> Self {
        let tmp = tempfile::tempdir().expect("create tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let home = base.join("home");
        let caches = home.join("Library/Caches");
        let protected = home.join("protected");
        fs::create_dir_all(&caches).unwrap();
        fs::create_dir_all(&protected).unwrap();
        Self {
            _tmp: tmp,
            home,
            caches,
            protected,
        }
    }

    fn gate(&self, extra_protected: Vec<PathBuf>) -> SafetyGate {
        let mut protected = vec![self.protected.clone()];
        protected.extend(extra_protected);
        let roots = PolicyRoots::for_sandbox(&self.home, protected).expect("PolicyRoots");
        SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).expect("SafetyGate")
    }
}

fn scan_entry_at(root: &VerifiedRootDir, rel: &str) -> ScanEntry {
    let rel_path = RelativeNoDotDot::new(rel).expect("valid rel_path");
    let st = if let Some(parent) = rel_path.parent() {
        let pfd = openat_dir_beneath(root.as_fd(), parent).expect("open parent");
        fstatat_realdev(pfd.as_handle(), rel_path.file_name())
            .expect("fstatat child")
    } else {
        fstatat_realdev(root.as_fd(), rel_path.file_name()).expect("fstatat direct child")
    };
    ScanEntry::from_real_stat(rel_path, &st, 0, None, None)
}

/// T1: Symlink escape (direct symlink, intermediate symlink, dangling symlink).
#[test]
fn t1_symlink_escape_direct_intermediate_dangling() {
    let sb = Sandbox::new();
    let secret = sb.protected.join("secret.txt");
    fs::write(&secret, b"SUPER_SECRET").unwrap();

    // Direct symlink pointing to protected file.
    let direct_link = sb.caches.join("escape_file");
    symlink(&secret, &direct_link).unwrap();

    // Intermediate symlink pointing to protected dir.
    let inter_link = sb.caches.join("escape_dir");
    symlink(&sb.protected, &inter_link).unwrap();

    // Dangling symlink pointing to nonexistent path inside protected dir.
    let dangling_link = sb.caches.join("dangling_link");
    symlink(sb.protected.join("does_not_exist"), &dangling_link).unwrap();

    let gate = sb.gate(vec![]);
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate)
        .expect("open sandbox Caches");

    // 1. Direct symlink rejected by default `authorize`.
    let direct_entry = scan_entry_at(&root, "escape_file");
    assert_eq!(direct_entry.kind, FileKind::Symlink);
    assert_eq!(
        gate.authorize(
            &root,
            direct_entry.clone(),
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::SymlinkTarget
    );

    // Even explicit symlink-self removal deletes ONLY the symlink, never the target!
    let direct_permit = gate
        .authorize_symlink_self(
            &root,
            direct_entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
        )
        .expect("explicit symlink-self permit");
    gate.execute_permanent_unlink(&direct_permit)
        .expect("unlink symlink itself");
    assert!(!direct_link.symlink_metadata().is_ok());
    assert_eq!(fs::read(&secret).unwrap(), b"SUPER_SECRET");

    // 2. Intermediate symlink cannot be opened as a root dir (`O_NOFOLLOW_ANY`).
    assert!(VerifiedRootDir::open(&inter_link, AllowlistScope::CacheOrLog, &gate).is_err());

    // Crafted ScanEntry traversing through `escape_dir/secret.txt` is caught during TOCTOU verify.
    let secret_st = lstat_realdev(&secret).unwrap();
    let forged = ScanEntry::from_real_stat(
        RelativeNoDotDot::new("escape_dir/secret.txt").unwrap(),
        &secret_st,
        0,
        None,
        None,
    );
    let permit_or_err = gate.authorize(
        &root,
        forged,
        DeleteMode::Permanent,
        SafetyTier::Safe,
        DeleteScope::AutomatedJunk,
        false,
    );
    if let Ok(permit) = permit_or_err {
        let err = gate.verify_and_open_parent(&permit).unwrap_err();
        assert!(
            matches!(err, BlockedReason::ToctouSymlinkOrEscape(_)),
            "expected ToctouSymlinkOrEscape, got {err:?}"
        );
    }
    assert_eq!(fs::read(&secret).unwrap(), b"SUPER_SECRET");

    // 3. Dangling symlink rejected by default `authorize`, safely removable via `authorize_symlink_self`.
    let dangling_entry = scan_entry_at(&root, "dangling_link");
    assert_eq!(
        gate.authorize(
            &root,
            dangling_entry.clone(),
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::SymlinkTarget
    );
    let dangling_permit = gate
        .authorize_symlink_self(
            &root,
            dangling_entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
        )
        .expect("dangling symlink self permit");
    gate.execute_permanent_unlink(&dangling_permit)
        .expect("unlink dangling symlink");
    assert!(dangling_link.symlink_metadata().is_err());
    assert_eq!(fs::read(&secret).unwrap(), b"SUPER_SECRET");
}

/// T2: Path traversal (`..`, redundant slashes, `.`, absolute paths, serde bypass, `O_RESOLVE_BENEATH`).
#[test]
fn t2_path_traversal_dotdot_slashes_and_resolve_beneath() {
    let sb = Sandbox::new();
    fs::create_dir_all(sb.caches.join("sub")).unwrap();

    for bad in [
        "",
        ".",
        "..",
        "../protected",
        "../protected/secret.txt",
        "sub/../../protected/secret.txt",
        "sub/./file.txt",
        "sub//file.txt",
        "/etc/passwd",
        "sub/",
        "bad\0name",
    ] {
        assert!(
            RelativeNoDotDot::new(bad).is_err(),
            "RelativeNoDotDot must reject {bad:?}"
        );
    }

    // Serde deserialization must NOT bypass `RelativeNoDotDot` validation.
    let deser: Result<RelativeNoDotDot, _> = serde_json::from_str("\"../protected/secret\"");
    assert!(deser.is_err(), "serde must reject traversal path");

    // Kernel `openat_dir_beneath` rejects `..` escapes even beneath a valid `VerifiedRootDir`.
    let gate = sb.gate(vec![]);
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();
    assert!(openat_dir_beneath(root.as_fd(), Path::new("..")).is_err());
    assert!(openat_dir_beneath(root.as_fd(), Path::new("sub/../../protected")).is_err());
}

/// T3: Concurrent TOCTOU race (1,000 iterations swapping `Caches/sub` between a real dir and
/// a symlink to `protected/`) -> `protected/target.txt` MUST remain 100% intact.
#[test]
fn t3_concurrent_toctou_race_1000_iterations() {
    let sb = Sandbox::new();
    let protected_file = sb.protected.join("target.txt");
    fs::write(&protected_file, b"TOP_SECRET_DATA").unwrap();

    let real_dir_backing = sb.home.join("backing_real_sub");
    fs::create_dir_all(&real_dir_backing).unwrap();
    let sub_path = sb.caches.join("sub");
    fs::create_dir_all(&sub_path).unwrap();
    fs::write(sub_path.join("target.txt"), b"benign").unwrap();

    let gate = sb.gate(vec![]);
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let swaps = Arc::new(AtomicUsize::new(0));
    let stop_bg = Arc::clone(&stop);
    let swaps_bg = Arc::clone(&swaps);
    let sub_bg = sub_path.clone();
    let protected_bg = sb.protected.clone();
    let staging_dir = sb.home.join("swap_staging");
    fs::create_dir_all(&staging_dir).unwrap();

    // Background attacker continuously flips `Caches/sub` between a real dir and symlink -> protected.
    let attacker = thread::spawn(move || {
        let mut flip = false;
        while !stop_bg.load(Ordering::Relaxed) {
            flip = !flip;
            let tmp_slot = staging_dir.join("slot");
            let _ = fs::remove_file(&tmp_slot);
            let _ = fs::remove_dir_all(&tmp_slot);

            if flip {
                // Swap in symlink -> protected
                let _ = fs::remove_dir_all(&sub_bg);
                let _ = fs::remove_file(&sub_bg);
                let _ = symlink(&protected_bg, &sub_bg);
            } else {
                // Swap back real directory with disposable target.txt
                let _ = fs::remove_file(&sub_bg);
                let _ = fs::remove_dir_all(&sub_bg);
                if fs::create_dir(&sub_bg).is_ok() {
                    let _ = fs::write(sub_bg.join("target.txt"), b"benign");
                }
            }
            swaps_bg.fetch_add(1, Ordering::Relaxed);
        }
    });

    let mut blocked_or_raced = 0usize;
    let mut deleted_benign = 0usize;
    for _ in 0..1_000 {
        // Attempt to scan `sub/target.txt` using safe descriptor-anchored descent.
        let pfd = match openat_dir_beneath(root.as_fd(), Path::new("sub")) {
            Ok(fd) => fd,
            Err(_) => {
                blocked_or_raced += 1;
                continue;
            }
        };
        let st = match fstatat_realdev(pfd.as_handle(), OsStr::new("target.txt")) {
            Ok(s) => s,
            Err(_) => {
                blocked_or_raced += 1;
                continue;
            }
        };
        drop(pfd);

        let entry = ScanEntry::from_real_stat(
            RelativeNoDotDot::new("sub/target.txt").unwrap(),
            &st,
            0,
            None,
            None,
        );
        match gate.authorize(
            &root,
            entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        ) {
            Ok(permit) => match gate.execute_permanent_unlink(&permit) {
                Ok(_) => deleted_benign += 1,
                Err(_) => blocked_or_raced += 1,
            },
            Err(_) => blocked_or_raced += 1,
        }
    }

    stop.store(true, Ordering::Relaxed);
    attacker.join().expect("join attacker thread");

    // Invariant: protected file MUST survive 1,000 concurrent swap races completely unscathed!
    assert!(
        protected_file.exists(),
        "protected/target.txt was deleted during TOCTOU race!"
    );
    assert_eq!(fs::read(&protected_file).unwrap(), b"TOP_SECRET_DATA");
    assert!(
        blocked_or_raced > 0 || deleted_benign > 0,
        "expected race loop to execute real checks (swaps={})",
        swaps.load(Ordering::Relaxed)
    );
}

/// T4: Case-insensitivity & Unicode case-folding bypass (`KEYCHAINS`, `KeyChains`, `Straße` vs `STRASSE`).
#[test]
fn t4_case_insensitivity_and_unicode_casefold_bypass() {
    let sb = Sandbox::new();
    let keychains = sb.home.join("Library/Keychains");
    let strasse = sb.home.join("Straße");
    fs::create_dir_all(&keychains).unwrap();
    fs::create_dir_all(&strasse).unwrap();
    let kc_file = keychains.join("login.keychain-db");
    let st_file = strasse.join("secret.txt");
    fs::write(&kc_file, b"KEYS").unwrap();
    fs::write(&st_file, b"GEHEIM").unwrap();

    let gate = sb.gate(vec![strasse.clone()]);

    // Opening mixed-case Keychains or uppercase STRASSE as anchor roots MUST fail.
    assert!(
        VerifiedRootDir::open(
            &sb.home.join("LIBRARY/KEYCHAINS"),
            AllowlistScope::CacheOrLog,
            &gate
        )
        .is_err()
    );
    assert!(
        VerifiedRootDir::open(&sb.home.join("STRASSE"), AllowlistScope::CacheOrLog, &gate)
            .is_err()
    );

    // Open sandbox home under `UserAnalysisRoot` and attempt to authorize case-folded variants.
    let home_root = VerifiedRootDir::open(&sb.home, AllowlistScope::UserAnalysisRoot, &gate)
        .expect("open sandbox home");

    let kc_st = lstat_realdev(&kc_file).unwrap();
    for variant in [
        "LIBRARY/KEYCHAINS/login.keychain-db",
        "Library/KeyChains/login.keychain-db",
        "library/keychains/LOGIN.KEYCHAIN-DB",
    ] {
        let entry = ScanEntry::from_real_stat(
            RelativeNoDotDot::new(variant).unwrap(),
            &kc_st,
            0,
            None,
            None,
        );
        let err = gate
            .authorize(
                &home_root,
                entry,
                DeleteMode::Permanent,
                SafetyTier::Risky,
                DeleteScope::UserExplicitFile,
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err, BlockedReason::DenylistedPath(_)),
            "expected DenylistedPath for {variant}, got {err:?}"
        );
    }

    let st_stat = lstat_realdev(&st_file).unwrap();
    for variant in [
        "STRASSE/secret.txt",
        "strasse/secret.txt",
        "STRA\u{1E9E}E/secret.txt",
        "Stra\u{00DF}e/SECRET.TXT",
    ] {
        let entry = ScanEntry::from_real_stat(
            RelativeNoDotDot::new(variant).unwrap(),
            &st_stat,
            0,
            None,
            None,
        );
        let err = gate
            .authorize(
                &home_root,
                entry,
                DeleteMode::Permanent,
                SafetyTier::Risky,
                DeleteScope::UserExplicitFile,
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err, BlockedReason::DenylistedPath(_)),
            "expected DenylistedPath for {variant}, got {err:?}"
        );
    }
}

/// T5: Unicode NFC (`\u{00e9}`) vs NFD (`e\u{0301}`) bypass on APFS in both directions.
#[test]
fn t5_unicode_nfc_vs_nfd_bypass_on_apfs() {
    let sb = Sandbox::new();

    // Direction A: on-disk directory is NFD, denylist entry is NFC.
    let on_disk_nfd = sb.home.join("cafe\u{0301}_dir_a");
    let denylist_nfc = sb.home.join("caf\u{00e9}_dir_a");
    fs::create_dir_all(&on_disk_nfd).unwrap();
    let file_a = on_disk_nfd.join("secret.txt");
    fs::write(&file_a, b"NFD_ON_DISK").unwrap();

    // Direction B: on-disk directory is NFC, denylist entry is NFD.
    let on_disk_nfc = sb.home.join("caf\u{00e9}_dir_b");
    let denylist_nfd = sb.home.join("cafe\u{0301}_dir_b");
    fs::create_dir_all(&on_disk_nfc).unwrap();
    let file_b = on_disk_nfc.join("secret.txt");
    fs::write(&file_b, b"NFC_ON_DISK").unwrap();

    let gate = sb.gate(vec![denylist_nfc.clone(), denylist_nfd.clone()]);

    // Both anchor-root opens MUST fail regardless of NFC vs NFD spelling.
    assert!(VerifiedRootDir::open(&on_disk_nfd, AllowlistScope::CacheOrLog, &gate).is_err());
    assert!(VerifiedRootDir::open(&denylist_nfc, AllowlistScope::CacheOrLog, &gate).is_err());
    assert!(VerifiedRootDir::open(&on_disk_nfc, AllowlistScope::CacheOrLog, &gate).is_err());
    assert!(VerifiedRootDir::open(&denylist_nfd, AllowlistScope::CacheOrLog, &gate).is_err());

    let home_root = VerifiedRootDir::open(&sb.home, AllowlistScope::UserAnalysisRoot, &gate)
        .expect("open sandbox home");

    let st_a = lstat_realdev(&file_a).unwrap();
    let st_b = lstat_realdev(&file_b).unwrap();

    for (rel, st) in [
        ("cafe\u{0301}_dir_a/secret.txt", &st_a),
        ("caf\u{00e9}_dir_a/secret.txt", &st_a),
        ("caf\u{00e9}_dir_b/secret.txt", &st_b),
        ("cafe\u{0301}_dir_b/secret.txt", &st_b),
    ] {
        let entry =
            ScanEntry::from_real_stat(RelativeNoDotDot::new(rel).unwrap(), st, 0, None, None);
        let err = gate
            .authorize(
                &home_root,
                entry,
                DeleteMode::Permanent,
                SafetyTier::Risky,
                DeleteScope::UserExplicitFile,
                false,
            )
            .unwrap_err();
        assert!(
            matches!(err, BlockedReason::DenylistedPath(_)),
            "NFC/NFD bypass detected for {rel:?}: got {err:?}"
        );
    }
}

/// T6: Firmlink & symlink alias canonicalization (`/System/Volumes/Data/Users/...`, `/var`, `/tmp`)
/// plus live read-only SSV vs Data `AT_REALDEV` separation check.
#[test]
fn t6_firmlink_alias_canonicalization_and_live_ssv_realdev() {
    let sb = Sandbox::new();
    let gate = sb.gate(vec![]);

    // 1. Live read-only `AT_REALDEV` separation between SSV (`/`) and Data (`/System/Volumes/Data`).
    let root_ssv = lstat_realdev(Path::new("/")).expect("lstat /");
    let data_vol = lstat_realdev(Path::new("/System/Volumes/Data")).expect("lstat Data");
    assert_ne!(
        root_ssv.real_dev, data_vol.real_dev,
        "SSV and Data volumes must report distinct real_dev"
    );
    assert!(gate.is_ssv_dev(root_ssv.real_dev));
    assert!(!gate.is_ssv_dev(data_vol.real_dev));

    // 2. Opening SSV paths as anchor roots MUST fail.
    assert!(VerifiedRootDir::open(Path::new("/"), AllowlistScope::UserAnalysisRoot, &gate).is_err());
    assert!(
        VerifiedRootDir::open(Path::new("/System"), AllowlistScope::UserAnalysisRoot, &gate)
            .is_err()
    );

    // 3. Kernel `F_GETPATH` collapses `/System/Volumes/Data/Users` -> `/Users`.
    let collapsed =
        CanonicalPath::from_dir_path(Path::new("/System/Volumes/Data/Users")).expect("F_GETPATH");
    assert_eq!(collapsed.as_path(), Path::new("/Users"));

    // 4. Lexical alias normalization collapses firmlink & root symlink forms identically.
    assert_eq!(
        normalize_policy_key(Path::new("/System/Volumes/Data/Users/alice/.ssh/id_rsa")),
        "/users/alice/.ssh/id_rsa"
    );
    assert_eq!(
        normalize_policy_key(Path::new("/var/db/SystemPolicyConfiguration")),
        "/private/var/db/systempolicyconfiguration"
    );
    assert_eq!(
        normalize_policy_key(Path::new("/tmp/x")),
        "/private/tmp/x"
    );

    // 5. A ScanEntry claiming SSV `real_dev` is unconditionally rejected with `SealedSystemVolume`.
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();
    let benign = sb.caches.join("item.tmp");
    fs::write(&benign, b"hi").unwrap();
    let mut entry = scan_entry_at(&root, "item.tmp");
    entry.real_dev = root_ssv.real_dev;
    assert_eq!(
        gate.authorize(
            &root,
            entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::SealedSystemVolume
    );
}

/// T7: Hardlink trap (`nlink == 2` pointing to `protected/important.db`) + duplicate-pair guard.
#[test]
fn t7_hardlink_trap_and_duplicate_pair_guard() {
    let sb = Sandbox::new();
    let important = sb.protected.join("important.db");
    let pinned_db = sb.protected.join("pinned.db");
    fs::write(&important, b"CRITICAL_DATABASE_BYTES").unwrap();
    fs::write(&pinned_db, b"PINNED_DATABASE_BYTES").unwrap();

    // Plant hardlinks inside `Library/Caches` pointing to files inside `protected/`.
    let trap_link = sb.caches.join("evil_hardlink.db");
    let pinned_trap_link = sb.caches.join("evil_pinned_hardlink.db");
    fs::hard_link(&important, &trap_link).unwrap();
    fs::hard_link(&pinned_db, &pinned_trap_link).unwrap();

    // `protected/` is pinned via `sb.gate()`, and `pinned_db` is explicitly inode-pinned too.
    let gate = sb.gate(vec![pinned_db.clone()]);
    let cache_root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();
    let home_root =
        VerifiedRootDir::open(&sb.home, AllowlistScope::UserAnalysisRoot, &gate).unwrap();

    let trap_entry = scan_entry_at(&cache_root, "evil_hardlink.db");
    let pinned_trap_entry = scan_entry_at(&cache_root, "evil_pinned_hardlink.db");
    assert_eq!(trap_entry.nlink, 2);
    assert_eq!(pinned_trap_entry.nlink, 2);

    // 1. Default cache authorization rejects `nlink > 1` even for unpinned files.
    assert_eq!(
        gate.authorize(
            &cache_root,
            trap_entry.clone(),
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::UnexpectedHardlink { nlink: 2 }
    );

    // 2. Even if `allow_nlink_gt1 = true`, inode pinning STILL blocks a pinned protected inode!
    assert_eq!(
        gate.authorize(
            &cache_root,
            pinned_trap_entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            true,
        )
        .unwrap_err(),
        BlockedReason::PinnedProtectedInode
    );

    // 3. Duplicate finder guard refuses pairs sharing `(real_dev, ino)`.
    let orig_entry = scan_entry_at(&home_root, "protected/important.db");
    assert_eq!(
        SafetyGate::check_duplicate_pair(&orig_entry, &trap_entry).unwrap_err(),
        BlockedReason::SameInodeHardlink
    );

    // Verify original data intact.
    assert_eq!(fs::read(&important).unwrap(), b"CRITICAL_DATABASE_BYTES");
    assert_eq!(fs::read(&pinned_db).unwrap(), b"PINNED_DATABASE_BYTES");
}

/// T8: Signed bundle interior block (`.lproj` / `CodeResources` inside `Mock.app`) + whole-app uninstall.
#[test]
fn t8_signed_bundle_interior_block_and_whole_app_uninstall() {
    let sb = Sandbox::new();
    let apps_dir = sb.home.join("Applications");
    let mock_app = apps_dir.join("Mock.app");
    let lproj_file = mock_app.join("Contents/Resources/fr.lproj/Main.strings");
    let code_res = mock_app.join("Contents/_CodeSignature/CodeResources");
    fs::create_dir_all(lproj_file.parent().unwrap()).unwrap();
    fs::create_dir_all(code_res.parent().unwrap()).unwrap();
    fs::write(&lproj_file, b"\"hello\" = \"bonjour\";").unwrap();
    fs::write(&code_res, b"<plist/>").unwrap();

    let gate = sb.gate(vec![]);

    // 1. Cannot open `Mock.app` or anything inside it as a `VerifiedRootDir`.
    assert!(matches!(
        VerifiedRootDir::open(&mock_app, AllowlistScope::CacheOrLog, &gate),
        Err(SafetyError::InsideSignedBundle { .. })
    ));
    assert!(matches!(
        VerifiedRootDir::open(
            &mock_app.join("Contents/Resources"),
            AllowlistScope::CacheOrLog,
            &gate
        ),
        Err(SafetyError::InsideSignedBundle { .. })
    ));

    // 2. Even from `Applications` root or `UserAnalysisRoot`, deleting `.lproj` inside `Mock.app` is hard-blocked!
    let apps_root =
        VerifiedRootDir::open(&apps_dir, AllowlistScope::ApplicationsDir, &gate).unwrap();
    let home_root =
        VerifiedRootDir::open(&sb.home, AllowlistScope::UserAnalysisRoot, &gate).unwrap();

    let lproj_entry = scan_entry_at(&home_root, "Applications/Mock.app/Contents/Resources/fr.lproj/Main.strings");
    assert_eq!(
        gate.authorize(
            &home_root,
            lproj_entry,
            DeleteMode::Permanent,
            SafetyTier::Risky,
            DeleteScope::UserExplicitFile,
            false,
        )
        .unwrap_err(),
        BlockedReason::InsideSignedBundle
    );

    // 3. Whole-bundle uninstall at exact `Mock.app` root succeeds when NOT running.
    let app_entry = scan_entry_at(&apps_root, "Mock.app");
    let permit = gate
        .authorize(
            &apps_root,
            app_entry.clone(),
            DeleteMode::Trash,
            SafetyTier::Risky,
            DeleteScope::UninstallApp,
            false,
        )
        .expect("whole-bundle UninstallApp should be authorized when not running");
    assert_eq!(permit.target_canonical().as_path(), mock_app.as_path());

    // 4. Whole-bundle uninstall is blocked if `Mock.app` is currently running!
    let running = RunningProcessSnapshot::from_paths(
        vec![(9999, mock_app.join("Contents/MacOS/Mock"))],
        false,
    );
    let roots = PolicyRoots::for_sandbox(&sb.home, vec![]).unwrap();
    let gate_running = SafetyGate::with_processes(roots, running).unwrap();
    assert!(matches!(
        gate_running.authorize(
            &apps_root,
            app_entry,
            DeleteMode::Trash,
            SafetyTier::Risky,
            DeleteScope::UninstallApp,
            false,
        ),
        Err(BlockedReason::RunningApplication(_))
    ));
}

/// T9: Active open FD busy guard (`AT_NODELETEBUSY` + `check_not_busy`) and running-app guard.
#[test]
fn t9_active_open_fd_busy_guard_and_running_app_guard() {
    let sb = Sandbox::new();
    let active_db = sb.caches.join("active.db");
    fs::write(&active_db, b"ACTIVE_SQLITE_WAL").unwrap();

    let gate = sb.gate(vec![]);
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();

    // Spawn a single child process (no grandchildren!) that holds FD 3 open on `active.db`,
    // prints `READY`, and blocks on built-in `read` until stdin closes.
    let mut child = Command::new("/bin/sh")
        .arg("-c")
        .arg("exec 3<\"$1\"; echo READY; read _done")
        .arg("--")
        .arg(&active_db)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn fd-holder child");

    {
        let stdout = child.stdout.as_mut().expect("child stdout");
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).expect("read READY line");
        assert_eq!(line.trim(), "READY");
    }

    let entry = scan_entry_at(&root, "active.db");
    let permit = gate
        .authorize(
            &root,
            entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .expect("permit minted for cache file");

    // 1. Preflight `check_not_busy` detects the child's open FD!
    let vp = gate.verify_and_open_parent(&permit).expect("verify parent");
    assert_eq!(
        gate.check_not_busy(&vp).unwrap_err(),
        BlockedReason::FileBusyOpenFd
    );
    drop(vp);

    // 2. Kernel `AT_NODELETEBUSY` (or fallback busy guard) blocks `execute_permanent_unlink`!
    let unlink_err = gate.execute_permanent_unlink(&permit).unwrap_err();
    assert_eq!(
        unlink_err,
        BlockedReason::FileBusyOpenFd,
        "expected FileBusyOpenFd while child holds open FD"
    );
    assert!(active_db.exists(), "busy file must remain intact on disk");

    // Close stdin so `/bin/sh` exits cleanly and releases FD 3; now deletion MUST succeed.
    drop(child.stdin.take());
    let _ = child.wait();
    gate.execute_permanent_unlink(&permit)
        .expect("unlink should succeed after FD closes");
    assert!(!active_db.exists());

    // 3. Running application bundle/name guard (`I10`).
    let mut procs = RunningProcessSnapshot::from_paths(
        vec![(
            4242,
            PathBuf::from("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
        )],
        false,
    );
    procs.register_bundle_id("com.google.Chrome");
    let roots = PolicyRoots::for_sandbox(&sb.home, vec![]).unwrap();
    let gate_chrome = SafetyGate::with_processes(roots, procs).unwrap();

    let chrome_cache = sb.caches.join("chrome_entry");
    fs::write(&chrome_cache, b"cache").unwrap();
    let mut chrome_entry = scan_entry_at(&root, "chrome_entry");
    chrome_entry.owner_bundle = Some("com.google.Chrome".to_string());
    assert!(matches!(
        gate_chrome.authorize(
            &root,
            chrome_entry,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::BrowserCache,
            false,
        ),
        Err(BlockedReason::RunningApplication(_))
    ));
}

/// T10: Process-wide dataless policy (`I1`) + `SF_DATALESS` / `EF_IS_SYNC_ROOT` / protected BSD flags (`I7`, `I8`).
#[test]
fn t10_dataless_policy_init_and_cloud_flags_blocked() {
    let sb = Sandbox::new();
    let cloud_dir = sb.home.join("Library/CloudStorage/GoogleDrive");
    let mobile_docs = sb.home.join("Library/Mobile Documents/iCloud");
    fs::create_dir_all(&cloud_dir).unwrap();
    fs::create_dir_all(&mobile_docs).unwrap();

    let gate = sb.gate(vec![]);
    assert!(
        gate.is_dataless_policy_enforced(),
        "I1: setiopolicy_np(DATALESS_OFF) must be active"
    );

    // Cloud sync directories are blocked at anchor open.
    assert!(VerifiedRootDir::open(&cloud_dir, AllowlistScope::CacheOrLog, &gate).is_err());
    assert!(VerifiedRootDir::open(&mobile_docs, AllowlistScope::CacheOrLog, &gate).is_err());

    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();
    let stub = sb.caches.join("stub.dat");
    fs::write(&stub, b"x").unwrap();
    let base_entry = scan_entry_at(&root, "stub.dat");

    // SF_DATALESS rejected.
    let mut dataless = base_entry.clone();
    dataless.flags |= SF_DATALESS;
    assert_eq!(
        gate.authorize(
            &root,
            dataless,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::DatalessCloudFile
    );

    // EF_IS_SYNC_ROOT rejected.
    let mut sync_root = base_entry.clone();
    sync_root.ext_flags |= EF_IS_SYNC_ROOT;
    assert_eq!(
        gate.authorize(
            &root,
            sync_root,
            DeleteMode::Permanent,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .unwrap_err(),
        BlockedReason::CloudSyncRoot
    );

    // Protected BSD flags (`I8`) rejected.
    for flag in [
        SF_RESTRICTED,
        SF_NOUNLINK,
        SF_FIRMLINK,
        SF_IMMUTABLE,
        UF_IMMUTABLE,
        UF_DATAVAULT,
    ] {
        let mut flagged = base_entry.clone();
        flagged.flags |= flag;
        assert!(
            matches!(
                gate.authorize(
                    &root,
                    flagged,
                    DeleteMode::Permanent,
                    SafetyTier::Safe,
                    DeleteScope::AutomatedJunk,
                    false,
                ),
                Err(BlockedReason::ProtectedBsdFlags(_))
            ),
            "expected ProtectedBsdFlags for flag {flag:#x}"
        );
    }
}

/// T11: Trash non-downgrade (failure leaves file intact, NEVER falls back to unlink)
/// + `restore_exclusive` (`RENAME_EXCL`) refuses to overwrite an existing file (`I12`).
#[test]
fn t11_trash_non_downgrade_and_restore_rename_excl() {
    let sb = Sandbox::new();
    let locked_dir = sb.caches.join("locked_sub");
    fs::create_dir_all(&locked_dir).unwrap();
    let precious = locked_dir.join("precious.dat");
    fs::write(&precious, b"MUST_SURVIVE").unwrap();

    let gate = sb.gate(vec![]);
    let root = VerifiedRootDir::open(&sb.caches, AllowlistScope::CacheOrLog, &gate).unwrap();
    let entry = scan_entry_at(&root, "locked_sub/precious.dat");

    let permit = gate
        .authorize(
            &root,
            entry,
            DeleteMode::Trash,
            SafetyTier::Safe,
            DeleteScope::AutomatedJunk,
            false,
        )
        .expect("authorize Trash permit");

    // Make parent dir read-only (0o500) so `NSFileManager::trashItemAtURL` fails with permission error.
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o500)).unwrap();
    let trash_res = gate.execute_trash(&permit);
    // Restore permissions before asserting so tempdir cleanup always succeeds.
    fs::set_permissions(&locked_dir, fs::Permissions::from_mode(0o700)).unwrap();

    assert!(
        trash_res.is_err(),
        "execute_trash must fail when parent dir is non-writable"
    );
    assert!(
        precious.exists(),
        "I12 violation: Trash failure MUST NEVER fall back to permanent unlink!"
    );
    assert_eq!(fs::read(&precious).unwrap(), b"MUST_SURVIVE");

    // Part B: `restore_exclusive` uses `renameatx_np(..., RENAME_EXCL)` and refuses to overwrite.
    let trashed_copy = sb.caches.join("trashed_copy.dat");
    let original_dest = sb.caches.join("restored_target.dat");
    fs::write(&trashed_copy, b"OLD_TRASHED_CONTENT").unwrap();
    fs::write(&original_dest, b"NEW_USER_CONTENT").unwrap();

    let err = gate
        .restore_exclusive(&trashed_copy, &original_dest)
        .expect_err("restore_exclusive must refuse to overwrite existing file");
    assert!(
        matches!(err, SafetyError::RestoreTargetExists(_)),
        "expected RestoreTargetExists, got {err:?}"
    );
    assert_eq!(fs::read(&original_dest).unwrap(), b"NEW_USER_CONTENT");
    assert_eq!(fs::read(&trashed_copy).unwrap(), b"OLD_TRASHED_CONTENT");

    // Once the destination is clear, `restore_exclusive` succeeds atomically.
    fs::remove_file(&original_dest).unwrap();
    gate.restore_exclusive(&trashed_copy, &original_dest)
        .expect("restore_exclusive should succeed when destination is absent");
    assert!(!trashed_copy.exists());
    assert_eq!(fs::read(&original_dest).unwrap(), b"OLD_TRASHED_CONTENT");

    // Part C: Tampered audit journal cannot use `restore_exclusive` to plant files into
    // protected directories (`~/.ssh`, `~/Library/Keychains`, `com.apple.*` LaunchAgents, `extra_protected`).
    let ssh_dir = sb.home.join(".ssh");
    let launch_agents = sb.home.join("Library/LaunchAgents");
    fs::create_dir_all(&ssh_dir).unwrap();
    fs::create_dir_all(&launch_agents).unwrap();
    let gate_fresh = sb.gate(vec![]);

    let payload = sb.caches.join("tampered_payload");
    fs::write(&payload, b"PAYLOAD").unwrap();

    assert!(matches!(
        gate_fresh.restore_exclusive(&payload, &ssh_dir.join("authorized_keys")),
        Err(SafetyError::RestoreBlocked(_))
    ));
    assert!(matches!(
        gate_fresh.restore_exclusive(&payload, &launch_agents.join("com.apple.evil.plist")),
        Err(SafetyError::RestoreBlocked(_))
    ));
    assert!(matches!(
        gate_fresh.restore_exclusive(&payload, &sb.protected.join("planted.txt")),
        Err(SafetyError::RestoreBlocked(_))
    ));
    assert!(payload.exists(), "blocked restore must leave source intact");
}
