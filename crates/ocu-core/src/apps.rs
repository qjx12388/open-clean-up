//! Application inventory, complete app uninstaller footprint discovery, Team-ID Group Container
//! ref-counting, LaunchAgent unloading, and conservative orphaned-leftover detection.
//!
//! Safety guarantees:
//! - Never allows uninstalling `/System/Applications/*`, SSV apps, `SF_RESTRICTED`, or `com.apple.*` apps.
//! - Ref-counts `<TeamID>.*` entries in `~/Library/Group Containers` across ALL installed apps and
//!   only marks them removable when ZERO other installed apps share that Team ID.
//! - Scans `HardDenylist`-blocked residue locations (`HTTPStorages`, `WebKit`, `Cookies`,
//!   `Application Scripts`, `/Library/PrivilegedHelperTools`, `/private/var/db/receipts`) strictly
//!   read-only and reports them as `SafetyTier::Manual` (never attempting to bypass `SafetyGate`).
//! - Never touches `com.apple.*`, running processes, known CLI/dev tool footprints, or `open-clean-up`.

use crate::CoreError;
use crate::rules::VerifiedRootCache;
#[cfg(target_os = "macos")]
use crate::scanner::{run_in_scan_pool, scan_subtree_summary_beneath, with_tls_bulk_buf};
use ocu_safety::{
    AllowlistScope, BlockedReason, DeleteMode, DeleteScope, DeletionPermit, PolicyRoots,
    RelativeNoDotDot, RunningProcessSnapshot, SafetyError, SafetyGate, SafetyTier, ScanEntry,
    app_bundle_stem, normalize_component, normalize_policy_key,
};
#[cfg(target_os = "macos")]
use ocu_safety::{CanonicalPath, VerifiedRootDir, is_app_bundle_root};
use ocu_sys::bulk::{BulkAttrBuffer, read_dir_bulk};
use ocu_sys::constants::{DIR_MNTSTATUS_MNTPOINT, DIR_MNTSTATUS_TRIGGER};
use ocu_sys::fs_ops::{lstat_realdev, open_dir_nofollow_any, openat_dir_beneath};
#[cfg(target_os = "macos")]
use ocu_sys::fs_ops::{current_uid, fstat_fd_realdev, fstatat_realdev, openat_file_nocache_nofollow};
#[cfg(target_os = "macos")]
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use std::io::{BufReader, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
#[cfg(target_os = "macos")]
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

/// Metadata for an installed macOS `.app` bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InstalledApp {
    pub name: String,
    pub display_name: String,
    pub bundle_id: String,
    pub version: Option<String>,
    pub executable: Option<String>,
    pub team_id: Option<String>,
    pub path: PathBuf,
    pub app_bytes: u64,
    pub is_system_or_restricted: bool,
    pub is_running: bool,
    /// Shallow nested helper bundle / XPC / LaunchService / signed Mach-O helper identifiers
    /// (e.g. `com.vmware.mksSandbox`, `org.jcef.jcef.helper.renderer`) owned by this `.app`.
    #[serde(default)]
    pub helper_bundle_ids: Vec<String>,
}

/// Classification of each macOS directory scanned for app leftovers and footprints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FootprintKind {
    AppBundle,
    ApplicationSupport,
    Caches,
    Preferences,
    PreferencesByHost,
    SavedApplicationState,
    Containers,
    GroupContainers,
    ApplicationScripts,
    HttpStorages,
    WebKit,
    Cookies,
    Logs,
    LaunchAgents,
    LaunchDaemons,
    PrivilegedHelperTools,
    Receipts,
}

/// Individual file or directory belonging to an application's disk footprint.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FootprintItem {
    pub path: PathBuf,
    pub anchor_root: PathBuf,
    pub rel_path: Option<RelativeNoDotDot>,
    pub kind: FootprintKind,
    pub allowlist_scope: Option<AllowlistScope>,
    pub delete_scope: Option<DeleteScope>,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub tier: SafetyTier,
    pub requires_root: bool,
    pub is_launch_agent: bool,
    pub scan_entry: Option<ScanEntry>,
}

/// Full uninstall/reset footprint computed for an [`InstalledApp`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppFootprint {
    pub app: InstalledApp,
    pub items: Vec<FootprintItem>,
    pub total_alloc_bytes: u64,
    pub deletable_alloc_bytes: u64,
    pub shared_group_containers_kept: Vec<PathBuf>,
}

/// Candidate leftover directory or file belonging to an already-uninstalled application.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrphanEntry {
    pub path: PathBuf,
    pub anchor_root: PathBuf,
    pub rel_path: RelativeNoDotDot,
    pub identifier: String,
    pub location_kind: FootprintKind,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub tier: SafetyTier,
    pub gate_deletable: bool,
    pub scan_entry: Option<ScanEntry>,
}

/// Generic short app words that must NEVER be matched loosely against `Application Support`/`Caches`.
#[cfg(target_os = "macos")]
const GENERIC_APP_NAMES: &[&str] = &[
    "app", "mac", "pro", "lite", "free", "beta", "dev", "helper", "client", "server", "agent",
    "service", "launcher", "updater", "installer", "uninstaller", "setup", "manager", "player",
    "viewer", "editor", "studio", "tools", "utilities", "utility", "system", "data", "cache",
    "caches", "logs", "apple", "google", "microsoft", "adobe", "jetbrains", "oracle", "meta",
];

/// Conservative allowlist of known CLI tools, dev toolchains, runtimes, and system-adjacent
/// vendors that frequently leave entries in `~/Library/*` without having an `.app` bundle.
#[cfg(target_os = "macos")]
const KNOWN_CLI_AND_DEV_ALLOWLIST: &[&str] = &[
    "homebrew",
    "brew",
    "cargo",
    "rustup",
    "rust-lang",
    "rust",
    "docker",
    "com.docker",
    "orbstack",
    "dev.kdrag0n",
    "kdrag0n",
    "colima",
    "lima",
    "git",
    "github",
    "com.github",
    "ssh",
    "gnupg",
    "gpg",
    "org.gnupg",
    "golang",
    "go",
    "nodejs",
    "node",
    "npm",
    "pnpm",
    "yarn",
    "bun",
    "deno",
    "python",
    "org.python",
    "pip",
    "uv",
    "astral",
    "poetry",
    "conda",
    "anaconda",
    "jetbrains",
    "com.jetbrains",
    "android",
    "com.google.android",
    "vscode",
    "com.microsoft.vscode",
    "cursor",
    "todesktop",
    "ollama",
    "com.ollama",
    "huggingface",
    "cocoapods",
    "org.cocoapods",
    "swiftpm",
    "org.swift",
    "xquartz",
    "org.xquartz",
    "macos",
    "iterm",
    "com.googlecode.iterm2",
    "ghostty",
    "com.mitchellh.ghostty",
    "raycast",
    "com.raycast",
    "1password",
    "com.1password",
    "com.agilebits",
    "bitwarden",
    "tailscale",
    "io.tailscale",
    "wireguard",
    "cloudflare",
    "aws",
    "com.amazon.aws",
    "gcloud",
    "com.google.cloud",
    "azure",
    "kubernetes",
    "helm",
    "terraform",
    "ansible",
    "nix",
    "mise",
    "asdf",
    "volta",
    "nvm",
    "pyenv",
    "rbenv",
    "jenv",
    "sdkman",
    "open-clean-up",
    "opencleanup",
    "com.opencleanup",
    "org.opencleanup",
    "com.crashlytics",
    "org.sparkle-project",
    "net.sourceforge",
    "io.sentry",
    "com.getsentry",
    "com.bugsnag",
    "com.plausiblelabs",
];

/// Enrich a [`RunningProcessSnapshot`] with binary-plist `CFBundleIdentifier`s parsed via the
/// `plist` crate (closing the XML-only gap in `ocu-safety`).
pub fn enrich_running_processes(procs: &mut RunningProcessSnapshot, apps: &[InstalledApp]) {
    #[cfg(target_os = "macos")]
    {
        let running_bundles: Vec<PathBuf> = procs.running_bundle_paths().to_vec();
        for app in apps {
            if app.is_running && !app.bundle_id.is_empty() {
                procs.register_bundle_id(&app.bundle_id);
            }
        }
        for bundle_path in running_bundles {
            if let Some(info) = read_app_info_plist(&bundle_path)
                && !info.bundle_id.is_empty()
            {
                procs.register_bundle_id(&info.bundle_id);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (procs, apps);
    }
}

/// Measure the allocated APFS byte size of a single `.app` bundle read-only on demand.
pub fn measure_app_bundle_bytes(app: &InstalledApp, cancel: &AtomicBool) -> u64 {
    let Ok(st) = lstat_realdev(&app.path) else {
        return 0;
    };
    if !st.is_dir() {
        return 0;
    }
    measure_dir_readonly(&app.path, st.real_dev, cancel).0
}

/// Index all installed `.app` bundles across `/Applications`, `~/Applications`, and
/// `/System/Applications` (depth `<= 2`, pruning `.app` interiors) in parallel.
///
/// Defaults to `measure_sizes = false` (`app_bytes = 0`) so `orphans` and `uninstall` lookups
/// stay instant without recursively crawling Xcode/IDE bundles; use
/// [`index_installed_apps_with_options`] or [`measure_app_bundle_bytes`] when per-app sizes are needed.
pub fn index_installed_apps(
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    index_installed_apps_with_options(roots, procs, false, cancel)
}

/// Index all installed `.app` bundles with optional recursive `.app` bundle size measurement.
pub fn index_installed_apps_with_options(
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    #[cfg(target_os = "macos")]
    {
        let app_dirs = vec![
            PathBuf::from("/Applications"),
            roots.home().join("Applications"),
            PathBuf::from("/System/Applications"),
        ];
        index_installed_apps_in_dirs_with_options(&app_dirs, roots, procs, measure_sizes, cancel)
    }
    #[cfg(target_os = "linux")]
    {
        crate::apps_linux::index_installed_apps_linux(roots, procs, measure_sizes, cancel)
    }
    #[cfg(windows)]
    {
        crate::apps_windows::index_installed_apps_windows(roots, procs, measure_sizes, cancel)
    }
}

/// Index `.app` bundles inside explicit search directories (depth `<= 2`) with `measure_sizes = false`.
/// Exposed for isolated tempdir testing alongside [`index_installed_apps`].
pub fn index_installed_apps_in_dirs(
    app_dirs: &[PathBuf],
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    index_installed_apps_in_dirs_with_options(app_dirs, roots, procs, false, cancel)
}

/// Index `.app` bundles inside explicit search directories with configurable size measurement.
pub fn index_installed_apps_in_dirs_with_options(
    app_dirs: &[PathBuf],
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    #[cfg(target_os = "linux")]
    {
        return crate::apps_linux::index_installed_apps_in_dirs_linux(
            app_dirs,
            roots,
            procs,
            measure_sizes,
            cancel,
        );
    }
    #[cfg(windows)]
    {
        let _ = app_dirs;
        return crate::apps_windows::index_installed_apps_windows(
            roots,
            procs,
            measure_sizes,
            cancel,
        );
    }
    #[cfg(target_os = "macos")]
    {
    let mut discovered_bundles: Vec<PathBuf> = Vec::new();
    let mut seen_keys: FxHashSet<String> = FxHashSet::default();

    for dir in app_dirs {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        discover_apps_in_dir(dir, 0, 2, &mut seen_keys, &mut discovered_bundles, cancel)?;
    }

    let apps: Result<Vec<Option<InstalledApp>>, CoreError> = run_in_scan_pool(|| {
        discovered_bundles
            .par_iter()
            .map(|bundle_path| {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                Ok(inspect_app_bundle(
                    bundle_path,
                    roots,
                    procs,
                    measure_sizes,
                    cancel,
                ))
            })
            .collect()
    });

    let mut out: Vec<InstalledApp> = apps?.into_iter().flatten().collect();
    out.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(out)
    }
}

#[cfg(target_os = "macos")]
fn discover_apps_in_dir(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    seen_keys: &mut FxHashSet<String>,
    out: &mut Vec<PathBuf>,
    cancel: &AtomicBool,
) -> Result<(), CoreError> {
    if depth >= max_depth {
        return Ok(());
    }
    let Ok(dirfd) = open_dir_nofollow_any(dir) else {
        return Ok(());
    };
    let Ok(dir_canon) = CanonicalPath::from_open_fd(dirfd.as_handle()) else {
        return Ok(());
    };

    let mut subdirs = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(dirfd.as_handle(), &mut buf, |e| {
            if e.entry_error.is_some() || !e.is_dir() || e.is_dataless() || e.is_sync_root() {
                return;
            }
            if (e.mount_status & (DIR_MNTSTATUS_MNTPOINT | DIR_MNTSTATUS_TRIGGER)) != 0 {
                return;
            }
            let child_path = dir_canon.as_path().join(e.name);
            if is_app_bundle_root(&child_path) {
                let key = normalize_policy_key(&child_path);
                if seen_keys.insert(key) {
                    out.push(child_path);
                }
            } else if depth + 1 < max_depth {
                subdirs.push(child_path);
            }
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for sub in subdirs {
        discover_apps_in_dir(&sub, depth + 1, max_depth, seen_keys, out, cancel)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
struct ParsedInfoPlist {
    name: Option<String>,
    display_name: Option<String>,
    bundle_id: String,
    version: Option<String>,
    executable: Option<String>,
    team_id: Option<String>,
}

#[cfg(target_os = "macos")]
fn read_app_info_plist(bundle_path: &Path) -> Option<ParsedInfoPlist> {
    let contents_fd = open_dir_nofollow_any(&bundle_path.join("Contents")).ok()?;
    let file = openat_file_nocache_nofollow(contents_fd.as_handle(), Path::new("Info.plist").as_os_str())
        .ok()?;
    let val = plist::Value::from_reader(BufReader::new(file)).ok()?;
    let dict = val.as_dictionary()?;

    let str_field = |k: &str| {
        dict.get(k)
            .and_then(|v| v.as_string())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    };

    let bundle_id = str_field("CFBundleIdentifier").unwrap_or_default();
    let name = str_field("CFBundleName");
    let display_name = str_field("CFBundleDisplayName");
    let version = str_field("CFBundleShortVersionString").or_else(|| str_field("CFBundleVersion"));
    let executable = str_field("CFBundleExecutable");

    // Optional Team ID hints in Info.plist (useful for MAS/developer apps and mock bundle tests).
    let team_id = str_field("TeamIdentifier")
        .or_else(|| {
            str_field("AppIdentifierPrefix").map(|p| p.trim_end_matches('.').to_string())
        })
        .filter(|t| is_valid_team_id(t));

    Some(ParsedInfoPlist {
        name,
        display_name,
        bundle_id,
        version,
        executable,
        team_id,
    })
}

#[cfg(target_os = "macos")]
fn inspect_app_bundle(
    bundle_path: &Path,
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Option<InstalledApp> {
    let st = lstat_realdev(bundle_path).ok()?;
    if !st.is_dir() {
        return None;
    }

    let stem = app_bundle_stem(bundle_path).unwrap_or_else(|| {
        bundle_path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default()
    });
    let info = read_app_info_plist(bundle_path);
    let (name, display_name, bundle_id, version, executable, plist_team_id) = match info {
        Some(i) => {
            let n = i.name.unwrap_or_else(|| stem.clone());
            let d = i.display_name.unwrap_or_else(|| n.clone());
            (n, d, i.bundle_id, i.version, i.executable, i.team_id)
        }
        None => (stem.clone(), stem.clone(), String::new(), None, None, None),
    };

    let norm_path = normalize_policy_key(bundle_path);
    let norm_bid = normalize_component(&bundle_id);
    let is_system_or_restricted = norm_path.starts_with("/system/")
        || roots.ssv_real_dev() == Some(st.real_dev)
        || st.is_restricted()
        || norm_bid.starts_with("com.apple.");

    let team_id = plist_team_id.or_else(|| {
        if is_system_or_restricted {
            None
        } else {
            extract_team_id_fast(bundle_path, executable.as_deref())
        }
    });

    let helper_bundle_ids = if is_system_or_restricted {
        Vec::new()
    } else {
        collect_nested_helper_bundle_ids(bundle_path, &bundle_id)
    };

    let app_bytes = if measure_sizes {
        measure_dir_readonly(bundle_path, st.real_dev, cancel).0
    } else {
        0
    };

    let is_running = procs
        .matched_running_app(
            if bundle_id.is_empty() {
                None
            } else {
                Some(bundle_id.as_str())
            },
            Some(stem.as_str()),
            Some(bundle_path),
        )
        .is_some();

    Some(InstalledApp {
        name,
        display_name,
        bundle_id,
        version,
        executable,
        team_id,
        path: bundle_path.to_path_buf(),
        app_bytes,
        is_system_or_restricted,
        is_running,
        helper_bundle_ids,
    })
}

/// Shallow (non-recursive) inspection of nested helper bundles, XPC services, LaunchServices
/// helper plists, JetBrains JCEF helpers, and signed Mach-O helpers inside `Contents/Library`.
#[cfg(target_os = "macos")]
fn collect_nested_helper_bundle_ids(bundle_path: &Path, main_bundle_id: &str) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    let mut seen: FxHashSet<String> = FxHashSet::default();
    let main_norm = normalize_component(main_bundle_id.trim());

    let mut push_id = |raw: &str| {
        let trimmed = raw.trim();
        let norm = normalize_component(trimmed);
        if norm.is_empty()
            || norm == main_norm
            || is_never_touch_entry(&norm)
            || !trimmed.contains('.')
        {
            return;
        }
        if seen.insert(norm) {
            ids.push(trimmed.to_string());
        }
    };

    let contents = bundle_path.join("Contents");

    // 1. Shallow helper bundle containers (`.app`, `.xpc`, `.appex`).
    for (rel_dir, suffixes) in [
        ("Library", &[".app"][..]),
        ("Library/LoginItems", &[".app"][..]),
        ("Helpers", &[".app"][..]),
        ("XPCServices", &[".xpc"][..]),
        ("PlugIns", &[".appex", ".plugin", ".qlgenerator"][..]),
        ("Frameworks", &[".app"][..]),
        ("jbr/Contents/Frameworks", &[".app"][..]),
    ] {
        let dir = contents.join(rel_dir);
        for child_name in list_dir_entries_shallow(&dir, true, false) {
            let norm = normalize_component(&child_name);
            if suffixes.iter().any(|s| norm.ends_with(s))
                && let Some(bid) = read_nested_bundle_id(&dir.join(&child_name))
            {
                push_id(&bid);
            }
        }
    }

    // 2. Framework helper apps: `Contents/Frameworks/*.framework/{Versions/A/Helpers,Helpers}/*.app`
    let frameworks_dir = contents.join("Frameworks");
    for fw_name in list_dir_entries_shallow(&frameworks_dir, true, false) {
        if normalize_component(&fw_name).ends_with(".framework") {
            let fw_path = frameworks_dir.join(&fw_name);
            for helpers_rel in ["Versions/A/Helpers", "Helpers"] {
                let helpers_dir = fw_path.join(helpers_rel);
                for helper_name in list_dir_entries_shallow(&helpers_dir, true, false) {
                    if normalize_component(&helper_name).ends_with(".app")
                        && let Some(bid) = read_nested_bundle_id(&helpers_dir.join(&helper_name))
                    {
                        push_id(&bid);
                    }
                }
            }
        }
    }

    // 3. JetBrains / IDE plugin JCEF helpers: `Contents/plugins/*/jcef/Frameworks/*.app`
    let plugins_dir = contents.join("plugins");
    for plugin_name in list_dir_entries_shallow(&plugins_dir, true, false) {
        let jcef_fw = plugins_dir.join(&plugin_name).join("jcef/Frameworks");
        for helper_name in list_dir_entries_shallow(&jcef_fw, true, false) {
            if normalize_component(&helper_name).ends_with(".app")
                && let Some(bid) = read_nested_bundle_id(&jcef_fw.join(&helper_name))
            {
                push_id(&bid);
            }
        }
    }

    // 4. Bundled LaunchServices helper plists: `Contents/Library/LaunchServices/*.plist`
    let ls_dir = contents.join("Library/LaunchServices");
    if let Ok(ls_fd) = open_dir_nofollow_any(&ls_dir) {
        for file_name in list_dir_entries_shallow(&ls_dir, false, true) {
            let norm = normalize_component(&file_name);
            if let Some(stem) = norm.strip_suffix(".plist") {
                if stem.contains('.') {
                    push_id(file_name.trim_end_matches(".plist"));
                }
                if let Ok(file) =
                    openat_file_nocache_nofollow(ls_fd.as_handle(), Path::new(&file_name).as_os_str())
                    && let Ok(val) = plist::Value::from_reader(BufReader::new(file))
                    && let Some(lbl) = val
                        .as_dictionary()
                        .and_then(|d| d.get("Label"))
                        .and_then(|v| v.as_string())
                {
                    push_id(lbl);
                }
            }
        }
    }

    // 5. Signed standalone Mach-O helpers directly inside `Contents/Library/` (e.g. VMware's
    //    `Contents/Library/mksSandbox` -> `com.vmware.mksSandbox` via CS_CodeDirectory::identOffset).
    let lib_dir = contents.join("Library");
    for file_name in list_dir_entries_shallow(&lib_dir, false, true) {
        if should_skip_non_macho_filename(&file_name) {
            continue;
        }
        if let Some(cs) = extract_macho_codesign_info(&lib_dir.join(&file_name))
            && let Some(ident) = cs.identifier
            && ident.contains('.')
        {
            push_id(&ident);
        }
    }

    ids.sort();
    ids
}

#[cfg(target_os = "macos")]
fn list_dir_entries_shallow(dir: &Path, want_dirs: bool, want_files: bool) -> Vec<String> {
    let Ok(fd) = open_dir_nofollow_any(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    with_tls_bulk_buf(|buf| {
        while let Ok(n) = read_dir_bulk(fd.as_handle(), buf, |e| {
            if e.entry_error.is_some() || e.is_dataless() || e.is_symlink() {
                return;
            }
            let keep = (want_dirs && e.is_dir()) || (want_files && e.is_file());
            if keep && let Some(s) = e.name.to_str() {
                names.push(s.to_string());
            }
        }) {
            if n == 0 {
                break;
            }
        }
    });
    names
}

#[cfg(target_os = "macos")]
fn read_nested_bundle_id(bundle_path: &Path) -> Option<String> {
    if let Some(info) = read_app_info_plist(bundle_path)
        && !info.bundle_id.is_empty()
    {
        return Some(info.bundle_id);
    }
    // Flat bundles (e.g. some `.xpc`/`.appex` or iOS-style bundles) may place Info.plist at root.
    let dir_fd = open_dir_nofollow_any(bundle_path).ok()?;
    let file =
        openat_file_nocache_nofollow(dir_fd.as_handle(), Path::new("Info.plist").as_os_str()).ok()?;
    let val = plist::Value::from_reader(BufReader::new(file)).ok()?;
    val.as_dictionary()?
        .get("CFBundleIdentifier")
        .and_then(|v| v.as_string())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

#[cfg(target_os = "macos")]
fn should_skip_non_macho_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with('.')
        || [
            ".sh", ".py", ".rb", ".pl", ".zip", ".gz", ".tar", ".tgz", ".bz2", ".xz", ".mpkg",
            ".pkg", ".dmg", ".iso", ".plist", ".xml", ".json", ".txt", ".md", ".rtf", ".html",
            ".css", ".js", ".png", ".jpg", ".jpeg", ".icns", ".svg", ".pdf", ".strings", ".nib",
            ".storyboardc", ".dylib", ".so", ".a", ".framework", ".log", ".cfg", ".conf", ".ini",
        ]
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Fast zero-subprocess Team ID extraction for macOS `.app` bundles:
/// 1. Parse `Contents/embedded.provisionprofile` XML payload if present.
/// 2. Parse the main Mach-O binary's `LC_CODE_SIGNATURE` -> `CSSLOT_CODEDIRECTORY` -> `teamOffset`.
/// 3. Fallback to `codesign -d --verbose=2` ONLY if `Contents/_CodeSignature` exists and steps 1-2 returned `None`.
#[cfg(target_os = "macos")]
fn extract_team_id_fast(bundle_path: &Path, executable: Option<&str>) -> Option<String> {
    if let Some(tid) = extract_team_id_from_provisionprofile(bundle_path) {
        return Some(tid);
    }
    if let Some(exe) = executable
        && let Some(tid) = extract_team_id_from_macho(&bundle_path.join("Contents/MacOS").join(exe))
    {
        return Some(tid);
    }
    if bundle_path.join("Contents/_CodeSignature").exists() {
        return extract_team_id_via_codesign(bundle_path);
    }
    None
}

#[cfg(target_os = "macos")]
fn extract_team_id_from_provisionprofile(bundle_path: &Path) -> Option<String> {
    let contents_fd = open_dir_nofollow_any(&bundle_path.join("Contents")).ok()?;
    let mut file = openat_file_nocache_nofollow(
        contents_fd.as_handle(),
        Path::new("embedded.provisionprofile").as_os_str(),
    )
    .ok()?;
    let mut bytes = Vec::new();
    file.by_ref().take(512 * 1024).read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let idx = text.find("<key>TeamIdentifier</key>")?;
    let after = &text[idx + "<key>TeamIdentifier</key>".len()..];
    let open = after.find("<string>")?;
    let val_start = &after[open + "<string>".len()..];
    let close = val_start.find("</string>")?;
    let candidate = val_start[..close].trim();
    is_valid_team_id(candidate).then(|| candidate.to_string())
}

#[cfg(target_os = "macos")]
struct MachoCodeSignInfo {
    identifier: Option<String>,
    team_id: Option<String>,
}

/// Pure safe Rust parser for Darwin Mach-O `LC_CODE_SIGNATURE` -> `CS_CodeDirectory`
/// extracting both `identOffset` (code-signing identifier) and `teamOffset` (Apple Team ID).
/// Handles thin 64-bit, thin 32-bit, Fat 32-bit (`0xcafebabe`), and Fat 64-bit (`0xcafebabf`).
#[cfg(target_os = "macos")]
fn extract_team_id_from_macho(exe_path: &Path) -> Option<String> {
    extract_macho_codesign_info(exe_path)?.team_id
}

#[cfg(target_os = "macos")]
fn extract_macho_codesign_info(exe_path: &Path) -> Option<MachoCodeSignInfo> {
    let parent = exe_path.parent()?;
    let name = exe_path.file_name()?;
    let parent_fd = open_dir_nofollow_any(parent).ok()?;
    let mut file = openat_file_nocache_nofollow(parent_fd.as_handle(), name).ok()?;

    let mut head = [0u8; 64];
    file.read_exact(&mut head).ok()?;
    let magic_be = u32::from_be_bytes(head[0..4].try_into().ok()?);

    let slice_offset: u64 = match magic_be {
        // FAT_MAGIC (32-bit fat_arch entries: 20 bytes each, offset at +8)
        0xcafe_babe => {
            let nfat = u32::from_be_bytes(head[4..8].try_into().ok()?);
            if nfat == 0 || nfat > 16 {
                return None;
            }
            u32::from_be_bytes(head[16..20].try_into().ok()?) as u64
        }
        // FAT_MAGIC_64 (64-bit fat_arch_64 entries: 32 bytes each, offset at +8)
        0xcafe_babf => {
            let nfat = u32::from_be_bytes(head[4..8].try_into().ok()?);
            if nfat == 0 || nfat > 16 {
                return None;
            }
            u64::from_be_bytes(head[16..24].try_into().ok()?)
        }
        _ => 0,
    };

    file.seek(SeekFrom::Start(slice_offset)).ok()?;
    let mut mh = [0u8; 32];
    file.read_exact(&mut mh).ok()?;
    let mh_magic = u32::from_le_bytes(mh[0..4].try_into().ok()?);
    let (hdr_len, ncmds, sizeofcmds) = match mh_magic {
        // MH_MAGIC_64
        0xfeed_facf => (
            32u64,
            u32::from_le_bytes(mh[16..20].try_into().ok()?),
            u32::from_le_bytes(mh[20..24].try_into().ok()?),
        ),
        // MH_MAGIC (32-bit)
        0xfeed_face => (
            28u64,
            u32::from_le_bytes(mh[16..20].try_into().ok()?),
            u32::from_le_bytes(mh[20..24].try_into().ok()?),
        ),
        _ => return None,
    };

    if sizeofcmds == 0 || sizeofcmds > 1_048_576 || ncmds > 4096 {
        return None;
    }

    file.seek(SeekFrom::Start(slice_offset.checked_add(hdr_len)?))
        .ok()?;
    let mut cmds = vec![0u8; sizeofcmds as usize];
    file.read_exact(&mut cmds).ok()?;

    const LC_CODE_SIGNATURE: u32 = 0x1d;
    let mut cur = 0usize;
    let mut cs_off_size: Option<(u32, u32)> = None;
    for _ in 0..ncmds {
        if cur + 8 > cmds.len() {
            break;
        }
        let cmd = u32::from_le_bytes(cmds[cur..cur + 4].try_into().ok()?);
        let cmdsize = u32::from_le_bytes(cmds[cur + 4..cur + 8].try_into().ok()?) as usize;
        if cmdsize < 8 || cur + cmdsize > cmds.len() {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let dataoff = u32::from_le_bytes(cmds[cur + 8..cur + 12].try_into().ok()?);
            let datasize = u32::from_le_bytes(cmds[cur + 12..cur + 16].try_into().ok()?);
            cs_off_size = Some((dataoff, datasize));
            break;
        }
        cur += cmdsize;
    }

    let (dataoff, datasize) = cs_off_size?;
    if !(12..=2 * 1024 * 1024).contains(&datasize) {
        return None;
    }

    file.seek(SeekFrom::Start(slice_offset.checked_add(dataoff as u64)?))
        .ok()?;
    let mut cs = vec![0u8; datasize as usize];
    file.read_exact(&mut cs).ok()?;

    // CSMAGIC_EMBEDDED_SIGNATURE = 0xfade0cc0
    let sb_magic = u32::from_be_bytes(cs[0..4].try_into().ok()?);
    if sb_magic != 0xfade_0cc0 {
        return None;
    }
    let sb_count = u32::from_be_bytes(cs[8..12].try_into().ok()?) as usize;
    if sb_count > 64 {
        return None;
    }

    for i in 0..sb_count {
        let idx_off = 12 + i * 8;
        if idx_off + 8 > cs.len() {
            break;
        }
        let slot_type = u32::from_be_bytes(cs[idx_off..idx_off + 4].try_into().ok()?);
        let blob_off = u32::from_be_bytes(cs[idx_off + 4..idx_off + 8].try_into().ok()?) as usize;
        // CSSLOT_CODEDIRECTORY = 0
        if slot_type != 0 || blob_off + 24 > cs.len() {
            continue;
        }
        let cd = &cs[blob_off..];
        let cd_magic = u32::from_be_bytes(cd[0..4].try_into().ok()?);
        let cd_len = u32::from_be_bytes(cd[4..8].try_into().ok()?) as usize;
        let cd_ver = u32::from_be_bytes(cd[8..12].try_into().ok()?);
        // CSMAGIC_CODEDIRECTORY = 0xfade0c02
        if cd_magic != 0xfade_0c02 || cd_len > cd.len() || cd_len < 24 {
            continue;
        }
        let ident_off = u32::from_be_bytes(cd[20..24].try_into().ok()?) as usize;
        let identifier = if ident_off > 0 && ident_off < cd_len {
            let tail = &cd[ident_off..cd_len];
            tail.iter()
                .position(|&b| b == 0)
                .and_then(|end| std::str::from_utf8(&tail[..end]).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        } else {
            None
        };

        // teamOffset introduced at version 0x20200 (offset 48)
        let team_id = if cd_ver >= 0x20200 && cd_len >= 52 {
            let team_off = u32::from_be_bytes(cd[48..52].try_into().ok()?) as usize;
            if team_off > 0 && team_off < cd_len {
                let tail = &cd[team_off..cd_len];
                tail.iter()
                    .position(|&b| b == 0)
                    .and_then(|end| std::str::from_utf8(&tail[..end]).ok())
                    .map(|s| s.trim())
                    .filter(|s| is_valid_team_id(s))
                    .map(str::to_string)
            } else {
                None
            }
        } else {
            None
        };

        if identifier.is_some() || team_id.is_some() {
            return Some(MachoCodeSignInfo {
                identifier,
                team_id,
            });
        }
    }

    None
}

#[cfg(target_os = "macos")]
fn extract_team_id_via_codesign(bundle_path: &Path) -> Option<String> {
    let out = Command::new("/usr/bin/codesign")
        .arg("-d")
        .arg("--verbose=2")
        .arg(bundle_path)
        .output()
        .ok()?;
    let stderr = String::from_utf8_lossy(&out.stderr);
    for line in stderr.lines() {
        if let Some(rest) = line.strip_prefix("TeamIdentifier=") {
            let trimmed = rest.trim();
            if trimmed != "not set" && is_valid_team_id(trimmed) {
                return Some(trimmed.to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn is_valid_team_id(s: &str) -> bool {
    let len = s.len();
    (8..=12).contains(&len) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Discover the complete disk footprint of `app` across macOS User & System Library locations.
///
/// - Refuses to produce an uninstall footprint for `/System/Applications/*`, SSV, `SF_RESTRICTED`,
///   or `com.apple.*` applications.
/// - Ref-counts `<TeamID>.*` `Group Containers` across `all_apps`: ONLY includes a Group Container
///   if **zero** other installed apps share that Team ID; shared Group Containers are recorded in
///   `AppFootprint::shared_group_containers_kept`.
/// - When `reset_only == true`, omits the `.app` bundle itself so only state/caches/preferences
///   are targeted.
pub fn find_app_footprint(
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    reset_only: bool,
    cancel: &AtomicBool,
) -> Result<AppFootprint, CoreError> {
    #[cfg(target_os = "linux")]
    {
        let _ = all_apps;
        return crate::apps_linux::find_app_footprint_linux(app, roots, gate, reset_only, cancel);
    }
    #[cfg(windows)]
    {
        let _ = all_apps;
        return crate::apps_windows::find_app_footprint_windows(
            app, roots, gate, reset_only, cancel,
        );
    }
    #[cfg(target_os = "macos")]
    {
        find_app_footprint_macos(app, all_apps, roots, gate, reset_only, cancel)
    }
}

#[cfg(target_os = "macos")]
fn find_app_footprint_macos(
    app: &InstalledApp,
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    reset_only: bool,
    cancel: &AtomicBool,
) -> Result<AppFootprint, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    if app.is_system_or_restricted {
        return Err(BlockedReason::DenylistedPath(format!(
            "cannot uninstall or reset system/restricted application {:?}",
            app.path
        ))
        .into());
    }

    let mut app_with_size = app.clone();
    if app_with_size.app_bytes == 0 {
        app_with_size.app_bytes = measure_app_bundle_bytes(&app_with_size, cancel);
    }

    let mut items: Vec<FootprintItem> = Vec::new();
    let mut shared_group_containers_kept: Vec<PathBuf> = Vec::new();

    // 1. Include the `.app` bundle itself unless `reset_only == true`.
    if !reset_only
        && let (Some(parent), Some(file_name)) =
            (app_with_size.path.parent(), app_with_size.path.file_name())
        && let Ok(root) = VerifiedRootDir::open(parent, AllowlistScope::ApplicationsDir, gate)
        && let Ok(rel_path) = RelativeNoDotDot::single(file_name)
        && let Ok(st) = fstatat_realdev(root.as_fd(), file_name)
    {
        let entry = ScanEntry::from_real_stat(
            rel_path.clone(),
            &st,
            0,
            if app_with_size.bundle_id.is_empty() {
                None
            } else {
                Some(app_with_size.bundle_id.clone())
            },
            Some(app_with_size.name.clone()),
        );
        items.push(FootprintItem {
            path: root.canonical().join_relative(&rel_path).into_path_buf(),
            anchor_root: root.canonical().as_path().to_path_buf(),
            rel_path: Some(rel_path),
            kind: FootprintKind::AppBundle,
            allowlist_scope: Some(AllowlistScope::ApplicationsDir),
            delete_scope: Some(DeleteScope::UninstallApp),
            alloc_bytes: app_with_size.app_bytes,
            logical_bytes: app_with_size.app_bytes,
            file_count: 1,
            tier: SafetyTier::Risky,
            requires_root: false,
            is_launch_agent: false,
            scan_entry: Some(entry),
        });
    }

    let matcher = AppMatcher::from_app(&app_with_size, all_apps);
    let team_ref_count = count_other_apps_sharing_team_id(&app_with_size, all_apps);

    // 2. Scan all ~16 User & System Library locations.
    let home = roots.home();
    let search_locations: Vec<(PathBuf, FootprintKind, bool, bool, bool)> = vec![
        // (path, kind, allow_name_match, requires_root, gate_deletable_root)
        (
            home.join("Library/Application Support"),
            FootprintKind::ApplicationSupport,
            true,
            false,
            true,
        ),
        (
            home.join("Library/Caches"),
            FootprintKind::Caches,
            true,
            false,
            true,
        ),
        (
            home.join("Library/Preferences"),
            FootprintKind::Preferences,
            false,
            false,
            true,
        ),
        (
            home.join("Library/Preferences/ByHost"),
            FootprintKind::PreferencesByHost,
            false,
            false,
            true,
        ),
        (
            home.join("Library/Saved Application State"),
            FootprintKind::SavedApplicationState,
            false,
            false,
            true,
        ),
        (
            home.join("Library/Containers"),
            FootprintKind::Containers,
            false,
            false,
            true,
        ),
        (
            home.join("Library/Group Containers"),
            FootprintKind::GroupContainers,
            false,
            false,
            true,
        ),
        (
            home.join("Library/Logs"),
            FootprintKind::Logs,
            true,
            false,
            true,
        ),
        (
            home.join("Library/LaunchAgents"),
            FootprintKind::LaunchAgents,
            false,
            false,
            true,
        ),
        // Protected user locations (HardDenylist subtree-blocked -> report read-only as Manual)
        (
            home.join("Library/Application Scripts"),
            FootprintKind::ApplicationScripts,
            false,
            false,
            false,
        ),
        (
            home.join("Library/HTTPStorages"),
            FootprintKind::HttpStorages,
            false,
            false,
            false,
        ),
        (
            home.join("Library/WebKit"),
            FootprintKind::WebKit,
            false,
            false,
            false,
        ),
        (
            home.join("Library/Cookies"),
            FootprintKind::Cookies,
            false,
            false,
            false,
        ),
        // System-wide locations (only when running against real /Library or if present)
        (
            PathBuf::from("/Library/Application Support"),
            FootprintKind::ApplicationSupport,
            true,
            true,
            true,
        ),
        (
            PathBuf::from("/Library/Caches"),
            FootprintKind::Caches,
            true,
            true,
            true,
        ),
        (
            PathBuf::from("/Library/Preferences"),
            FootprintKind::Preferences,
            false,
            true,
            true,
        ),
        (
            PathBuf::from("/Library/LaunchAgents"),
            FootprintKind::LaunchAgents,
            false,
            true,
            true,
        ),
        (
            PathBuf::from("/Library/LaunchDaemons"),
            FootprintKind::LaunchDaemons,
            false,
            true,
            true,
        ),
        (
            PathBuf::from("/Library/PrivilegedHelperTools"),
            FootprintKind::PrivilegedHelperTools,
            false,
            true,
            false,
        ),
        (
            PathBuf::from("/private/var/db/receipts"),
            FootprintKind::Receipts,
            false,
            true,
            false,
        ),
    ];

    type LocationFootprint = (Vec<FootprintItem>, Vec<PathBuf>);
    let per_loc: Result<Vec<LocationFootprint>, CoreError> =
        run_in_scan_pool(|| {
            search_locations
                .par_iter()
                .map(
                    |(dir_path, kind, allow_name_match, requires_root, gate_deletable_root)| {
                        if cancel.load(Ordering::Relaxed) {
                            return Err(CoreError::Cancelled);
                        }
                        let mut loc_items = Vec::new();
                        let mut loc_shared = Vec::new();
                        scan_footprint_location(
                            &app_with_size,
                            &matcher,
                            team_ref_count,
                            dir_path,
                            *kind,
                            *allow_name_match,
                            *requires_root,
                            *gate_deletable_root,
                            gate,
                            cancel,
                            &mut loc_items,
                            &mut loc_shared,
                        )?;
                        Ok((loc_items, loc_shared))
                    },
                )
                .collect()
        });

    for (loc_items, loc_shared) in per_loc? {
        items.extend(loc_items);
        shared_group_containers_kept.extend(loc_shared);
    }

    items.sort_by(|a, b| {
        b.alloc_bytes
            .cmp(&a.alloc_bytes)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.path.cmp(&b.path))
    });
    shared_group_containers_kept.sort();
    shared_group_containers_kept.dedup();

    let total_alloc_bytes = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));
    let deletable_alloc_bytes = items
        .iter()
        .filter(|i| i.tier != SafetyTier::Manual && i.tier != SafetyTier::Blocked)
        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));

    Ok(AppFootprint {
        app: app_with_size,
        items,
        total_alloc_bytes,
        deletable_alloc_bytes,
        shared_group_containers_kept,
    })
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn scan_footprint_location(
    app: &InstalledApp,
    matcher: &AppMatcher,
    other_apps_with_team: usize,
    dir_path: &Path,
    kind: FootprintKind,
    allow_name_match: bool,
    requires_root: bool,
    gate_deletable_root: bool,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    items: &mut Vec<FootprintItem>,
    shared_group_containers_kept: &mut Vec<PathBuf>,
) -> Result<(), CoreError> {
    let verified_root = if gate_deletable_root {
        match VerifiedRootDir::open(dir_path, AllowlistScope::AppLeftoverRoot, gate) {
            Ok(r) => Some(r),
            Err(_) => return Ok(()),
        }
    } else {
        None
    };

    let raw_fd = if verified_root.is_none() {
        match open_dir_nofollow_any(dir_path) {
            Ok(fd) => Some(fd),
            Err(_) => return Ok(()),
        }
    } else {
        None
    };

    let dirfd = match (&verified_root, &raw_fd) {
        (Some(r), _) => r.as_fd(),
        (None, Some(fd)) => fd.as_handle(),
        (None, None) => return Ok(()),
    };
    let dir_canonical = match &verified_root {
        Some(r) => r.canonical().clone(),
        None => match CanonicalPath::from_open_fd(dirfd) {
            Ok(c) => c,
            Err(_) => return Ok(()),
        },
    };
    let dir_real_dev = match &verified_root {
        Some(r) => r.real_dev(),
        None => match fstat_fd_realdev(dirfd) {
            Ok(st) => st.real_dev,
            Err(_) => return Ok(()),
        },
    };

    let mut matched_entries: Vec<(ScanEntry, bool)> = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(dirfd, &mut buf, |e| {
            if e.entry_error.is_some()
                || e.is_dataless()
                || e.is_sync_root()
                || e.has_protected_flags()
                || e.is_symlink()
                || e.real_dev != dir_real_dev
            {
                return;
            }
            if !e.is_file() && !e.is_dir() {
                return;
            }
            let Some(name) = e.name.to_str() else { return };
            let norm = normalize_component(name);
            if is_never_touch_entry(&norm) {
                return;
            }

            if kind == FootprintKind::Receipts && !norm.ends_with(".plist") && !norm.ends_with(".bom")
            {
                return;
            }

            if kind == FootprintKind::GroupContainers {
                let Some(group_match) = matcher.match_group_container(&norm) else {
                    return;
                };
                if group_match == GroupContainerMatch::ByTeamId && other_apps_with_team > 0 {
                    shared_group_containers_kept.push(dir_canonical.as_path().join(name));
                    return;
                }
            } else if !matcher.matches_entry(&norm, allow_name_match) {
                return;
            }

            let Ok(rel_path) = RelativeNoDotDot::single(e.name) else {
                return;
            };
            let se = ScanEntry::from_bulk(
                rel_path,
                &e,
                if app.bundle_id.is_empty() {
                    None
                } else {
                    Some(app.bundle_id.clone())
                },
                Some(app.name.clone()),
            );
            matched_entries.push((se, e.is_dir()));
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for (entry, is_dir) in matched_entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let target_canon = dir_canonical.join_relative(&entry.rel_path);
        let full_path = target_canon.as_path().to_path_buf();

        let (alloc_bytes, logical_bytes, file_count) = if is_dir {
            if let Some(root) = &verified_root {
                match scan_subtree_summary_beneath(
                    root,
                    entry.rel_path.as_path(),
                    &target_canon,
                    gate,
                    cancel,
                    None,
                ) {
                    Ok(summary) => (summary.alloc_bytes, summary.logical_bytes, summary.file_count),
                    Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                    Err(_) => (0, 0, 0),
                }
            } else {
                measure_dir_readonly(&full_path, dir_real_dev, cancel)
            }
        } else {
            (entry.alloc_bytes, entry.size_bytes, 1)
        };

        // Check whether SafetyGate permits deleting this item (HardDenylist subtree-blocked dirs
        // are downgraded cleanly to `SafetyTier::Manual`).
        let gate_ok = verified_root.as_ref().is_some_and(|_| {
            gate.denylist()
                .check_delete_target(&target_canon, DeleteScope::AppLeftover, SafetyTier::Risky)
                .is_ok()
        });

        let (tier, allowlist_scope, delete_scope, scan_entry_opt) = if gate_ok {
            (
                SafetyTier::Risky,
                Some(AllowlistScope::AppLeftoverRoot),
                Some(DeleteScope::AppLeftover),
                Some(entry.clone()),
            )
        } else {
            (SafetyTier::Manual, None, None, None)
        };

        items.push(FootprintItem {
            path: full_path,
            anchor_root: dir_canonical.as_path().to_path_buf(),
            rel_path: Some(entry.rel_path),
            kind,
            allowlist_scope,
            delete_scope,
            alloc_bytes,
            logical_bytes,
            file_count,
            tier,
            requires_root,
            is_launch_agent: matches!(kind, FootprintKind::LaunchAgents),
            scan_entry: scan_entry_opt,
        });
    }

    Ok(())
}

/// Prepare all anchor roots needed to authorize deletable [`FootprintItem`]s.
pub fn prepare_roots_for_footprint(
    footprint: &AppFootprint,
    gate: &SafetyGate,
) -> (VerifiedRootCache, Vec<(usize, SafetyError)>) {
    let mut cache = VerifiedRootCache::new();
    let mut errors = Vec::new();
    for (idx, item) in footprint.items.iter().enumerate() {
        if let Some(scope) = item.allowlist_scope
            && item.tier != SafetyTier::Manual
            && item.tier != SafetyTier::Blocked
            && let Err(e) = cache.ensure_open(&item.anchor_root, scope, gate)
        {
            errors.push((idx, e));
        }
    }
    (cache, errors)
}

/// Authorize a single [`FootprintItem`] into a [`DeletionPermit`].
pub fn authorize_footprint_item<'a>(
    cache: &'a VerifiedRootCache,
    item: &FootprintItem,
    gate: &SafetyGate,
    mode: DeleteMode,
) -> Result<DeletionPermit<'a>, BlockedReason> {
    if item.tier == SafetyTier::Manual || item.tier == SafetyTier::Blocked {
        return Err(BlockedReason::TierNotDeletable(item.tier));
    }
    let (Some(scope), Some(delete_scope), Some(entry)) = (
        item.allowlist_scope,
        item.delete_scope,
        item.scan_entry.as_ref(),
    ) else {
        return Err(BlockedReason::TierNotDeletable(SafetyTier::Manual));
    };
    let root = cache.get(&item.anchor_root, scope).ok_or_else(|| {
        BlockedReason::IoFailed(format!(
            "anchor root {:?} not prepared in VerifiedRootCache",
            item.anchor_root
        ))
    })?;
    gate.authorize(root, entry.clone(), mode, item.tier, delete_scope, false)
}

/// Unload a user LaunchAgent `.plist` via `launchctl bootout gui/<uid> <plist>`.
///
/// MUST ONLY be called when applying an uninstall/cleanup (NEVER during `--dry-run`).
pub fn unload_user_launch_agent(plist_path: &Path) -> Result<(), CoreError> {
    #[cfg(not(target_os = "macos"))]
    {
        let _ = plist_path;
        Ok(())
    }
    #[cfg(target_os = "macos")]
    {
        unload_user_launch_agent_macos(plist_path)
    }
}

#[cfg(target_os = "macos")]
fn unload_user_launch_agent_macos(plist_path: &Path) -> Result<(), CoreError> {
    let Some(name) = plist_path.file_name().and_then(|n| n.to_str()) else {
        return Err(CoreError::Command(format!(
            "invalid LaunchAgent plist path: {plist_path:?}"
        )));
    };
    let norm = normalize_component(name);
    if !norm.ends_with(".plist") || norm.starts_with("com.apple.") {
        return Err(BlockedReason::DenylistedPath(format!(
            "refusing launchctl bootout on protected or non-plist path: {plist_path:?}"
        ))
        .into());
    }
    let st = lstat_realdev(plist_path)?;
    if !st.is_file() || st.is_symlink() {
        return Err(CoreError::Command(format!(
            "LaunchAgent target is not a regular file: {plist_path:?}"
        )));
    }

    let domain = format!("gui/{}", current_uid());
    let out = Command::new("/bin/launchctl")
        .arg("bootout")
        .arg(&domain)
        .arg(plist_path)
        .output()
        .map_err(|e| CoreError::Command(format!("failed to spawn launchctl: {e}")))?;

    // Exit code 3 (ESRCH / "No such process") or 5 (EIO / already unloaded) are benign.
    if out.status.success() || matches!(out.status.code(), Some(3) | Some(5)) {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(CoreError::Command(format!(
        "launchctl bootout failed ({:?}): {stderr}",
        out.status.code()
    )))
}

/// Scan user Library directories for reverse-DNS entries belonging to apps that are no longer
/// installed.
///
/// Conservative by design:
/// - Only flags clear reverse-DNS identifiers (`>= 2` dot-separated segments like `com.vendor.app`).
/// - Unconditionally excludes `com.apple.*`, all installed apps (exact & shared vendor prefixes),
///   currently running processes, known CLI/dev tool footprints, and `open-clean-up` itself.
/// - Always classifies returned items as [`SafetyTier::Risky`].
pub fn find_orphans(
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<OrphanEntry>, CoreError> {
    #[cfg(target_os = "linux")]
    {
        return crate::apps_linux::find_orphans_linux(all_apps, roots, gate, procs, cancel);
    }
    #[cfg(windows)]
    {
        return crate::apps_windows::find_orphans_windows(all_apps, roots, gate, procs, cancel);
    }
    #[cfg(target_os = "macos")]
    {
        find_orphans_macos(all_apps, roots, gate, procs, cancel)
    }
}

#[cfg(target_os = "macos")]
fn find_orphans_macos(
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<OrphanEntry>, CoreError> {
    let installed_index = InstalledIndex::from_apps(all_apps);
    let home = roots.home();

    let locations: &[(PathBuf, FootprintKind, bool)] = &[
        (
            home.join("Library/Application Support"),
            FootprintKind::ApplicationSupport,
            true,
        ),
        (home.join("Library/Caches"), FootprintKind::Caches, true),
        (
            home.join("Library/Preferences"),
            FootprintKind::Preferences,
            true,
        ),
        (
            home.join("Library/Containers"),
            FootprintKind::Containers,
            true,
        ),
        (
            home.join("Library/Saved Application State"),
            FootprintKind::SavedApplicationState,
            true,
        ),
        (home.join("Library/Logs"), FootprintKind::Logs, true),
        (
            home.join("Library/HTTPStorages"),
            FootprintKind::HttpStorages,
            false,
        ),
    ];

    let per_loc: Result<Vec<Vec<OrphanEntry>>, CoreError> = run_in_scan_pool(|| {
        locations
            .par_iter()
            .map(|(dir_path, kind, gate_deletable_root)| {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let mut loc_out = Vec::new();
                scan_orphan_location(
                    dir_path,
                    *kind,
                    *gate_deletable_root,
                    &installed_index,
                    gate,
                    procs,
                    cancel,
                    &mut loc_out,
                )?;
                Ok(loc_out)
            })
            .collect()
    });

    let mut orphans: Vec<OrphanEntry> = Vec::new();
    for loc_out in per_loc? {
        orphans.extend(loc_out);
    }

    orphans.sort_by(|a, b| {
        b.alloc_bytes
            .cmp(&a.alloc_bytes)
            .then_with(|| a.identifier.cmp(&b.identifier))
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(orphans)
}

#[cfg(target_os = "macos")]
#[allow(clippy::too_many_arguments)]
fn scan_orphan_location(
    dir_path: &Path,
    kind: FootprintKind,
    gate_deletable_root: bool,
    installed: &InstalledIndex,
    gate: &SafetyGate,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
    out: &mut Vec<OrphanEntry>,
) -> Result<(), CoreError> {
    let verified_root = if gate_deletable_root {
        match VerifiedRootDir::open(dir_path, AllowlistScope::AppLeftoverRoot, gate) {
            Ok(r) => Some(r),
            Err(_) => return Ok(()),
        }
    } else {
        None
    };

    let raw_fd = if verified_root.is_none() {
        match open_dir_nofollow_any(dir_path) {
            Ok(fd) => Some(fd),
            Err(_) => return Ok(()),
        }
    } else {
        None
    };

    let dirfd = match (&verified_root, &raw_fd) {
        (Some(r), _) => r.as_fd(),
        (None, Some(fd)) => fd.as_handle(),
        (None, None) => return Ok(()),
    };
    let dir_canonical = match &verified_root {
        Some(r) => r.canonical().clone(),
        None => match CanonicalPath::from_open_fd(dirfd) {
            Ok(c) => c,
            Err(_) => return Ok(()),
        },
    };
    let dir_real_dev = match &verified_root {
        Some(r) => r.real_dev(),
        None => match fstat_fd_realdev(dirfd) {
            Ok(st) => st.real_dev,
            Err(_) => return Ok(()),
        },
    };

    let mut candidates: Vec<(ScanEntry, String, bool)> = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(dirfd, &mut buf, |e| {
            if e.entry_error.is_some()
                || e.is_dataless()
                || e.is_sync_root()
                || e.has_protected_flags()
                || e.is_symlink()
                || e.real_dev != dir_real_dev
            {
                return;
            }
            if !e.is_file() && !e.is_dir() {
                return;
            }
            let Some(name) = e.name.to_str() else { return };
            let Some(ident) = extract_reverse_dns_identifier(name) else {
                return;
            };
            if is_never_touch_entry(&ident)
                || is_known_cli_or_dev_identifier(&ident)
                || installed.matches_identifier(&ident)
                || is_identifier_running(&ident, procs)
            {
                return;
            }

            let Ok(rel_path) = RelativeNoDotDot::single(e.name) else {
                return;
            };
            let target_canon = dir_canonical.join_relative(&rel_path);
            // Respect user `extra_protected` and non-HTTPStorages denylist subtrees.
            if gate.is_pinned_subtree_inode(e.real_dev, e.file_id)
                || gate.is_pinned_root_inode(e.real_dev, e.file_id)
            {
                return;
            }
            if gate_deletable_root && gate.denylist().is_subtree_blocked(&target_canon) {
                return;
            }
            if !gate_deletable_root && is_extra_protected(&target_canon, gate.roots()) {
                return;
            }

            let se = ScanEntry::from_bulk(rel_path, &e, Some(ident.clone()), None);
            candidates.push((se, ident, e.is_dir()));
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    let entries_res: Result<Vec<OrphanEntry>, CoreError> = candidates
        .into_par_iter()
        .map(|(entry, ident, is_dir)| {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let target_canon = dir_canonical.join_relative(&entry.rel_path);
            let full_path = target_canon.as_path().to_path_buf();

            let (alloc_bytes, logical_bytes, file_count) = if is_dir {
                if let Some(root) = &verified_root {
                    match scan_subtree_summary_beneath(
                        root,
                        entry.rel_path.as_path(),
                        &target_canon,
                        gate,
                        cancel,
                        None,
                    ) {
                        Ok(summary) => {
                            (summary.alloc_bytes, summary.logical_bytes, summary.file_count)
                        }
                        Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                        Err(_) => (0, 0, 0),
                    }
                } else {
                    measure_dir_readonly(&full_path, dir_real_dev, cancel)
                }
            } else {
                (entry.alloc_bytes, entry.size_bytes, 1)
            };

            let gate_deletable = verified_root.as_ref().is_some_and(|root| {
                gate.authorize(
                    root,
                    entry.clone(),
                    DeleteMode::Trash,
                    SafetyTier::Risky,
                    DeleteScope::AppLeftover,
                    false,
                )
                .is_ok()
            });

            Ok(OrphanEntry {
                path: full_path,
                anchor_root: dir_canonical.as_path().to_path_buf(),
                rel_path: entry.rel_path.clone(),
                identifier: ident,
                location_kind: kind,
                alloc_bytes,
                logical_bytes,
                file_count,
                tier: SafetyTier::Risky,
                gate_deletable,
                scan_entry: if gate_deletable { Some(entry) } else { None },
            })
        })
        .collect();

    out.extend(entries_res?);
    Ok(())
}

/// Prepare anchor roots needed to authorize deletable [`OrphanEntry`] items.
pub fn prepare_roots_for_orphans(
    orphans: &[OrphanEntry],
    gate: &SafetyGate,
) -> (VerifiedRootCache, Vec<(usize, SafetyError)>) {
    let mut cache = VerifiedRootCache::new();
    let mut errors = Vec::new();
    for (idx, o) in orphans.iter().enumerate() {
        if o.gate_deletable
            && let Err(e) = cache.ensure_open(&o.anchor_root, AllowlistScope::AppLeftoverRoot, gate)
        {
            errors.push((idx, e));
        }
    }
    (cache, errors)
}

/// Authorize a single [`OrphanEntry`] into a [`DeletionPermit`].
pub fn authorize_orphan<'a>(
    cache: &'a VerifiedRootCache,
    orphan: &OrphanEntry,
    gate: &SafetyGate,
    mode: DeleteMode,
) -> Result<DeletionPermit<'a>, BlockedReason> {
    if !orphan.gate_deletable {
        return Err(BlockedReason::DenylistedPath(orphan.path.display().to_string()));
    }
    let Some(entry) = orphan.scan_entry.as_ref() else {
        return Err(BlockedReason::TierNotDeletable(SafetyTier::Manual));
    };
    let root = cache
        .get(&orphan.anchor_root, AllowlistScope::AppLeftoverRoot)
        .ok_or_else(|| {
            BlockedReason::IoFailed(format!(
                "anchor root {:?} not prepared in VerifiedRootCache",
                orphan.anchor_root
            ))
        })?;
    gate.authorize(
        root,
        entry.clone(),
        mode,
        SafetyTier::Risky,
        DeleteScope::AppLeftover,
        false,
    )
}

// =============================================================================
// Internal helpers: matching, ref-counting, read-only sizing
// =============================================================================

#[cfg(target_os = "macos")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupContainerMatch {
    ByTeamId,
    ByBundleId,
}

#[cfg(target_os = "macos")]
struct AppMatcher {
    bundle_id_norm: Option<String>,
    unshared_helper_ids_norm: Vec<String>,
    team_id_norm: Option<String>,
    exact_names: Vec<String>,
}

#[cfg(target_os = "macos")]
impl AppMatcher {
    fn from_app(app: &InstalledApp, all_apps: &[InstalledApp]) -> Self {
        let bundle_id_norm = if app.bundle_id.trim().is_empty() {
            None
        } else {
            Some(normalize_component(app.bundle_id.trim()))
        };
        let team_id_norm = app
            .team_id
            .as_deref()
            .map(|t| normalize_component(t.trim()))
            .filter(|t| !t.is_empty());

        // Only include helper bundle IDs not shared with any other installed app (e.g.,
        // VMware's `com.vmware.mksSandbox` is exclusive, whereas `org.jcef.*` may be shared
        // across IntelliJ IDEA and Android Studio).
        let self_path_key = normalize_policy_key(&app.path);
        let mut unshared_helper_ids_norm = Vec::new();
        for helper in &app.helper_bundle_ids {
            let norm = normalize_component(helper.trim());
            if norm.is_empty() {
                continue;
            }
            let shared = all_apps.iter().any(|other| {
                normalize_policy_key(&other.path) != self_path_key
                    && (normalize_component(other.bundle_id.trim()) == norm
                        || other
                            .helper_bundle_ids
                            .iter()
                            .any(|oh| normalize_component(oh.trim()) == norm))
            });
            if !shared && !unshared_helper_ids_norm.contains(&norm) {
                unshared_helper_ids_norm.push(norm);
            }
        }

        let mut exact_names = Vec::new();
        for candidate in [
            Some(app.name.as_str()),
            Some(app.display_name.as_str()),
            app_bundle_stem(&app.path).as_deref(),
        ]
        .into_iter()
        .flatten()
        {
            let norm = normalize_component(candidate.trim());
            if norm.len() >= 3
                && !GENERIC_APP_NAMES.contains(&norm.as_str())
                && !exact_names.contains(&norm)
            {
                exact_names.push(norm);
            }
        }

        Self {
            bundle_id_norm,
            unshared_helper_ids_norm,
            team_id_norm,
            exact_names,
        }
    }

    fn matches_entry(&self, norm_entry: &str, allow_name_match: bool) -> bool {
        if let Some(bid) = &self.bundle_id_norm
            && (norm_entry == bid
                || norm_entry
                    .strip_prefix(bid.as_str())
                    .is_some_and(|rest| rest.starts_with('.')))
        {
            return true;
        }
        for hbid in &self.unshared_helper_ids_norm {
            if norm_entry == hbid
                || norm_entry
                    .strip_prefix(hbid.as_str())
                    .is_some_and(|rest| rest.starts_with('.'))
            {
                return true;
            }
        }
        if allow_name_match {
            for name in &self.exact_names {
                if norm_entry == name {
                    return true;
                }
            }
        }
        false
    }

    fn match_group_container(&self, norm_entry: &str) -> Option<GroupContainerMatch> {
        if let Some(tid) = &self.team_id_norm
            && norm_entry
                .strip_prefix(tid.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
        {
            return Some(GroupContainerMatch::ByTeamId);
        }
        if let Some(bid) = &self.bundle_id_norm {
            let group_prefixed = format!("group.{bid}");
            if norm_entry == bid
                || norm_entry == group_prefixed
                || norm_entry.ends_with(&format!(".{bid}"))
            {
                return Some(GroupContainerMatch::ByBundleId);
            }
        }
        None
    }
}

#[cfg(target_os = "macos")]
fn count_other_apps_sharing_team_id(app: &InstalledApp, all_apps: &[InstalledApp]) -> usize {
    let Some(tid) = app.team_id.as_deref().map(normalize_component) else {
        return 0;
    };
    let self_path_key = normalize_policy_key(&app.path);
    let self_bid = normalize_component(&app.bundle_id);

    all_apps
        .iter()
        .filter(|other| {
            let other_key = normalize_policy_key(&other.path);
            if other_key == self_path_key {
                return false;
            }
            if !self_bid.is_empty() && normalize_component(&other.bundle_id) == self_bid {
                return false;
            }
            other
                .team_id
                .as_deref()
                .map(normalize_component)
                .is_some_and(|other_tid| other_tid == tid)
        })
        .count()
}

#[cfg(target_os = "macos")]
struct InstalledIndex {
    bundle_ids: FxHashSet<String>,
    bundle_id_list: Vec<String>,
    names: FxHashSet<String>,
    team_ids: FxHashSet<String>,
}

#[cfg(target_os = "macos")]
impl InstalledIndex {
    fn from_apps(apps: &[InstalledApp]) -> Self {
        let mut bundle_ids = FxHashSet::default();
        let mut bundle_id_list = Vec::new();
        let mut names = FxHashSet::default();
        let mut team_ids = FxHashSet::default();

        for app in apps {
            let bid = normalize_component(app.bundle_id.trim());
            if !bid.is_empty() && bundle_ids.insert(bid.clone()) {
                bundle_id_list.push(bid);
            }
            for helper in &app.helper_bundle_ids {
                let hnorm = normalize_component(helper.trim());
                if !hnorm.is_empty() && bundle_ids.insert(hnorm.clone()) {
                    bundle_id_list.push(hnorm);
                }
            }
            for n in [
                Some(app.name.as_str()),
                Some(app.display_name.as_str()),
                app_bundle_stem(&app.path).as_deref(),
            ]
            .into_iter()
            .flatten()
            {
                let norm = normalize_component(n.trim());
                if !norm.is_empty() {
                    names.insert(norm);
                }
            }
            if let Some(tid) = &app.team_id {
                let norm = normalize_component(tid.trim());
                if !norm.is_empty() {
                    team_ids.insert(norm);
                }
            }
        }

        Self {
            bundle_ids,
            bundle_id_list,
            names,
            team_ids,
        }
    }

    fn matches_identifier(&self, ident: &str) -> bool {
        if self.bundle_ids.contains(ident) || self.names.contains(ident) {
            return true;
        }
        // Check exact prefix/parent relationship (e.g. `com.foo.app.helper` matches installed
        // `com.foo.app`, and `com.foo` vendor folder matches installed `com.foo.app`).
        for installed_bid in &self.bundle_id_list {
            if ident
                .strip_prefix(installed_bid.as_str())
                .is_some_and(|rest| rest.starts_with('.'))
            {
                return true;
            }
            if installed_bid
                .strip_prefix(ident)
                .is_some_and(|rest| rest.starts_with('.'))
            {
                return true;
            }
        }
        // Check Team ID prefix if any.
        if let Some((first, _)) = ident.split_once('.')
            && self.team_ids.contains(first)
        {
            return true;
        }
        false
    }
}

#[cfg(target_os = "macos")]
fn extract_reverse_dns_identifier(name: &str) -> Option<String> {
    let mut norm = normalize_component(name.trim());
    if norm.is_empty() || norm.starts_with('.') || norm.contains(' ') {
        return None;
    }

    // Strip known residue extensions iteratively.
    for suffix in [
        ".plist",
        ".savedstate",
        ".binarycookies",
        ".cache",
        ".log",
        ".shipit",
        ".helper",
    ] {
        if let Some(stripped) = norm.strip_suffix(suffix) {
            norm = stripped.to_string();
        }
    }

    // Require clear reverse-DNS form: at least 3 segments (e.g. `com.vendor.app`) OR 2 segments
    // starting with a standard reverse-DNS TLD (`com.`, `org.`, `net.`, `io.`, `dev.`, `app.`, `me.`, `co.`, `ai.`).
    let segs: Vec<&str> = norm.split('.').collect();
    if segs.len() < 2 || segs.iter().any(|s| s.is_empty()) {
        return None;
    }
    const COMMON_TLDS: &[&str] = &[
        "com", "org", "net", "io", "dev", "app", "me", "co", "ai", "edu", "gov", "jp", "cn", "de",
        "uk", "fr", "ca", "au", "ch", "nl", "se", "no", "fi", "it", "es", "ru", "kr", "tw", "group",
    ];
    let first = segs[0];
    if segs.len() == 2 && !COMMON_TLDS.contains(&first) {
        return None;
    }
    if segs.len() >= 3 && !COMMON_TLDS.contains(&first) && !is_valid_team_id(first) {
        return None;
    }
    Some(norm)
}

#[cfg(target_os = "macos")]
fn is_never_touch_entry(norm: &str) -> bool {
    norm.starts_with("com.apple.")
        || norm.starts_with("group.com.apple.")
        || norm.starts_with("systemgroup.com.apple.")
        || norm.starts_with("systemgroup.")
        || norm.starts_with("apple.")
        || norm.contains(".com.apple.")
        || norm.starts_with(".globalpreferences")
        || norm.starts_with("loginwindow")
        || norm == "open-clean-up"
        || norm.starts_with("open-clean-up.")
        || norm == "com.opencleanup"
        || norm.starts_with("com.opencleanup.")
        || norm == "org.opencleanup"
        || norm.starts_with("org.opencleanup.")
        || norm == "pbs"
        || norm == "systemsoundserverd"
}

#[cfg(target_os = "macos")]
fn is_known_cli_or_dev_identifier(ident: &str) -> bool {
    for &entry in KNOWN_CLI_AND_DEV_ALLOWLIST {
        if ident == entry
            || ident
                .strip_prefix(entry)
                .is_some_and(|rest| rest.starts_with('.'))
            || ident.contains(&format!(".{entry}."))
            || ident.ends_with(&format!(".{entry}"))
        {
            return true;
        }
    }
    false
}

#[cfg(target_os = "macos")]
fn is_identifier_running(ident: &str, procs: &RunningProcessSnapshot) -> bool {
    if procs.is_bundle_id_running(ident) || procs.is_process_name_running(ident) {
        return true;
    }
    if let Some(last_seg) = ident.rsplit('.').next()
        && last_seg.len() >= 3
        && procs.is_process_name_running(last_seg)
    {
        return true;
    }
    false
}

#[cfg(target_os = "macos")]
fn is_extra_protected(target: &CanonicalPath, roots: &PolicyRoots) -> bool {
    let key = target.policy_key();
    roots.extra_protected().iter().any(|p| {
        let pk = normalize_policy_key(p);
        ocu_safety::is_same_or_descendant(key, &pk)
    })
}

/// Safe read-only APFS directory sizer for `.app` bundles and `HardDenylist`-blocked directories
/// (never opens symlinks, never crosses mounts, never materializes dataless files, dedups hardlinks).
pub(crate) fn measure_dir_readonly(path: &Path, expected_real_dev: i32, cancel: &AtomicBool) -> (u64, u64, u64) {
    let Ok(root_fd) = open_dir_nofollow_any(path) else {
        return (0, 0, 0);
    };
    let mut alloc_total = 0u64;
    let mut logical_total = 0u64;
    let mut file_count = 0u64;
    let mut seen_hardlinks: FxHashSet<(i32, u64)> = FxHashSet::default();
    let mut stack: Vec<PathBuf> = vec![PathBuf::new()];
    let mut buf = BulkAttrBuffer::new_boxed();

    while let Some(rel) = stack.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let sub_fd_owned = if rel.as_os_str().is_empty() {
            None
        } else {
            match openat_dir_beneath(root_fd.as_handle(), &rel) {
                Ok(fd) => Some(fd),
                Err(_) => continue,
            }
        };
        let cur_fd = sub_fd_owned
            .as_ref()
            .map_or_else(|| root_fd.as_handle(), |f| f.as_handle());

        while let Ok(n) = read_dir_bulk(cur_fd, &mut buf, |e| {
            if e.entry_error.is_some()
                || e.is_dataless()
                || e.is_sync_root()
                || e.is_symlink()
                || e.real_dev != expected_real_dev
            {
                return;
            }
            if e.is_dir() {
                if (e.mount_status & (DIR_MNTSTATUS_MNTPOINT | DIR_MNTSTATUS_TRIGGER)) != 0
                    || e.is_firmlink()
                    || e.is_empty_dir()
                {
                    return;
                }
                let next_rel = if rel.as_os_str().is_empty() {
                    PathBuf::from(e.name)
                } else {
                    rel.join(e.name)
                };
                stack.push(next_rel);
            } else if e.is_file() {
                if e.link_count > 1 && !seen_hardlinks.insert((e.real_dev, e.file_id)) {
                    return;
                }
                alloc_total = alloc_total.saturating_add(e.alloc_size);
                logical_total = logical_total.saturating_add(e.total_size);
                file_count = file_count.saturating_add(1);
            }
        }) {
            if n == 0 {
                break;
            }
        }
    }

    (alloc_total, logical_total, file_count)
}

/// Helper to map a list of installed apps by normalized `bundle_id` for quick CLI lookups.
pub fn find_app_by_query<'a>(apps: &'a [InstalledApp], query: &str) -> Option<&'a InstalledApp> {
    let norm_q = normalize_component(query.trim());
    if norm_q.is_empty() {
        return None;
    }
    // 1. Exact bundle ID match.
    if let Some(app) = apps
        .iter()
        .find(|a| !a.bundle_id.is_empty() && normalize_component(&a.bundle_id) == norm_q)
    {
        return Some(app);
    }
    // 2. Exact name / display name / stem match.
    if let Some(app) = apps.iter().find(|a| {
        normalize_component(&a.name) == norm_q
            || normalize_component(&a.display_name) == norm_q
            || app_bundle_stem(&a.path)
                .map(|s| normalize_component(&s))
                .as_deref()
                == Some(norm_q.as_str())
    }) {
        return Some(app);
    }
    // 3. Exact canonical path match.
    let q_path = normalize_policy_key(Path::new(query.trim()));
    apps.iter()
        .find(|a| normalize_policy_key(&a.path) == q_path)
}

/// Group footprint items by [`FootprintKind`] for summary rendering.
pub fn summarize_footprint_by_kind(footprint: &AppFootprint) -> FxHashMap<FootprintKind, (u64, usize)> {
    let mut map: FxHashMap<FootprintKind, (u64, usize)> = FxHashMap::default();
    for item in &footprint.items {
        let entry = map.entry(item.kind).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(item.alloc_bytes);
        entry.1 += 1;
    }
    map
}
