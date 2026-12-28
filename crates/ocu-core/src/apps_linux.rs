//! Native Linux application inventory (`.desktop` entries & Flatpak exports), per-app footprint
//! discovery (`~/.cache`, `~/.config`, `~/.local/share`, `~/.var/app`), and conservative orphan
//! detection. Zero `unsafe` code.

use crate::CoreError;
use crate::apps::{
    AppFootprint, FootprintItem, FootprintKind, InstalledApp, OrphanEntry, measure_dir_readonly,
};
use crate::scanner::scan_subtree_summary_beneath;
use ocu_safety::{
    AllowlistScope, BlockedReason, DeleteScope, PolicyRoots, RelativeNoDotDot,
    RunningProcessSnapshot, SafetyGate, SafetyTier, ScanEntry, VerifiedRootDir,
    normalize_component,
};
use ocu_sys::bulk::{BulkAttrBuffer, read_dir_bulk};
use ocu_sys::fs_ops::{lstat_realdev, open_dir_nofollow_any};
use rustc_hash::FxHashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const LINUX_GENERIC_WORDS: &[&str] = &[
    "app", "client", "server", "desktop", "launcher", "updater", "system", "data", "cache",
    "caches", "config", "logs", "local", "share", "files", "settings", "browser", "terminal",
    "editor", "viewer", "player", "manager", "studio", "tools", "gnome", "kde", "xfce", "gtk",
    "qt", "wayland", "x11",
];

const LINUX_ORPHAN_SKIP_NAMES: &[&str] = &[
    "open-clean-up",
    "fontconfig",
    "mesa_shader_cache",
    "mesa",
    "nvidia",
    "radv_builtin_shaders",
    "gstreamer-1.0",
    "gtk-2.0",
    "gtk-3.0",
    "gtk-4.0",
    "dconf",
    "pipewire",
    "wireplumber",
    "pulse",
    "systemd",
    "dbus-1",
    "xdg",
    "thumbnails",
    "evolution",
    "gvfs",
    "keyrings",
    "ibus",
    "fcitx",
    "fcitx5",
    "tracker3",
    "gnome-shell",
    "gnome-software",
    "kwalletd",
    "pip",
    "uv",
    "yarn",
    "pnpm",
    "go-build",
    "ccache",
    "sccache",
    "cargo",
    "rustup",
    "npm",
    "jetbrains",
    "mozilla",
    "google-chrome",
    "chromium",
    "microsoft-edge",
    "bravesoftware",
    "flatpak",
    "snap",
];

pub(crate) fn index_installed_apps_linux(
    roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    let home = roots.home();
    let dirs = vec![
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        home.join(".local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        home.join(".local/share/flatpak/exports/share/applications"),
    ];
    index_installed_apps_in_dirs_linux(&dirs, roots, procs, measure_sizes, cancel)
}

pub(crate) fn index_installed_apps_in_dirs_linux(
    app_dirs: &[PathBuf],
    _roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    let mut apps = Vec::new();
    let mut seen: FxHashSet<String> = FxHashSet::default();

    for dir in app_dirs {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let Ok(entries) = fs::read_dir(dir) else {
            continue;
        };
        let is_system_dir = dir.starts_with("/usr/share/applications");
        for entry in entries.flatten() {
            let path = entry.path();
            if path.extension().and_then(|e| e.to_str()) != Some("desktop") {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > 256 * 1024 {
                continue;
            }
            let Ok(content) = fs::read_to_string(&path) else {
                continue;
            };
            let Some(app) = parse_desktop_entry(&path, &content, is_system_dir, procs, measure_sizes, cancel) else {
                continue;
            };
            let key = normalize_component(if app.bundle_id.is_empty() {
                &app.display_name
            } else {
                &app.bundle_id
            });
            if seen.insert(key) {
                apps.push(app);
            }
        }
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(apps)
}

fn parse_desktop_entry(
    path: &Path,
    content: &str,
    is_system_dir: bool,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Option<InstalledApp> {
    let mut in_main = false;
    let mut entry_type = String::new();
    let mut name = None;
    let mut exec = None;
    let mut no_display = false;
    let mut hidden = false;

    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') {
            in_main = line == "[Desktop Entry]";
            continue;
        }
        if !in_main {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k.trim() {
            "Type" => entry_type = v.trim().to_string(),
            "Name" if name.is_none() => {
                let s = v.trim();
                if !s.is_empty() {
                    name = Some(s.to_string());
                }
            }
            "Exec" if exec.is_none() => {
                let s = v.trim();
                if !s.is_empty() {
                    exec = Some(s.to_string());
                }
            }
            "NoDisplay" => no_display = v.trim().eq_ignore_ascii_case("true"),
            "Hidden" => hidden = v.trim().eq_ignore_ascii_case("true"),
            _ => {}
        }
    }

    if entry_type != "Application" || no_display || hidden {
        return None;
    }
    let display_name = name?;
    let stem = path.file_stem()?.to_string_lossy().into_owned();
    let exec_bin = exec
        .as_deref()
        .and_then(|e| e.split_whitespace().next())
        .map(|s| s.trim_matches('"'))
        .and_then(|s| Path::new(s).file_name().map(|n| n.to_string_lossy().into_owned()));

    let is_running = exec_bin
        .as_deref()
        .is_some_and(|b| procs.is_process_name_running(b))
        || procs.is_process_name_running(&display_name);

    let app_bytes = if measure_sizes {
        let flatpak_dir = PathBuf::from(format!("/var/lib/flatpak/app/{stem}"));
        if flatpak_dir.is_dir()
            && let Ok(st) = lstat_realdev(&flatpak_dir)
        {
            measure_dir_readonly(&flatpak_dir, st.real_dev, cancel).0
        } else {
            0
        }
    } else {
        0
    };

    Some(InstalledApp {
        name: stem.clone(),
        display_name,
        bundle_id: stem,
        version: None,
        executable: exec_bin,
        team_id: None,
        path: path.to_path_buf(),
        app_bytes,
        is_system_or_restricted: is_system_dir,
        is_running,
        helper_bundle_ids: Vec::new(),
    })
}

pub(crate) fn find_app_footprint_linux(
    app: &InstalledApp,
    roots: &PolicyRoots,
    gate: &SafetyGate,
    reset_only: bool,
    cancel: &AtomicBool,
) -> Result<AppFootprint, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    if app.is_system_or_restricted && !reset_only {
        return Err(BlockedReason::DenylistedPath(format!(
            "system package-managed app {:?} cannot be deleted directly; use your package manager (apt/dnf/pacman)",
            app.path
        ))
        .into());
    }

    let home = roots.home();
    let mut keys: Vec<String> = Vec::new();
    for raw in [&app.bundle_id, &app.name, &app.display_name] {
        let norm = normalize_component(raw.trim());
        if norm.len() >= 3 && !LINUX_GENERIC_WORDS.contains(&norm.as_str()) && !keys.contains(&norm)
        {
            keys.push(norm);
        }
    }
    if let Some(ref exe) = app.executable {
        let norm = normalize_component(exe);
        if norm.len() >= 4 && !LINUX_GENERIC_WORDS.contains(&norm.as_str()) && !keys.contains(&norm)
        {
            keys.push(norm);
        }
    }

    let search_roots = [
        (home.join(".cache"), FootprintKind::Caches, AllowlistScope::CacheOrLog, SafetyTier::Safe),
        (home.join(".config"), FootprintKind::ApplicationSupport, AllowlistScope::AppLeftoverRoot, SafetyTier::Risky),
        (home.join(".local/share"), FootprintKind::ApplicationSupport, AllowlistScope::AppLeftoverRoot, SafetyTier::Risky),
        (home.join(".var/app"), FootprintKind::Containers, AllowlistScope::AppLeftoverRoot, SafetyTier::Risky),
    ];

    let mut items = Vec::new();
    for (dir, kind, scope, tier) in search_roots {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let Ok(root) = VerifiedRootDir::open(&dir, scope, gate) else {
            continue;
        };
        let mut buf = BulkAttrBuffer::new_boxed();
        let mut matched: Vec<ScanEntry> = Vec::new();
        while let Ok(n) = read_dir_bulk(root.as_fd(), &mut buf, |e| {
            if e.entry_error.is_some() || e.is_symlink() || e.is_dataless() || e.is_sync_root() {
                return;
            }
            let Some(name_str) = e.name.to_str() else {
                return;
            };
            let norm = normalize_component(name_str);
            if norm.starts_with('.') || norm == "open-clean-up" {
                return;
            }
            if keys.iter().any(|k| norm == *k)
                && let Ok(rel) = RelativeNoDotDot::single(e.name)
            {
                matched.push(ScanEntry::from_bulk(
                    rel,
                    &e,
                    Some(app.bundle_id.clone()),
                    Some(app.display_name.clone()),
                ));
            }
        }) {
            if n == 0 {
                break;
            }
        }

        for entry in matched {
            let target_canon = root.canonical().join_relative(&entry.rel_path);
            let (alloc_bytes, logical_bytes, file_count) = if entry.kind == ocu_safety::FileKind::Directory {
                match scan_subtree_summary_beneath(
                    &root,
                    entry.rel_path.as_path(),
                    &target_canon,
                    gate,
                    cancel,
                    None,
                ) {
                    Ok(s) => (s.alloc_bytes, s.logical_bytes, s.file_count),
                    Err(_) => (0, 0, 0),
                }
            } else {
                (entry.alloc_bytes, entry.size_bytes, 1)
            };
            items.push(FootprintItem {
                path: target_canon.into_path_buf(),
                anchor_root: root.canonical().as_path().to_path_buf(),
                rel_path: Some(entry.rel_path.clone()),
                kind,
                allowlist_scope: Some(scope),
                delete_scope: Some(DeleteScope::AppLeftover),
                alloc_bytes,
                logical_bytes,
                file_count,
                tier,
                requires_root: false,
                is_launch_agent: false,
                scan_entry: Some(entry),
            });
        }
    }

    let total_alloc_bytes = items.iter().fold(app.app_bytes, |acc, i| acc.saturating_add(i.alloc_bytes));
    let deletable_alloc_bytes = items
        .iter()
        .filter(|i| !matches!(i.tier, SafetyTier::Manual | SafetyTier::Blocked))
        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));

    Ok(AppFootprint {
        app: app.clone(),
        items,
        total_alloc_bytes,
        deletable_alloc_bytes,
        shared_group_containers_kept: Vec::new(),
    })
}

pub(crate) fn find_orphans_linux(
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<OrphanEntry>, CoreError> {
    let mut known: FxHashSet<String> = FxHashSet::default();
    for app in all_apps {
        for raw in [&app.bundle_id, &app.name, &app.display_name] {
            let norm = normalize_component(raw);
            if !norm.is_empty() {
                known.insert(norm);
            }
        }
        if let Some(ref exe) = app.executable {
            known.insert(normalize_component(exe));
        }
    }

    let home = roots.home();
    let locations = [
        (home.join(".var/app"), FootprintKind::Containers),
        (home.join(".cache"), FootprintKind::Caches),
    ];

    let mut out = Vec::new();
    for (dir, kind) in locations {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        if open_dir_nofollow_any(&dir).is_err() {
            continue;
        }
        let Ok(root) = VerifiedRootDir::open(&dir, AllowlistScope::AppLeftoverRoot, gate) else {
            continue;
        };
        let mut buf = BulkAttrBuffer::new_boxed();
        let mut cands: Vec<(ScanEntry, String)> = Vec::new();
        while let Ok(n) = read_dir_bulk(root.as_fd(), &mut buf, |e| {
            if e.entry_error.is_some() || !e.is_dir() || e.is_symlink() || e.is_dataless() || e.is_sync_root() {
                return;
            }
            let Some(name_str) = e.name.to_str() else {
                return;
            };
            let norm = normalize_component(name_str);
            if norm.starts_with('.')
                || LINUX_ORPHAN_SKIP_NAMES.contains(&norm.as_str())
                || known.contains(&norm)
                || procs.is_process_name_running(name_str)
            {
                return;
            }
            // Conservative: only flag reverse-DNS app IDs (Flatpak or vendor-scoped dirs).
            if !name_str.contains('.') {
                return;
            }
            if let Ok(rel) = RelativeNoDotDot::single(e.name) {
                cands.push((
                    ScanEntry::from_bulk(rel, &e, Some(name_str.to_string()), None),
                    name_str.to_string(),
                ));
            }
        }) {
            if n == 0 {
                break;
            }
        }

        for (entry, ident) in cands {
            let target_canon = root.canonical().join_relative(&entry.rel_path);
            let (alloc_bytes, logical_bytes, file_count) = match scan_subtree_summary_beneath(
                &root,
                entry.rel_path.as_path(),
                &target_canon,
                gate,
                cancel,
                None,
            ) {
                Ok(s) => (s.alloc_bytes, s.logical_bytes, s.file_count),
                Err(_) => continue,
            };
            if alloc_bytes == 0 && file_count == 0 {
                continue;
            }
            out.push(OrphanEntry {
                path: target_canon.into_path_buf(),
                anchor_root: root.canonical().as_path().to_path_buf(),
                rel_path: entry.rel_path.clone(),
                identifier: ident,
                location_kind: kind,
                alloc_bytes,
                logical_bytes,
                file_count,
                tier: SafetyTier::Risky,
                gate_deletable: true,
                scan_entry: Some(entry),
            });
        }
    }

    out.sort_by(|a, b| b.alloc_bytes.cmp(&a.alloc_bytes).then_with(|| a.path.cmp(&b.path)));
    Ok(out)
}
