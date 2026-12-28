//! Native Windows application inventory (Registry `Uninstall` keys), AppData footprint
//! discovery, and conservative orphan detection. Zero `unsafe` code.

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
use ocu_sys::fs_ops::lstat_realdev;
use ocu_sys::winreg::list_uninstall_entries;
use rustc_hash::FxHashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const WIN_ORPHAN_SKIP_NAMES: &[&str] = &[
    "microsoft",
    "windows",
    "packages",
    "temp",
    "crashdumps",
    "d3dscache",
    "programs",
    "connecteddevicesplatform",
    "comms",
    "elevateddiagnostics",
    "placeholdertilelogofolder",
    "publishers",
    "peerdistrepub",
    "virtualstore",
    "assembly",
    "open clean up",
    "open-clean-up",
    "npm-cache",
    "pip",
    "uv",
    "nuget",
    "jetbrains",
    "google",
    "mozilla",
    "bravesoftware",
    "docker",
];

fn extract_exe_from_hint(hint: Option<&str>) -> Option<String> {
    let s = hint?.trim();
    if s.is_empty() {
        return None;
    }
    let trimmed = if let Some(rest) = s.strip_prefix('"') {
        rest.split('"').next()?
    } else {
        s.split(',').next()?.split_whitespace().next()?
    };
    Path::new(trimmed.trim())
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
}

pub(crate) fn index_installed_apps_windows(
    _roots: &PolicyRoots,
    procs: &RunningProcessSnapshot,
    measure_sizes: bool,
    cancel: &AtomicBool,
) -> Result<Vec<InstalledApp>, CoreError> {
    let entries = list_uninstall_entries();
    let mut apps = Vec::new();
    let mut seen: FxHashSet<String> = FxHashSet::default();

    for e in entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        if e.system_component {
            continue;
        }
        let display_name = e.display_name.trim();
        if display_name.is_empty() {
            continue;
        }
        let key = normalize_component(display_name);
        if !seen.insert(key) {
            continue;
        }

        let install_path = e
            .install_location
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(&e.key_name));

        let publisher_low = e
            .publisher
            .as_deref()
            .unwrap_or("")
            .to_ascii_lowercase();
        let path_low = install_path.to_string_lossy().to_ascii_lowercase();
        let is_system_or_restricted = publisher_low.starts_with("microsoft")
            || path_low.starts_with(r"c:\windows")
            || path_low.contains("windows defender");

        let exe_name = extract_exe_from_hint(e.display_icon.as_deref());
        let is_running = exe_name
            .as_deref()
            .is_some_and(|n| procs.is_process_name_running(n))
            || procs.is_process_name_running(display_name);

        let app_bytes = if let Some(kib) = e.estimated_size_kib {
            kib.saturating_mul(1024)
        } else if measure_sizes
            && install_path.is_dir()
            && let Ok(st) = lstat_realdev(&install_path)
        {
            measure_dir_readonly(&install_path, st.real_dev, cancel).0
        } else {
            0
        };

        apps.push(InstalledApp {
            name: e.key_name,
            display_name: display_name.to_string(),
            bundle_id: e.publisher.unwrap_or_default(),
            version: e.display_version,
            executable: exe_name,
            team_id: None,
            path: install_path,
            app_bytes,
            is_system_or_restricted,
            is_running,
            helper_bundle_ids: Vec::new(),
        });
    }

    apps.sort_by(|a, b| {
        a.display_name
            .to_ascii_lowercase()
            .cmp(&b.display_name.to_ascii_lowercase())
    });
    Ok(apps)
}

pub(crate) fn find_app_footprint_windows(
    app: &InstalledApp,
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
            "cannot uninstall or reset protected Windows component {:?}",
            app.display_name
        ))
        .into());
    }

    let mut items = Vec::new();
    if !reset_only && app.path.is_dir() {
        items.push(FootprintItem {
            path: app.path.clone(),
            anchor_root: app.path.parent().unwrap_or(&app.path).to_path_buf(),
            rel_path: None,
            kind: FootprintKind::AppBundle,
            allowlist_scope: None,
            delete_scope: None,
            alloc_bytes: app.app_bytes,
            logical_bytes: app.app_bytes,
            file_count: 1,
            tier: SafetyTier::Manual,
            requires_root: false,
            is_launch_agent: false,
            scan_entry: None,
        });
    }

    let mut keys: Vec<String> = Vec::new();
    for raw in [app.display_name.as_str(), app.name.as_str()] {
        let norm = normalize_component(raw.trim());
        if norm.len() >= 3 && !keys.contains(&norm) {
            keys.push(norm);
        }
    }
    if let Some(folder) = app.path.file_name().and_then(|n| n.to_str()) {
        let norm = normalize_component(folder);
        if norm.len() >= 3 && !keys.contains(&norm) {
            keys.push(norm);
        }
    }

    let home = roots.home();
    let appdata_roots = [
        (home.join("AppData/Local"), FootprintKind::Caches),
        (home.join("AppData/Roaming"), FootprintKind::ApplicationSupport),
    ];

    for (dir, kind) in appdata_roots {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let Ok(root) = VerifiedRootDir::open(&dir, AllowlistScope::AppLeftoverRoot, gate) else {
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
            if WIN_ORPHAN_SKIP_NAMES.contains(&norm.as_str()) {
                return;
            }
            if keys.iter().any(|k| norm == *k)
                && let Ok(rel) = RelativeNoDotDot::single(e.name)
            {
                matched.push(ScanEntry::from_bulk(
                    rel,
                    &e,
                    None,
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
            let (alloc_bytes, logical_bytes, file_count) =
                if entry.kind == ocu_safety::FileKind::Directory {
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
                allowlist_scope: Some(AllowlistScope::AppLeftoverRoot),
                delete_scope: Some(DeleteScope::AppLeftover),
                alloc_bytes,
                logical_bytes,
                file_count,
                tier: SafetyTier::Risky,
                requires_root: false,
                is_launch_agent: false,
                scan_entry: Some(entry),
            });
        }
    }

    let total_alloc_bytes = items
        .iter()
        .fold(0u64, |acc, i| acc.saturating_add(i.alloc_bytes));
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

pub(crate) fn find_orphans_windows(
    all_apps: &[InstalledApp],
    roots: &PolicyRoots,
    gate: &SafetyGate,
    procs: &RunningProcessSnapshot,
    cancel: &AtomicBool,
) -> Result<Vec<OrphanEntry>, CoreError> {
    let mut known: FxHashSet<String> = FxHashSet::default();
    for app in all_apps {
        for raw in [app.display_name.as_str(), app.bundle_id.as_str(), app.name.as_str()] {
            let norm = normalize_component(raw);
            if !norm.is_empty() {
                known.insert(norm);
            }
        }
        if let Some(folder) = app.path.file_name().and_then(|n| n.to_str()) {
            known.insert(normalize_component(folder));
        }
    }

    let home = roots.home();
    let locations = [
        (home.join("AppData/Local"), FootprintKind::Caches),
        (home.join("AppData/Roaming"), FootprintKind::ApplicationSupport),
    ];

    let mut out = Vec::new();
    for (dir, kind) in locations {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let Ok(root) = VerifiedRootDir::open(&dir, AllowlistScope::AppLeftoverRoot, gate) else {
            continue;
        };
        let mut buf = BulkAttrBuffer::new_boxed();
        let mut cands: Vec<(ScanEntry, String)> = Vec::new();
        while let Ok(n) = read_dir_bulk(root.as_fd(), &mut buf, |e| {
            if e.entry_error.is_some()
                || !e.is_dir()
                || e.is_symlink()
                || e.is_dataless()
                || e.is_sync_root()
            {
                return;
            }
            let Some(name_str) = e.name.to_str() else {
                return;
            };
            let norm = normalize_component(name_str);
            if norm.len() < 4
                || WIN_ORPHAN_SKIP_NAMES.contains(&norm.as_str())
                || known.contains(&norm)
                || procs.is_process_name_running(name_str)
            {
                return;
            }
            // Conservative: avoid matching short generic names or partial substrings.
            if !known.iter().any(|k| k.contains(&norm) || norm.contains(k.as_str()))
                && let Ok(rel) = RelativeNoDotDot::single(e.name)
            {
                cands.push((
                    ScanEntry::from_bulk(rel, &e, None, Some(name_str.to_string())),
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

    out.sort_by(|a, b| {
        b.alloc_bytes
            .cmp(&a.alloc_bytes)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(out)
}
