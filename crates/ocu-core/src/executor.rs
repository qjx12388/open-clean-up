//! Safe high-performance deletion executor consuming ONLY [`DeletionPermit`] capabilities.
//!
//! Supports three modes:
//! - [`ExecutionMode::DryRun`]: zero mutating syscalls, complete simulated report.
//! - [`ExecutionMode::Trash`]: Cocoa `NSFileManager::trashItemAtURL` via `SafetyGate::execute_trash`
//!   (never falls back to `unlink`, logs `resultingItemURL` for `restore`).
//! - [`ExecutionMode::Permanent`]: descriptor-anchored bottom-up `unlinkat_safe` bounded to
//!   `<= 6` worker threads to avoid APFS journal lock contention, with rule-scoped `fchmodat`
//!   retry for read-only caches (e.g. `~/go/pkg/mod`).

use crate::CoreError;
use crate::audit::{AuditLog, AuditRecord};
use crate::scanner::with_tls_bulk_buf;
use ocu_safety::{
    BlockedReason, CanonicalPath, DeleteMode, DeletionPermit, FileKind, SafetyGate,
    VerifiedRootDir,
};
use ocu_sys::MacOsCaps;
use ocu_sys::bulk::{ObjType, read_dir_bulk};
use ocu_sys::constants::UF_DATAVAULT;
use ocu_sys::fs_ops::{
    DirHandle, DirHandleRef, fchmodat_user_write, fstat_fd_realdev, fstatat_realdev, fstatfs_info,
    openat_dir_beneath, p_core_count, unlinkat_safe,
};
use ocu_sys::process::has_open_fd_for_uid;
use ocu_sys::snapshots::list_apfs_local_snapshots;
use ocu_sys::trash::volume_available_important_bytes;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

/// Deletion execution strategy for [`execute_targets`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecutionMode {
    DryRun,
    Trash,
    Permanent,
}

impl ExecutionMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DryRun => "dry_run",
            Self::Trash => "trash",
            Self::Permanent => "permanent",
        }
    }
}

/// Per-item execution outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ItemOutcome {
    Simulated,
    Trashed,
    Deleted,
    Blocked,
    Error,
}

impl ItemOutcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Simulated => "simulated",
            Self::Trashed => "trashed",
            Self::Deleted => "deleted",
            Self::Blocked => "blocked",
            Self::Error => "error",
        }
    }
}

/// Result for a single target processed by [`execute_targets`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ItemResult {
    pub rule_id: String,
    pub path: PathBuf,
    pub trashed_path: Option<PathBuf>,
    pub alloc_bytes: u64,
    pub outcome: ItemOutcome,
    pub error: Option<String>,
    pub errno: Option<i32>,
}

/// Strict POSIX free space + Finder-consistent APFS available space snapshot.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct CapacitySnapshot {
    pub strict_free_bytes: u64,
    pub important_available_bytes: u64,
}

/// Aggregate execution report emitted by [`execute_targets`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub tx_id: String,
    pub mode: ExecutionMode,
    pub results: Vec<ItemResult>,
    pub reclaimed_alloc_bytes: u64,
    pub errors: u64,
    pub capacity_before: Option<CapacitySnapshot>,
    pub capacity_after: Option<CapacitySnapshot>,
    pub local_snapshots_warning: Option<String>,
    pub elapsed_ms: u64,
}

/// An authorized deletion target bundling a private [`DeletionPermit`] with rule metadata.
#[derive(Debug)]
pub struct ExecutableTarget<'a> {
    pub permit: DeletionPermit<'a>,
    pub rule_id: String,
    /// When `true` (e.g. `~/go/pkg/mod`), allows `fchmodat_user_write` retry on `EACCES`/`EPERM`
    /// during permanent deletion.
    pub chmod_readonly: bool,
    /// Optional pre-scanned subtree physical bytes for directory targets (falls back to
    /// `permit.entry().alloc_bytes` if `None`).
    pub estimated_alloc_bytes: Option<u64>,
}

impl<'a> ExecutableTarget<'a> {
    pub fn new(permit: DeletionPermit<'a>, rule_id: impl Into<String>, chmod_readonly: bool) -> Self {
        Self {
            permit,
            rule_id: rule_id.into(),
            chmod_readonly,
            estimated_alloc_bytes: None,
        }
    }

    pub fn with_estimated_alloc_bytes(mut self, bytes: u64) -> Self {
        self.estimated_alloc_bytes = Some(bytes);
        self
    }

    fn reported_alloc_bytes(&self) -> u64 {
        self.estimated_alloc_bytes
            .unwrap_or_else(|| self.permit.entry().alloc_bytes)
    }
}

static DELETE_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();

fn delete_pool() -> &'static rayon::ThreadPool {
    DELETE_POOL.get_or_init(|| {
        let threads = p_core_count().clamp(1, 6);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("ocu-del-{idx}"))
            .build()
            .expect("failed to build ocu-core deletion Rayon thread pool")
    })
}

/// Capture strict (`fstatfs`) + important-usage (`NSURL`) available capacity for a verified root.
pub fn capture_capacity_for_root(root: &VerifiedRootDir) -> Option<CapacitySnapshot> {
    let mnt = fstatfs_info(root.as_fd()).ok()?;
    let important = volume_available_important_bytes(root.canonical().as_path())
        .unwrap_or(mnt.bavail_bytes);
    Some(CapacitySnapshot {
        strict_free_bytes: mnt.bavail_bytes,
        important_available_bytes: important,
    })
}

fn check_local_snapshots_warning(root: &VerifiedRootDir) -> Option<String> {
    let mnt = fstatfs_info(root.as_fd()).ok()?;
    let snaps = list_apfs_local_snapshots(&mnt.mnt_on_name).ok()?;
    if snaps.is_empty() {
        None
    } else {
        Some(format!(
            "{} APFS local snapshot(s) present on {:?}; deleted blocks may remain held in Purgeable space until snapshots expire or are thinned (`tmutil thinlocalsnapshots`).",
            snaps.len(),
            mnt.mnt_on_name
        ))
    }
}

/// Execute authorized deletion targets in [`ExecutionMode::DryRun`], [`ExecutionMode::Trash`],
/// or [`ExecutionMode::Permanent`].
///
/// Fault-tolerant: per-item errors are captured in [`ItemResult`] and persisted to [`AuditLog`]
/// without aborting remaining targets.
pub fn execute_targets(
    targets: &[ExecutableTarget<'_>],
    mode: ExecutionMode,
    gate: &SafetyGate,
    audit: Option<&AuditLog>,
    cancel: &AtomicBool,
) -> Result<ExecutionReport, CoreError> {
    let started = Instant::now();
    let tx_id = AuditLog::new_tx_id();
    let capacity_before = targets
        .first()
        .and_then(|t| capture_capacity_for_root(t.permit.root()));
    let local_snapshots_warning = targets
        .first()
        .and_then(|t| check_local_snapshots_warning(t.permit.root()));

    let (results, audit_records): (Vec<ItemResult>, Vec<AuditRecord>) = match mode {
        ExecutionMode::DryRun => {
            // Invariant I12: DryRun executes ZERO mutating syscalls.
            let mut res = Vec::with_capacity(targets.len());
            for t in targets {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                res.push(ItemResult {
                    rule_id: t.rule_id.clone(),
                    path: t.permit.target_canonical().as_path().to_path_buf(),
                    trashed_path: None,
                    alloc_bytes: t.reported_alloc_bytes(),
                    outcome: ItemOutcome::Simulated,
                    error: None,
                    errno: None,
                });
            }
            (res, Vec::new())
        }
        ExecutionMode::Trash => {
            let mut res = Vec::with_capacity(targets.len());
            let mut recs = Vec::with_capacity(targets.len());
            for t in targets {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                let (item, rec) = execute_single_trash(t, &tx_id, gate);
                res.push(item);
                recs.push(rec);
            }
            (res, recs)
        }
        ExecutionMode::Permanent => {
            let pairs: Vec<(ItemResult, AuditRecord)> = delete_pool().install(|| {
                targets
                    .par_iter()
                    .map(|t| {
                        if cancel.load(Ordering::Relaxed) {
                            let path = t.permit.target_canonical().as_path().to_path_buf();
                            let item = ItemResult {
                                rule_id: t.rule_id.clone(),
                                path: path.clone(),
                                trashed_path: None,
                                alloc_bytes: 0,
                                outcome: ItemOutcome::Error,
                                error: Some("cancelled".to_string()),
                                errno: None,
                            };
                            let rec = make_audit_record(
                                &tx_id,
                                mode,
                                t,
                                path,
                                None,
                                0,
                                ItemOutcome::Error,
                                None,
                                Some("cancelled".to_string()),
                            );
                            return (item, rec);
                        }
                        execute_single_permanent(t, &tx_id, gate, cancel)
                    })
                    .collect()
            });
            pairs.into_iter().unzip()
        }
    };

    if let Some(log) = audit
        && !audit_records.is_empty()
    {
        let _ = log.record_batch(&audit_records);
    }

    let capacity_after = if mode == ExecutionMode::DryRun {
        capacity_before
    } else {
        targets
            .first()
            .and_then(|t| capture_capacity_for_root(t.permit.root()))
    };

    let mut reclaimed_alloc_bytes = 0u64;
    let mut errors = 0u64;
    for r in &results {
        match r.outcome {
            ItemOutcome::Simulated | ItemOutcome::Trashed | ItemOutcome::Deleted => {
                reclaimed_alloc_bytes = reclaimed_alloc_bytes.saturating_add(r.alloc_bytes);
            }
            ItemOutcome::Blocked | ItemOutcome::Error => {
                errors += 1;
            }
        }
    }

    Ok(ExecutionReport {
        tx_id,
        mode,
        results,
        reclaimed_alloc_bytes,
        errors,
        capacity_before,
        capacity_after,
        local_snapshots_warning,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn execute_single_trash(
    target: &ExecutableTarget<'_>,
    tx_id: &str,
    gate: &SafetyGate,
) -> (ItemResult, AuditRecord) {
    let orig_path = target.permit.target_canonical().as_path().to_path_buf();
    let alloc = target.reported_alloc_bytes();

    if target.permit.mode() != DeleteMode::Trash {
        let msg = "Trash executor received a Permanent DeletionPermit".to_string();
        return make_pair(
            tx_id,
            ExecutionMode::Trash,
            target,
            orig_path,
            None,
            0,
            ItemOutcome::Blocked,
            None,
            Some(msg),
        );
    }

    match gate.execute_trash(&target.permit) {
        Ok((canon, trashed_path)) => {
            let orig = canon.into_path_buf();
            // Windows Recycle Bin hides internal `$R*` paths and returns `orig` as a sentinel.
            let recorded_trash = (trashed_path != orig).then_some(trashed_path);
            make_pair(
                tx_id,
                ExecutionMode::Trash,
                target,
                orig,
                recorded_trash,
                alloc,
                ItemOutcome::Trashed,
                None,
                None,
            )
        }
        Err(blocked) => {
            let outcome = classify_blocked_outcome(&blocked);
            make_pair(
                tx_id,
                ExecutionMode::Trash,
                target,
                orig_path,
                None,
                0,
                outcome,
                None,
                Some(blocked.to_string()),
            )
        }
    }
}

fn execute_single_permanent(
    target: &ExecutableTarget<'_>,
    tx_id: &str,
    gate: &SafetyGate,
    cancel: &AtomicBool,
) -> (ItemResult, AuditRecord) {
    let orig_path = target.permit.target_canonical().as_path().to_path_buf();
    let alloc = target.reported_alloc_bytes();

    if target.permit.mode() != DeleteMode::Permanent {
        let msg = "Permanent executor received a Trash DeletionPermit".to_string();
        return make_pair(
            tx_id,
            ExecutionMode::Permanent,
            target,
            orig_path,
            None,
            0,
            ItemOutcome::Blocked,
            None,
            Some(msg),
        );
    }

    if target.permit.entry().kind == FileKind::Directory {
        match permanent_remove_dir_tree(&target.permit, target.chmod_readonly, gate, cancel) {
            Ok((canon, deleted_alloc)) => make_pair(
                tx_id,
                ExecutionMode::Permanent,
                target,
                canon.into_path_buf(),
                None,
                if deleted_alloc > 0 { deleted_alloc } else { alloc },
                ItemOutcome::Deleted,
                None,
                None,
            ),
            Err(blocked) => {
                let outcome = classify_blocked_outcome(&blocked);
                make_pair(
                    tx_id,
                    ExecutionMode::Permanent,
                    target,
                    orig_path,
                    None,
                    0,
                    outcome,
                    None,
                    Some(blocked.to_string()),
                )
            }
        }
    } else {
        match permanent_remove_leaf(&target.permit, target.chmod_readonly, gate) {
            Ok(canon) => make_pair(
                tx_id,
                ExecutionMode::Permanent,
                target,
                canon.into_path_buf(),
                None,
                alloc,
                ItemOutcome::Deleted,
                None,
                None,
            ),
            Err(blocked) => {
                let outcome = classify_blocked_outcome(&blocked);
                make_pair(
                    tx_id,
                    ExecutionMode::Permanent,
                    target,
                    orig_path,
                    None,
                    0,
                    outcome,
                    None,
                    Some(blocked.to_string()),
                )
            }
        }
    }
}

fn permanent_remove_leaf(
    permit: &DeletionPermit<'_>,
    chmod_readonly: bool,
    gate: &SafetyGate,
) -> Result<CanonicalPath, BlockedReason> {
    match gate.execute_permanent_unlink(permit) {
        Ok(canon) => Ok(canon),
        Err(BlockedReason::IoFailed(msg)) if chmod_readonly && is_perm_msg(&msg) => {
            let vp = gate.verify_and_open_parent(permit)?;
            if vp.verified_stat().is_file() {
                let _ = fchmodat_user_write(vp.parent_fd(), vp.entry_name(), false);
            }
            gate.execute_permanent_unlink(permit)
        }
        Err(other) => Err(other),
    }
}

/// Descriptor-anchored bottom-up permanent removal of an authorized directory tree.
/// Every nested child is individually re-checked for mount boundary, dataless, sync-root,
/// protected BSD flags, pinned inodes, denylist, hardlinks, and busy FDs; symlinks are
/// NEVER followed (only the symlink itself is unlinked inside an authorized cache dir).
fn permanent_remove_dir_tree(
    permit: &DeletionPermit<'_>,
    chmod_readonly: bool,
    gate: &SafetyGate,
    cancel: &AtomicBool,
) -> Result<(CanonicalPath, u64), BlockedReason> {
    let vp = gate.verify_and_open_parent(permit)?;

    // Open and verify exact `(real_dev, ino, gen_count, is_dir)` BEFORE any `fchmodat` mutation
    // (because `fchmodat` increments APFS `ATTR_CMN_GEN_COUNT`).
    let dir_fd = openat_dir_beneath(vp.parent_fd(), Path::new(vp.entry_name()))
        .map_err(|e| BlockedReason::ToctouSymlinkOrEscape(e.to_string()))?;

    let opened_st =
        fstat_fd_realdev(dir_fd.as_handle()).map_err(|e| BlockedReason::IoFailed(e.to_string()))?;
    if opened_st.real_dev != vp.verified_stat().real_dev
        || opened_st.ino != vp.verified_stat().ino
        || opened_st.gen_count != vp.verified_stat().gen_count
        || !opened_st.is_dir()
    {
        return Err(BlockedReason::ToctouInodeMismatch);
    }

    if chmod_readonly {
        let _ = fchmodat_user_write(vp.parent_fd(), vp.entry_name(), true);
    }

    let deleted_bytes = empty_dir_recursive(
        dir_fd,
        vp.target_canonical().clone(),
        permit,
        chmod_readonly,
        gate,
        cancel,
    )?;

    // Re-verify exact `(real_dev, ino, is_dir)` on `vp.parent_fd()` before final `rmdir`
    // (note: `gen_count` legitimately incremented while we emptied its children).
    let final_st = fstatat_realdev(vp.parent_fd(), vp.entry_name())
        .map_err(|e| BlockedReason::IoFailed(e.to_string()))?;
    if final_st.real_dev != vp.verified_stat().real_dev
        || final_st.ino != vp.verified_stat().ino
        || !final_st.is_dir()
        || final_st.has_protected_flags()
    {
        return Err(BlockedReason::ToctouInodeMismatch);
    }

    unlink_with_optional_chmod(
        vp.parent_fd(),
        vp.entry_name(),
        true,
        false,
        permit.reject_busy(),
        chmod_readonly,
    )?;
    Ok((vp.target_canonical().clone(), deleted_bytes))
}

fn empty_dir_recursive(
    dir_fd: DirHandle,
    dir_canon: CanonicalPath,
    permit: &DeletionPermit<'_>,
    chmod_readonly: bool,
    gate: &SafetyGate,
    cancel: &AtomicBool,
) -> Result<u64, BlockedReason> {
    if cancel.load(Ordering::Relaxed) {
        return Err(BlockedReason::IoFailed("cancelled".to_string()));
    }

    let root = permit.root();
    let caps = MacOsCaps::detect();
    let allow_nlink_gt1 = permit.allow_nlink_gt1();
    let reject_busy = permit.reject_busy();

    let mut subdirs: Vec<(OsString, CanonicalPath, i32, u64, u32)> = Vec::new();
    let mut leaves: Vec<(OsString, ObjType, u64, i32, u64, u32)> = Vec::new();
    let mut blocked_nested: Option<BlockedReason> = None;

    with_tls_bulk_buf(|buf| -> Result<(), BlockedReason> {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(BlockedReason::IoFailed("cancelled".to_string()));
            }
            let n = read_dir_bulk(dir_fd.as_handle(), buf, |entry| {
                if blocked_nested.is_some() || entry.entry_error.is_some() {
                    return;
                }
                if entry.real_dev != root.real_dev()
                    || entry.is_mount_point()
                    || entry.is_automount_trigger()
                {
                    blocked_nested = Some(BlockedReason::CrossMountBoundary {
                        expected_dev: root.real_dev(),
                        actual_dev: entry.real_dev,
                    });
                    return;
                }
                if entry.is_dataless() {
                    blocked_nested = Some(BlockedReason::DatalessCloudFile);
                    return;
                }
                if entry.is_sync_root() {
                    blocked_nested = Some(BlockedReason::CloudSyncRoot);
                    return;
                }
                if entry.has_protected_flags() || (entry.flags & UF_DATAVAULT) != 0 {
                    blocked_nested = Some(BlockedReason::ProtectedBsdFlags(entry.flags));
                    return;
                }
                if gate.is_pinned_subtree_inode(entry.real_dev, entry.file_id)
                    || gate.is_pinned_root_inode(entry.real_dev, entry.file_id)
                {
                    blocked_nested = Some(BlockedReason::PinnedProtectedInode);
                    return;
                }

                let Ok(child_canon) = dir_canon.join_single(entry.name) else {
                    return;
                };
                if gate.denylist().is_subtree_blocked(&child_canon) {
                    blocked_nested =
                        Some(BlockedReason::DenylistedPath(child_canon.policy_key().to_string()));
                    return;
                }

                match entry.obj_type {
                    ObjType::Directory => {
                        subdirs.push((
                            entry.name.to_os_string(),
                            child_canon,
                            entry.real_dev,
                            entry.file_id,
                            entry.gen_count,
                        ));
                    }
                    ObjType::Regular => {
                        if entry.link_count > 1 && !allow_nlink_gt1 {
                            blocked_nested = Some(BlockedReason::UnexpectedHardlink {
                                nlink: entry.link_count,
                            });
                            return;
                        }
                        leaves.push((
                            entry.name.to_os_string(),
                            ObjType::Regular,
                            entry.alloc_size,
                            entry.dev,
                            entry.file_id,
                            entry.link_count,
                        ));
                    }
                    ObjType::Symlink => {
                        if entry.link_count > 1 && !allow_nlink_gt1 {
                            blocked_nested = Some(BlockedReason::UnexpectedHardlink {
                                nlink: entry.link_count,
                            });
                            return;
                        }
                        // Never follow symlinks; unlink the symlink entry itself.
                        leaves.push((
                            entry.name.to_os_string(),
                            ObjType::Symlink,
                            0,
                            entry.dev,
                            entry.file_id,
                            entry.link_count,
                        ));
                    }
                    _ => {}
                }
            })
            .map_err(|e| BlockedReason::IoFailed(e.to_string()))?;

            if n == 0 || blocked_nested.is_some() {
                break;
            }
        }
        Ok(())
    })?;

    if let Some(reason) = blocked_nested {
        return Err(reason);
    }

    let mut reclaimed = 0u64;

    // 1. Recurse bottom-up into subdirectories first.
    for (name, child_canon, exp_rdev, exp_ino, exp_gen) in subdirs {
        if cancel.load(Ordering::Relaxed) {
            return Err(BlockedReason::IoFailed("cancelled".to_string()));
        }
        // Open and verify identity BEFORE any `fchmodat` (which increments APFS `gen_count`).
        let child_fd = openat_dir_beneath(dir_fd.as_handle(), Path::new(&name))
            .map_err(|e| BlockedReason::ToctouSymlinkOrEscape(e.to_string()))?;
        let st = fstat_fd_realdev(child_fd.as_handle())
            .map_err(|e| BlockedReason::IoFailed(e.to_string()))?;
        if st.real_dev != exp_rdev
            || st.ino != exp_ino
            || st.gen_count != exp_gen
            || !st.is_dir()
        {
            return Err(BlockedReason::ToctouInodeMismatch);
        }
        if chmod_readonly {
            let _ = fchmodat_user_write(dir_fd.as_handle(), &name, true);
        }

        reclaimed = reclaimed.saturating_add(empty_dir_recursive(
            child_fd,
            child_canon,
            permit,
            chmod_readonly,
            gate,
            cancel,
        )?);

        // Remove the emptied child directory.
        unlink_with_optional_chmod(
            dir_fd.as_handle(),
            &name,
            true,
            false,
            reject_busy,
            chmod_readonly,
        )?;
    }

    // 2. Unlink regular files and symlinks inside `dir_fd`.
    for (name, kind, alloc_size, synth_dev, ino, _nlink) in leaves {
        if cancel.load(Ordering::Relaxed) {
            return Err(BlockedReason::IoFailed("cancelled".to_string()));
        }
        if kind == ObjType::Regular && reject_busy && !caps.at_nodeletebusy {
            match has_open_fd_for_uid(synth_dev, ino) {
                Ok(true) => return Err(BlockedReason::FileBusyOpenFd),
                Ok(false) => {}
                Err(e) => return Err(BlockedReason::IoFailed(e.to_string())),
            }
        }
        let require_unique = !allow_nlink_gt1;
        unlink_with_optional_chmod(
            dir_fd.as_handle(),
            &name,
            false,
            require_unique,
            reject_busy,
            chmod_readonly && kind == ObjType::Regular,
        )?;
        reclaimed = reclaimed.saturating_add(alloc_size);
    }

    Ok(reclaimed)
}

fn unlink_with_optional_chmod(
    dirfd: DirHandleRef<'_>,
    name: &std::ffi::OsStr,
    is_dir: bool,
    require_unique: bool,
    reject_busy: bool,
    chmod_readonly: bool,
) -> Result<(), BlockedReason> {
    match unlinkat_safe(dirfd, name, is_dir, require_unique, reject_busy) {
        Ok(()) => Ok(()),
        Err(e) if e.is_not_found() => Ok(()),
        Err(e) if e.is_busy() => Err(BlockedReason::FileBusyOpenFd),
        Err(e)
            if chmod_readonly
                && (e.is_permission_denied() || crate::scanner::is_perm_errno(e.raw_os_error())) =>
        {
            let _ = fchmodat_user_write(dirfd, name, is_dir);
            unlinkat_safe(dirfd, name, is_dir, require_unique, reject_busy).map_err(|e2| {
                if e2.is_busy() {
                    BlockedReason::FileBusyOpenFd
                } else if e2.is_not_found() {
                    BlockedReason::EntryVanished
                } else {
                    BlockedReason::IoFailed(e2.to_string())
                }
            })
        }
        Err(e) => Err(BlockedReason::IoFailed(e.to_string())),
    }
}

fn classify_blocked_outcome(reason: &BlockedReason) -> ItemOutcome {
    match reason {
        BlockedReason::IoFailed(_) | BlockedReason::EntryVanished => ItemOutcome::Error,
        _ => ItemOutcome::Blocked,
    }
}

fn is_perm_msg(msg: &str) -> bool {
    msg.contains("Permission denied")
        || msg.contains("Operation not permitted")
        || msg.contains("Access is denied")
        || msg.contains("os error 13")
        || msg.contains("os error 1")
        || msg.contains("os error 5")
}

#[allow(clippy::too_many_arguments)]
fn make_pair(
    tx_id: &str,
    mode: ExecutionMode,
    target: &ExecutableTarget<'_>,
    path: PathBuf,
    trashed_path: Option<PathBuf>,
    alloc_bytes: u64,
    outcome: ItemOutcome,
    errno: Option<i32>,
    error: Option<String>,
) -> (ItemResult, AuditRecord) {
    let rec = make_audit_record(
        tx_id,
        mode,
        target,
        path.clone(),
        trashed_path.clone(),
        alloc_bytes,
        outcome,
        errno,
        error.clone(),
    );
    let res = ItemResult {
        rule_id: target.rule_id.clone(),
        path,
        trashed_path,
        alloc_bytes,
        outcome,
        error,
        errno,
    };
    (res, rec)
}

#[allow(clippy::too_many_arguments)]
fn make_audit_record(
    tx_id: &str,
    mode: ExecutionMode,
    target: &ExecutableTarget<'_>,
    original_path: PathBuf,
    trashed_path: Option<PathBuf>,
    alloc_bytes: u64,
    outcome: ItemOutcome,
    errno: Option<i32>,
    error: Option<String>,
) -> AuditRecord {
    AuditRecord {
        tx_id: tx_id.to_string(),
        ts_unix_secs: AuditLog::now_unix_secs(),
        mode: mode.as_str().to_string(),
        rule_id: target.rule_id.clone(),
        original_path,
        trashed_path,
        real_dev: target.permit.entry().real_dev,
        file_id: target.permit.entry().ino,
        alloc_bytes,
        outcome: outcome.as_str().to_string(),
        errno,
        error,
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::scanner::scan_dir_entries_for_target;
    use ocu_safety::{
        AllowlistScope, DeleteScope, PolicyRoots, RunningProcessSnapshot, SafetyTier,
    };
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn test_executor_dry_run_and_permanent_readonly_tree() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let mod_cache = home.join("Library/Caches/GoMod");
        let pkg_dir = mod_cache.join("pkg_ro/sub");
        fs::create_dir_all(&pkg_dir).unwrap();
        let ro_file = pkg_dir.join("mod.go");
        fs::write(&ro_file, vec![0x61u8; 8192]).unwrap();

        // Simulate ~/go/pkg/mod read-only file & directory modes (0444 / 0555).
        fs::set_permissions(&ro_file, fs::Permissions::from_mode(0o444)).unwrap();
        fs::set_permissions(&pkg_dir, fs::Permissions::from_mode(0o555)).unwrap();

        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        let verified =
            VerifiedRootDir::open(&mod_cache, AllowlistScope::CacheOrLog, &gate).unwrap();
        let cancel = AtomicBool::new(false);
        let audit = AuditLog::new(home.join("audit"));

        let entries = scan_dir_entries_for_target(&verified, &gate, &cancel, None).unwrap();
        assert_eq!(entries.len(), 1);

        // 1. Dry-run leaves everything untouched.
        let permit_dry = gate
            .authorize(
                &verified,
                entries[0].clone(),
                DeleteMode::Trash,
                SafetyTier::Moderate,
                DeleteScope::AutomatedJunk,
                false,
            )
            .unwrap();
        let dry_targets = [ExecutableTarget::new(permit_dry, "go_mod", true)];
        let dry_report = execute_targets(
            &dry_targets,
            ExecutionMode::DryRun,
            &gate,
            Some(&audit),
            &cancel,
        )
        .unwrap();
        assert_eq!(dry_report.errors, 0);
        assert_eq!(dry_report.results[0].outcome, ItemOutcome::Simulated);
        assert!(ro_file.exists(), "DryRun must never delete files");

        // 2. Permanent execution with `chmod_readonly: true` cleans read-only dir tree safely.
        let permit_perm = gate
            .authorize(
                &verified,
                entries[0].clone(),
                DeleteMode::Permanent,
                SafetyTier::Moderate,
                DeleteScope::AutomatedJunk,
                false,
            )
            .unwrap();
        let perm_targets = [ExecutableTarget::new(permit_perm, "go_mod", true)];
        let perm_report = execute_targets(
            &perm_targets,
            ExecutionMode::Permanent,
            &gate,
            Some(&audit),
            &cancel,
        )
        .unwrap();
        assert_eq!(perm_report.errors, 0, "unexpected errors: {perm_report:?}");
        assert_eq!(perm_report.results[0].outcome, ItemOutcome::Deleted);
        assert!(!mod_cache.join("pkg_ro").exists());
        assert!(perm_report.reclaimed_alloc_bytes >= 8192);

        let txs = audit.list_transactions().unwrap();
        assert_eq!(txs.len(), 1);
        assert_eq!(txs[0].succeeded, 1);
    }
}
