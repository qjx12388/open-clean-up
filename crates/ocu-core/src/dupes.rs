//! High-performance 4-stage APFS-aware duplicate file finder (`#![forbid(unsafe_code)]`):
//!
//! 1. `getattrlistbulk(2)` size bucketing (skip empty, `SF_DATALESS`, `EF_IS_SYNC_ROOT`,
//!    protected flags, non-`VREG`, and dedup same-inode hardlinks).
//! 2. Parallel `F_NOCACHE` 4 KiB head + 4 KiB tail `blake3` partial hash.
//! 3. Parallel `F_NOCACHE` 128 KiB streaming full `blake3` hash (reuses stage 2 for `<= 8 KiB`).
//! 4. Safety & APFS clone verification (`SafetyGate::check_duplicate_pair`, clone-aware
//!    `reclaimable_bytes` ensuring `>= 1` physical copy is always retained).

use crate::CoreError;
use crate::scanner::{
    DirPruneDecision, ProgressTracker, ShardedKeySet, classify_dir_entry,
    is_signed_bundle_dir_name, run_in_scan_pool, with_tls_bulk_buf,
};
use crossbeam_channel::Sender;
use ocu_safety::{CanonicalPath, RelativeNoDotDot, SafetyGate, ScanEntry, VerifiedRootDir};
use ocu_sys::bulk::{ObjType, read_dir_bulk_while};
use ocu_sys::constants::EF_MAY_SHARE_BLOCKS;
use ocu_sys::fs_ops::{openat_dir_beneath, openat_file_nocache_nofollow};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::io::{Read, Seek, SeekFrom};
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::Instant;

const PARTIAL_WINDOW: usize = 4_096;
const FULL_BUF_SIZE: usize = 128 * 1024;

/// A single regular file member of a [`DuplicateGroup`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateFile {
    pub path: PathBuf,
    pub rel_path: RelativeNoDotDot,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub mtime_secs: i64,
    pub real_dev: i32,
    pub ino: u64,
    pub nlink: u32,
    pub clone_id: u64,
    pub ext_flags: u64,
    pub scan_entry: ScanEntry,
}

/// Verified group of byte-identical files with distinct inodes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DuplicateGroup {
    pub hash: String,
    pub size_bytes: u64,
    /// Estimated physical bytes reclaimable if all but 1 copy are deleted (APFS clone-aware).
    pub reclaimable_bytes: u64,
    /// `true` if two or more copies in this group share physical blocks via APFS `clonefile`.
    pub has_shared_clones: bool,
    pub files: Vec<DuplicateFile>,
}

/// Complete report returned by [`find_duplicates`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct DuplicateReport {
    pub groups: Vec<DuplicateGroup>,
    pub total_duplicate_files: u64,
    pub total_reclaimable_bytes: u64,
    pub files_examined: u64,
    pub partial_hashed: u64,
    pub full_hashed: u64,
    pub hardlinks_ignored: u64,
    pub dataless_skipped: u64,
    pub elapsed_ms: u64,
}

struct Stage1Ctx<'a> {
    root: &'a VerifiedRootDir,
    gate: &'a SafetyGate,
    min_bytes: u64,
    cancel: &'a AtomicBool,
    inodes: ShardedKeySet,
    buckets: Mutex<FxHashMap<u64, Vec<DuplicateFile>>>,
    files_examined: AtomicU64,
    hardlinks_ignored: AtomicU64,
    dataless_skipped: AtomicU64,
    progress: ProgressTracker<'a>,
}

/// Run the 4-stage duplicate file finder beneath `root`.
pub fn find_duplicates(
    root: &VerifiedRootDir,
    gate: &SafetyGate,
    min_bytes: u64,
    cancel: &AtomicBool,
    progress: Option<&Sender<crate::scanner::ScanProgress>>,
) -> Result<DuplicateReport, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let started = Instant::now();
    let effective_min = min_bytes.max(1);

    let ctx = Stage1Ctx {
        root,
        gate,
        min_bytes: effective_min,
        cancel,
        inodes: ShardedKeySet::new(),
        buckets: Mutex::new(FxHashMap::default()),
        files_examined: AtomicU64::new(0),
        hardlinks_ignored: AtomicU64::new(0),
        dataless_skipped: AtomicU64::new(0),
        progress: ProgressTracker::new(progress),
    };

    let root_is_bundle = root
        .canonical()
        .as_path()
        .file_name()
        .is_some_and(is_signed_bundle_dir_name);
    let initial_canon =
        if !root_is_bundle && gate.subtree_has_no_blocked_descendants(root.canonical()) {
            None
        } else {
            Some(root.canonical().clone())
        };

    // Stage 1: bulk APFS sweep + exact logical-size bucketing.
    run_in_scan_pool(|| {
        rayon::scope(|scope| {
            collect_size_buckets(scope, &ctx, PathBuf::new(), initial_canon, root_is_bundle);
        });
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let size_buckets = ctx.buckets.into_inner().expect("buckets mutex poisoned");
    let stage1_candidates: Vec<DuplicateFile> = size_buckets
        .into_values()
        .filter(|v| v.len() >= 2)
        .flatten()
        .collect();

    let partial_hashed = AtomicU64::new(0);
    let full_hashed = AtomicU64::new(0);

    // Stage 2: parallel 4 KiB head + 4 KiB tail BLAKE3 partial hash.
    let partial_results: Vec<Option<([u8; 32], bool, DuplicateFile)>> = run_in_scan_pool(|| {
        stage1_candidates
            .into_par_iter()
            .map(|cand| {
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let (hash, is_full) =
                    hash_partial_nocache(root, &cand.rel_path, cand.logical_bytes).ok()?;
                partial_hashed.fetch_add(1, Ordering::Relaxed);
                Some((hash, is_full, cand))
            })
            .collect()
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    type PartialBucketMap = FxHashMap<(u64, [u8; 32]), Vec<(bool, DuplicateFile)>>;
    let mut partial_buckets: PartialBucketMap = FxHashMap::default();
    for item in partial_results.into_iter().flatten() {
        let (h, is_full, cand) = item;
        partial_buckets
            .entry((cand.logical_bytes, h))
            .or_default()
            .push((is_full, cand));
    }

    // Separate small files (<= 8 KiB, already fully hashed in Stage 2) from larger files needing Stage 3.
    let mut final_buckets: FxHashMap<[u8; 32], Vec<DuplicateFile>> = FxHashMap::default();
    let mut need_full: Vec<DuplicateFile> = Vec::new();

    for ((_sz, partial_hash), entries) in partial_buckets {
        if entries.len() < 2 {
            continue;
        }
        for (is_full, cand) in entries {
            if is_full {
                final_buckets.entry(partial_hash).or_default().push(cand);
            } else {
                need_full.push(cand);
            }
        }
    }

    // Stage 3: parallel F_NOCACHE streaming full BLAKE3 hash (128 KiB buffer).
    let full_results: Vec<Option<([u8; 32], DuplicateFile)>> = run_in_scan_pool(|| {
        need_full
            .into_par_iter()
            .map(|cand| {
                if cancel.load(Ordering::Relaxed) {
                    return None;
                }
                let hash = hash_full_nocache(root, &cand.rel_path, cand.logical_bytes, cancel).ok()?;
                full_hashed.fetch_add(1, Ordering::Relaxed);
                Some((hash, cand))
            })
            .collect()
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    for (hash, cand) in full_results.into_iter().flatten() {
        final_buckets.entry(hash).or_default().push(cand);
    }

    // Stage 4: verify invariant I11 (distinct inodes) & compute clone-aware reclaimable bytes.
    let mut groups: Vec<DuplicateGroup> = Vec::new();
    let mut total_duplicate_files = 0u64;
    let mut total_reclaimable_bytes = 0u64;

    for (hash_bytes, mut files) in final_buckets {
        if files.len() < 2 {
            continue;
        }
        // Deterministic ordering: oldest first (keep candidate), then path.
        files.sort_by(|a, b| {
            a.mtime_secs
                .cmp(&b.mtime_secs)
                .then_with(|| a.path.cmp(&b.path))
        });

        // Filter out any duplicate pair rejected by SafetyGate::check_duplicate_pair (I11).
        let mut verified_files = Vec::with_capacity(files.len());
        let first = files.remove(0);
        verified_files.push(first);
        for cand in files {
            let valid_against_all = verified_files.iter().all(|kept| {
                SafetyGate::check_duplicate_pair(&kept.scan_entry, &cand.scan_entry).is_ok()
            });
            if valid_against_all {
                verified_files.push(cand);
            }
        }
        if verified_files.len() < 2 {
            continue;
        }

        // APFS clone awareness: detect copies sharing identical `(real_dev, clone_id)`.
        let mut seen_clones: FxHashSet<(i32, u64)> = FxHashSet::default();
        let mut independent_physical_copies = 0u64;
        let mut has_shared_clones = false;

        for f in &verified_files {
            let may_share = (f.ext_flags & EF_MAY_SHARE_BLOCKS) != 0 && f.clone_id != 0;
            if may_share {
                if seen_clones.insert((f.real_dev, f.clone_id)) {
                    independent_physical_copies += 1;
                } else {
                    has_shared_clones = true;
                }
            } else {
                independent_physical_copies += 1;
            }
        }

        let size_bytes = verified_files[0].logical_bytes;
        let unit_alloc = verified_files
            .iter()
            .map(|f| f.alloc_bytes)
            .min()
            .unwrap_or(0);
        // Always retain >= 1 copy.
        let reclaimable_bytes = independent_physical_copies
            .saturating_sub(1)
            .saturating_mul(unit_alloc);

        total_duplicate_files += (verified_files.len() as u64).saturating_sub(1);
        total_reclaimable_bytes = total_reclaimable_bytes.saturating_add(reclaimable_bytes);

        groups.push(DuplicateGroup {
            hash: blake3::Hash::from(hash_bytes).to_hex().to_string(),
            size_bytes,
            reclaimable_bytes,
            has_shared_clones,
            files: verified_files,
        });
    }

    groups.sort_by(|a, b| {
        b.reclaimable_bytes
            .cmp(&a.reclaimable_bytes)
            .then_with(|| b.size_bytes.cmp(&a.size_bytes))
            .then_with(|| a.hash.cmp(&b.hash))
    });

    ctx.progress.finish(Some(root.canonical().as_path()));

    Ok(DuplicateReport {
        groups,
        total_duplicate_files,
        total_reclaimable_bytes,
        files_examined: ctx.files_examined.load(Ordering::Relaxed),
        partial_hashed: partial_hashed.load(Ordering::Relaxed),
        full_hashed: full_hashed.load(Ordering::Relaxed),
        hardlinks_ignored: ctx.hardlinks_ignored.load(Ordering::Relaxed),
        dataless_skipped: ctx.dataless_skipped.load(Ordering::Relaxed),
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

fn collect_size_buckets<'scope, 'ctx: 'scope>(
    scope: &rayon::Scope<'scope>,
    ctx: &'ctx Stage1Ctx<'ctx>,
    mut cur_rel: PathBuf,
    mut cur_canon: Option<CanonicalPath>,
    mut cur_is_bundle: bool,
) {
    let mut local_buckets: FxHashMap<u64, Vec<DuplicateFile>> = FxHashMap::default();

    loop {
        if ctx.cancel.load(Ordering::Relaxed) {
            break;
        }

        let open_rel = if cur_rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cur_rel.as_path()
        };
        let Ok(dirfd) = openat_dir_beneath(ctx.root.as_fd(), open_rel) else {
            break;
        };

        let mut entries_seen = 0u64;
        let mut dataless_local = 0u64;
        let mut sync_roots = 0u64;
        let mut symlinks = 0u64;
        let mut child_dirs: Vec<(PathBuf, Option<CanonicalPath>, bool)> = Vec::new();

        with_tls_bulk_buf(|buf| {
            loop {
                if ctx.cancel.load(Ordering::Relaxed) {
                    break;
                }
                let batch = read_dir_bulk_while(dirfd.as_handle(), buf, |entry| {
                    if ctx.cancel.load(Ordering::Relaxed) {
                        return ControlFlow::Break(());
                    }
                    entries_seen += 1;
                    if entry.entry_error.is_some() {
                        return ControlFlow::Continue(());
                    }

                    match entry.obj_type {
                        ObjType::Directory => {
                            match classify_dir_entry(
                                &entry,
                                cur_canon.as_ref(),
                                cur_is_bundle,
                                ctx.root,
                                ctx.gate,
                            ) {
                                DirPruneDecision::Descend {
                                    canon: next_canon,
                                    is_bundle_root,
                                } => {
                                    let next_rel = if cur_rel.as_os_str().is_empty() {
                                        PathBuf::from(entry.name)
                                    } else {
                                        cur_rel.join(entry.name)
                                    };
                                    child_dirs.push((next_rel, next_canon, is_bundle_root));
                                }
                                DirPruneDecision::Dataless => dataless_local += 1,
                                DirPruneDecision::SyncRoot => sync_roots += 1,
                                _ => {}
                            }
                        }
                        ObjType::Regular => {
                            if entry.is_dataless() {
                                dataless_local += 1;
                                return ControlFlow::Continue(());
                            }
                            if entry.real_dev != ctx.root.real_dev()
                                || entry.has_protected_flags()
                                || entry.total_size < ctx.min_bytes
                            {
                                return ControlFlow::Continue(());
                            }
                            // Deduplicate hardlinks pointing to the same inode (`I11`).
                            if entry.link_count > 1
                                && !ctx.inodes.insert_if_new(entry.real_dev, entry.file_id)
                            {
                                ctx.hardlinks_ignored.fetch_add(1, Ordering::Relaxed);
                                return ControlFlow::Continue(());
                            }

                            let rel_buf = if cur_rel.as_os_str().is_empty() {
                                PathBuf::from(entry.name)
                            } else {
                                cur_rel.join(entry.name)
                            };
                            let Ok(rel_path) = RelativeNoDotDot::new(&rel_buf) else {
                                return ControlFlow::Continue(());
                            };
                            let scan_entry =
                                ScanEntry::from_bulk(rel_path.clone(), &entry, None, None);

                            let full_path = if let Some(c) = &cur_canon {
                                c.as_path().join(entry.name)
                            } else {
                                ctx.root.canonical().as_path().join(&rel_buf)
                            };

                            ctx.files_examined.fetch_add(1, Ordering::Relaxed);
                            local_buckets
                                .entry(entry.total_size)
                                .or_default()
                                .push(DuplicateFile {
                                    path: full_path,
                                    rel_path,
                                    alloc_bytes: entry.alloc_size,
                                    logical_bytes: entry.total_size,
                                    mtime_secs: entry.mtime_secs,
                                    real_dev: entry.real_dev,
                                    ino: entry.file_id,
                                    nlink: entry.link_count,
                                    clone_id: entry.clone_id,
                                    ext_flags: entry.ext_flags,
                                    scan_entry,
                                });
                        }
                        ObjType::Symlink => symlinks += 1,
                        _ => {}
                    }

                    ControlFlow::Continue(())
                });

                if !matches!(batch, Ok(n) if n > 0) {
                    break;
                }
            }
        });

        drop(dirfd);

        if dataless_local != 0 {
            ctx.dataless_skipped
                .fetch_add(dataless_local, Ordering::Relaxed);
        }
        ctx.progress.record_dir_batch_lazy(
            entries_seen,
            1,
            0,
            0,
            0,
            dataless_local,
            sync_roots,
            symlinks,
            || {
                if let Some(c) = &cur_canon {
                    c.as_path().to_path_buf()
                } else {
                    ctx.root.canonical().as_path().join(&cur_rel)
                }
            },
        );

        let mut iter = child_dirs.into_iter();
        let Some((first_rel, first_canon, first_bundle)) = iter.next() else {
            break;
        };
        for (rel, canon, is_bundle) in iter {
            scope.spawn(move |s| {
                collect_size_buckets(s, ctx, rel, canon, is_bundle);
            });
        }
        cur_rel = first_rel;
        cur_canon = first_canon;
        cur_is_bundle = first_bundle;
    }

    if !local_buckets.is_empty()
        && let Ok(mut guard) = ctx.buckets.lock()
    {
        for (sz, mut list) in local_buckets {
            guard.entry(sz).or_default().append(&mut list);
        }
    }
}

fn open_candidate_nocache(
    root: &VerifiedRootDir,
    rel: &RelativeNoDotDot,
) -> Result<std::fs::File, CoreError> {
    let parent_rel = rel.parent().unwrap_or(Path::new("."));
    let parent_fd = openat_dir_beneath(root.as_fd(), parent_rel)?;
    let file = openat_file_nocache_nofollow(parent_fd.as_handle(), rel.file_name())?;
    Ok(file)
}

/// Hash first 4 KiB + last 4 KiB (or entire file if `size <= 8 KiB`) with `blake3`.
/// Returns `(hash, is_full_file_hash)`.
fn hash_partial_nocache(
    root: &VerifiedRootDir,
    rel: &RelativeNoDotDot,
    size: u64,
) -> Result<([u8; 32], bool), CoreError> {
    let mut file = open_candidate_nocache(root, rel)?;
    if file.metadata()?.len() != size {
        return Err(CoreError::Io(std::io::Error::other(
            "file size changed concurrently during partial hash",
        )));
    }
    let mut hasher = blake3::Hasher::new();

    if size <= (PARTIAL_WINDOW as u64) * 2 {
        let mut buf = [0u8; PARTIAL_WINDOW * 2];
        let mut total_read = 0u64;
        loop {
            let n = file.read(&mut buf)?;
            if n == 0 {
                break;
            }
            total_read += n as u64;
            hasher.update(&buf[..n]);
        }
        if total_read != size {
            return Err(CoreError::Io(std::io::Error::other(
                "file size changed concurrently during small full hash",
            )));
        }
        return Ok((*hasher.finalize().as_bytes(), true));
    }

    let mut head = [0u8; PARTIAL_WINDOW];
    read_up_to(&mut file, &mut head)?;
    hasher.update(&head);

    file.seek(SeekFrom::End(-(PARTIAL_WINDOW as i64)))?;
    let mut tail = [0u8; PARTIAL_WINDOW];
    read_up_to(&mut file, &mut tail)?;
    hasher.update(&tail);

    Ok((*hasher.finalize().as_bytes(), false))
}

/// Stream full file contents through `blake3` using a 128 KiB buffer and `F_NOCACHE`.
fn hash_full_nocache(
    root: &VerifiedRootDir,
    rel: &RelativeNoDotDot,
    expected_size: u64,
    cancel: &AtomicBool,
) -> Result<[u8; 32], CoreError> {
    let mut file = open_candidate_nocache(root, rel)?;
    let mut hasher = blake3::Hasher::new();
    let mut buf = vec![0u8; FULL_BUF_SIZE];
    let mut total_read = 0u64;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        total_read += n as u64;
        hasher.update(&buf[..n]);
    }
    if total_read != expected_size {
        return Err(CoreError::Io(std::io::Error::other(
            "file size changed concurrently during full hash",
        )));
    }
    Ok(*hasher.finalize().as_bytes())
}

fn read_up_to(file: &mut std::fs::File, mut dst: &mut [u8]) -> Result<(), std::io::Error> {
    while !dst.is_empty() {
        let n = file.read(dst)?;
        if n == 0 {
            break;
        }
        dst = &mut dst[n..];
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ocu_safety::{AllowlistScope, PolicyRoots, RunningProcessSnapshot};
    use std::fs;
    use std::process::Command;

    #[test]
    fn test_duplicate_finder_hardlinks_partial_collision_and_apfs_clones() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let dir = home.join("Files");
        fs::create_dir_all(&dir).unwrap();

        // Two true byte-identical 20 KiB duplicates (distinct inodes).
        let mut payload = vec![0x11u8; 20_480];
        payload[10_000] = 0xAA;
        fs::write(dir.join("dup_a.bin"), &payload).unwrap();
        fs::write(dir.join("dup_b.bin"), &payload).unwrap();

        // Same size + identical first 4 KiB & last 4 KiB, but different middle byte!
        let mut near_dup = payload.clone();
        near_dup[10_000] = 0xBB;
        fs::write(dir.join("not_dup.bin"), &near_dup).unwrap();

        // Hardlink to dup_a.bin -> MUST be ignored (I11).
        fs::hard_link(dir.join("dup_a.bin"), dir.join("dup_a_hardlink.bin")).unwrap();

        // Unique file -> discarded in Stage 1.
        fs::write(dir.join("unique.bin"), vec![0x99u8; 12_345]).unwrap();

        // APFS clone pair (cp -c) -> detected as shared clone with 0 reclaimable bytes!
        let clone_src = dir.join("clone_1.bin");
        let clone_dst = dir.join("clone_2.bin");
        fs::write(&clone_src, vec![0x42u8; 24_576]).unwrap();
        let cp_ok = if cfg!(target_os = "macos") {
            Command::new("/bin/cp")
                .arg("-c")
                .arg(&clone_src)
                .arg(&clone_dst)
                .status()
                .map(|s| s.success())
                .unwrap_or(false)
        } else {
            false
        };

        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        let verified =
            VerifiedRootDir::open(&dir, AllowlistScope::UserAnalysisRoot, &gate).unwrap();
        let cancel = AtomicBool::new(false);

        let report = find_duplicates(&verified, &gate, 1, &cancel, None).unwrap();
        assert_eq!(report.hardlinks_ignored, 1, "hardlink must be filtered out");

        let real_group = report
            .groups
            .iter()
            .find(|g| g.size_bytes == 20_480)
            .expect("true 20 KiB duplicate group");
        assert_eq!(real_group.files.len(), 2);
        assert!(real_group.reclaimable_bytes >= 20_480);
        assert!(!real_group.has_shared_clones);

        if cp_ok {
            let clone_group = report
                .groups
                .iter()
                .find(|g| g.size_bytes == 24_576)
                .expect("APFS clone group");
            assert_eq!(clone_group.files.len(), 2);
            assert!(clone_group.has_shared_clones);
            assert_eq!(
                clone_group.reclaimable_bytes, 0,
                "deleting 1 of 2 pure APFS clones reclaims 0 physical bytes"
            );
        }
    }
}
