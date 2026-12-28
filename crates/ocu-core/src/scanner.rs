//! High-performance parallel macOS APFS directory scanner powered by `getattrlistbulk(2)`
//! and a bounded Rayon work-stealing pool.

use crate::CoreError;
use crossbeam_channel::Sender;
use ocu_safety::{
    CanonicalPath, PROTECTED_BUNDLE_SUFFIXES, RelativeNoDotDot, SafetyGate, ScanEntry,
    VerifiedRootDir, has_signed_bundle_ancestor,
};
use ocu_sys::bulk::{
    BulkAttrBuffer, BulkEntry, ObjType, getattrlistat_private_size, read_dir_bulk_while,
};
use ocu_sys::constants::{SF_FIRMLINK, SF_RESTRICTED, UF_DATAVAULT};
use ocu_sys::fs_ops::{DirHandle, fstat_fd_realdev, openat_dir_beneath, p_core_count};
use ocu_sys::iopolicy::raise_nofile_limit;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::ffi::OsStr;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

#[cfg(unix)]
const ERRNO_EPERM: i32 = 1;
#[cfg(unix)]
const ERRNO_EACCES: i32 = 13;
const PROGRESS_INTERVAL: Duration = Duration::from_millis(50);
/// Cap on per-scan `getattrlistat_private_size` syscalls for partially-modified CoW clones
/// (`EF_MAY_SHARE_BLOCKS && !EF_SHARES_ALL_BLOCKS`). Pure full clones (`EF_SHARES_ALL_BLOCKS`)
/// always have 0 private bytes and require zero syscalls.
const MAX_PRIVATE_SIZE_PROBES_PER_SCAN: u64 = 256;

/// Streaming scan progress snapshot emitted at most every ~50 ms via `try_send`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanProgress {
    pub entries_scanned: u64,
    pub dirs_scanned: u64,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub permission_denied: u64,
    pub dataless_skipped: u64,
    pub sync_roots_skipped: u64,
    pub symlinks_skipped: u64,
    pub current_path: Option<PathBuf>,
}

/// Aggregated physical and logical size summary for a scanned APFS subtree.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SubtreeSummary {
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub private_bytes_estimate: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub hardlinks_deduped: u64,
    pub clone_shared_files: u64,
    pub dataless_skipped: u64,
    pub sync_roots_skipped: u64,
    pub permission_denied: u64,
    pub mountpoints_pruned: u64,
    pub errors: u64,
}

impl SubtreeSummary {
    /// Merge another [`SubtreeSummary`] into `self`.
    pub fn merge(&mut self, other: &Self) {
        self.alloc_bytes = self.alloc_bytes.saturating_add(other.alloc_bytes);
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.private_bytes_estimate = self
            .private_bytes_estimate
            .saturating_add(other.private_bytes_estimate);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        self.hardlinks_deduped = self
            .hardlinks_deduped
            .saturating_add(other.hardlinks_deduped);
        self.clone_shared_files = self
            .clone_shared_files
            .saturating_add(other.clone_shared_files);
        self.dataless_skipped = self.dataless_skipped.saturating_add(other.dataless_skipped);
        self.sync_roots_skipped = self
            .sync_roots_skipped
            .saturating_add(other.sync_roots_skipped);
        self.permission_denied = self
            .permission_denied
            .saturating_add(other.permission_denied);
        self.mountpoints_pruned = self
            .mountpoints_pruned
            .saturating_add(other.mountpoints_pruned);
        self.errors = self.errors.saturating_add(other.errors);
    }
}

static SCAN_POOL: OnceLock<rayon::ThreadPool> = OnceLock::new();

/// Shared Rayon thread pool sized to `min(p_core_count(), 8)` to maximize APFS throughput
/// on Apple Silicon without saturating XNU VFS vnode locks.
pub fn scan_pool() -> &'static rayon::ThreadPool {
    SCAN_POOL.get_or_init(|| {
        let _ = raise_nofile_limit(4096);
        let threads = p_core_count().clamp(1, 8);
        rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("ocu-scan-{idx}"))
            .build()
            .expect("failed to build ocu-core scan Rayon thread pool")
    })
}

/// Run `f` on [`scan_pool`], avoiding nested `install()` overhead if the caller is already
/// executing on a `scan_pool()` worker thread.
#[inline]
pub(crate) fn run_in_scan_pool<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    let pool = scan_pool();
    if pool.current_thread_index().is_some() {
        f()
    } else {
        pool.install(f)
    }
}

thread_local! {
    static TLS_BULK_BUF: RefCell<Box<BulkAttrBuffer>> = RefCell::new(BulkAttrBuffer::new_boxed());
}

/// Borrow the current thread's reusable 64 KiB 8-byte-aligned `BulkAttrBuffer` without allocation.
pub(crate) fn with_tls_bulk_buf<R>(f: impl FnOnce(&mut BulkAttrBuffer) -> R) -> R {
    TLS_BULK_BUF.with(|cell| {
        let mut guard = cell.borrow_mut();
        f(&mut guard)
    })
}

type KeyShards = [RwLock<FxHashSet<(i32, u64)>>; 64];

/// Lazily initialized 64-shard concurrent set of `(real_dev, id)` keys.
///
/// Performs **zero heap allocations** until `insert_if_new` is actually called (only for files
/// with `link_count > 1` or `EF_SHARES_ALL_BLOCKS`).
pub(crate) struct ShardedKeySet {
    shards: OnceLock<Box<KeyShards>>,
}

impl ShardedKeySet {
    #[inline]
    pub(crate) fn new() -> Self {
        Self {
            shards: OnceLock::new(),
        }
    }

    #[inline]
    fn get_shards(&self) -> &KeyShards {
        self.shards
            .get_or_init(|| Box::new(std::array::from_fn(|_| RwLock::new(FxHashSet::default()))))
    }

    /// Insert `(real_dev, id)` if absent; returns `true` if newly inserted, `false` if duplicate.
    #[inline]
    pub(crate) fn insert_if_new(&self, real_dev: i32, id: u64) -> bool {
        let shards = self.get_shards();
        let idx = (id as usize) & 63;
        let key = (real_dev, id);
        if let Ok(read) = shards[idx].read()
            && read.contains(&key)
        {
            return false;
        }
        if let Ok(mut write) = shards[idx].write() {
            write.insert(key)
        } else {
            true
        }
    }
}

/// Lock-free atomic progress aggregator with 50 ms throttled `try_send` emission.
pub(crate) struct ProgressTracker<'a> {
    sender: Option<&'a Sender<ScanProgress>>,
    entries: AtomicU64,
    dirs: AtomicU64,
    alloc_bytes: AtomicU64,
    logical_bytes: AtomicU64,
    permission_denied: AtomicU64,
    dataless_skipped: AtomicU64,
    sync_roots_skipped: AtomicU64,
    symlinks_skipped: AtomicU64,
    last_emit: Mutex<Instant>,
}

impl<'a> ProgressTracker<'a> {
    pub(crate) fn new(sender: Option<&'a Sender<ScanProgress>>) -> Self {
        Self {
            sender,
            entries: AtomicU64::new(0),
            dirs: AtomicU64::new(0),
            alloc_bytes: AtomicU64::new(0),
            logical_bytes: AtomicU64::new(0),
            permission_denied: AtomicU64::new(0),
            dataless_skipped: AtomicU64::new(0),
            sync_roots_skipped: AtomicU64::new(0),
            symlinks_skipped: AtomicU64::new(0),
            last_emit: Mutex::new(Instant::now() - PROGRESS_INTERVAL),
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn record_dir_batch_lazy<F>(
        &self,
        entries: u64,
        dirs: u64,
        alloc: u64,
        logical: u64,
        perm_denied: u64,
        dataless: u64,
        sync_roots: u64,
        symlinks: u64,
        make_path: F,
    ) where
        F: FnOnce() -> PathBuf,
    {
        if self.sender.is_none() {
            return;
        }
        self.entries.fetch_add(entries, Ordering::Relaxed);
        self.dirs.fetch_add(dirs, Ordering::Relaxed);
        self.alloc_bytes.fetch_add(alloc, Ordering::Relaxed);
        self.logical_bytes.fetch_add(logical, Ordering::Relaxed);
        self.permission_denied
            .fetch_add(perm_denied, Ordering::Relaxed);
        self.dataless_skipped.fetch_add(dataless, Ordering::Relaxed);
        self.sync_roots_skipped
            .fetch_add(sync_roots, Ordering::Relaxed);
        self.symlinks_skipped.fetch_add(symlinks, Ordering::Relaxed);
        self.maybe_emit_lazy(make_path, false);
    }

    pub(crate) fn finish(&self, current_path: Option<&Path>) {
        self.maybe_emit_lazy(
            || current_path.map(Path::to_path_buf).unwrap_or_default(),
            true,
        );
    }

    fn maybe_emit_lazy<F>(&self, make_path: F, force: bool)
    where
        F: FnOnce() -> PathBuf,
    {
        let Some(tx) = self.sender else {
            return;
        };
        let should_send = if force {
            true
        } else if let Ok(mut guard) = self.last_emit.try_lock() {
            let now = Instant::now();
            if now.duration_since(*guard) >= PROGRESS_INTERVAL {
                *guard = now;
                true
            } else {
                false
            }
        } else {
            false
        };

        if should_send {
            let p = make_path();
            let current_path = if p.as_os_str().is_empty() {
                None
            } else {
                Some(p)
            };
            let _ = tx.try_send(ScanProgress {
                entries_scanned: self.entries.load(Ordering::Relaxed),
                dirs_scanned: self.dirs.load(Ordering::Relaxed),
                alloc_bytes: self.alloc_bytes.load(Ordering::Relaxed),
                logical_bytes: self.logical_bytes.load(Ordering::Relaxed),
                permission_denied: self.permission_denied.load(Ordering::Relaxed),
                dataless_skipped: self.dataless_skipped.load(Ordering::Relaxed),
                sync_roots_skipped: self.sync_roots_skipped.load(Ordering::Relaxed),
                symlinks_skipped: self.symlinks_skipped.load(Ordering::Relaxed),
                current_path,
            });
        }
    }
}

/// Zero-allocation check whether a single directory name ends with a signed macOS bundle suffix
/// (`.app`, `.framework`, `.appex`, `.xpc`, `.kext`, `.dext`, `.plugin`).
#[inline]
pub(crate) fn is_signed_bundle_dir_name(name: &OsStr) -> bool {
    let s = name.to_string_lossy();
    if !s.contains('.') {
        return false;
    }
    let lower = s.to_ascii_lowercase();
    PROTECTED_BUNDLE_SUFFIXES
        .iter()
        .any(|suffix| lower.len() > suffix.len() && lower.ends_with(suffix))
}

/// Classification of a directory child entry during APFS traversal.
///
/// `Descend` carries `Option<CanonicalPath>`:
/// - `None` when executing on the `fast_subtree` path (zero `CanonicalPath` allocations or
///   denylist scans needed because `gate.subtree_has_no_blocked_descendants` holds).
/// - `Some(child_canon)` when descending beneath a root that may still contain blocked
///   descendants (reused directly so `join_single` is never invoked twice).
pub(crate) enum DirPruneDecision {
    Descend {
        canon: Option<CanonicalPath>,
        is_bundle_root: bool,
    },
    EmptyDir,
    MountPoint,
    Dataless,
    SyncRoot,
    Pruned,
}

/// Evaluate whether a `VDIR` `BulkEntry` should be descended into.
///
/// When `parent_canon` is `None` (`fast_subtree == true`), enforces all physical/kernel/inode/bundle
/// invariants with **zero** `CanonicalPath` allocation and **zero** denylist scans.
/// When `parent_canon` is `Some(parent)`, invokes `join_single` at most ONCE and dynamically
/// transitions to `fast_subtree` (`canon: None`) as soon as a child directory satisfies
/// [`SafetyGate::subtree_has_no_blocked_descendants`].
pub(crate) fn classify_dir_entry(
    entry: &BulkEntry<'_>,
    parent_canon: Option<&CanonicalPath>,
    parent_is_bundle: bool,
    root: &VerifiedRootDir,
    gate: &SafetyGate,
) -> DirPruneDecision {
    if entry.real_dev != root.real_dev() || entry.is_mount_point() || entry.is_automount_trigger() {
        return DirPruneDecision::MountPoint;
    }
    if entry.is_dataless() {
        return DirPruneDecision::Dataless;
    }
    if entry.is_sync_root() {
        return DirPruneDecision::SyncRoot;
    }
    if entry.is_firmlink() || entry.is_restricted() || (entry.flags & UF_DATAVAULT) != 0 {
        return DirPruneDecision::Pruned;
    }
    if parent_is_bundle || gate.is_pinned_subtree_inode(entry.real_dev, entry.file_id) {
        return DirPruneDecision::Pruned;
    }

    let child_is_bundle = is_signed_bundle_dir_name(entry.name);

    let next_canon = if let Some(parent) = parent_canon {
        let Ok(child_canon) = parent.join_single(entry.name) else {
            return DirPruneDecision::Pruned;
        };
        if gate.should_prune_dir(
            &child_canon,
            entry.real_dev,
            entry.file_id,
            entry.flags,
            entry.ext_flags,
        ) {
            return DirPruneDecision::Pruned;
        }
        if entry.is_empty_dir() {
            return DirPruneDecision::EmptyDir;
        }
        // Dynamic fast-path transition: once we step into a verified clean subtree
        // (e.g. `~/Library/Caches` -> `~/Library/Caches/com.google.Chrome`), drop `CanonicalPath`
        // tracking for all deeper descendants!
        if !child_is_bundle && gate.subtree_has_no_blocked_descendants(&child_canon) {
            None
        } else {
            Some(child_canon)
        }
    } else {
        if entry.is_empty_dir() {
            return DirPruneDecision::EmptyDir;
        }
        None
    };

    DirPruneDecision::Descend {
        canon: next_canon,
        is_bundle_root: child_is_bundle,
    }
}

#[inline]
pub(crate) fn is_perm_errno(code: Option<i32>) -> bool {
    #[cfg(unix)]
    {
        matches!(code, Some(ERRNO_EPERM) | Some(ERRNO_EACCES))
    }
    #[cfg(windows)]
    {
        matches!(code, Some(5) | Some(1314))
    }
}

struct AtomicSummary {
    alloc_bytes: AtomicU64,
    logical_bytes: AtomicU64,
    private_bytes_estimate: AtomicU64,
    file_count: AtomicU64,
    dir_count: AtomicU64,
    hardlinks_deduped: AtomicU64,
    clone_shared_files: AtomicU64,
    dataless_skipped: AtomicU64,
    sync_roots_skipped: AtomicU64,
    permission_denied: AtomicU64,
    mountpoints_pruned: AtomicU64,
    errors: AtomicU64,
}

impl AtomicSummary {
    fn new() -> Self {
        Self {
            alloc_bytes: AtomicU64::new(0),
            logical_bytes: AtomicU64::new(0),
            private_bytes_estimate: AtomicU64::new(0),
            file_count: AtomicU64::new(0),
            dir_count: AtomicU64::new(0),
            hardlinks_deduped: AtomicU64::new(0),
            clone_shared_files: AtomicU64::new(0),
            dataless_skipped: AtomicU64::new(0),
            sync_roots_skipped: AtomicU64::new(0),
            permission_denied: AtomicU64::new(0),
            mountpoints_pruned: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }

    fn add_local(&self, local: &SubtreeSummary) {
        if local.alloc_bytes != 0 {
            self.alloc_bytes
                .fetch_add(local.alloc_bytes, Ordering::Relaxed);
        }
        if local.logical_bytes != 0 {
            self.logical_bytes
                .fetch_add(local.logical_bytes, Ordering::Relaxed);
        }
        if local.private_bytes_estimate != 0 {
            self.private_bytes_estimate
                .fetch_add(local.private_bytes_estimate, Ordering::Relaxed);
        }
        if local.file_count != 0 {
            self.file_count
                .fetch_add(local.file_count, Ordering::Relaxed);
        }
        if local.dir_count != 0 {
            self.dir_count.fetch_add(local.dir_count, Ordering::Relaxed);
        }
        if local.hardlinks_deduped != 0 {
            self.hardlinks_deduped
                .fetch_add(local.hardlinks_deduped, Ordering::Relaxed);
        }
        if local.clone_shared_files != 0 {
            self.clone_shared_files
                .fetch_add(local.clone_shared_files, Ordering::Relaxed);
        }
        if local.dataless_skipped != 0 {
            self.dataless_skipped
                .fetch_add(local.dataless_skipped, Ordering::Relaxed);
        }
        if local.sync_roots_skipped != 0 {
            self.sync_roots_skipped
                .fetch_add(local.sync_roots_skipped, Ordering::Relaxed);
        }
        if local.permission_denied != 0 {
            self.permission_denied
                .fetch_add(local.permission_denied, Ordering::Relaxed);
        }
        if local.mountpoints_pruned != 0 {
            self.mountpoints_pruned
                .fetch_add(local.mountpoints_pruned, Ordering::Relaxed);
        }
        if local.errors != 0 {
            self.errors.fetch_add(local.errors, Ordering::Relaxed);
        }
    }

    fn snapshot(&self) -> SubtreeSummary {
        SubtreeSummary {
            alloc_bytes: self.alloc_bytes.load(Ordering::Relaxed),
            logical_bytes: self.logical_bytes.load(Ordering::Relaxed),
            private_bytes_estimate: self.private_bytes_estimate.load(Ordering::Relaxed),
            file_count: self.file_count.load(Ordering::Relaxed),
            dir_count: self.dir_count.load(Ordering::Relaxed),
            hardlinks_deduped: self.hardlinks_deduped.load(Ordering::Relaxed),
            clone_shared_files: self.clone_shared_files.load(Ordering::Relaxed),
            dataless_skipped: self.dataless_skipped.load(Ordering::Relaxed),
            sync_roots_skipped: self.sync_roots_skipped.load(Ordering::Relaxed),
            permission_denied: self.permission_denied.load(Ordering::Relaxed),
            mountpoints_pruned: self.mountpoints_pruned.load(Ordering::Relaxed),
            errors: self.errors.load(Ordering::Relaxed),
        }
    }
}

struct SummaryScanCtx<'a> {
    root: &'a VerifiedRootDir,
    gate: &'a SafetyGate,
    cancel: &'a AtomicBool,
    hardlinks: ShardedKeySet,
    priv_probes: AtomicU64,
    totals: AtomicSummary,
    progress: ProgressTracker<'a>,
}

/// Compute a parallel, APFS-accurate [`SubtreeSummary`] for everything beneath `root`.
///
/// - Uses `getattrlistbulk(2)` with 64 KiB thread-local buffers and `<= 8` simultaneously open `dirfd`s.
/// - Skips empty directories without opening them (`ATTR_DIR_ENTRYCOUNT == 0`).
/// - Deduplicates hardlinks (`link_count > 1`) via a zero-alloc-until-used 64-shard set.
/// - Activates the zero-allocation `fast_subtree` path whenever `gate.subtree_has_no_blocked_descendants` holds.
/// - Lazily queries `ATTR_CMNEXT_PRIVATESIZE` only for files flagged `EF_MAY_SHARE_BLOCKS`.
pub fn scan_subtree_summary(
    root: &VerifiedRootDir,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<SubtreeSummary, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let first_fd = openat_dir_beneath(root.as_fd(), Path::new("."))?;
    scan_subtree_summary_from_fd(
        root,
        PathBuf::new(),
        root.canonical(),
        first_fd,
        gate,
        cancel,
        progress,
    )
}

/// Compute a parallel, APFS-accurate [`SubtreeSummary`] for a child directory `child_rel`
/// anchored beneath an already-verified `parent_root`, avoiding redundant `VerifiedRootDir::open`
/// (`fstatfs`, `F_GETPATH`, `getattrlist(VOL_CAPABILITIES)`) calls per child.
///
/// When already executing inside [`scan_pool`], runs `rayon::scope` directly without nested
/// `ThreadPool::install()`. Leaf directories (no non-empty child subdirs) complete inline with
/// zero Rayon scope or sharded-set overhead.
pub fn scan_subtree_summary_beneath(
    parent_root: &VerifiedRootDir,
    child_rel: &Path,
    child_canon: &CanonicalPath,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<SubtreeSummary, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    // Pure-memory pre-check against signed bundle interiors and hard-blocked subtrees.
    if has_signed_bundle_ancestor(child_canon.as_path())
        || gate.denylist().is_subtree_blocked(child_canon)
    {
        return Ok(SubtreeSummary::default());
    }

    let first_fd = match openat_dir_beneath(parent_root.as_fd(), child_rel) {
        Ok(fd) => fd,
        Err(e) => {
            let mut summary = SubtreeSummary::default();
            if is_perm_errno(e.raw_os_error()) {
                summary.permission_denied = 1;
            } else {
                summary.errors = 1;
            }
            return Ok(summary);
        }
    };

    // Single descriptor-anchored stat check verifying no mount crossing, SSV, dataless,
    // protected BSD flags, or pinned protected inode at the child boundary.
    let st = match fstat_fd_realdev(first_fd.as_handle()) {
        Ok(st) => st,
        Err(e) => {
            let mut summary = SubtreeSummary::default();
            if is_perm_errno(e.raw_os_error()) {
                summary.permission_denied = 1;
            } else {
                summary.errors = 1;
            }
            return Ok(summary);
        }
    };

    if st.real_dev != parent_root.real_dev() || gate.is_ssv_dev(st.real_dev) {
        return Ok(SubtreeSummary {
            mountpoints_pruned: 1,
            ..SubtreeSummary::default()
        });
    }
    if st.is_dataless() {
        return Ok(SubtreeSummary {
            dataless_skipped: 1,
            ..SubtreeSummary::default()
        });
    }
    if (st.flags & (SF_FIRMLINK | SF_RESTRICTED | UF_DATAVAULT)) != 0
        || gate.is_pinned_subtree_inode(st.real_dev, st.ino)
    {
        return Ok(SubtreeSummary::default());
    }

    scan_subtree_summary_from_fd(
        parent_root,
        child_rel.to_path_buf(),
        child_canon,
        first_fd,
        gate,
        cancel,
        progress,
    )
}

fn scan_subtree_summary_from_fd(
    root: &VerifiedRootDir,
    start_rel: PathBuf,
    start_canon: &CanonicalPath,
    first_fd: DirHandle,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<SubtreeSummary, CoreError> {
    let start_is_bundle = start_canon
        .as_path()
        .file_name()
        .is_some_and(is_signed_bundle_dir_name);
    let fast_subtree = !start_is_bundle && gate.subtree_has_no_blocked_descendants(start_canon);
    let initial_canon = if fast_subtree {
        None
    } else {
        Some(start_canon.clone())
    };

    let ctx = SummaryScanCtx {
        root,
        gate,
        cancel,
        hardlinks: ShardedKeySet::new(),
        priv_probes: AtomicU64::new(0),
        totals: AtomicSummary::new(),
        progress: ProgressTracker::new(progress),
    };

    // Drain the initial directory inline first: if it has zero non-empty child dirs (common for
    // thousands of leaf cache folders in `bun-cache` / `go-build` / `$TMPDIR`), skip Rayon scope!
    let (local, child_dirs, entries_seen, symlinks) = drain_summary_dir_fd(
        first_fd,
        &start_rel,
        initial_canon.as_ref(),
        start_is_bundle,
        &ctx,
    );

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    if child_dirs.is_empty() {
        ctx.progress.record_dir_batch_lazy(
            entries_seen,
            1,
            local.alloc_bytes,
            local.logical_bytes,
            local.permission_denied,
            local.dataless_skipped,
            local.sync_roots_skipped,
            symlinks,
            || start_canon.as_path().to_path_buf(),
        );
        ctx.progress.finish(Some(start_canon.as_path()));
        return Ok(local);
    }

    ctx.totals.add_local(&local);
    ctx.progress.record_dir_batch_lazy(
        entries_seen,
        1,
        local.alloc_bytes,
        local.logical_bytes,
        local.permission_denied,
        local.dataless_skipped,
        local.sync_roots_skipped,
        symlinks,
        || start_canon.as_path().to_path_buf(),
    );

    let ctx_ref = &ctx;
    run_in_scan_pool(|| {
        rayon::scope(|scope| {
            let mut iter = child_dirs.into_iter();
            if let Some((first_rel, first_canon, first_bundle)) = iter.next() {
                for (rel, canon, is_bundle) in iter {
                    scope.spawn(move |s| {
                        process_summary_dir(s, ctx_ref, rel, canon, is_bundle);
                    });
                }
                process_summary_dir(scope, ctx_ref, first_rel, first_canon, first_bundle);
            }
        });
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    ctx.progress.finish(Some(start_canon.as_path()));
    Ok(ctx.totals.snapshot())
}

type ChildDirTask = (PathBuf, Option<CanonicalPath>, bool);

fn drain_summary_dir_fd(
    dirfd: DirHandle,
    cur_rel: &Path,
    cur_canon: Option<&CanonicalPath>,
    cur_is_bundle: bool,
    ctx: &SummaryScanCtx<'_>,
) -> (SubtreeSummary, Vec<ChildDirTask>, u64, u64) {
    let mut local = SubtreeSummary::default();
    let mut symlinks = 0u64;
    let mut entries_seen = 0u64;
    let mut child_dirs: Vec<ChildDirTask> = Vec::new();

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

                if let Some(err_code) = entry.entry_error {
                    if is_perm_errno(Some(err_code)) {
                        local.permission_denied += 1;
                    } else {
                        local.errors += 1;
                    }
                    return ControlFlow::Continue(());
                }

                match entry.obj_type {
                    ObjType::Directory => {
                        match classify_dir_entry(
                            &entry,
                            cur_canon,
                            cur_is_bundle,
                            ctx.root,
                            ctx.gate,
                        ) {
                            DirPruneDecision::Descend {
                                canon: next_canon,
                                is_bundle_root,
                            } => {
                                local.dir_count += 1;
                                let next_rel = if cur_rel.as_os_str().is_empty() {
                                    PathBuf::from(entry.name)
                                } else {
                                    cur_rel.join(entry.name)
                                };
                                child_dirs.push((next_rel, next_canon, is_bundle_root));
                            }
                            DirPruneDecision::EmptyDir => {
                                local.dir_count += 1;
                            }
                            DirPruneDecision::MountPoint => {
                                local.mountpoints_pruned += 1;
                            }
                            DirPruneDecision::Dataless => {
                                local.dataless_skipped += 1;
                            }
                            DirPruneDecision::SyncRoot => {
                                local.sync_roots_skipped += 1;
                            }
                            DirPruneDecision::Pruned => {}
                        }
                    }
                    ObjType::Regular => {
                        if entry.is_dataless() {
                            local.dataless_skipped += 1;
                            return ControlFlow::Continue(());
                        }
                        if entry.real_dev != ctx.root.real_dev() {
                            local.mountpoints_pruned += 1;
                            return ControlFlow::Continue(());
                        }
                        if entry.link_count > 1
                            && !ctx.hardlinks.insert_if_new(entry.real_dev, entry.file_id)
                        {
                            local.hardlinks_deduped += 1;
                            return ControlFlow::Continue(());
                        }
                        local.file_count += 1;
                        local.alloc_bytes = local.alloc_bytes.saturating_add(entry.alloc_size);
                        local.logical_bytes =
                            local.logical_bytes.saturating_add(entry.total_size);

                        if entry.shares_all_blocks() {
                            // Pure APFS full clone (`EF_SHARES_ALL_BLOCKS`): shares 100% of its
                            // extents, so single-file private size is 0 with zero extra syscalls.
                            local.clone_shared_files += 1;
                        } else if entry.may_share_blocks() {
                            // Partial CoW clone (`EF_MAY_SHARE_BLOCKS && !EF_SHARES_ALL_BLOCKS`):
                            // probe up to `MAX_PRIVATE_SIZE_PROBES_PER_SCAN` times per scan to
                            // avoid syscall storms; beyond cap, keep upper-bound `alloc_size`.
                            local.clone_shared_files += 1;
                            let priv_bytes = if ctx.priv_probes.fetch_add(1, Ordering::Relaxed)
                                < MAX_PRIVATE_SIZE_PROBES_PER_SCAN
                            {
                                getattrlistat_private_size(dirfd.as_handle(), entry.name)
                                    .unwrap_or(entry.alloc_size)
                            } else {
                                entry.alloc_size
                            };
                            local.private_bytes_estimate =
                                local.private_bytes_estimate.saturating_add(priv_bytes);
                        } else {
                            local.private_bytes_estimate = local
                                .private_bytes_estimate
                                .saturating_add(entry.alloc_size);
                        }
                    }
                    ObjType::Symlink => {
                        symlinks += 1;
                    }
                    _ => {}
                }

                ControlFlow::Continue(())
            });

            match batch {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) => {
                    if is_perm_errno(e.raw_os_error()) {
                        local.permission_denied += 1;
                    } else {
                        local.errors += 1;
                    }
                    break;
                }
            }
        }
    });

    // `dirfd` drops here, immediately releasing the FD before any child tasks are spawned.
    drop(dirfd);
    (local, child_dirs, entries_seen, symlinks)
}

fn process_summary_dir<'scope, 'ctx: 'scope>(
    scope: &rayon::Scope<'scope>,
    ctx: &'ctx SummaryScanCtx<'ctx>,
    mut cur_rel: PathBuf,
    mut cur_canon: Option<CanonicalPath>,
    mut cur_is_bundle: bool,
) {
    // Iterative tail-loop avoids thread stack growth on deeply nested directory trees.
    loop {
        if ctx.cancel.load(Ordering::Relaxed) {
            return;
        }

        let open_rel = if cur_rel.as_os_str().is_empty() {
            Path::new(".")
        } else {
            cur_rel.as_path()
        };

        let dirfd = match openat_dir_beneath(ctx.root.as_fd(), open_rel) {
            Ok(fd) => fd,
            Err(e) => {
                if is_perm_errno(e.raw_os_error()) {
                    ctx.totals.permission_denied.fetch_add(1, Ordering::Relaxed);
                } else {
                    ctx.totals.errors.fetch_add(1, Ordering::Relaxed);
                }
                return;
            }
        };

        let (local, child_dirs, entries_seen, symlinks) =
            drain_summary_dir_fd(dirfd, &cur_rel, cur_canon.as_ref(), cur_is_bundle, ctx);

        ctx.totals.add_local(&local);
        ctx.progress.record_dir_batch_lazy(
            entries_seen,
            1,
            local.alloc_bytes,
            local.logical_bytes,
            local.permission_denied,
            local.dataless_skipped,
            local.sync_roots_skipped,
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
            return;
        };
        for (rel, canon, is_bundle) in iter {
            scope.spawn(move |s| {
                process_summary_dir(s, ctx, rel, canon, is_bundle);
            });
        }
        cur_rel = first_rel;
        cur_canon = first_canon;
        cur_is_bundle = first_bundle;
    }
}

/// Enumerate direct child [`ScanEntry`] items immediately beneath `root` using `getattrlistbulk(2)`.
///
/// Ideal for targeted allowlist rules (e.g. `~/Library/Caches/*`, `DerivedData/*`, `$TMPDIR`,
/// `/private/tmp`, `~/Library/LaunchAgents`, `~/.Trash`) where each top-level child becomes an
/// individually inspectable and authorizable candidate.
pub fn scan_dir_entries_for_target(
    root: &VerifiedRootDir,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<Vec<ScanEntry>, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let dirfd = openat_dir_beneath(root.as_fd(), Path::new("."))?;
    let tracker = ProgressTracker::new(progress);
    let mut entries = Vec::new();
    let mut seen_count = 0u64;
    let mut alloc_total = 0u64;
    let mut logical_total = 0u64;
    let mut perm_denied = 0u64;
    let mut dataless = 0u64;
    let mut sync_roots = 0u64;
    let mut symlinks = 0u64;

    let root_is_bundle = root
        .canonical()
        .as_path()
        .file_name()
        .is_some_and(is_signed_bundle_dir_name);
    let root_canon_opt = if !root_is_bundle && gate.subtree_has_no_blocked_descendants(root.canonical())
    {
        None
    } else {
        Some(root.canonical())
    };

    with_tls_bulk_buf(|buf| -> Result<(), CoreError> {
        loop {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let n = read_dir_bulk_while(dirfd.as_handle(), buf, |entry| {
                if cancel.load(Ordering::Relaxed) {
                    return ControlFlow::Break(());
                }
                seen_count += 1;

                if let Some(err_code) = entry.entry_error {
                    if is_perm_errno(Some(err_code)) {
                        perm_denied += 1;
                    }
                    return ControlFlow::Continue(());
                }

                // Enforce mount boundary, dataless, and sync-root guards up front.
                if entry.real_dev != root.real_dev()
                    || entry.is_mount_point()
                    || entry.is_automount_trigger()
                {
                    return ControlFlow::Continue(());
                }
                if entry.is_dataless() {
                    dataless += 1;
                    return ControlFlow::Continue(());
                }
                if entry.is_sync_root() {
                    sync_roots += 1;
                    return ControlFlow::Continue(());
                }

                let Ok(rel) = RelativeNoDotDot::single(entry.name) else {
                    return ControlFlow::Continue(());
                };

                if entry.is_dir()
                    && matches!(
                        classify_dir_entry(&entry, root_canon_opt, root_is_bundle, root, gate),
                        DirPruneDecision::MountPoint
                            | DirPruneDecision::Dataless
                            | DirPruneDecision::SyncRoot
                            | DirPruneDecision::Pruned
                    )
                {
                    return ControlFlow::Continue(());
                }

                if entry.is_symlink() {
                    symlinks += 1;
                } else if entry.is_file() {
                    alloc_total = alloc_total.saturating_add(entry.alloc_size);
                    logical_total = logical_total.saturating_add(entry.total_size);
                }

                entries.push(ScanEntry::from_bulk(rel, &entry, None, None));
                ControlFlow::Continue(())
            })?;

            if n == 0 {
                break;
            }
        }
        Ok(())
    })?;

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    tracker.record_dir_batch_lazy(
        seen_count,
        1,
        alloc_total,
        logical_total,
        perm_denied,
        dataless,
        sync_roots,
        symlinks,
        || root.canonical().as_path().to_path_buf(),
    );
    tracker.finish(Some(root.canonical().as_path()));

    Ok(entries)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use ocu_safety::{AllowlistScope, PolicyRoots, RunningProcessSnapshot};
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::symlink;

    #[test]
    fn test_scan_subtree_summary_hardlinks_empty_dirs_and_cancel() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let cache = home.join("Library/Caches/TestApp");
        fs::create_dir_all(cache.join("empty_a")).unwrap();
        fs::create_dir_all(cache.join("nested/deep")).unwrap();

        let f1 = cache.join("a.bin");
        let mut fh = File::create(&f1).unwrap();
        fh.write_all(&vec![0x55u8; 8192]).unwrap();
        fh.sync_all().unwrap();
        drop(fh);

        // Hardlink inside nested dir -> should be deduplicated.
        fs::hard_link(&f1, cache.join("nested/a_hardlink.bin")).unwrap();

        let f2 = cache.join("nested/deep/b.bin");
        fs::write(&f2, vec![0x77u8; 4096]).unwrap();

        // Symlink to outside -> never followed.
        symlink(Path::new("/System"), cache.join("sys_link")).unwrap();

        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        let verified = VerifiedRootDir::open(&cache, AllowlistScope::CacheOrLog, &gate).unwrap();

        let (tx, rx) = crossbeam_channel::bounded(16);
        let cancel = AtomicBool::new(false);
        let summary = scan_subtree_summary(&verified, &gate, &cancel, Some(&tx)).unwrap();

        assert_eq!(summary.file_count, 2, "hardlink must be deduplicated");
        assert_eq!(summary.hardlinks_deduped, 1);
        assert_eq!(summary.dir_count, 3, "empty_a, nested, nested/deep");
        assert_eq!(summary.logical_bytes, 8192 + 4096);
        assert!(summary.alloc_bytes >= 8192 + 4096);
        assert!(rx.try_recv().is_ok(), "final progress should be emitted");

        // Direct entries enumeration returns top-level items (empty_a, nested, a.bin, sys_link).
        let direct = scan_dir_entries_for_target(&verified, &gate, &cancel, None).unwrap();
        assert_eq!(direct.len(), 4);

        // Cancellation returns CoreError::Cancelled immediately.
        cancel.store(true, Ordering::Relaxed);
        let res = scan_subtree_summary(&verified, &gate, &cancel, None);
        assert!(matches!(res, Err(CoreError::Cancelled)));
    }

    #[test]
    fn test_scan_subtree_summary_beneath_matches_full_and_prunes_protected() {
        let tmp = tempfile::tempdir().unwrap();
        let home = fs::canonicalize(tmp.path()).unwrap();
        let caches_root = home.join("Library/Caches");
        let clean_child = caches_root.join("com.example.clean");
        let guarded_child = caches_root.join("com.example.guarded");
        let protected_sub = guarded_child.join("keep_me");
        let leaf_child = caches_root.join("com.example.leaf");

        fs::create_dir_all(clean_child.join("sub/empty")).unwrap();
        fs::create_dir_all(&protected_sub).unwrap();
        fs::create_dir_all(&leaf_child).unwrap();

        fs::write(clean_child.join("a.bin"), vec![0x11u8; 8192]).unwrap();
        fs::write(clean_child.join("sub/b.bin"), vec![0x22u8; 4096]).unwrap();
        fs::hard_link(clean_child.join("a.bin"), clean_child.join("sub/a_hl.bin")).unwrap();
        symlink(Path::new("/System"), clean_child.join("sys_link")).unwrap();

        fs::write(guarded_child.join("ok.bin"), vec![0x33u8; 4096]).unwrap();
        fs::write(protected_sub.join("secret.bin"), vec![0x44u8; 16_384]).unwrap();

        fs::write(leaf_child.join("only.bin"), vec![0x55u8; 4096]).unwrap();

        let roots = PolicyRoots::for_sandbox(&home, vec![protected_sub.clone()]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        let parent_verified =
            VerifiedRootDir::open(&caches_root, AllowlistScope::CacheOrLog, &gate).unwrap();
        let cancel = AtomicBool::new(false);

        // 1. Clean child (fast_subtree == true) produces identical results via both APIs.
        let clean_canon = parent_verified
            .canonical()
            .join_single(OsStr::new("com.example.clean"))
            .unwrap();
        assert!(gate.subtree_has_no_blocked_descendants(&clean_canon));
        let clean_direct_root =
            VerifiedRootDir::open(&clean_child, AllowlistScope::CacheOrLog, &gate).unwrap();
        let s_direct = scan_subtree_summary(&clean_direct_root, &gate, &cancel, None).unwrap();
        let s_beneath = scan_subtree_summary_beneath(
            &parent_verified,
            Path::new("com.example.clean"),
            &clean_canon,
            &gate,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(s_beneath.file_count, s_direct.file_count);
        assert_eq!(s_beneath.dir_count, s_direct.dir_count);
        assert_eq!(s_beneath.alloc_bytes, s_direct.alloc_bytes);
        assert_eq!(s_beneath.logical_bytes, s_direct.logical_bytes);
        assert_eq!(s_beneath.hardlinks_deduped, 1);

        // 2. Guarded child (contains extra_protected subdir -> fast_subtree == false) MUST prune `keep_me`.
        let guarded_canon = parent_verified
            .canonical()
            .join_single(OsStr::new("com.example.guarded"))
            .unwrap();
        assert!(!gate.subtree_has_no_blocked_descendants(&guarded_canon));
        let s_guarded = scan_subtree_summary_beneath(
            &parent_verified,
            Path::new("com.example.guarded"),
            &guarded_canon,
            &gate,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(s_guarded.file_count, 1, "extra_protected subdir must be pruned");
        assert_eq!(s_guarded.logical_bytes, 4096);

        // 3. Leaf child exercises the zero-Rayon-scope inline fast path.
        let leaf_canon = parent_verified
            .canonical()
            .join_single(OsStr::new("com.example.leaf"))
            .unwrap();
        let s_leaf = scan_subtree_summary_beneath(
            &parent_verified,
            Path::new("com.example.leaf"),
            &leaf_canon,
            &gate,
            &cancel,
            None,
        )
        .unwrap();
        assert_eq!(s_leaf.file_count, 1);
        assert_eq!(s_leaf.logical_bytes, 4096);

        // 4. Calling `scan_subtree_summary_beneath` from INSIDE `scan_pool()` works without deadlock/nesting.
        let nested_res = scan_pool().install(|| {
            scan_subtree_summary_beneath(
                &parent_verified,
                Path::new("com.example.clean"),
                &clean_canon,
                &gate,
                &cancel,
                None,
            )
            .unwrap()
        });
        assert_eq!(nested_res.alloc_bytes, s_direct.alloc_bytes);
    }
}
