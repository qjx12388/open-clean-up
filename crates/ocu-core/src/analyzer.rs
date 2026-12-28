//! Space-Lens-style APFS disk tree analyzer (compact directory arena, zero per-file paths
//! retained) and O(K * threads)-RAM bounded min-heap Top-K large/old file finder.

use crate::CoreError;
use crate::scanner::{
    DirPruneDecision, ProgressTracker, ShardedKeySet, SubtreeSummary, classify_dir_entry,
    is_perm_errno, is_signed_bundle_dir_name, run_in_scan_pool, with_tls_bulk_buf,
};
use crossbeam_channel::Sender;
use ocu_safety::{CanonicalPath, SafetyGate, VerifiedRootDir};
use ocu_sys::bulk::{ObjType, read_dir_bulk_while};
use ocu_sys::fs_ops::openat_dir_beneath;
use serde::{Deserialize, Serialize};
use std::cmp::{Ordering as CmpOrdering, Reverse};
use std::collections::BinaryHeap;
use std::ops::ControlFlow;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// Compact arena node representing a single directory in [`DiskTree`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirNode {
    pub id: u32,
    pub parent: Option<u32>,
    pub name: String,
    /// Recursive physical allocated bytes (rolled up after scan).
    pub alloc_bytes: u64,
    /// Recursive logical bytes (rolled up after scan).
    pub logical_bytes: u64,
    /// Recursive regular file count (hardlink-deduplicated).
    pub file_count: u64,
    /// Recursive subdirectory count.
    pub dir_count: u64,
    pub children: Vec<u32>,
}

/// Complete disk usage tree for interactive Space-Lens / DaisyDisk drill-down.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskTree {
    pub root_path: PathBuf,
    pub nodes: Vec<DirNode>,
    pub summary: SubtreeSummary,
    pub elapsed_ms: u64,
}

impl DiskTree {
    /// Return the root directory node (`id == 0`).
    pub fn root(&self) -> &DirNode {
        &self.nodes[0]
    }

    /// Look up a node by arena ID.
    pub fn node(&self, id: u32) -> Option<&DirNode> {
        self.nodes.get(id as usize)
    }

    /// Return immediate children of `id` sorted descending by `alloc_bytes` (tie-break by `name`).
    pub fn children_sorted(&self, id: u32) -> Vec<&DirNode> {
        let Some(node) = self.node(id) else {
            return Vec::new();
        };
        let mut kids: Vec<&DirNode> = node
            .children
            .iter()
            .filter_map(|&cid| self.nodes.get(cid as usize))
            .collect();
        kids.sort_by(|a, b| {
            b.alloc_bytes
                .cmp(&a.alloc_bytes)
                .then_with(|| a.name.cmp(&b.name))
        });
        kids
    }

    /// Reconstruct the canonical filesystem path for `id` by walking `parent` pointers.
    pub fn full_path(&self, id: u32) -> PathBuf {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = id;
        while let Some(node) = self.nodes.get(cur as usize) {
            if let Some(p) = node.parent {
                parts.push(&node.name);
                cur = p;
            } else {
                break;
            }
        }
        let mut path = self.root_path.clone();
        for seg in parts.into_iter().rev() {
            path.push(seg);
        }
        path
    }
}

struct ArenaState {
    nodes: Vec<DirNode>,
    summary: SubtreeSummary,
}

struct AnalyzeCtx<'a> {
    root: &'a VerifiedRootDir,
    gate: &'a SafetyGate,
    cancel: &'a AtomicBool,
    hardlinks: ShardedKeySet,
    arena: Mutex<ArenaState>,
    progress: ProgressTracker<'a>,
}

/// Build an arena-allocated [`DiskTree`] under `root` without retaining per-file paths in RAM.
pub fn analyze_disk(
    root: &VerifiedRootDir,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<crate::scanner::ScanProgress>>,
) -> Result<DiskTree, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let started = Instant::now();
    let root_name = root
        .canonical()
        .as_path()
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "/".to_string());

    let root_node = DirNode {
        id: 0,
        parent: None,
        name: root_name,
        alloc_bytes: 0,
        logical_bytes: 0,
        file_count: 0,
        dir_count: 0,
        children: Vec::new(),
    };

    let ctx = AnalyzeCtx {
        root,
        gate,
        cancel,
        hardlinks: ShardedKeySet::new(),
        arena: Mutex::new(ArenaState {
            nodes: vec![root_node],
            summary: SubtreeSummary::default(),
        }),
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

    run_in_scan_pool(|| {
        rayon::scope(|scope| {
            process_analyze_dir(scope, &ctx, 0, PathBuf::new(), initial_canon, root_is_bundle);
        });
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    ctx.progress.finish(Some(root.canonical().as_path()));

    let mut state = ctx.arena.into_inner().expect("arena mutex poisoned");
    rollup_tree_bottom_up(&mut state.nodes);

    Ok(DiskTree {
        root_path: root.canonical().as_path().to_path_buf(),
        nodes: state.nodes,
        summary: state.summary,
        elapsed_ms: started.elapsed().as_millis() as u64,
    })
}

struct ChildDirSpec {
    name: String,
    rel: PathBuf,
    canon: Option<CanonicalPath>,
    is_bundle: bool,
    is_empty: bool,
}

fn process_analyze_dir<'scope, 'ctx: 'scope>(
    scope: &rayon::Scope<'scope>,
    ctx: &'ctx AnalyzeCtx<'ctx>,
    mut my_id: u32,
    mut cur_rel: PathBuf,
    mut cur_canon: Option<CanonicalPath>,
    mut cur_is_bundle: bool,
) {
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
                if let Ok(mut arena) = ctx.arena.lock() {
                    if is_perm_errno(e.raw_os_error()) {
                        arena.summary.permission_denied += 1;
                    } else {
                        arena.summary.errors += 1;
                    }
                }
                return;
            }
        };

        let mut own_alloc = 0u64;
        let mut own_logical = 0u64;
        let mut own_files = 0u64;
        let mut own_empty_dirs = 0u64;
        let mut local_summary = SubtreeSummary::default();
        let mut symlinks = 0u64;
        let mut entries_seen = 0u64;
        let mut child_specs: Vec<ChildDirSpec> = Vec::new();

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
                            local_summary.permission_denied += 1;
                        } else {
                            local_summary.errors += 1;
                        }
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
                                    local_summary.dir_count += 1;
                                    let next_rel = if cur_rel.as_os_str().is_empty() {
                                        PathBuf::from(entry.name)
                                    } else {
                                        cur_rel.join(entry.name)
                                    };
                                    child_specs.push(ChildDirSpec {
                                        name: entry.name.to_string_lossy().into_owned(),
                                        rel: next_rel,
                                        canon: next_canon,
                                        is_bundle: is_bundle_root,
                                        is_empty: false,
                                    });
                                }
                                DirPruneDecision::EmptyDir => {
                                    local_summary.dir_count += 1;
                                    own_empty_dirs += 1;
                                    child_specs.push(ChildDirSpec {
                                        name: entry.name.to_string_lossy().into_owned(),
                                        rel: PathBuf::new(),
                                        canon: None,
                                        is_bundle: false,
                                        is_empty: true,
                                    });
                                }
                                DirPruneDecision::MountPoint => {
                                    local_summary.mountpoints_pruned += 1;
                                }
                                DirPruneDecision::Dataless => {
                                    local_summary.dataless_skipped += 1;
                                }
                                DirPruneDecision::SyncRoot => {
                                    local_summary.sync_roots_skipped += 1;
                                }
                                DirPruneDecision::Pruned => {}
                            }
                        }
                        ObjType::Regular => {
                            if entry.is_dataless() {
                                local_summary.dataless_skipped += 1;
                                return ControlFlow::Continue(());
                            }
                            if entry.real_dev != ctx.root.real_dev() {
                                local_summary.mountpoints_pruned += 1;
                                return ControlFlow::Continue(());
                            }
                            if entry.link_count > 1
                                && !ctx.hardlinks.insert_if_new(entry.real_dev, entry.file_id)
                            {
                                local_summary.hardlinks_deduped += 1;
                                return ControlFlow::Continue(());
                            }
                            own_files += 1;
                            own_alloc = own_alloc.saturating_add(entry.alloc_size);
                            own_logical = own_logical.saturating_add(entry.total_size);
                            local_summary.file_count += 1;
                            local_summary.alloc_bytes =
                                local_summary.alloc_bytes.saturating_add(entry.alloc_size);
                            local_summary.logical_bytes =
                                local_summary.logical_bytes.saturating_add(entry.total_size);
                            local_summary.private_bytes_estimate = local_summary
                                .private_bytes_estimate
                                .saturating_add(entry.alloc_size);
                            if entry.may_share_blocks() {
                                local_summary.clone_shared_files += 1;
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
                            local_summary.permission_denied += 1;
                        } else {
                            local_summary.errors += 1;
                        }
                        break;
                    }
                }
            }
        });

        drop(dirfd);

        // Single brief arena lock per directory (never per file).
        let mut to_descend: Vec<(u32, PathBuf, Option<CanonicalPath>, bool)> = Vec::new();
        if let Ok(mut arena) = ctx.arena.lock() {
            arena.summary.merge(&local_summary);
            let mut child_ids = Vec::with_capacity(child_specs.len());
            for spec in child_specs {
                let Ok(cid) = u32::try_from(arena.nodes.len()) else {
                    break;
                };
                arena.nodes.push(DirNode {
                    id: cid,
                    parent: Some(my_id),
                    name: spec.name,
                    alloc_bytes: 0,
                    logical_bytes: 0,
                    file_count: 0,
                    dir_count: 0,
                    children: Vec::new(),
                });
                child_ids.push(cid);
                if !spec.is_empty {
                    to_descend.push((cid, spec.rel, spec.canon, spec.is_bundle));
                }
            }
            let me = &mut arena.nodes[my_id as usize];
            me.alloc_bytes = own_alloc;
            me.logical_bytes = own_logical;
            me.file_count = own_files;
            me.dir_count = own_empty_dirs + (to_descend.len() as u64);
            me.children = child_ids;
        }

        ctx.progress.record_dir_batch_lazy(
            entries_seen,
            1,
            own_alloc,
            own_logical,
            local_summary.permission_denied,
            local_summary.dataless_skipped,
            local_summary.sync_roots_skipped,
            symlinks,
            || {
                if let Some(c) = &cur_canon {
                    c.as_path().to_path_buf()
                } else {
                    ctx.root.canonical().as_path().join(&cur_rel)
                }
            },
        );

        let mut iter = to_descend.into_iter();
        let Some((first_id, first_rel, first_canon, first_bundle)) = iter.next() else {
            return;
        };
        for (cid, rel, canon, is_bundle) in iter {
            scope.spawn(move |s| {
                process_analyze_dir(s, ctx, cid, rel, canon, is_bundle);
            });
        }
        my_id = first_id;
        cur_rel = first_rel;
        cur_canon = first_canon;
        cur_is_bundle = first_bundle;
    }
}

/// Propagate child directory totals up to parents in exact post-order (iterative, stack-safe).
fn rollup_tree_bottom_up(nodes: &mut [DirNode]) {
    if nodes.is_empty() {
        return;
    }
    let mut order: Vec<u32> = Vec::with_capacity(nodes.len());
    let mut stack: Vec<u32> = vec![0];
    while let Some(id) = stack.pop() {
        order.push(id);
        for &cid in &nodes[id as usize].children {
            stack.push(cid);
        }
    }
    for id in order.into_iter().rev() {
        let (parent, alloc, logical, files, dirs) = {
            let n = &nodes[id as usize];
            (
                n.parent,
                n.alloc_bytes,
                n.logical_bytes,
                n.file_count,
                n.dir_count,
            )
        };
        if let Some(pid) = parent {
            let p = &mut nodes[pid as usize];
            p.alloc_bytes = p.alloc_bytes.saturating_add(alloc);
            p.logical_bytes = p.logical_bytes.saturating_add(logical);
            p.file_count = p.file_count.saturating_add(files);
            p.dir_count = p.dir_count.saturating_add(dirs);
        }
    }
}

/// File entry returned by [`find_large_old_files`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileCandidate {
    pub path: PathBuf,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub mtime_secs: i64,
    pub real_dev: i32,
    pub ino: u64,
    pub nlink: u32,
    pub ext_flags: u64,
}

impl Ord for FileCandidate {
    fn cmp(&self, other: &Self) -> CmpOrdering {
        // Larger alloc_bytes ranks higher; older mtime ranks higher on tie.
        self.alloc_bytes
            .cmp(&other.alloc_bytes)
            .then_with(|| other.mtime_secs.cmp(&self.mtime_secs))
            .then_with(|| self.ino.cmp(&other.ino))
            .then_with(|| self.path.cmp(&other.path))
    }
}

impl PartialOrd for FileCandidate {
    fn partial_cmp(&self, other: &Self) -> Option<CmpOrdering> {
        Some(self.cmp(other))
    }
}

/// Filter parameters for [`find_large_old_files`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LargeFileQuery {
    pub min_bytes: u64,
    pub older_than_days: Option<u64>,
    pub limit: usize,
}

impl Default for LargeFileQuery {
    fn default() -> Self {
        Self {
            min_bytes: 100 * 1024 * 1024,
            older_than_days: None,
            limit: 200,
        }
    }
}

/// Bounded Top-K min-heap maintaining at most `limit` largest [`FileCandidate`]s.
pub struct TopKHeap {
    limit: usize,
    heap: BinaryHeap<Reverse<FileCandidate>>,
}

impl TopKHeap {
    pub fn new(limit: usize) -> Self {
        Self {
            limit,
            heap: BinaryHeap::with_capacity(limit.min(4096)),
        }
    }

    /// Cheap pre-check to avoid allocating a `PathBuf` when a file cannot enter the Top-K heap.
    #[inline]
    pub fn would_accept(&self, alloc_bytes: u64, mtime_secs: i64) -> bool {
        if self.limit == 0 {
            return false;
        }
        if self.heap.len() < self.limit {
            return true;
        }
        if let Some(Reverse(min)) = self.heap.peek() {
            alloc_bytes > min.alloc_bytes
                || (alloc_bytes == min.alloc_bytes && mtime_secs < min.mtime_secs)
        } else {
            true
        }
    }

    pub fn push(&mut self, cand: FileCandidate) {
        if self.limit == 0 {
            return;
        }
        if self.heap.len() < self.limit {
            self.heap.push(Reverse(cand));
        } else if let Some(mut min) = self.heap.peek_mut()
            && cand > min.0
        {
            *min = Reverse(cand);
        }
    }

    pub fn merge_from(&mut self, other: TopKHeap) {
        for Reverse(cand) in other.heap {
            self.push(cand);
        }
    }

    pub fn into_sorted_desc(self) -> Vec<FileCandidate> {
        let mut out: Vec<FileCandidate> = self.heap.into_iter().map(|Reverse(c)| c).collect();
        out.sort_by(|a, b| b.cmp(a));
        out
    }
}

struct TopKCtx<'a> {
    root: &'a VerifiedRootDir,
    gate: &'a SafetyGate,
    query: &'a LargeFileQuery,
    cutoff_secs: Option<i64>,
    cancel: &'a AtomicBool,
    hardlinks: ShardedKeySet,
    merged: Mutex<TopKHeap>,
    progress: ProgressTracker<'a>,
}

/// Find the Top-K largest (and optionally oldest) non-dataless regular files beneath `root`
/// in O(K * threads) RAM using per-task bounded min-heaps merged at the end.
pub fn find_large_old_files(
    root: &VerifiedRootDir,
    gate: &SafetyGate,
    query: &LargeFileQuery,
    cancel: &AtomicBool,
    progress: Option<&Sender<crate::scanner::ScanProgress>>,
) -> Result<Vec<FileCandidate>, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    if query.limit == 0 {
        return Ok(Vec::new());
    }

    let cutoff_secs = query.older_than_days.map(|days| {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        now.saturating_sub((days as i64).saturating_mul(86_400))
    });

    let ctx = TopKCtx {
        root,
        gate,
        query,
        cutoff_secs,
        cancel,
        hardlinks: ShardedKeySet::new(),
        merged: Mutex::new(TopKHeap::new(query.limit)),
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

    run_in_scan_pool(|| {
        rayon::scope(|scope| {
            process_topk_dir(scope, &ctx, PathBuf::new(), initial_canon, root_is_bundle);
        });
    });

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    ctx.progress.finish(Some(root.canonical().as_path()));
    let heap = ctx.merged.into_inner().expect("merged heap mutex poisoned");
    Ok(heap.into_sorted_desc())
}

fn process_topk_dir<'scope, 'ctx: 'scope>(
    scope: &rayon::Scope<'scope>,
    ctx: &'ctx TopKCtx<'ctx>,
    mut cur_rel: PathBuf,
    mut cur_canon: Option<CanonicalPath>,
    mut cur_is_bundle: bool,
) {
    let mut local_heap = TopKHeap::new(ctx.query.limit);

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
        let mut alloc_batch = 0u64;
        let mut logical_batch = 0u64;
        let mut dataless = 0u64;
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
                                DirPruneDecision::Dataless => dataless += 1,
                                DirPruneDecision::SyncRoot => sync_roots += 1,
                                _ => {}
                            }
                        }
                        ObjType::Regular => {
                            if entry.is_dataless() {
                                dataless += 1;
                                return ControlFlow::Continue(());
                            }
                            if entry.real_dev != ctx.root.real_dev() {
                                return ControlFlow::Continue(());
                            }
                            if entry.link_count > 1
                                && !ctx.hardlinks.insert_if_new(entry.real_dev, entry.file_id)
                            {
                                return ControlFlow::Continue(());
                            }
                            alloc_batch = alloc_batch.saturating_add(entry.alloc_size);
                            logical_batch = logical_batch.saturating_add(entry.total_size);

                            if entry.alloc_size >= ctx.query.min_bytes {
                                let age_ok = match ctx.cutoff_secs {
                                    Some(cutoff) => entry.mtime_secs <= cutoff,
                                    None => true,
                                };
                                if age_ok
                                    && local_heap.would_accept(entry.alloc_size, entry.mtime_secs)
                                {
                                    let path = if let Some(c) = &cur_canon {
                                        c.as_path().join(entry.name)
                                    } else if cur_rel.as_os_str().is_empty() {
                                        ctx.root.canonical().as_path().join(entry.name)
                                    } else {
                                        ctx.root
                                            .canonical()
                                            .as_path()
                                            .join(&cur_rel)
                                            .join(entry.name)
                                    };
                                    local_heap.push(FileCandidate {
                                        path,
                                        alloc_bytes: entry.alloc_size,
                                        logical_bytes: entry.total_size,
                                        mtime_secs: entry.mtime_secs,
                                        real_dev: entry.real_dev,
                                        ino: entry.file_id,
                                        nlink: entry.link_count,
                                        ext_flags: entry.ext_flags,
                                    });
                                }
                            }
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

        ctx.progress.record_dir_batch_lazy(
            entries_seen,
            1,
            alloc_batch,
            logical_batch,
            0,
            dataless,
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
                process_topk_dir(s, ctx, rel, canon, is_bundle);
            });
        }
        cur_rel = first_rel;
        cur_canon = first_canon;
        cur_is_bundle = first_bundle;
    }

    if !local_heap.heap.is_empty()
        && let Ok(mut guard) = ctx.merged.lock()
    {
        guard.merge_from(local_heap);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ocu_safety::{AllowlistScope, PolicyRoots, RunningProcessSnapshot};
    use std::fs::{self, File};
    use std::io::Write;

    #[test]
    fn test_analyze_disk_rollup_and_topk_heap() {
        let tmp = tempfile::tempdir().unwrap();
        let raw_home = fs::canonicalize(tmp.path()).unwrap();
        let roots = PolicyRoots::for_sandbox(&raw_home, vec![]).unwrap();
        let home = roots.home().to_path_buf();
        let root_dir = home.join("Workspace");
        fs::create_dir_all(root_dir.join("big/sub")).unwrap();
        fs::create_dir_all(root_dir.join("small")).unwrap();
        fs::create_dir_all(root_dir.join("empty")).unwrap();

        let write_sized = |p: PathBuf, len: usize| {
            let mut f = File::create(p).unwrap();
            f.write_all(&vec![0xCDu8; len]).unwrap();
            f.sync_all().unwrap();
        };

        write_sized(root_dir.join("big/sub/f1.bin"), 65_536);
        write_sized(root_dir.join("big/f2.bin"), 32_768);
        write_sized(root_dir.join("small/f3.bin"), 8_192);
        write_sized(root_dir.join("root.bin"), 16_384);

        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
        let verified =
            VerifiedRootDir::open(&root_dir, AllowlistScope::UserAnalysisRoot, &gate).unwrap();
        let cancel = AtomicBool::new(false);

        let tree = analyze_disk(&verified, &gate, &cancel, None).unwrap();
        assert_eq!(tree.root().file_count, 4);
        assert_eq!(tree.root().dir_count, 4); // big, big/sub, small, empty
        assert_eq!(
            tree.root().logical_bytes,
            65_536 + 32_768 + 8_192 + 16_384
        );

        let sorted = tree.children_sorted(0);
        assert_eq!(sorted[0].name, "big");
        assert_eq!(sorted[1].name, "small");
        assert_eq!(sorted[2].name, "empty");
        assert_eq!(tree.full_path(sorted[0].id), root_dir.join("big"));

        // Top-2 largest files
        let query = LargeFileQuery {
            min_bytes: 4_096,
            older_than_days: None,
            limit: 2,
        };
        let top = find_large_old_files(&verified, &gate, &query, &cancel, None).unwrap();
        assert_eq!(top.len(), 2);
        assert_eq!(top[0].logical_bytes, 65_536);
        assert_eq!(top[0].path, root_dir.join("big/sub/f1.bin"));
        assert_eq!(top[1].logical_bytes, 32_768);
        assert_eq!(top[1].path, root_dir.join("big/f2.bin"));
    }
}
