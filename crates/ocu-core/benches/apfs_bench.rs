#![forbid(unsafe_code)]

use criterion::{Criterion, criterion_group, criterion_main};
use ocu_core::analyzer::{
    FileCandidate, LargeFileQuery, TopKHeap, analyze_disk, find_large_old_files,
};
use ocu_core::scanner::{scan_subtree_summary, scan_subtree_summary_beneath};
use ocu_safety::{AllowlistScope, PolicyRoots, RunningProcessSnapshot, SafetyGate, VerifiedRootDir};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::hint::black_box;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use tempfile::TempDir;

struct SyntheticApfsFixture {
    _tmp: TempDir,
    home: PathBuf,
    scan_root: PathBuf,
}

impl SyntheticApfsFixture {
    fn build(num_dirs: usize, files_per_dir: usize, empty_dirs: usize) -> Self {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let scan_root = home.join("Library/Caches/BenchTree");
        fs::create_dir_all(&scan_root).unwrap();

        let payload = [0xABu8; 4096];
        for d in 0..num_dirs {
            let dir = scan_root.join(format!("d_{d:04}"));
            fs::create_dir_all(&dir).unwrap();
            for f in 0..files_per_dir {
                let p = dir.join(format!("file_{f:03}.dat"));
                let mut fh = File::create(&p).unwrap();
                fh.write_all(&payload).unwrap();
            }
            if d % 20 == 0 && files_per_dir > 0 {
                let src = dir.join("file_000.dat");
                let _ = fs::hard_link(&src, dir.join("hardlink_000.dat"));
                #[cfg(unix)]
                let _ = symlink(&src, dir.join("symlink_000.dat"));
            }
        }
        for e in 0..empty_dirs {
            fs::create_dir_all(scan_root.join(format!("empty_{e:04}"))).unwrap();
        }

        Self {
            _tmp: tmp,
            home,
            scan_root,
        }
    }
}

fn std_walk_lstat(root: &Path) -> (u64, u64) {
    let mut stack = vec![root.to_path_buf()];
    let mut files = 0u64;
    let mut bytes = 0u64;
    while let Some(dir) = stack.pop() {
        let Ok(rd) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in rd.flatten() {
            let p = entry.path();
            let Ok(meta) = fs::symlink_metadata(&p) else {
                continue;
            };
            if meta.is_dir() {
                stack.push(p);
            } else if meta.is_file() {
                files += 1;
                bytes += meta.len();
            }
        }
    }
    (files, bytes)
}

fn bench_apfs_scan(c: &mut Criterion) {
    // 200 dirs * 100 files = 20,000 files + 200 empty dirs + hardlinks + symlinks.
    let fixture = SyntheticApfsFixture::build(200, 100, 200);
    let roots = PolicyRoots::for_sandbox(&fixture.home, vec![]).unwrap();
    let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();
    let verified =
        VerifiedRootDir::open(&fixture.scan_root, AllowlistScope::CacheOrLog, &gate).unwrap();
    let cancel = AtomicBool::new(false);

    let caches_parent = fixture.home.join("Library/Caches");
    let parent_verified =
        VerifiedRootDir::open(&caches_parent, AllowlistScope::CacheOrLog, &gate).unwrap();
    let child_canon = parent_verified
        .canonical()
        .join_single(OsStr::new("BenchTree"))
        .unwrap();

    // Non-fast-subtree gate (injecting one `extra_protected` leaf beneath BenchTree) for comparison.
    let guarded_roots = PolicyRoots::for_sandbox(
        &fixture.home,
        vec![fixture.scan_root.join("__nonexistent_extra_protected__")],
    )
    .unwrap();
    let guarded_gate =
        SafetyGate::with_processes(guarded_roots, RunningProcessSnapshot::empty()).unwrap();
    let guarded_verified =
        VerifiedRootDir::open(&fixture.scan_root, AllowlistScope::CacheOrLog, &guarded_gate)
            .unwrap();

    let mut group = c.benchmark_group("apfs_traversal_20k");
    group.sample_size(10);

    group.bench_function("getattrlistbulk_rayon_fast_subtree", |b| {
        b.iter(|| {
            let summary = scan_subtree_summary(&verified, &gate, &cancel, None).unwrap();
            black_box(summary.alloc_bytes)
        });
    });

    group.bench_function("getattrlistbulk_rayon_guarded", |b| {
        b.iter(|| {
            let summary =
                scan_subtree_summary(&guarded_verified, &guarded_gate, &cancel, None).unwrap();
            black_box(summary.alloc_bytes)
        });
    });

    group.bench_function("scan_subtree_summary_beneath", |b| {
        b.iter(|| {
            let summary = scan_subtree_summary_beneath(
                &parent_verified,
                Path::new("BenchTree"),
                &child_canon,
                &gate,
                &cancel,
                None,
            )
            .unwrap();
            black_box(summary.alloc_bytes)
        });
    });

    group.bench_function("std_readdir_lstat", |b| {
        b.iter(|| black_box(std_walk_lstat(&fixture.scan_root)));
    });

    group.bench_function("analyze_disk_arena", |b| {
        b.iter(|| {
            let tree = analyze_disk(&verified, &gate, &cancel, None).unwrap();
            black_box(tree.root().alloc_bytes)
        });
    });

    let query = LargeFileQuery {
        min_bytes: 1,
        older_than_days: None,
        limit: 200,
    };
    group.bench_function("find_large_old_top200", |b| {
        b.iter(|| {
            let top = find_large_old_files(&verified, &gate, &query, &cancel, None).unwrap();
            black_box(top.len())
        });
    });

    group.finish();
}

fn bench_hashing_and_topk(c: &mut Criterion) {
    let data = vec![0x5Au8; 1024 * 1024]; // 1 MiB synthetic payload

    let mut group = c.benchmark_group("dupes_and_topk");
    group.bench_function("blake3_partial_8kib_of_1mib", |b| {
        b.iter(|| {
            let mut h = blake3::Hasher::new();
            h.update(black_box(&data[..4096]));
            h.update(black_box(&data[data.len() - 4096..]));
            black_box(h.finalize())
        });
    });

    group.bench_function("blake3_full_1mib", |b| {
        b.iter(|| {
            let mut h = blake3::Hasher::new();
            h.update(black_box(&data));
            black_box(h.finalize())
        });
    });

    let samples: Vec<FileCandidate> = (0..10_000u64)
        .map(|i| FileCandidate {
            path: PathBuf::from(format!("/tmp/f_{i}")),
            alloc_bytes: (i.wrapping_mul(2_654_435_761)) & 0xFFFF_FFFF,
            logical_bytes: i,
            mtime_secs: 1_700_000_000 + (i as i64),
            real_dev: 1,
            ino: i,
            nlink: 1,
            ext_flags: 0,
        })
        .collect();

    group.bench_function("topk_heap_200_from_10k", |b| {
        b.iter(|| {
            let mut heap = TopKHeap::new(200);
            for s in &samples {
                if heap.would_accept(s.alloc_bytes, s.mtime_secs) {
                    heap.push(s.clone());
                }
            }
            black_box(heap.into_sorted_desc().len())
        });
    });

    group.finish();
}

criterion_group!(benches, bench_apfs_scan, bench_hashing_and_topk);
criterion_main!(benches);
