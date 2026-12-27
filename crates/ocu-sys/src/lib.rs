#![deny(unsafe_op_in_unsafe_fn)]

//! Isolated macOS/Darwin low-level syscall and Foundation FFI layer for `open-clean-up`.
//!
//! This is the ONLY crate in the workspace permitted to contain `unsafe` code.

pub mod bulk;
pub mod constants;
pub mod fs_ops;
pub mod iopolicy;
pub mod process;
pub mod snapshots;
pub mod trash;

use crate::constants::{
    AT_NODELETEBUSY, AT_REALDEV, AT_RESOLVE_BENEATH, AT_SYMLINK_NOFOLLOW, AT_SYMLINK_NOFOLLOW_ANY,
    AT_UNIQUE, O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW_ANY, O_RDONLY, O_RESOLVE_BENEATH,
};
use std::sync::OnceLock;
use thiserror::Error;

/// Unified error type returned by all `ocu-sys` operations.
#[derive(Debug, Error)]
pub enum SysError {
    #[error("{op} failed: {source}")]
    Io {
        op: &'static str,
        #[source]
        source: std::io::Error,
    },
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("path contains interior NUL byte")]
    NulByte,
    #[error("kernel response exceeded fixed buffer size")]
    BufferTooSmall,
    #[error("malformed getattrlistbulk record: {0}")]
    MalformedBulkRecord(&'static str),
    #[error("Foundation error: {0}")]
    Foundation(String),
    #[error("unsupported macOS feature: {0}")]
    Unsupported(&'static str),
}

impl SysError {
    pub(crate) fn last_os(op: &'static str) -> Self {
        Self::Io {
            op,
            source: std::io::Error::last_os_error(),
        }
    }

    /// Return the underlying Darwin `errno` when this error wraps an OS I/O error.
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io { source, .. } => source.raw_os_error(),
            _ => None,
        }
    }
}

/// Runtime-probed macOS kernel capability flags (e.g. macOS 15+ `O_RESOLVE_BENEATH` and `AT_*` flags).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacOsCaps {
    pub resolve_beneath: bool,
    pub nofollow_any: bool,
    pub at_realdev: bool,
    pub at_symlink_nofollow_any: bool,
    pub at_resolve_beneath: bool,
    pub at_nodeletebusy: bool,
    pub at_unique: bool,
}

static CAPS_CACHE: OnceLock<MacOsCaps> = OnceLock::new();

impl MacOsCaps {
    /// Probe kernel capabilities once (zero-mutation read-only probes) and cache the result.
    pub fn detect() -> &'static Self {
        CAPS_CACHE.get_or_init(Self::probe_uncached)
    }

    fn probe_uncached() -> Self {
        // Open read-only SSV `/System` directory to probe flag validation cleanly without mutations.
        // SAFETY: static C string literal.
        let dirfd = unsafe { libc::open(c"/System".as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if dirfd < 0 {
            return Self {
                resolve_beneath: false,
                nofollow_any: false,
                at_realdev: false,
                at_symlink_nofollow_any: false,
                at_resolve_beneath: false,
                at_nodeletebusy: false,
                at_unique: false,
            };
        }

        let probe_open_flag = |flag: libc::c_int| -> bool {
            // SAFETY: `dirfd` is valid; opening `.` read-only does not mutate anything.
            let fd = unsafe {
                libc::openat(
                    dirfd,
                    c".".as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | flag,
                )
            };
            if fd >= 0 {
                // SAFETY: freshly opened fd.
                unsafe { libc::close(fd) };
                true
            } else {
                std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
            }
        };

        let resolve_beneath = probe_open_flag(O_RESOLVE_BENEATH);
        let nofollow_any = probe_open_flag(O_NOFOLLOW_ANY);

        let at_realdev = {
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            // SAFETY: `dirfd` is valid and `st` is writable.
            let rc = unsafe {
                libc::fstatat(
                    dirfd,
                    c".".as_ptr(),
                    &mut st,
                    AT_SYMLINK_NOFOLLOW | AT_REALDEV,
                )
            };
            rc == 0
        };

        // Darwin XNU validates `unlinkat` flags before path lookup (returning EINVAL for unknown flags
        // and ENOENT/EROFS for valid flags against a nonexistent entry under read-only `/System`).
        let probe_unlink_flag = |flag: libc::c_int| -> bool {
            const NONEXISTENT: &std::ffi::CStr = c"__ocu_cap_probe_nonexistent_entry__";
            // SAFETY: read-only SSV directory and guaranteed nonexistent entry; never mutates.
            let rc = unsafe { libc::unlinkat(dirfd, NONEXISTENT.as_ptr(), flag) };
            rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
        };

        let at_symlink_nofollow_any = probe_unlink_flag(AT_SYMLINK_NOFOLLOW_ANY);
        let at_resolve_beneath = probe_unlink_flag(AT_RESOLVE_BENEATH);
        let at_nodeletebusy = probe_unlink_flag(AT_NODELETEBUSY);
        let at_unique = probe_unlink_flag(AT_UNIQUE);

        // SAFETY: `dirfd` was opened above and is owned by this function.
        unsafe { libc::close(dirfd) };

        Self {
            resolve_beneath,
            nofollow_any,
            at_realdev,
            at_symlink_nofollow_any,
            at_resolve_beneath,
            at_nodeletebusy,
            at_unique,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bulk::{BulkAttrBuffer, ObjType, getattrlistat_private_size, read_dir_bulk};
    use crate::fs_ops::{
        current_uid, fchmodat_user_write, fd_getpath, fstat_fd_realdev, fstatat_realdev,
        fstatfs_info, lstat_realdev, open_dir_nofollow_any, open_evtonly_nofollow,
        openat_dir_beneath, openat_file_nocache_nofollow, p_core_count, rename_excl, unlinkat_safe,
        volume_case_sensitive,
    };
    use crate::iopolicy::{disable_dataless_materialization, raise_nofile_limit};
    use crate::process::{has_open_fd_for_uid, list_running_process_paths};
    use crate::snapshots::{list_apfs_local_snapshots, probe_full_disk_access};
    use crate::trash::{trash_item, volume_available_important_bytes};
    use std::collections::HashMap;
    use std::ffi::{CString, OsStr, OsString};
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::fd::{AsFd, AsRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;
    use std::path::Path;

    unsafe extern "C" {
        fn clonefile(src: *const libc::c_char, dst: *const libc::c_char, flags: u32) -> libc::c_int;
    }

    #[test]
    fn test_iopolicy_and_nofile_and_caps() {
        disable_dataless_materialization().expect("setiopolicy_np should succeed");
        let cur = raise_nofile_limit(4096).expect("raise_nofile_limit should succeed");
        assert!(cur >= 256);

        let caps = MacOsCaps::detect();
        println!("Detected MacOsCaps: {caps:?}");
        assert!(caps.at_realdev);
        assert!(p_core_count() >= 1);
    }

    #[test]
    fn test_live_ssv_vs_data_realdev_and_firmlink_collapse() {
        let root_fd = open_dir_nofollow_any(Path::new("/")).expect("open /");
        let sys_fd = open_dir_nofollow_any(Path::new("/System")).expect("open /System");
        let data_fd = open_dir_nofollow_any(Path::new("/System/Volumes/Data"))
            .expect("open /System/Volumes/Data");
        let users_fd = open_dir_nofollow_any(Path::new("/Users")).expect("open /Users");
        let data_users_fd = open_dir_nofollow_any(Path::new("/System/Volumes/Data/Users"))
            .expect("open /System/Volumes/Data/Users");

        let root_st = fstat_fd_realdev(root_fd.as_fd()).expect("fstat_fd_realdev /");
        let sys_st = fstat_fd_realdev(sys_fd.as_fd()).expect("fstat_fd_realdev /System");
        let data_st =
            fstat_fd_realdev(data_fd.as_fd()).expect("fstat_fd_realdev /System/Volumes/Data");
        let users_st = fstat_fd_realdev(users_fd.as_fd()).expect("fstat_fd_realdev /Users");

        println!(
            "/ real_dev={:#x} synth={:#x}; /System real_dev={:#x}; /System/Volumes/Data real_dev={:#x}; /Users real_dev={:#x}",
            root_st.real_dev, root_st.synth_dev, sys_st.real_dev, data_st.real_dev, users_st.real_dev
        );

        assert_eq!(root_st.real_dev, sys_st.real_dev);
        assert_ne!(
            root_st.real_dev, data_st.real_dev,
            "SSV and Data volumes must have distinct real_dev"
        );
        assert_eq!(users_st.real_dev, data_st.real_dev);

        // Verify F_GETPATH collapses /System/Volumes/Data/Users -> /Users.
        let collapsed = fd_getpath(data_users_fd.as_fd()).expect("fd_getpath");
        assert_eq!(collapsed, Path::new("/Users"));

        // Verify mount info on SSV vs Data.
        let root_mnt = fstatfs_info(root_fd.as_fd()).expect("fstatfs /");
        let data_mnt = fstatfs_info(data_fd.as_fd()).expect("fstatfs Data");
        assert!(root_mnt.is_local && root_mnt.is_rdonly);
        assert!(data_mnt.is_local && !data_mnt.is_rdonly);
        assert_eq!(data_mnt.fs_type, "apfs");

        let root_lstat = lstat_realdev(Path::new("/")).expect("lstat_realdev /");
        let data_lstat =
            lstat_realdev(Path::new("/System/Volumes/Data")).expect("lstat_realdev Data");
        assert_eq!(root_lstat.real_dev, root_st.real_dev);
        assert_eq!(
            root_lstat.synth_dev, root_st.synth_dev,
            "lstat_realdev must preserve POSIX synth_dev separately from real_dev on SSV"
        );
        assert_ne!(root_lstat.real_dev, root_lstat.synth_dev);
        assert_eq!(data_lstat.real_dev, data_st.real_dev);

        let evt_fd =
            open_evtonly_nofollow(Path::new("/System/Volumes/Data/Users")).expect("evtonly");
        assert_eq!(fd_getpath(evt_fd.as_fd()).unwrap(), Path::new("/Users"));
        let _uid = current_uid();

        let _case_sens = volume_case_sensitive(data_fd.as_fd()).expect("volume_case_sensitive");
    }

    #[test]
    fn test_bulk_vs_fstatat_realdev_crosscheck() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_buf = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let base = base_buf.as_path();

        // Regular file with content (>1 APFS block)
        let f1 = base.join("regular.bin");
        let mut file = File::create(&f1).unwrap();
        file.write_all(&vec![0xABu8; 16_384]).unwrap();
        file.sync_all().unwrap();
        drop(file);

        // Hardlink to regular.bin
        let hl = base.join("hardlink.bin");
        fs::hard_link(&f1, &hl).unwrap();

        // APFS clone via clonefile(2)
        let clone = base.join("cloned.bin");
        let c_src = CString::new(f1.as_os_str().as_bytes()).unwrap();
        let c_dst = CString::new(clone.as_os_str().as_bytes()).unwrap();
        // SAFETY: valid CStrings pointing into our tempdir.
        let clone_rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
        assert_eq!(clone_rc, 0, "clonefile should succeed on APFS");

        // Empty directory & non-empty directory
        fs::create_dir(base.join("empty_dir")).unwrap();
        fs::create_dir(base.join("nonempty_dir")).unwrap();
        File::create(base.join("nonempty_dir/child.txt")).unwrap();

        // Symlink
        symlink(&f1, base.join("link_to_reg")).unwrap();

        // NFC & NFD filenames
        let nfc_name = "caf\u{00e9}_nfc.txt";
        let nfd_name = "cafe\u{0301}_nfd.txt";
        File::create(base.join(nfc_name)).unwrap();
        File::create(base.join(nfd_name)).unwrap();

        struct SeenEntry {
            otype: ObjType,
            ino: u64,
            total: u64,
            alloc: u64,
            rdev: i32,
            nlink: u32,
            gen_count: u32,
            ecnt: Option<u32>,
            clone_id: u64,
            ext: u64,
        }

        let dirfd = open_dir_nofollow_any(base).expect("open tempdir");
        let mut buf = BulkAttrBuffer::new_boxed();
        let mut seen: HashMap<OsString, SeenEntry> = HashMap::new();

        loop {
            let n = read_dir_bulk(dirfd.as_fd(), &mut buf, |e| {
                assert!(e.entry_error.is_none(), "unexpected entry error: {e:?}");
                seen.insert(
                    e.name.to_os_string(),
                    SeenEntry {
                        otype: e.obj_type,
                        ino: e.file_id,
                        total: e.total_size,
                        alloc: e.alloc_size,
                        rdev: e.real_dev,
                        nlink: e.link_count,
                        gen_count: e.gen_count,
                        ecnt: e.entry_count,
                        clone_id: e.clone_id,
                        ext: e.ext_flags,
                    },
                );
            })
            .expect("read_dir_bulk");
            if n == 0 {
                break;
            }
        }

        // Cross-check every entry against fstatat_realdev.
        assert_eq!(seen.len(), 8, "expected 8 entries, got {:?}", seen.keys());
        for (name, e) in &seen {
            let st = fstatat_realdev(dirfd.as_fd(), name).expect("fstatat_realdev");
            assert_eq!(e.ino, st.ino, "ino mismatch for {name:?}");
            assert_eq!(e.rdev, st.real_dev, "real_dev mismatch for {name:?}");
            assert_eq!(e.gen_count, st.gen_count, "gen_count mismatch for {name:?}");
            if e.otype == ObjType::Regular {
                assert_eq!(e.total, st.size, "logical size mismatch for {name:?}");
                assert_eq!(e.alloc, st.alloc_bytes, "alloc size mismatch for {name:?}");
                assert_eq!(e.nlink as u16, st.nlink, "nlink mismatch for {name:?}");
            }
            if name == OsStr::new("empty_dir") {
                assert_eq!(e.otype, ObjType::Directory);
                assert_eq!(e.ecnt, Some(0));
            }
            if name == OsStr::new("nonempty_dir") {
                assert_eq!(e.otype, ObjType::Directory);
                assert_eq!(e.ecnt, Some(1));
            }
            if name == OsStr::new("link_to_reg") {
                assert_eq!(e.otype, ObjType::Symlink);
            }
        }

        // Hardlink shares inode and has nlink == 2.
        let reg = seen.get(OsStr::new("regular.bin")).unwrap();
        let hle = seen.get(OsStr::new("hardlink.bin")).unwrap();
        assert_eq!(reg.ino, hle.ino);
        assert_eq!(reg.nlink, 2);

        // Clone shares clone_id and marks EF_MAY_SHARE_BLOCKS; lazy private_size succeeds.
        let cln = seen.get(OsStr::new("cloned.bin")).unwrap();
        assert_ne!(reg.ino, cln.ino, "APFS clone has distinct inode");
        assert_eq!(reg.clone_id, cln.clone_id, "APFS clone shares clone_id");
        assert_ne!(cln.ext & constants::EF_MAY_SHARE_BLOCKS, 0);
        let priv_sz =
            getattrlistat_private_size(dirfd.as_fd(), OsStr::new("cloned.bin")).expect("priv_size");
        assert_eq!(priv_sz, 0, "pure unedited APFS clone has 0 private bytes");

        // F_NOCACHE file open works on regular file and rejects symlink.
        let _f = openat_file_nocache_nofollow(dirfd.as_fd(), OsStr::new("regular.bin"))
            .expect("openat_file_nocache_nofollow");
        assert!(openat_file_nocache_nofollow(dirfd.as_fd(), OsStr::new("link_to_reg")).is_err());
    }

    #[test]
    fn test_resolve_beneath_blocks_escape_and_symlinks() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base_buf = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let base = base_buf.as_path();
        fs::create_dir_all(base.join("sub/nested")).unwrap();
        symlink(Path::new("/tmp"), base.join("escape_link")).unwrap();

        // Verify open_dir_nofollow_any rejects macOS root symlink `/var` while accepting `/private/var`.
        assert!(open_dir_nofollow_any(Path::new("/var")).is_err());
        assert!(open_dir_nofollow_any(Path::new("/private/var")).is_ok());

        let root_fd = open_dir_nofollow_any(base).expect("open base");

        // Valid relative descent succeeds.
        let sub_fd =
            openat_dir_beneath(root_fd.as_fd(), Path::new("sub/nested")).expect("valid beneath");
        drop(sub_fd);

        // Parent traversal `..` is rejected.
        assert!(openat_dir_beneath(root_fd.as_fd(), Path::new("../")).is_err());
        assert!(openat_dir_beneath(root_fd.as_fd(), Path::new("sub/../../etc")).is_err());

        // Symlink escape is rejected.
        assert!(openat_dir_beneath(root_fd.as_fd(), Path::new("escape_link")).is_err());

        // Direct raw kernel check that O_RESOLVE_BENEATH rejects `..` when supported.
        // macOS 15 Sequoia returns `EACCES` (13), while macOS 26+/27 returns `ENOTCAPABLE` (107).
        if MacOsCaps::detect().resolve_beneath {
            // SAFETY: raw syscall probe on our tempdir fd.
            let fd = unsafe {
                libc::openat(
                    root_fd.as_raw_fd(),
                    c"..".as_ptr(),
                    constants::O_RDONLY | constants::O_DIRECTORY | constants::O_RESOLVE_BENEATH,
                )
            };
            assert!(fd < 0, "kernel O_RESOLVE_BENEATH must reject ..");
            let errno = std::io::Error::last_os_error().raw_os_error();
            assert!(
                matches!(errno, Some(107) | Some(libc::EACCES)),
                "expected ENOTCAPABLE (107) or EACCES (13), got {errno:?}"
            );
        }
    }

    #[test]
    fn test_rename_excl_and_unlinkat_safe() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
        let a = base.join("a.txt");
        let b = base.join("b.txt");
        let c = base.join("c.txt");
        fs::write(&a, b"alpha").unwrap();
        fs::write(&b, b"beta").unwrap();

        // rename_excl must fail with EEXIST if target already exists.
        let err = rename_excl(&a, &b).expect_err("rename_excl must fail on existing destination");
        assert_eq!(err.raw_os_error(), Some(libc::EEXIST));
        assert_eq!(fs::read(&b).unwrap(), b"beta");

        // rename_excl succeeds when destination does not exist.
        rename_excl(&a, &c).expect("rename_excl should move a -> c");
        assert!(!a.exists() && c.exists());

        // fchmodat_user_write must reject type mismatch (is_dir=true on regular file).
        let dirfd = open_dir_nofollow_any(&base).unwrap();
        assert!(fchmodat_user_write(dirfd.as_fd(), OsStr::new("c.txt"), true).is_err());
        fchmodat_user_write(dirfd.as_fd(), OsStr::new("c.txt"), false)
            .expect("fchmodat_user_write on regular file");

        // unlinkat_safe removes c.txt cleanly.
        unlinkat_safe(dirfd.as_fd(), OsStr::new("c.txt"), false, true, true)
            .expect("unlinkat_safe");
        assert!(!c.exists());

        // trash_item moves b.txt to Trash and returns its resulting Trash path; clean up immediately.
        let trashed = trash_item(&b).expect("trash_item");
        assert!(!b.exists());
        assert!(trashed.exists());
        fs::remove_file(&trashed).expect("clean up trashed test artifact");
    }

    #[test]
    fn test_process_snapshots_and_volume_capacity() {
        let procs = list_running_process_paths().expect("list_running_process_paths");
        let my_pid = std::process::id() as i32;
        assert!(
            procs.iter().any(|(pid, _)| *pid == my_pid),
            "current process should appear in running process list"
        );

        // Open a temp file and verify `has_open_fd_for_uid` detects our own open handle.
        let tmp = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(tmp.path()).unwrap();
        let p = base.join("open_check.txt");
        let _open_file = File::create(&p).unwrap();
        let dirfd = open_dir_nofollow_any(&base).unwrap();
        let st = fstatat_realdev(dirfd.as_fd(), OsStr::new("open_check.txt")).unwrap();
        assert!(
            has_open_fd_for_uid(st.synth_dev, st.ino).expect("has_open_fd_for_uid"),
            "open file should be detected by libproc FD scan"
        );

        let avail = volume_available_important_bytes(Path::new("/"))
            .expect("volume_available_important_bytes");
        assert!(avail > 0);

        let _snaps = list_apfs_local_snapshots(Path::new("/System/Volumes/Data"))
            .expect("list_apfs_local_snapshots");
        let _fda = probe_full_disk_access();
    }
}
