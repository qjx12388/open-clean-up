#![deny(unsafe_op_in_unsafe_fn)]

//! Isolated cross-platform low-level syscall and OS FFI layer for `open-clean-up`.
//!
//! This is the ONLY crate in the workspace permitted to contain `unsafe` code.

pub mod bulk;
#[cfg(target_os = "macos")]
mod bulk_macos;
#[cfg(target_os = "linux")]
mod bulk_linux;
#[cfg(windows)]
mod bulk_windows;

pub mod constants;
pub mod fs_ops;
#[cfg(target_os = "macos")]
mod fs_ops_macos;
#[cfg(target_os = "linux")]
mod fs_ops_linux;
#[cfg(windows)]
mod fs_ops_windows;

pub mod iopolicy;
pub mod process;
pub mod snapshots;
pub mod trash;
#[cfg(windows)]
pub mod winreg;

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
    #[error("malformed bulk record: {0}")]
    MalformedBulkRecord(&'static str),
    #[error("OS error: {0}")]
    Foundation(String),
    #[error("unsupported platform feature: {0}")]
    Unsupported(&'static str),
}

impl SysError {
    pub(crate) fn last_os(op: &'static str) -> Self {
        Self::Io {
            op,
            source: std::io::Error::last_os_error(),
        }
    }

    /// Return the underlying OS error code (`errno` on Unix, Win32 error code on Windows).
    pub fn raw_os_error(&self) -> Option<i32> {
        match self {
            Self::Io { source, .. } => source.raw_os_error(),
            _ => None,
        }
    }

    #[inline]
    pub fn is_not_found(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound)
    }

    #[inline]
    pub fn is_permission_denied(&self) -> bool {
        matches!(
            self,
            Self::Io { source, .. } if source.kind() == std::io::ErrorKind::PermissionDenied
        )
    }

    #[inline]
    pub fn is_exists(&self) -> bool {
        matches!(self, Self::Io { source, .. } if source.kind() == std::io::ErrorKind::AlreadyExists)
            || matches!(self.raw_os_error(), Some(80) | Some(183))
    }

    #[inline]
    pub fn is_busy(&self) -> bool {
        #[cfg(unix)]
        {
            self.raw_os_error() == Some(libc::EBUSY)
        }
        #[cfg(windows)]
        {
            // ERROR_SHARING_VIOLATION (32) | ERROR_LOCK_VIOLATION (33)
            matches!(self.raw_os_error(), Some(32) | Some(33))
        }
    }

    #[inline]
    pub fn is_not_dir(&self) -> bool {
        #[cfg(unix)]
        {
            self.raw_os_error() == Some(libc::ENOTDIR)
        }
        #[cfg(windows)]
        {
            // ERROR_DIRECTORY (267)
            self.raw_os_error() == Some(267)
        }
    }

    #[inline]
    pub fn is_symlink_or_escape(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            matches!(self.raw_os_error(), Some(62) | Some(107))
        }
        #[cfg(target_os = "linux")]
        {
            matches!(self.raw_os_error(), Some(libc::ELOOP) | Some(libc::EXDEV))
        }
        #[cfg(windows)]
        {
            matches!(self, Self::InvalidPath(msg) if msg.contains("reparse"))
        }
    }
}

/// Runtime-probed OS kernel capability flags.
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

/// Cross-platform alias for [`MacOsCaps`].
pub type PlatformCaps = MacOsCaps;

static CAPS_CACHE: OnceLock<MacOsCaps> = OnceLock::new();

impl MacOsCaps {
    /// Probe kernel capabilities once (zero-mutation read-only probes) and cache the result.
    pub fn detect() -> &'static Self {
        CAPS_CACHE.get_or_init(Self::probe_uncached)
    }

    #[cfg(target_os = "macos")]
    fn probe_uncached() -> Self {
        use crate::constants::{
            AT_NODELETEBUSY, AT_REALDEV, AT_RESOLVE_BENEATH, AT_SYMLINK_NOFOLLOW,
            AT_SYMLINK_NOFOLLOW_ANY, AT_UNIQUE, O_CLOEXEC, O_DIRECTORY, O_NOFOLLOW_ANY, O_RDONLY,
            O_RESOLVE_BENEATH,
        };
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
            let fd = unsafe {
                libc::openat(
                    dirfd,
                    c".".as_ptr(),
                    O_RDONLY | O_DIRECTORY | O_CLOEXEC | flag,
                )
            };
            if fd >= 0 {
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

        let probe_unlink_flag = |flag: libc::c_int| -> bool {
            const NONEXISTENT: &std::ffi::CStr = c"__ocu_cap_probe_nonexistent_entry__";
            let rc = unsafe { libc::unlinkat(dirfd, NONEXISTENT.as_ptr(), flag) };
            rc != 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
        };

        let at_symlink_nofollow_any = probe_unlink_flag(AT_SYMLINK_NOFOLLOW_ANY);
        let at_resolve_beneath = probe_unlink_flag(AT_RESOLVE_BENEATH);
        let at_nodeletebusy = probe_unlink_flag(AT_NODELETEBUSY);
        let at_unique = probe_unlink_flag(AT_UNIQUE);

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

    #[cfg(target_os = "linux")]
    fn probe_uncached() -> Self {
        let openat2 = crate::fs_ops_linux::probe_openat2();
        Self {
            resolve_beneath: openat2,
            nofollow_any: openat2,
            at_realdev: false,
            at_symlink_nofollow_any: false,
            at_resolve_beneath: false,
            at_nodeletebusy: false,
            at_unique: false,
        }
    }

    #[cfg(windows)]
    fn probe_uncached() -> Self {
        Self {
            resolve_beneath: true,
            nofollow_any: true,
            at_realdev: false,
            at_symlink_nofollow_any: false,
            at_resolve_beneath: false,
            at_nodeletebusy: true,
            at_unique: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bulk::{BulkAttrBuffer, ObjType, read_dir_bulk};
    use crate::fs_ops::{
        fchmodat_user_write, fstatat_realdev, open_dir_nofollow_any, openat_dir_beneath,
        p_core_count, rename_excl, unlinkat_safe,
    };
    use crate::iopolicy::{disable_dataless_materialization, raise_nofile_limit};
    use crate::process::{
        list_running_process_paths, sample_live_processes, system_ram_and_cores,
    };
    use std::collections::HashMap;
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File};
    use std::io::Write;
    use std::path::Path;

    #[test]
    fn test_cross_platform_dir_bulk_rename_unlink_and_procs() {
        disable_dataless_materialization().expect("disable_dataless_materialization");
        let _lim = raise_nofile_limit(4096).expect("raise_nofile_limit");
        assert!(p_core_count() >= 1);

        let (ram, cores) = system_ram_and_cores();
        assert!(ram > 0 && cores >= 1);

        let procs = list_running_process_paths().expect("list_running_process_paths");
        let my_pid = std::process::id() as i32;
        assert!(procs.iter().any(|(pid, _)| *pid == my_pid));

        let samples = sample_live_processes().expect("sample_live_processes");
        assert!(!samples.is_empty());

        let tmp = tempfile::tempdir().expect("tempdir");
        let base = fs::canonicalize(tmp.path()).expect("canonicalize");
        #[cfg(windows)]
        let base = crate::fs_ops_windows::strip_extended_prefix(base);

        let a = base.join("a.txt");
        let b = base.join("b.txt");
        let c = base.join("c.txt");
        let mut f = File::create(&a).unwrap();
        f.write_all(b"alpha").unwrap();
        drop(f);
        fs::write(&b, b"beta").unwrap();
        fs::create_dir_all(base.join("sub/nested")).unwrap();

        let err = rename_excl(&a, &b).expect_err("rename_excl must fail on existing destination");
        assert!(err.is_exists(), "expected exists error, got {err:?}");
        rename_excl(&a, &c).expect("rename_excl a -> c");
        assert!(!a.exists() && c.exists());

        let dir = open_dir_nofollow_any(&base).expect("open base");
        let sub = openat_dir_beneath(dir.as_handle(), Path::new("sub/nested")).expect("beneath");
        drop(sub);
        assert!(openat_dir_beneath(dir.as_handle(), Path::new("../")).is_err());

        let mut buf = BulkAttrBuffer::new_boxed();
        let mut seen: HashMap<OsString, ObjType> = HashMap::new();
        loop {
            let n = read_dir_bulk(dir.as_handle(), &mut buf, |e| {
                seen.insert(e.name.to_os_string(), e.obj_type);
            })
            .expect("read_dir_bulk");
            if n == 0 {
                break;
            }
        }
        assert_eq!(seen.get(OsStr::new("c.txt")), Some(&ObjType::Regular));
        assert_eq!(seen.get(OsStr::new("sub")), Some(&ObjType::Directory));

        let st = fstatat_realdev(dir.as_handle(), OsStr::new("c.txt")).expect("fstatat");
        assert!(st.is_file());
        fchmodat_user_write(dir.as_handle(), OsStr::new("c.txt"), false).expect("fchmodat");
        unlinkat_safe(dir.as_handle(), OsStr::new("c.txt"), false, true, true).expect("unlinkat");
        assert!(!c.exists());
    }

    #[cfg(target_os = "macos")]
    mod macos_tests {
        use super::*;
        use crate::MacOsCaps;
        use crate::bulk::getattrlistat_private_size;
        use crate::constants;
        use crate::fs_ops::{
            current_uid, fd_getpath, fstat_fd_realdev, fstatfs_info, lstat_realdev,
            open_evtonly_nofollow, openat_file_nocache_nofollow, volume_case_sensitive,
        };
        use crate::process::has_open_fd_for_uid;
        use crate::snapshots::{list_apfs_local_snapshots, probe_full_disk_access};
        use crate::trash::{trash_item, volume_available_important_bytes};
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        unsafe extern "C" {
            fn clonefile(
                src: *const libc::c_char,
                dst: *const libc::c_char,
                flags: u32,
            ) -> libc::c_int;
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
            let _data_users_fd = open_dir_nofollow_any(Path::new("/System/Volumes/Data/Users"))
                .expect("open /System/Volumes/Data/Users");

            let root_st = fstat_fd_realdev(root_fd.as_handle()).expect("fstat_fd_realdev /");
            let sys_st = fstat_fd_realdev(sys_fd.as_handle()).expect("fstat_fd_realdev /System");
            let data_st = fstat_fd_realdev(data_fd.as_handle())
                .expect("fstat_fd_realdev /System/Volumes/Data");
            let users_st =
                fstat_fd_realdev(users_fd.as_handle()).expect("fstat_fd_realdev /Users");

            assert_eq!(root_st.real_dev, sys_st.real_dev);
            assert_ne!(root_st.real_dev, data_st.real_dev);
            assert_eq!(users_st.real_dev, data_st.real_dev);

            let collapsed = fd_getpath(_data_users_fd.as_handle()).expect("fd_getpath");
            assert_eq!(collapsed, Path::new("/Users"));

            let root_mnt = fstatfs_info(root_fd.as_handle()).expect("fstatfs /");
            let data_mnt = fstatfs_info(data_fd.as_handle()).expect("fstatfs Data");
            assert!(root_mnt.is_local && root_mnt.is_rdonly);
            assert!(data_mnt.is_local && !data_mnt.is_rdonly);
            assert_eq!(data_mnt.fs_type, "apfs");

            let root_lstat = lstat_realdev(Path::new("/")).expect("lstat_realdev /");
            let data_lstat =
                lstat_realdev(Path::new("/System/Volumes/Data")).expect("lstat_realdev Data");
            assert_eq!(root_lstat.real_dev, root_st.real_dev);
            assert_eq!(root_lstat.synth_dev, root_st.synth_dev);
            assert_ne!(root_lstat.real_dev, root_lstat.synth_dev);
            assert_eq!(data_lstat.real_dev, data_st.real_dev);

            let evt_fd =
                open_evtonly_nofollow(Path::new("/System/Volumes/Data/Users")).expect("evtonly");
            assert_eq!(fd_getpath(evt_fd.as_handle()).unwrap(), Path::new("/Users"));
            let _uid = current_uid();
            let _case_sens =
                volume_case_sensitive(data_fd.as_handle()).expect("volume_case_sensitive");
        }

        #[test]
        fn test_bulk_vs_fstatat_realdev_crosscheck() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let base_buf = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
            let base = base_buf.as_path();

            let f1 = base.join("regular.bin");
            let mut file = File::create(&f1).unwrap();
            file.write_all(&vec![0xABu8; 16_384]).unwrap();
            file.sync_all().unwrap();
            drop(file);

            let hl = base.join("hardlink.bin");
            fs::hard_link(&f1, &hl).unwrap();

            let clone = base.join("cloned.bin");
            let c_src = CString::new(f1.as_os_str().as_bytes()).unwrap();
            let c_dst = CString::new(clone.as_os_str().as_bytes()).unwrap();
            let clone_rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), 0) };
            assert_eq!(clone_rc, 0, "clonefile should succeed on APFS");

            fs::create_dir(base.join("empty_dir")).unwrap();
            fs::create_dir(base.join("nonempty_dir")).unwrap();
            File::create(base.join("nonempty_dir/child.txt")).unwrap();
            symlink(&f1, base.join("link_to_reg")).unwrap();
            File::create(base.join("caf\u{00e9}_nfc.txt")).unwrap();
            File::create(base.join("cafe\u{0301}_nfd.txt")).unwrap();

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
                let n = read_dir_bulk(dirfd.as_handle(), &mut buf, |e| {
                    assert!(e.entry_error.is_none());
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

            assert_eq!(seen.len(), 8);
            for (name, e) in &seen {
                let st = fstatat_realdev(dirfd.as_handle(), name).expect("fstatat_realdev");
                assert_eq!(e.ino, st.ino);
                assert_eq!(e.rdev, st.real_dev);
                assert_eq!(e.gen_count, st.gen_count);
                if e.otype == ObjType::Regular {
                    assert_eq!(e.total, st.size);
                    assert_eq!(e.alloc, st.alloc_bytes);
                    assert_eq!(e.nlink as u16, st.nlink);
                }
                if name == OsStr::new("empty_dir") {
                    assert_eq!(e.ecnt, Some(0));
                }
                if name == OsStr::new("nonempty_dir") {
                    assert_eq!(e.ecnt, Some(1));
                }
                if name == OsStr::new("link_to_reg") {
                    assert_eq!(e.otype, ObjType::Symlink);
                }
            }

            let reg = seen.get(OsStr::new("regular.bin")).unwrap();
            let hle = seen.get(OsStr::new("hardlink.bin")).unwrap();
            assert_eq!(reg.ino, hle.ino);
            assert_eq!(reg.nlink, 2);

            let cln = seen.get(OsStr::new("cloned.bin")).unwrap();
            assert_ne!(reg.ino, cln.ino);
            assert_eq!(reg.clone_id, cln.clone_id);
            assert_ne!(cln.ext & constants::EF_MAY_SHARE_BLOCKS, 0);
            let priv_sz =
                getattrlistat_private_size(dirfd.as_handle(), OsStr::new("cloned.bin"))
                    .expect("priv_size");
            assert_eq!(priv_sz, 0);

            let _f = openat_file_nocache_nofollow(dirfd.as_handle(), OsStr::new("regular.bin"))
                .expect("openat_file_nocache_nofollow");
            assert!(
                openat_file_nocache_nofollow(dirfd.as_handle(), OsStr::new("link_to_reg")).is_err()
            );
        }

        #[test]
        fn test_resolve_beneath_blocks_escape_and_symlinks() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let base_buf = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
            let base = base_buf.as_path();
            fs::create_dir_all(base.join("sub/nested")).unwrap();
            symlink(Path::new("/tmp"), base.join("escape_link")).unwrap();

            assert!(open_dir_nofollow_any(Path::new("/var")).is_err());
            assert!(open_dir_nofollow_any(Path::new("/private/var")).is_ok());

            let root_fd = open_dir_nofollow_any(base).expect("open base");
            let sub_fd = openat_dir_beneath(root_fd.as_handle(), Path::new("sub/nested"))
                .expect("valid beneath");
            drop(sub_fd);

            assert!(openat_dir_beneath(root_fd.as_handle(), Path::new("../")).is_err());
            assert!(openat_dir_beneath(root_fd.as_handle(), Path::new("sub/../../etc")).is_err());
            assert!(openat_dir_beneath(root_fd.as_handle(), Path::new("escape_link")).is_err());

            if MacOsCaps::detect().resolve_beneath {
                let fd = unsafe {
                    libc::openat(
                        root_fd.as_handle().as_raw_fd(),
                        c"..".as_ptr(),
                        constants::O_RDONLY | constants::O_DIRECTORY | constants::O_RESOLVE_BENEATH,
                    )
                };
                assert!(fd < 0);
                let errno = std::io::Error::last_os_error().raw_os_error();
                assert!(matches!(errno, Some(107) | Some(libc::EACCES)));
            }
        }

        #[test]
        fn test_rename_excl_and_unlinkat_safe() {
            let tmp = tempfile::tempdir().expect("tempdir");
            let base = fs::canonicalize(tmp.path()).expect("canonicalize tempdir");
            let b = base.join("b.txt");
            fs::write(&b, b"beta").unwrap();
            let trashed = trash_item(&b).expect("trash_item");
            assert!(!b.exists());
            assert!(trashed.exists());
            fs::remove_file(&trashed).expect("clean up trashed test artifact");
        }

        #[test]
        fn test_process_snapshots_and_volume_capacity() {
            let tmp = tempfile::tempdir().unwrap();
            let base = fs::canonicalize(tmp.path()).unwrap();
            let p = base.join("open_check.txt");
            let _open_file = File::create(&p).unwrap();
            let dirfd = open_dir_nofollow_any(&base).unwrap();
            let st = fstatat_realdev(dirfd.as_handle(), OsStr::new("open_check.txt")).unwrap();
            assert!(has_open_fd_for_uid(st.synth_dev, st.ino).expect("has_open_fd_for_uid"));

            let avail = volume_available_important_bytes(Path::new("/"))
                .expect("volume_available_important_bytes");
            assert!(avail > 0);
            let _snaps = list_apfs_local_snapshots(Path::new("/System/Volumes/Data"))
                .expect("list_apfs_local_snapshots");
            let _fda = probe_full_disk_access();
        }
    }
}
