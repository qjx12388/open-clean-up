//! Linux filesystem & mount helpers for `ocu-sys`.
//! Uses `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` where supported, falling back to
//! component-by-component `openat(O_NOFOLLOW | O_DIRECTORY)`.

#![allow(clippy::unnecessary_cast)]

use crate::constants::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::fs_ops::{DirHandle, DirHandleRef, MountInfo, RealStat};
use crate::{MacOsCaps, SysError};
use std::ffi::{CString, OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

const RESOLVE_BENEATH: u64 = 0x08;
const RESOLVE_NO_SYMLINKS: u64 = 0x04;
const RENAME_NOREPLACE: libc::c_uint = 1;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

#[inline]
pub(crate) fn fold_dev(dev: libc::dev_t) -> i32 {
    let raw = dev as u64;
    ((raw ^ (raw >> 32)) & 0x7FFF_FFFF) as i32
}

pub(crate) fn os_str_to_cstring(s: &OsStr) -> Result<CString, SysError> {
    CString::new(s.as_bytes()).map_err(|_| SysError::NulByte)
}

fn path_to_cstring(p: &Path) -> Result<CString, SysError> {
    os_str_to_cstring(p.as_os_str())
}

fn validate_single_component(name: &OsStr) -> Result<CString, SysError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(SysError::InvalidPath(format!(
            "expected single path component, got {name:?}"
        )));
    }
    os_str_to_cstring(name)
}

pub(crate) fn probe_openat2() -> bool {
    let Ok(root_fd) = open_root_dir() else {
        return false;
    };
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `SYS_openat2` takes `(dirfd, pathname, &how, sizeof(how))`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            root_fd.as_raw_fd(),
            c".".as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd >= 0 {
        // SAFETY: freshly opened fd.
        unsafe { libc::close(fd as libc::c_int) };
        true
    } else {
        false
    }
}

fn open_root_dir() -> Result<OwnedFd, SysError> {
    // SAFETY: static C string literal.
    let fd = unsafe { libc::open(c"/".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(SysError::last_os("open(/)"));
    }
    // SAFETY: freshly opened fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat2_dir(base_fd: libc::c_int, c_rel: &std::ffi::CStr) -> Result<OwnedFd, SysError> {
    let how = OpenHow {
        flags: (libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW) as u64,
        mode: 0,
        resolve: RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `base_fd` is valid, `c_rel` is NUL-terminated, `how` matches `struct open_how`.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            base_fd,
            c_rel.as_ptr(),
            &how,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return Err(SysError::last_os("openat2"));
    }
    // SAFETY: freshly opened fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
}

pub fn stat_to_realstat(st: &libc::stat) -> RealStat {
    let dev = fold_dev(st.st_dev);
    RealStat {
        real_dev: dev,
        synth_dev: dev,
        ino: st.st_ino,
        mode: (st.st_mode as u32 & 0xFFFF) as u16,
        nlink: (st.st_nlink as u64).min(u16::MAX as u64) as u16,
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size.max(0) as u64,
        alloc_bytes: (st.st_blocks.max(0) as u64).saturating_mul(512),
        mtime_secs: st.st_mtime as i64,
        mtime_nsecs: st.st_mtime_nsec as i64,
        flags: 0,
        gen_count: 0,
    }
}

pub fn open_dir_nofollow_any(path: &Path) -> Result<DirHandle, SysError> {
    let mut cur: Option<OwnedFd> = None;
    let caps = MacOsCaps::detect();

    if caps.resolve_beneath
        && path.is_absolute()
        && let Ok(rel) = path.strip_prefix("/")
        && !rel.as_os_str().is_empty()
        && !rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        let root_fd = open_root_dir()?;
        let c_rel = path_to_cstring(rel)?;
        match openat2_dir(root_fd.as_raw_fd(), &c_rel) {
            Ok(fd) => return Ok(DirHandle::from_owned_fd(fd)),
            Err(e) if e.raw_os_error() != Some(libc::ENOSYS) && e.raw_os_error() != Some(libc::EINVAL) => {
                return Err(e);
            }
            Err(_) => {}
        }
    }

    for comp in path.components() {
        match comp {
            Component::RootDir => {
                cur = Some(open_root_dir()?);
            }
            Component::CurDir => {
                if cur.is_none() {
                    // SAFETY: static C string literal.
                    let fd = unsafe {
                        libc::open(c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC)
                    };
                    if fd < 0 {
                        return Err(SysError::last_os("open(.)"));
                    }
                    // SAFETY: freshly opened fd.
                    cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SysError::InvalidPath(format!(
                    "disallowed path component in {path:?}"
                )));
            }
            Component::Normal(seg) => {
                let c_seg = validate_single_component(seg)?;
                let base_fd = cur.as_ref().map_or(libc::AT_FDCWD, |f| f.as_raw_fd());
                // SAFETY: `c_seg` is a validated single NUL-terminated component.
                let fd = unsafe {
                    libc::openat(
                        base_fd,
                        c_seg.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
                    )
                };
                if fd < 0 {
                    return Err(SysError::last_os("openat(dir_component)"));
                }
                // SAFETY: freshly opened fd.
                cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }

    cur.map(DirHandle::from_owned_fd)
        .ok_or_else(|| SysError::InvalidPath("empty directory path".to_string()))
}

pub fn openat_dir_beneath(root: DirHandleRef<'_>, rel: &Path) -> Result<DirHandle, SysError> {
    if rel.is_absolute() {
        return Err(SysError::InvalidPath(format!(
            "relative path required, got {rel:?}"
        )));
    }
    let mut segments: Vec<&OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SysError::InvalidPath(format!(
                    "traversal component disallowed in {rel:?}"
                )));
            }
        }
    }
    if segments.is_empty() {
        // SAFETY: duplicate current dirfd safely without following symlinks.
        let fd = unsafe {
            libc::openat(
                root.as_raw_fd(),
                c".".as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(SysError::last_os("openat(.)"));
        }
        // SAFETY: freshly opened fd.
        return Ok(DirHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd) }));
    }

    if MacOsCaps::detect().resolve_beneath {
        let c_rel = path_to_cstring(rel)?;
        match openat2_dir(root.as_raw_fd(), &c_rel) {
            Ok(fd) => return Ok(DirHandle::from_owned_fd(fd)),
            Err(e) if e.raw_os_error() != Some(libc::ENOSYS) && e.raw_os_error() != Some(libc::EINVAL) => {
                return Err(e);
            }
            Err(_) => {}
        }
    }

    let mut cur: Option<OwnedFd> = None;
    for seg in segments {
        let c_seg = validate_single_component(seg)?;
        let base = cur.as_ref().map_or(root.as_raw_fd(), |f| f.as_raw_fd());
        // SAFETY: `base` is valid and `c_seg` is a single component.
        let fd = unsafe {
            libc::openat(
                base,
                c_seg.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC | libc::O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(SysError::last_os("openat(beneath_component)"));
        }
        // SAFETY: freshly opened fd.
        cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    cur.map(DirHandle::from_owned_fd)
        .ok_or_else(|| SysError::InvalidPath("empty relative path".to_string()))
}

pub fn openat_file_nocache_nofollow(dir: DirHandleRef<'_>, name: &OsStr) -> Result<File, SysError> {
    let c_name = validate_single_component(name)?;
    // SAFETY: `dir` is valid and `c_name` is a single NUL-terminated component.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    if fd < 0 {
        return Err(SysError::last_os("openat(file_nocache)"));
    }
    // SAFETY: freshly opened owned descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a valid fd and `st` is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(SysError::last_os("fstat(file_nocache)"));
    }
    if ((st.st_mode as u32 & 0xFFFF) as u16 & S_IFMT) != S_IFREG {
        return Err(SysError::InvalidPath(
            "expected regular file in openat_file_nocache_nofollow".to_string(),
        ));
    }
    Ok(file)
}

pub fn fstatat_realdev(dir: DirHandleRef<'_>, name: &OsStr) -> Result<RealStat, SysError> {
    fstatat_raw(dir.as_raw_fd(), name)
}

pub fn lstat_realdev(path: &Path) -> Result<RealStat, SysError> {
    fstatat_raw(libc::AT_FDCWD, path.as_os_str())
}

fn fstatat_raw(dirfd: libc::c_int, name: &OsStr) -> Result<RealStat, SysError> {
    let c_name = os_str_to_cstring(name)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dirfd` is valid or AT_FDCWD; `c_name` is NUL-terminated.
    if unsafe { libc::fstatat(dirfd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(SysError::last_os("fstatat(AT_SYMLINK_NOFOLLOW)"));
    }
    Ok(stat_to_realstat(&st))
}

pub fn open_evtonly_nofollow(path: &Path) -> Result<DirHandle, SysError> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `O_PATH | O_NOFOLLOW | O_CLOEXEC` inspects metadata without following terminal symlinks or reading contents.
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(SysError::last_os("open(O_PATH|O_NOFOLLOW)"));
    }
    // SAFETY: freshly opened fd.
    Ok(DirHandle::from_owned_fd(unsafe { OwnedFd::from_raw_fd(fd) }))
}

pub fn current_uid() -> u32 {
    // SAFETY: `geteuid()` is infallible.
    unsafe { libc::geteuid() }
}

pub fn fstat_fd_realdev(fd: DirHandleRef<'_>) -> Result<RealStat, SysError> {
    fstat_raw_fd(fd.as_raw_fd())
}

pub fn fstat_file_realdev(file: &File) -> Result<RealStat, SysError> {
    fstat_raw_fd(file.as_raw_fd())
}

fn fstat_raw_fd(fd: libc::c_int) -> Result<RealStat, SysError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is valid and `st` is writable.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return Err(SysError::last_os("fstat"));
    }
    Ok(stat_to_realstat(&st))
}

pub fn fd_getpath(fd: DirHandleRef<'_>) -> Result<PathBuf, SysError> {
    raw_fd_getpath(fd.as_raw_fd())
}

pub fn file_getpath(file: &File) -> Result<PathBuf, SysError> {
    raw_fd_getpath(file.as_raw_fd())
}

pub fn fd_getpath_nofirmlink(fd: DirHandleRef<'_>) -> Result<PathBuf, SysError> {
    fd_getpath(fd)
}

fn raw_fd_getpath(fd: libc::c_int) -> Result<PathBuf, SysError> {
    let proc_link = format!("/proc/self/fd/{fd}");
    std::fs::read_link(&proc_link).map_err(|source| SysError::Io {
        op: "readlink(/proc/self/fd)",
        source,
    })
}

pub fn fstatfs_info(fd: DirHandleRef<'_>) -> Result<MountInfo, SysError> {
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is valid and `sfs` is writable.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sfs) } != 0 {
        return Err(SysError::last_os("fstatfs"));
    }
    let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is valid and `svfs` is writable.
    let (mnt_flags, is_rdonly) = if unsafe { libc::fstatvfs(fd.as_raw_fd(), &mut svfs) } == 0 {
        (svfs.f_flag as u32, (svfs.f_flag & libc::ST_RDONLY) != 0)
    } else {
        (0, false)
    };

    let (fs_type, is_local) = classify_linux_fs(sfs.f_type as i64);
    let bsize = sfs.f_bsize.max(0) as u64;
    let bavail_bytes = (sfs.f_bavail as u64).saturating_mul(bsize);
    let total_bytes = (sfs.f_blocks as u64).saturating_mul(bsize);
    let mnt_on_name = fd_getpath(fd).unwrap_or_else(|_| PathBuf::from("/"));

    Ok(MountInfo {
        fs_type: fs_type.to_string(),
        mnt_flags,
        is_local,
        is_rdonly,
        bavail_bytes,
        total_bytes,
        mnt_on_name,
        mnt_from_name: String::new(),
    })
}

fn classify_linux_fs(magic: i64) -> (&'static str, bool) {
    match magic {
        0xef53 => ("ext4", true),
        0x9123_683e => ("btrfs", true),
        0x5846_5342 => ("xfs", true),
        0x0102_1994 => ("tmpfs", true),
        0xf2f5_2010 => ("f2fs", true),
        0xca45_1a4e => ("bcachefs", true),
        0x2fc1_2fc1 => ("zfs", true),
        0x5265_4973 => ("reiserfs", true),
        0x4d44 => ("vfat", true),
        0x5346_544e | 0x2011_bab0 => ("ntfs", true),
        0x9fa0 => ("proc", false),
        0x6265_6572 => ("sysfs", false),
        0x0001_1995 | 0x1cd1 => ("devtmpfs", false),
        0x6573_5546 => ("fuse", false),
        0x6969 => ("nfs", false),
        0xff53_4d42 | 0xfe53_4d42 | 0x517b => ("cifs", false),
        0x794c_7630 => ("overlay", false),
        0x7371_7368 => ("squashfs", false),
        0x0187_0000 => ("autofs", false),
        _ => ("unknown", true),
    }
}

pub fn volume_case_sensitive(_fd: DirHandleRef<'_>) -> Result<bool, SysError> {
    Ok(true)
}

pub fn unlinkat_safe(
    dir: DirHandleRef<'_>,
    name: &OsStr,
    is_dir: bool,
    require_unique: bool,
    reject_busy: bool,
) -> Result<(), SysError> {
    let c_name = validate_single_component(name)?;
    let st = fstatat_realdev(dir, name)?;
    if is_dir {
        if !st.is_dir() || st.is_symlink() {
            return Err(SysError::InvalidPath(
                "expected non-symlink directory in unlinkat_safe".to_string(),
            ));
        }
    } else if !st.is_file() && !st.is_symlink() {
        return Err(SysError::InvalidPath(
            "expected regular file or symlink in unlinkat_safe".to_string(),
        ));
    }
    if require_unique && st.is_file() && st.nlink != 1 {
        return Err(SysError::InvalidPath(format!(
            "refusing to unlink hardlinked file (nlink={})",
            st.nlink
        )));
    }
    if reject_busy && st.is_file() && crate::process::has_open_fd_for_uid(st.synth_dev, st.ino)? {
        return Err(SysError::Io {
            op: "unlinkat(busy_check)",
            source: std::io::Error::from_raw_os_error(libc::EBUSY),
        });
    }
    let flags = if is_dir { libc::AT_REMOVEDIR } else { 0 };
    // SAFETY: `dir` is valid and `c_name` is a validated single component.
    if unsafe { libc::unlinkat(dir.as_raw_fd(), c_name.as_ptr(), flags) } != 0 {
        return Err(SysError::last_os("unlinkat"));
    }
    Ok(())
}

pub fn fchmodat_user_write(
    dir: DirHandleRef<'_>,
    name: &OsStr,
    is_dir: bool,
) -> Result<(), SysError> {
    let c_name = validate_single_component(name)?;
    let st = fstatat_realdev(dir, name)?;
    if st.is_symlink() {
        return Err(SysError::InvalidPath(
            "refusing fchmodat on symbolic link".to_string(),
        ));
    }
    if is_dir && !st.is_dir() {
        return Err(SysError::InvalidPath(
            "refusing dir fchmodat on non-directory".to_string(),
        ));
    }
    if !is_dir && !st.is_file() {
        return Err(SysError::InvalidPath(
            "refusing file fchmodat on non-regular file".to_string(),
        ));
    }
    let add_bits: u16 = if is_dir { 0o700 } else { 0o200 };
    let new_mode = (st.mode & 0o7777) | add_bits;
    // Linux `fchmodat` rejects `AT_SYMLINK_NOFOLLOW` with `ENOTSUP`; we already verified `!st.is_symlink()`.
    // SAFETY: `dir` is valid and `c_name` is a single validated component.
    if unsafe { libc::fchmodat(dir.as_raw_fd(), c_name.as_ptr(), new_mode as libc::mode_t, 0) } != 0
    {
        return Err(SysError::last_os("fchmodat"));
    }
    Ok(())
}

pub fn rename_excl(from: &Path, to: &Path) -> Result<(), SysError> {
    let c_from = path_to_cstring(from)?;
    let c_to = path_to_cstring(to)?;
    // SAFETY: `SYS_renameat2` with `RENAME_NOREPLACE` atomically refuses overwriting `to`.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            c_from.as_ptr(),
            libc::AT_FDCWD,
            c_to.as_ptr(),
            RENAME_NOREPLACE,
        )
    };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(libc::ENOSYS) | Some(libc::EINVAL)) {
        // Fallback for filesystems without RENAME_NOREPLACE: hard-link fails with EEXIST atomically.
        std::fs::hard_link(from, to).map_err(|source| SysError::Io {
            op: "hard_link(rename_excl)",
            source,
        })?;
        std::fs::remove_file(from).map_err(|source| SysError::Io {
            op: "unlink(rename_excl)",
            source,
        })?;
        return Ok(());
    }
    Err(SysError::Io {
        op: "renameat2(RENAME_NOREPLACE)",
        source: err,
    })
}

pub fn p_core_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

#[allow(dead_code)]
pub(crate) fn borrowed_from_raw<'a>(fd: BorrowedFd<'a>) -> DirHandleRef<'a> {
    DirHandleRef::from_borrowed_fd(fd)
}

pub(crate) fn _unused_marker() {
    let _ = (S_IFDIR, S_IFLNK, S_IFMT, OsString::from_vec);
}
