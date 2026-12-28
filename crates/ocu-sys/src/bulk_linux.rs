//! Linux directory iteration backend implementing the same `read_dir_bulk_while` contract
//! via `fcntl(F_DUPFD_CLOEXEC)` + `fdopendir` + `readdir` + `fstatat(AT_SYMLINK_NOFOLLOW)`.

#![allow(clippy::unnecessary_cast)]

use crate::SysError;
use crate::bulk::{BulkAttrBuffer, BulkEntry, ObjType};
use crate::constants::{DIR_MNTSTATUS_MNTPOINT, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG};
use crate::fs_ops::DirHandleRef;
use crate::fs_ops_linux::fold_dev;
use std::ffi::{CStr, OsStr};
use std::ops::ControlFlow;
use std::os::unix::ffi::OsStrExt;

pub fn read_dir_bulk_while<F>(
    dir: DirHandleRef<'_>,
    buf: &mut BulkAttrBuffer,
    mut visit: F,
) -> Result<usize, SysError>
where
    F: FnMut(BulkEntry<'_>) -> ControlFlow<()>,
{
    if buf.exhausted {
        buf.exhausted = false;
        return Ok(0);
    }

    let mut parent_st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir` holds a valid fd.
    if unsafe { libc::fstat(dir.as_raw_fd(), &mut parent_st) } != 0 {
        return Err(SysError::last_os("fstat(dir)"));
    }
    let parent_dev = fold_dev(parent_st.st_dev);

    // Duplicate fd so `closedir` never closes the caller's `DirHandle`.
    // SAFETY: `dir` holds a valid fd.
    let dup_fd = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup_fd < 0 {
        return Err(SysError::last_os("fcntl(F_DUPFD_CLOEXEC)"));
    }
    // SAFETY: rewind duplicated dirfd descriptor offset to 0 before `fdopendir`.
    unsafe { libc::lseek(dup_fd, 0, libc::SEEK_SET) };
    // SAFETY: `dup_fd` is exclusively owned and transferred to `fdopendir`.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = SysError::last_os("fdopendir");
        // SAFETY: `fdopendir` failed so we still own `dup_fd`.
        unsafe { libc::close(dup_fd) };
        return Err(err);
    }

    struct DirGuard(*mut libc::DIR);
    impl Drop for DirGuard {
        fn drop(&mut self) {
            if !self.0.is_null() {
                // SAFETY: `self.0` was returned by `fdopendir`.
                unsafe { libc::closedir(self.0) };
            }
        }
    }
    let guard = DirGuard(dirp);

    let mut visited = 0usize;
    let mut broke = false;
    loop {
        // SAFETY: clear errno and call `readdir`.
        unsafe { *libc::__errno_location() = 0 };
        let ent = unsafe { libc::readdir(guard.0) };
        if ent.is_null() {
            let e = std::io::Error::last_os_error();
            if e.raw_os_error().unwrap_or(0) != 0 {
                return Err(SysError::Io {
                    op: "readdir",
                    source: e,
                });
            }
            break;
        }

        // SAFETY: `d_name` is a NUL-terminated C string inside `ent`.
        let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
        let bytes = name_c.to_bytes();
        if bytes == b"." || bytes == b".." || bytes.is_empty() {
            continue;
        }
        let name_os = OsStr::from_bytes(bytes);

        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir` is valid and `name_c` is NUL-terminated.
        let rc = unsafe {
            libc::fstatat(
                dir.as_raw_fd(),
                name_c.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        let (entry, entry_err) = if rc != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            (
                BulkEntry {
                    name: name_os,
                    dev: parent_dev,
                    real_dev: parent_dev,
                    obj_type: ObjType::Other(0),
                    mtime_secs: 0,
                    mtime_nsecs: 0,
                    owner_uid: 0,
                    flags: 0,
                    gen_count: 0,
                    file_id: 0,
                    entry_count: None,
                    mount_status: 0,
                    link_count: 0,
                    total_size: 0,
                    alloc_size: 0,
                    clone_id: 0,
                    ext_flags: 0,
                    entry_error: errno,
                },
                true,
            )
        } else {
            let mode = (st.st_mode as u32 & 0xFFFF) as u16;
            let obj_type = match mode & S_IFMT {
                S_IFREG => ObjType::Regular,
                S_IFDIR => ObjType::Directory,
                S_IFLNK => ObjType::Symlink,
                _ => ObjType::Other(u32::from(mode & S_IFMT)),
            };
            let dev = fold_dev(st.st_dev);
            let mount_status = if obj_type == ObjType::Directory && dev != parent_dev {
                DIR_MNTSTATUS_MNTPOINT
            } else {
                0
            };
            (
                BulkEntry {
                    name: name_os,
                    dev,
                    real_dev: dev,
                    obj_type,
                    mtime_secs: st.st_mtime as i64,
                    mtime_nsecs: st.st_mtime_nsec as i64,
                    owner_uid: st.st_uid,
                    flags: 0,
                    gen_count: 0,
                    file_id: st.st_ino,
                    entry_count: None,
                    mount_status,
                    link_count: st.st_nlink as u32,
                    total_size: st.st_size.max(0) as u64,
                    alloc_size: (st.st_blocks.max(0) as u64).saturating_mul(512),
                    clone_id: 0,
                    ext_flags: 0,
                    entry_error: None,
                },
                false,
            )
        };
        let _ = entry_err;
        visited += 1;
        if visit(entry).is_break() {
            broke = true;
            break;
        }
    }

    if visited > 0 && !broke {
        buf.exhausted = true;
    }
    Ok(visited)
}

pub fn getattrlistat_private_size(_dir: DirHandleRef<'_>, _name: &OsStr) -> Result<u64, SysError> {
    Err(SysError::Unsupported("getattrlistat_private_size"))
}
