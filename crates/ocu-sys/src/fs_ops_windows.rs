//! Windows NTFS/ReFS handle-anchored filesystem helpers for `ocu-sys`.
//! Uses `CreateFileW` with `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` to refuse
//! symlinks, junctions, and mount points, and maps OneDrive cloud placeholders to `SF_DATALESS`.

use crate::SysError;
use crate::constants::{S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, SF_DATALESS};
use crate::fs_ops::{DirHandle, DirHandleRef, MountInfo, RealStat};
use std::ffi::OsStr;
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Component, Path, PathBuf};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS, GENERIC_READ, HANDLE,
};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_OFFLINE,
    FILE_ATTRIBUTE_READONLY, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
    FILE_ATTRIBUTE_RECALL_ON_OPEN, FILE_ATTRIBUTE_REPARSE_POINT, FILE_DISPOSITION_INFO,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_DELETE, FILE_SHARE_NONE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FileDispositionInfo, GetDiskFreeSpaceExW,
    GetDriveTypeW, GetFileAttributesW, GetFileInformationByHandle, GetFinalPathNameByHandleW,
    GetVolumeInformationByHandleW, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    SetFileAttributesW, SetFileInformationByHandle, VOLUME_NAME_DOS,
};
use windows::core::PCWSTR;

const DELETE_ACCESS: u32 = 0x0001_0000;
const FILE_READ_ATTRIBUTES_ACCESS: u32 = 0x0000_0080;
const DRIVE_REMOTE: u32 = 4;
const DRIVE_CDROM: u32 = 5;
const FILE_CASE_SENSITIVE_SEARCH: u32 = 0x0000_0001;

#[derive(Debug)]
pub(crate) struct WinDirHandle {
    raw: isize,
    path: PathBuf,
}

// SAFETY: Win32 file/directory handles opened without thread-affine state may be sent/shared.
unsafe impl Send for WinDirHandle {}
unsafe impl Sync for WinDirHandle {}

impl Drop for WinDirHandle {
    fn drop(&mut self) {
        if self.raw != 0 && self.raw != -1 {
            // SAFETY: owned HANDLE from `CreateFileW`.
            let _ = unsafe { CloseHandle(HANDLE(self.raw as *mut core::ffi::c_void)) };
        }
    }
}

impl WinDirHandle {
    #[inline]
    pub(crate) fn as_ref(&self) -> WinDirHandleRef<'_> {
        WinDirHandleRef {
            raw: self.raw,
            path: &self.path,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct WinDirHandleRef<'a> {
    raw: isize,
    path: &'a Path,
}

impl<'a> WinDirHandleRef<'a> {
    #[inline]
    pub(crate) fn raw(self) -> HANDLE {
        HANDLE(self.raw as *mut core::ffi::c_void)
    }

    #[inline]
    pub(crate) fn path(self) -> &'a Path {
        self.path
    }
}

pub(crate) fn to_wide_nul(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(std::iter::once(0)).collect()
}

pub(crate) fn strip_extended_prefix(p: PathBuf) -> PathBuf {
    let s = p.to_string_lossy();
    if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
        PathBuf::from(format!(r"\\{rest}"))
    } else if let Some(rest) = s.strip_prefix(r"\\?\") {
        PathBuf::from(rest)
    } else {
        p
    }
}

pub(crate) fn is_cloud_placeholder(attrs: u32) -> bool {
    (attrs
        & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS.0
            | FILE_ATTRIBUTE_RECALL_ON_OPEN.0
            | FILE_ATTRIBUTE_OFFLINE.0))
        != 0
}

pub(crate) fn is_reparse_point(attrs: u32) -> bool {
    (attrs & FILE_ATTRIBUTE_REPARSE_POINT.0) != 0
}

fn validate_single_component(name: &OsStr) -> Result<(), SysError> {
    let s = name.to_string_lossy();
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains('/')
        || s.contains('\\')
        || s.contains('\0')
        || s.contains(':')
    {
        return Err(SysError::InvalidPath(format!(
            "expected single path component, got {name:?}"
        )));
    }
    Ok(())
}

fn file_info_to_realstat(info: &BY_HANDLE_FILE_INFORMATION) -> RealStat {
    let attrs = info.dwFileAttributes;
    let mode = if is_reparse_point(attrs) {
        S_IFLNK
    } else if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        S_IFDIR | 0o755
    } else {
        S_IFREG | 0o644
    };
    let size = ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64);
    let ino = ((info.nFileIndexHigh as u64) << 32) | (info.nFileIndexLow as u64);
    let filetime_100ns =
        ((info.ftLastWriteTime.dwHighDateTime as u64) << 32) | (info.ftLastWriteTime.dwLowDateTime as u64);
    // FILETIME epoch is 1601-01-01; Unix epoch is 1970-01-01 (11644473600 seconds later).
    const FILETIME_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
    let total_secs = (filetime_100ns / 10_000_000) as i64;
    let rem_100ns = (filetime_100ns % 10_000_000) as i64;
    let mtime_secs = total_secs - FILETIME_UNIX_EPOCH_SECS;
    let mtime_nsecs = rem_100ns * 100;
    let flags = if is_cloud_placeholder(attrs) {
        SF_DATALESS
    } else {
        0
    };
    let dev = info.dwVolumeSerialNumber as i32;
    RealStat {
        real_dev: dev,
        synth_dev: dev,
        ino,
        mode,
        nlink: info.nNumberOfLinks.min(u16::MAX as u32) as u16,
        uid: 0,
        gid: 0,
        size,
        // Round up to 4 KiB cluster estimate when FileStandardInfo isn't queried.
        alloc_bytes: size.div_ceil(4096).saturating_mul(4096),
        mtime_secs,
        mtime_nsecs,
        flags,
        gen_count: 0,
    }
}

pub(crate) fn query_handle_info(handle: HANDLE) -> Result<BY_HANDLE_FILE_INFORMATION, SysError> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `handle` is valid and `info` is writable.
    unsafe { GetFileInformationByHandle(handle, &mut info) }.map_err(|_| {
        SysError::last_os("GetFileInformationByHandle")
    })?;
    Ok(info)
}

fn final_path_for_handle(handle: HANDLE) -> Result<PathBuf, SysError> {
    let mut buf = vec![0u16; 1024];
    loop {
        // SAFETY: `buf` is valid writable UTF-16 storage.
        let len = unsafe { GetFinalPathNameByHandleW(handle, &mut buf, VOLUME_NAME_DOS) };
        if len == 0 {
            return Err(SysError::last_os("GetFinalPathNameByHandleW"));
        }
        if (len as usize) < buf.len() {
            let p = PathBuf::from(String::from_utf16_lossy(&buf[..len as usize]));
            return Ok(strip_extended_prefix(p));
        }
        buf.resize((len as usize) + 16, 0);
    }
}

fn open_handle_reparse_safe(path: &Path, desired_access: u32, share: u32) -> Result<HANDLE, SysError> {
    let wide = to_wide_nul(path.as_os_str());
    // SAFETY: `wide` is NUL-terminated.
    let handle = unsafe {
        CreateFileW(
            PCWSTR(wide.as_ptr()),
            desired_access,
            windows::Win32::Storage::FileSystem::FILE_SHARE_MODE(share),
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
            None,
        )
    }
    .map_err(|_| SysError::last_os("CreateFileW"))?;
    Ok(handle)
}

pub fn open_dir_nofollow_any(path: &Path) -> Result<DirHandle, SysError> {
    let mut built = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => built.push(p.as_os_str()),
            Component::RootDir => built.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(SysError::InvalidPath(format!(
                    "parent traversal disallowed in {path:?}"
                )));
            }
            Component::Normal(seg) => {
                validate_single_component(seg)?;
                built.push(seg);
                let wide = to_wide_nul(built.as_os_str());
                // SAFETY: `wide` is NUL-terminated.
                let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
                if attrs == u32::MAX {
                    return Err(SysError::last_os("GetFileAttributesW"));
                }
                if is_reparse_point(attrs) {
                    return Err(SysError::InvalidPath(format!(
                        "symlink or reparse point rejected: {built:?}"
                    )));
                }
                if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
                    return Err(SysError::Io {
                        op: "open_dir_nofollow_any",
                        source: std::io::Error::from_raw_os_error(267), // ERROR_DIRECTORY
                    });
                }
            }
        }
    }

    let handle = open_handle_reparse_safe(
        &built,
        FILE_READ_ATTRIBUTES_ACCESS,
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
    )?;
    let info = match query_handle_info(handle) {
        Ok(i) => i,
        Err(e) => {
            let _ = unsafe { CloseHandle(handle) };
            return Err(e);
        }
    };
    if is_reparse_point(info.dwFileAttributes) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) == 0 {
        let _ = unsafe { CloseHandle(handle) };
        return Err(SysError::InvalidPath(format!(
            "target is not a non-reparse directory: {built:?}"
        )));
    }
    let final_path = final_path_for_handle(handle).unwrap_or(built);
    Ok(DirHandle::from_win(WinDirHandle {
        raw: handle.0 as isize,
        path: final_path,
    }))
}

pub fn openat_dir_beneath(root: DirHandleRef<'_>, rel: &Path) -> Result<DirHandle, SysError> {
    if rel.is_absolute() {
        return Err(SysError::InvalidPath(format!(
            "relative path required, got {rel:?}"
        )));
    }
    let mut built = root.path().to_path_buf();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                validate_single_component(seg)?;
                built.push(seg);
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SysError::InvalidPath(format!(
                    "traversal component disallowed in {rel:?}"
                )));
            }
        }
    }
    open_dir_nofollow_any(&built)
}

pub fn openat_file_nocache_nofollow(dir: DirHandleRef<'_>, name: &OsStr) -> Result<File, SysError> {
    validate_single_component(name)?;
    let full = dir.path().join(name);
    let handle = open_handle_reparse_safe(
        &full,
        GENERIC_READ.0,
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
    )?;
    let info = match query_handle_info(handle) {
        Ok(i) => i,
        Err(e) => {
            let _ = unsafe { CloseHandle(handle) };
            return Err(e);
        }
    };
    if is_reparse_point(info.dwFileAttributes) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
        let _ = unsafe { CloseHandle(handle) };
        return Err(SysError::InvalidPath(
            "expected regular non-reparse file".to_string(),
        ));
    }
    // SAFETY: `handle` is an exclusively owned valid file handle.
    use std::os::windows::io::FromRawHandle;
    Ok(unsafe { File::from_raw_handle(handle.0) })
}

pub fn fstatat_realdev(dir: DirHandleRef<'_>, name: &OsStr) -> Result<RealStat, SysError> {
    lstat_realdev(&dir.path().join(name))
}

pub fn lstat_realdev(path: &Path) -> Result<RealStat, SysError> {
    let handle = open_handle_reparse_safe(
        path,
        FILE_READ_ATTRIBUTES_ACCESS,
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
    )?;
    let info = query_handle_info(handle);
    let _ = unsafe { CloseHandle(handle) };
    Ok(file_info_to_realstat(&info?))
}

pub fn open_evtonly_nofollow(path: &Path) -> Result<DirHandle, SysError> {
    let handle = open_handle_reparse_safe(
        path,
        FILE_READ_ATTRIBUTES_ACCESS,
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0,
    )?;
    let final_path = final_path_for_handle(handle).unwrap_or_else(|_| path.to_path_buf());
    Ok(DirHandle::from_win(WinDirHandle {
        raw: handle.0 as isize,
        path: final_path,
    }))
}

pub fn current_uid() -> u32 {
    0
}

pub fn fstat_fd_realdev(fd: DirHandleRef<'_>) -> Result<RealStat, SysError> {
    Ok(file_info_to_realstat(&query_handle_info(fd.raw())?))
}

pub fn fstat_file_realdev(file: &File) -> Result<RealStat, SysError> {
    let handle = HANDLE(file.as_raw_handle());
    Ok(file_info_to_realstat(&query_handle_info(handle)?))
}

pub fn fd_getpath(fd: DirHandleRef<'_>) -> Result<PathBuf, SysError> {
    final_path_for_handle(fd.raw())
}

pub fn file_getpath(file: &File) -> Result<PathBuf, SysError> {
    final_path_for_handle(HANDLE(file.as_raw_handle()))
}

pub fn fd_getpath_nofirmlink(fd: DirHandleRef<'_>) -> Result<PathBuf, SysError> {
    fd_getpath(fd)
}

pub fn fstatfs_info(fd: DirHandleRef<'_>) -> Result<MountInfo, SysError> {
    let mut fs_name_buf = [0u16; 64];
    let mut vol_flags: u32 = 0;
    // SAFETY: valid handle and writable UTF-16 buffer.
    let ok = unsafe {
        GetVolumeInformationByHandleW(
            fd.raw(),
            None,
            None,
            None,
            Some(&mut vol_flags),
            Some(&mut fs_name_buf),
        )
    };
    let fs_type = if ok.is_ok() {
        let len = fs_name_buf.iter().position(|&c| c == 0).unwrap_or(fs_name_buf.len());
        String::from_utf16_lossy(&fs_name_buf[..len]).to_ascii_lowercase()
    } else {
        "ntfs".to_string()
    };

    let mnt_on_name = fd_getpath(fd).unwrap_or_else(|_| fd.path().to_path_buf());
    let root_prefix = volume_root_for_path(&mnt_on_name);
    let root_wide = to_wide_nul(root_prefix.as_os_str());
    // SAFETY: `root_wide` is NUL-terminated.
    let drive_type = unsafe { GetDriveTypeW(PCWSTR(root_wide.as_ptr())) };
    let is_local = drive_type != DRIVE_REMOTE && drive_type != DRIVE_CDROM;
    let is_rdonly = drive_type == DRIVE_CDROM || (vol_flags & 0x0008_0000) != 0;

    let mut avail_caller: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut _free_bytes: u64 = 0;
    // SAFETY: `root_wide` is NUL-terminated and output pointers are valid.
    let _ = unsafe {
        GetDiskFreeSpaceExW(
            PCWSTR(root_wide.as_ptr()),
            Some(&mut avail_caller),
            Some(&mut total_bytes),
            Some(&mut _free_bytes),
        )
    };

    Ok(MountInfo {
        fs_type,
        mnt_flags: vol_flags,
        is_local,
        is_rdonly,
        bavail_bytes: avail_caller,
        total_bytes,
        mnt_on_name: root_prefix,
        mnt_from_name: String::new(),
    })
}

fn volume_root_for_path(p: &Path) -> PathBuf {
    let s = p.to_string_lossy();
    let bytes = s.as_bytes();
    if bytes.len() >= 2 && bytes[1] == b':' {
        PathBuf::from(format!(r"{}:\", s.chars().next().unwrap_or('C')))
    } else {
        PathBuf::from(r"C:\")
    }
}

pub fn volume_case_sensitive(fd: DirHandleRef<'_>) -> Result<bool, SysError> {
    let mut vol_flags: u32 = 0;
    // SAFETY: `fd` is a valid handle.
    let _ = unsafe {
        GetVolumeInformationByHandleW(fd.raw(), None, None, None, Some(&mut vol_flags), None)
    };
    Ok((vol_flags & FILE_CASE_SENSITIVE_SEARCH) != 0)
}

pub fn unlinkat_safe(
    dir: DirHandleRef<'_>,
    name: &OsStr,
    is_dir: bool,
    require_unique: bool,
    reject_busy: bool,
) -> Result<(), SysError> {
    validate_single_component(name)?;
    let full = dir.path().join(name);
    // Open exclusively with `FILE_SHARE_NONE` for files when `reject_busy` is requested so busy files fail atomically.
    let share = if reject_busy && !is_dir {
        FILE_SHARE_NONE.0
    } else {
        (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0
    };
    let handle = open_handle_reparse_safe(&full, DELETE_ACCESS | FILE_READ_ATTRIBUTES_ACCESS, share)?;
    let info = match query_handle_info(handle) {
        Ok(i) => i,
        Err(e) => {
            let _ = unsafe { CloseHandle(handle) };
            return Err(e);
        }
    };
    if is_reparse_point(info.dwFileAttributes) {
        if is_dir {
            let _ = unsafe { CloseHandle(handle) };
            return Err(SysError::InvalidPath(
                "refusing rmdir on reparse point".to_string(),
            ));
        }
        // Proceeding with a `FILE_FLAG_OPEN_REPARSE_POINT` handle deletes only the link itself.
    } else {
        let actually_dir = (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY.0) != 0;
        if is_dir != actually_dir {
            let _ = unsafe { CloseHandle(handle) };
            return Err(SysError::InvalidPath(
                "file type mismatch in unlinkat_safe".to_string(),
            ));
        }
        if require_unique && !is_dir && info.nNumberOfLinks != 1 {
            let _ = unsafe { CloseHandle(handle) };
            return Err(SysError::InvalidPath(format!(
                "refusing unlink on hardlinked file (nlink={})",
                info.nNumberOfLinks
            )));
        }
    }
    let disp = FILE_DISPOSITION_INFO {
        DeleteFile: true,
    };
    // SAFETY: `handle` has DELETE access and `disp` matches `FileDispositionInfo`.
    let res = unsafe {
        SetFileInformationByHandle(
            handle,
            FileDispositionInfo,
            (&disp as *const FILE_DISPOSITION_INFO).cast::<core::ffi::c_void>(),
            std::mem::size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    };
    let _ = unsafe { CloseHandle(handle) };
    res.map_err(|_| SysError::last_os("SetFileInformationByHandle(FileDispositionInfo)"))?;
    Ok(())
}

pub fn fchmodat_user_write(
    dir: DirHandleRef<'_>,
    name: &OsStr,
    _is_dir: bool,
) -> Result<(), SysError> {
    validate_single_component(name)?;
    let full = dir.path().join(name);
    let wide = to_wide_nul(full.as_os_str());
    // SAFETY: `wide` is NUL-terminated.
    let attrs = unsafe { GetFileAttributesW(PCWSTR(wide.as_ptr())) };
    if attrs == u32::MAX {
        return Err(SysError::last_os("GetFileAttributesW"));
    }
    if is_reparse_point(attrs) {
        return Err(SysError::InvalidPath(
            "refusing attribute change on reparse point".to_string(),
        ));
    }
    if (attrs & FILE_ATTRIBUTE_READONLY.0) != 0 {
        let next = attrs & !FILE_ATTRIBUTE_READONLY.0;
        // SAFETY: `wide` is NUL-terminated and clears only the READONLY bit.
        unsafe { SetFileAttributesW(PCWSTR(wide.as_ptr()), windows::Win32::Storage::FileSystem::FILE_FLAGS_AND_ATTRIBUTES(next)) }
            .map_err(|_| SysError::last_os("SetFileAttributesW"))?;
    }
    Ok(())
}

pub fn rename_excl(from: &Path, to: &Path) -> Result<(), SysError> {
    let w_from = to_wide_nul(from.as_os_str());
    let w_to = to_wide_nul(to.as_os_str());
    // Flags exclude MOVEFILE_REPLACE_EXISTING so Windows fails with ERROR_ALREADY_EXISTS/ERROR_FILE_EXISTS.
    // SAFETY: both paths are NUL-terminated UTF-16.
    unsafe { MoveFileExW(PCWSTR(w_from.as_ptr()), PCWSTR(w_to.as_ptr()), MOVEFILE_WRITE_THROUGH) }
        .map_err(|_| {
            let err = std::io::Error::last_os_error();
            let _ = (ERROR_ALREADY_EXISTS, ERROR_FILE_EXISTS);
            SysError::Io {
                op: "MoveFileExW(excl)",
                source: err,
            }
        })
}

pub fn p_core_count() -> usize {
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}

pub(crate) fn _keep_imports_used() {
    let _ = (S_IFMT, S_IFDIR, S_IFREG, S_IFLNK);
}
