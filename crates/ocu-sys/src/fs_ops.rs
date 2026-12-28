//! Cross-platform directory handle, stat metadata, mount info, and OS integration helpers.
//! Delegates low-level implementation to `fs_ops_macos`, `fs_ops_linux`, or `fs_ops_windows`.

use crate::SysError;
use crate::constants::{PROTECTED_BSD_FLAGS, S_IFDIR, S_IFLNK, S_IFMT, S_IFREG, SF_DATALESS, SF_FIRMLINK, SF_RESTRICTED};
use std::path::PathBuf;

/// Opaque owned directory handle (`OwnedFd` on Unix, Win32 `HANDLE` on Windows).
#[derive(Debug)]
pub struct DirHandle {
    #[cfg(unix)]
    inner: std::os::fd::OwnedFd,
    #[cfg(windows)]
    inner: crate::fs_ops_windows::WinDirHandle,
}

/// Borrowed reference to a [`DirHandle`] (`BorrowedFd` on Unix, borrowed `HANDLE` + path on Windows).
#[derive(Debug, Clone, Copy)]
pub struct DirHandleRef<'a> {
    #[cfg(unix)]
    inner: std::os::fd::BorrowedFd<'a>,
    #[cfg(windows)]
    inner: crate::fs_ops_windows::WinDirHandleRef<'a>,
}

impl DirHandle {
    #[inline]
    pub fn as_handle(&self) -> DirHandleRef<'_> {
        #[cfg(unix)]
        {
            use std::os::fd::AsFd;
            DirHandleRef {
                inner: self.inner.as_fd(),
            }
        }
        #[cfg(windows)]
        {
            DirHandleRef {
                inner: self.inner.as_ref(),
            }
        }
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn from_owned_fd(inner: std::os::fd::OwnedFd) -> Self {
        Self { inner }
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) fn from_win(inner: crate::fs_ops_windows::WinDirHandle) -> Self {
        Self { inner }
    }
}

impl<'a> DirHandleRef<'a> {
    #[cfg(target_os = "macos")]
    #[inline]
    pub(crate) fn as_borrowed_fd(self) -> std::os::fd::BorrowedFd<'a> {
        self.inner
    }

    #[cfg(unix)]
    #[inline]
    pub(crate) fn as_raw_fd(self) -> i32 {
        use std::os::fd::AsRawFd;
        self.inner.as_raw_fd()
    }

    #[cfg(unix)]
    #[inline]
    #[allow(dead_code)]
    pub(crate) fn from_borrowed_fd(inner: std::os::fd::BorrowedFd<'a>) -> Self {
        Self { inner }
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) fn raw(self) -> windows::Win32::Foundation::HANDLE {
        self.inner.raw()
    }

    #[cfg(windows)]
    #[inline]
    pub(crate) fn path(self) -> &'a std::path::Path {
        self.inner.path()
    }
}

/// Cross-platform stat metadata (populated with Darwin's true physical `real_dev` on macOS).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealStat {
    pub real_dev: i32,
    pub synth_dev: i32,
    pub ino: u64,
    pub mode: u16,
    pub nlink: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub alloc_bytes: u64,
    pub mtime_secs: i64,
    pub mtime_nsecs: i64,
    pub flags: u32,
    pub gen_count: u32,
}

impl RealStat {
    #[inline]
    pub fn file_type_bits(&self) -> u16 {
        self.mode & S_IFMT
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        self.file_type_bits() == S_IFDIR
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.file_type_bits() == S_IFREG
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.file_type_bits() == S_IFLNK
    }

    #[inline]
    pub fn is_dataless(&self) -> bool {
        (self.flags & SF_DATALESS) != 0
    }

    #[inline]
    pub fn is_restricted(&self) -> bool {
        (self.flags & SF_RESTRICTED) != 0
    }

    #[inline]
    pub fn is_firmlink(&self) -> bool {
        (self.flags & SF_FIRMLINK) != 0
    }

    #[inline]
    pub fn has_protected_flags(&self) -> bool {
        (self.flags & PROTECTED_BSD_FLAGS) != 0
    }
}

/// Mount / volume metadata returned by `fstatfs_info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub fs_type: String,
    pub mnt_flags: u32,
    pub is_local: bool,
    pub is_rdonly: bool,
    pub bavail_bytes: u64,
    pub total_bytes: u64,
    pub mnt_on_name: PathBuf,
    pub mnt_from_name: String,
}

#[cfg(target_os = "macos")]
pub use crate::fs_ops_macos::{
    current_uid, fd_getpath, fd_getpath_nofirmlink, file_getpath, fchmodat_user_write,
    fstat_fd_realdev, fstat_file_realdev, fstatat_realdev, fstatfs_info, lstat_realdev,
    open_dir_nofollow_any, open_evtonly_nofollow, openat_dir_beneath, openat_file_nocache_nofollow,
    p_core_count, rename_excl, unlinkat_safe, volume_case_sensitive,
};

#[cfg(target_os = "linux")]
pub use crate::fs_ops_linux::{
    current_uid, fd_getpath, fd_getpath_nofirmlink, file_getpath, fchmodat_user_write,
    fstat_fd_realdev, fstat_file_realdev, fstatat_realdev, fstatfs_info, lstat_realdev,
    open_dir_nofollow_any, open_evtonly_nofollow, openat_dir_beneath, openat_file_nocache_nofollow,
    p_core_count, rename_excl, unlinkat_safe, volume_case_sensitive,
};

#[cfg(windows)]
pub use crate::fs_ops_windows::{
    current_uid, fd_getpath, fd_getpath_nofirmlink, file_getpath, fchmodat_user_write,
    fstat_fd_realdev, fstat_file_realdev, fstatat_realdev, fstatfs_info, lstat_realdev,
    open_dir_nofollow_any, open_evtonly_nofollow, openat_dir_beneath, openat_file_nocache_nofollow,
    p_core_count, rename_excl, unlinkat_safe, volume_case_sensitive,
};

/// Resolve the current user's home directory across macOS, Linux, and Windows.
pub fn user_home_dir() -> Option<PathBuf> {
    #[cfg(unix)]
    {
        std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }
    #[cfg(windows)]
    {
        if let Some(p) = std::env::var_os("USERPROFILE").filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(p));
        }
        if let (Some(drive), Some(path)) =
            (std::env::var_os("HOMEDRIVE"), std::env::var_os("HOMEPATH"))
        {
            let mut combined = drive;
            combined.push(path);
            if !combined.is_empty() {
                return Some(PathBuf::from(combined));
            }
        }
        std::env::var_os("HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
    }
}

/// Detect the user's preferred UI locale string (e.g. `"zh-CN"`, `"ja_JP.UTF-8"`).
pub fn user_locale_hint() -> Option<String> {
    for var in ["LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(var) {
            let trimmed = val.trim();
            if !trimmed.is_empty() && trimmed != "C" && trimmed != "POSIX" {
                return Some(trimmed.to_string());
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let out = std::process::Command::new("/usr/bin/defaults")
            .args(["read", "-g", "AppleLanguages"])
            .output()
            .ok()?;
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            for line in text.lines() {
                let cleaned = line.trim().trim_matches(|c| c == '"' || c == ',' || c == '(' || c == ')');
                if !cleaned.is_empty() {
                    return Some(cleaned.to_string());
                }
            }
        }
    }

    #[cfg(windows)]
    {
        let mut buf = [0u16; 85];
        // SAFETY: `buf` is a writable UTF-16 buffer of size `LOCALE_NAME_MAX_LENGTH` (85).
        let len = unsafe { windows::Win32::Globalization::GetUserDefaultLocaleName(&mut buf) };
        if len > 1 {
            return Some(String::from_utf16_lossy(&buf[..(len as usize - 1)]));
        }
    }

    None
}

/// Reveal an existing file or directory in the native file manager
/// (Finder on macOS, `xdg-open` on Linux, Explorer on Windows).
pub fn reveal_in_file_manager(path: &std::path::Path) -> Result<(), SysError> {
    if std::fs::symlink_metadata(path).is_err() {
        return Err(SysError::InvalidPath(format!(
            "Path does not exist: {}",
            path.display()
        )));
    }

    #[cfg(target_os = "macos")]
    {
        let status = std::process::Command::new("/usr/bin/open")
            .arg("-R")
            .arg(path)
            .status()
            .map_err(|source| SysError::Io {
                op: "open -R",
                source,
            })?;
        if !status.success() {
            return Err(SysError::Foundation(format!(
                "/usr/bin/open -R exited with status {:?}",
                status.code()
            )));
        }
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let target = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        std::process::Command::new("xdg-open")
            .arg(target)
            .spawn()
            .map_err(|source| SysError::Io {
                op: "xdg-open",
                source,
            })?;
        Ok(())
    }

    #[cfg(windows)]
    {
        // `explorer.exe /select,<path>` commonly returns exit code 1 even on success, so spawn detached.
        std::process::Command::new("explorer.exe")
            .arg(format!("/select,{}", path.display()))
            .spawn()
            .map_err(|source| SysError::Io {
                op: "explorer.exe",
                source,
            })?;
        Ok(())
    }
}
