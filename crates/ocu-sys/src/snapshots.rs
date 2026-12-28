//! Platform snapshot listing, zero-prompt access probes, and elevation check.

use crate::SysError;
use std::path::Path;

/// List local filesystem snapshots (macOS APFS Time Machine snapshots; Linux Btrfs/Snapper best-effort; empty on Windows).
pub fn list_apfs_local_snapshots(mount_path: &Path) -> Result<Vec<String>, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::list_apfs_local_snapshots(mount_path)
    }
    #[cfg(target_os = "linux")]
    {
        let _ = mount_path;
        Ok(linux::list_btrfs_snapshots())
    }
    #[cfg(windows)]
    {
        let _ = mount_path;
        Ok(Vec::new())
    }
}

/// Zero-prompt Full Disk Access probe (macOS TCC.db probe; always `true` on Linux/Windows).
pub fn probe_full_disk_access() -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::probe_full_disk_access()
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// Check whether the current process is running elevated (`root` on Unix, Administrator token on Windows).
pub fn is_process_elevated() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: `geteuid()` is infallible.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(windows)]
    {
        windows_impl::is_elevated()
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use crate::SysError;
    use crate::constants::{
        ATTR_BIT_MAP_COUNT, ATTR_CMN_NAME, ATTR_CMN_RETURNED_ATTRS, O_CLOEXEC, O_DIRECTORY,
        O_RDONLY,
    };
    use crate::fs_ops_macos::{AttrList, AttrReference, AttributeSet, path_to_cstring};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::path::Path;
    use std::process::Command;

    unsafe extern "C" {
        fn fs_snapshot_list(
            dirfd: libc::c_int,
            attr_list: *mut AttrList,
            attr_buf: *mut libc::c_void,
            buf_size: libc::size_t,
            flags: u32,
        ) -> libc::c_int;
    }

    pub(super) fn list_apfs_local_snapshots(mount_path: &Path) -> Result<Vec<String>, SysError> {
        let c_path = path_to_cstring(mount_path)?;
        let fd_raw = unsafe { libc::open(c_path.as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
        if fd_raw < 0 {
            return Err(SysError::last_os("open(mount_path)"));
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd_raw) };

        let mut attr_list = AttrList {
            bitmapcount: ATTR_BIT_MAP_COUNT,
            reserved: 0,
            commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_NAME,
            volattr: 0,
            dirattr: 0,
            fileattr: 0,
            forkattr: 0,
        };

        #[repr(C, align(8))]
        struct SnapBuf([u8; 32_768]);
        let mut buf = Box::new(SnapBuf([0u8; 32_768]));
        let mut names = Vec::new();

        loop {
            let count = unsafe {
                fs_snapshot_list(
                    fd.as_raw_fd(),
                    &mut attr_list,
                    buf.0.as_mut_ptr().cast::<libc::c_void>(),
                    buf.0.len(),
                    0,
                )
            };
            if count < 0 {
                let err = std::io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EPERM) | Some(libc::EACCES)) {
                    return fallback_tmutil_snapshots(mount_path);
                }
                return Err(SysError::Io {
                    op: "fs_snapshot_list",
                    source: err,
                });
            }
            if count == 0 {
                break;
            }

            let raw = &buf.0;
            let mut rec_start = 0usize;
            for _ in 0..(count as usize) {
                if rec_start + 4 + std::mem::size_of::<AttributeSet>() > raw.len() {
                    return Err(SysError::MalformedBulkRecord("truncated snapshot header"));
                }
                let rec_len =
                    u32::from_ne_bytes(raw[rec_start..rec_start + 4].try_into().unwrap()) as usize;
                let rec_end = rec_start
                    .checked_add(rec_len)
                    .ok_or(SysError::MalformedBulkRecord("snapshot length overflow"))?;
                if rec_len < 4 + std::mem::size_of::<AttributeSet>() || rec_end > raw.len() {
                    return Err(SysError::MalformedBulkRecord("invalid snapshot record bounds"));
                }
                let mut cur = rec_start + 4;
                let returned = unsafe {
                    raw.as_ptr()
                        .add(cur)
                        .cast::<AttributeSet>()
                        .read_unaligned()
                };
                cur += std::mem::size_of::<AttributeSet>();

                if (returned.commonattr & ATTR_CMN_NAME) != 0 {
                    let ref_pos = cur;
                    if cur + std::mem::size_of::<AttrReference>() > rec_end {
                        return Err(SysError::MalformedBulkRecord("truncated snapshot name ref"));
                    }
                    let attr_ref = unsafe {
                        raw.as_ptr()
                            .add(cur)
                            .cast::<AttrReference>()
                            .read_unaligned()
                    };
                    if attr_ref.attr_dataoffset >= 0
                        && let Some(s_start) = ref_pos.checked_add(attr_ref.attr_dataoffset as usize)
                        && let Some(s_end) = s_start.checked_add(attr_ref.attr_length as usize)
                        && s_end <= rec_end
                    {
                        let mut slice = &raw[s_start..s_end];
                        while let Some(&0) = slice.last() {
                            slice = &slice[..slice.len() - 1];
                        }
                        if !slice.is_empty() {
                            names.push(String::from_utf8_lossy(slice).into_owned());
                        }
                    }
                }
                rec_start = rec_end;
            }
        }
        Ok(names)
    }

    fn fallback_tmutil_snapshots(mount_path: &Path) -> Result<Vec<String>, SysError> {
        let out = Command::new("/usr/bin/tmutil")
            .arg("listlocalsnapshots")
            .arg(mount_path)
            .output()
            .map_err(|source| SysError::Io {
                op: "tmutil listlocalsnapshots",
                source,
            })?;
        if !out.status.success() {
            return Ok(Vec::new());
        }
        let stdout = String::from_utf8_lossy(&out.stdout);
        let mut names = Vec::new();
        for line in stdout.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty()
                || trimmed.ends_with(':')
                || trimmed.starts_with("Snapshots for ")
                || trimmed.contains(' ')
            {
                continue;
            }
            names.push(trimmed.to_string());
        }
        Ok(names)
    }

    pub(super) fn probe_full_disk_access() -> bool {
        const TCC_DB: &std::ffi::CStr = c"/Library/Application Support/com.apple.TCC/TCC.db";
        let fd = unsafe { libc::open(TCC_DB.as_ptr(), O_RDONLY | O_CLOEXEC) };
        if fd >= 0 {
            unsafe { libc::close(fd) };
            true
        } else {
            false
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::fs;
    pub(super) fn list_btrfs_snapshots() -> Vec<String> {
        let Ok(rd) = fs::read_dir("/.snapshots") else {
            return Vec::new();
        };
        let mut names: Vec<String> = rd
            .flatten()
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.chars().all(|c| c.is_ascii_digit()))
            .collect();
        names.sort();
        names
    }
}

#[cfg(windows)]
mod windows_impl {
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::Security::{
        GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    pub(super) fn is_elevated() -> bool {
        let mut token = HANDLE::default();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) }.is_err() {
            return false;
        }
        let mut elev = TOKEN_ELEVATION::default();
        let mut ret_len = 0u32;
        let ok = unsafe {
            GetTokenInformation(
                token,
                TokenElevation,
                Some((&mut elev as *mut TOKEN_ELEVATION).cast::<core::ffi::c_void>()),
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut ret_len,
            )
        }
        .is_ok();
        let _ = unsafe { CloseHandle(token) };
        ok && elev.TokenIsElevated != 0
    }
}
