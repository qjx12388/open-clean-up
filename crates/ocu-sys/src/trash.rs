//! Platform-native Trash / Recycle Bin operations (NEVER falls back to permanent unlink).
//! - macOS: Cocoa `NSFileManager::trashItemAtURL`.
//! - Linux: FreeDesktop Trash Spec 1.0 (`$XDG_DATA_HOME/Trash/{files,info}`).
//! - Windows: Shell `IFileOperation` with `FOF_ALLOWUNDO | FOFX_RECYCLEONDELETE`.

use crate::SysError;
use std::path::{Path, PathBuf};

/// Move `canonical_path` to the OS Trash / Recycle Bin and return the destination path (or original
/// marker path on Windows when Recycle Bin hides the internal `$R*` name).
/// NEVER falls back to permanent deletion (Safety Invariant I12).
pub fn trash_item(canonical_path: &Path) -> Result<PathBuf, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::trash_item(canonical_path)
    }
    #[cfg(target_os = "linux")]
    {
        linux::trash_item(canonical_path)
    }
    #[cfg(windows)]
    {
        windows_impl::trash_item(canonical_path)
    }
}

/// Query available capacity on the volume backing `path` (includes APFS purgeable space on macOS).
pub fn volume_available_important_bytes(path: &Path) -> Result<u64, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::volume_available_important_bytes(path)
    }
    #[cfg(target_os = "linux")]
    {
        linux::volume_available_important_bytes(path)
    }
    #[cfg(windows)]
    {
        windows_impl::volume_available_important_bytes(path)
    }
}

#[cfg(target_os = "macos")]
mod macos {
    use crate::SysError;
    use objc2::rc::{Retained, autoreleasepool};
    use objc2::runtime::AnyObject;
    use objc2_foundation::{
        NSFileManager, NSNumber, NSString, NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey,
    };
    use std::path::{Path, PathBuf};

    pub(super) fn trash_item(canonical_path: &Path) -> Result<PathBuf, SysError> {
        autoreleasepool(|_| {
            let url = path_to_nsurl(canonical_path)?;
            let fm = NSFileManager::defaultManager();
            let mut resulting_url: Option<Retained<NSURL>> = None;

            let res = fm.trashItemAtURL_resultingItemURL_error(&url, Some(&mut resulting_url));
            if let Err(err) = res {
                return Err(SysError::Foundation(err.localizedDescription().to_string()));
            }

            if let Some(trashed) = resulting_url
                && let Some(ns_path) = trashed.path()
            {
                return Ok(PathBuf::from(ns_path.to_string()));
            }

            Err(SysError::Foundation(
                "trashItemAtURL succeeded without returning resultingItemURL".to_string(),
            ))
        })
    }

    pub(super) fn volume_available_important_bytes(path: &Path) -> Result<u64, SysError> {
        autoreleasepool(|_| {
            let url = path_to_nsurl(path)?;
            let mut value: Option<Retained<AnyObject>> = None;
            // SAFETY: `NSURLVolumeAvailableCapacityForImportantUsageKey` is a Foundation constant key.
            let res = unsafe {
                url.getResourceValue_forKey_error(
                    &mut value,
                    NSURLVolumeAvailableCapacityForImportantUsageKey,
                )
            };
            if let Err(err) = res {
                return Err(SysError::Foundation(err.localizedDescription().to_string()));
            }
            let obj = value.ok_or_else(|| {
                SysError::Foundation(
                    "NSURLVolumeAvailableCapacityForImportantUsageKey returned nil".to_string(),
                )
            })?;
            let num = obj.downcast::<NSNumber>().map_err(|_| {
                SysError::Foundation(
                    "NSURLVolumeAvailableCapacityForImportantUsageKey was not NSNumber".to_string(),
                )
            })?;
            Ok(num.longLongValue().max(0) as u64)
        })
    }

    fn path_to_nsurl(path: &Path) -> Result<Retained<NSURL>, SysError> {
        let s = path.to_str().ok_or_else(|| {
            SysError::InvalidPath(format!("non-UTF-8 path unsupported by NSURL: {:?}", path))
        })?;
        let ns_str = NSString::from_str(s);
        Ok(NSURL::fileURLWithPath(&ns_str))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::SysError;
    use crate::fs_ops::{lstat_realdev, rename_excl, user_home_dir};
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) fn trash_item(canonical_path: &Path) -> Result<PathBuf, SysError> {
        let home = user_home_dir()
            .ok_or_else(|| SysError::InvalidPath("HOME not set for FreeDesktop Trash".into()))?;
        let data_home = std::env::var_os("XDG_DATA_HOME")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".local/share"));
        let trash_dir = data_home.join("Trash");
        let files_dir = trash_dir.join("files");
        let info_dir = trash_dir.join("info");
        fs::create_dir_all(&files_dir).map_err(|source| SysError::Io {
            op: "create Trash/files",
            source,
        })?;
        fs::create_dir_all(&info_dir).map_err(|source| SysError::Io {
            op: "create Trash/info",
            source,
        })?;

        // Refuse cross-device rename rather than copying+deleting (preserves atomic move & no unlink fallback).
        let src_dev = lstat_realdev(canonical_path)?.real_dev;
        let dst_dev = lstat_realdev(&files_dir)?.real_dev;
        if src_dev != dst_dev {
            return Err(SysError::Unsupported(
                "cross-device FreeDesktop Trash move unsupported without volume trash",
            ));
        }

        let base_name = canonical_path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| SysError::InvalidPath("trash source missing filename".into()))?;
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let deletion_date = format_iso_utc(now_secs);
        let encoded_src = percent_encode_path(&canonical_path.to_string_lossy());

        for attempt in 0u32..1000 {
            let candidate = if attempt == 0 {
                base_name.to_string()
            } else {
                format!("{base_name}.{attempt}")
            };
            let info_path = info_dir.join(format!("{candidate}.trashinfo"));
            let mut info_file = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&info_path)
            {
                Ok(f) => f,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(source) => {
                    return Err(SysError::Io {
                        op: "create .trashinfo",
                        source,
                    });
                }
            };
            let content = format!("[Trash Info]\nPath={encoded_src}\nDeletionDate={deletion_date}\n");
            if let Err(source) = info_file.write_all(content.as_bytes()) {
                let _ = fs::remove_file(&info_path);
                return Err(SysError::Io {
                    op: "write .trashinfo",
                    source,
                });
            }
            drop(info_file);

            let dst_path = files_dir.join(&candidate);
            match rename_excl(canonical_path, &dst_path) {
                Ok(()) => return Ok(dst_path),
                Err(err) if err.is_exists() => {
                    let _ = fs::remove_file(&info_path);
                    continue;
                }
                Err(err) => {
                    let _ = fs::remove_file(&info_path);
                    return Err(err);
                }
            }
        }
        Err(SysError::Foundation(
            "could not allocate unique FreeDesktop Trash filename".to_string(),
        ))
    }

    pub(super) fn volume_available_important_bytes(path: &Path) -> Result<u64, SysError> {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| SysError::NulByte)?;
        let mut svfs: libc::statvfs = unsafe { std::mem::zeroed() };
        // SAFETY: `c` is NUL-terminated and `svfs` is writable.
        if unsafe { libc::statvfs(c.as_ptr(), &mut svfs) } != 0 {
            return Err(SysError::last_os("statvfs"));
        }
        let bsize = if svfs.f_frsize > 0 {
            svfs.f_frsize as u64
        } else {
            svfs.f_bsize as u64
        };
        Ok((svfs.f_bavail as u64).saturating_mul(bsize))
    }

    fn percent_encode_path(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        for b in s.bytes() {
            if b.is_ascii_alphanumeric() || matches!(b, b'/' | b'-' | b'_' | b'.' | b'~') {
                out.push(b as char);
            } else {
                out.push_str(&format!("%{b:02X}"));
            }
        }
        out
    }

    fn format_iso_utc(epoch: u64) -> String {
        let secs_day = epoch % 86_400;
        let days = (epoch / 86_400) as i64;
        // Howard Hinnant's civil-from-days conversion.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z - era * 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let y = yoe + era * 400;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let d = doy - (153 * mp + 2) / 5 + 1;
        let m = if mp < 10 { mp + 3 } else { mp - 9 };
        let y = if m <= 2 { y + 1 } else { y };
        let hh = secs_day / 3600;
        let mm = (secs_day % 3600) / 60;
        let ss = secs_day % 60;
        format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}")
    }
}

#[cfg(windows)]
mod windows_impl {
    use crate::SysError;
    use crate::fs_ops_windows::to_wide_nul;
    use std::path::{Path, PathBuf};
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    use windows::Win32::System::Com::{
        CLSCTX_ALL, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
    };
    use windows::Win32::UI::Shell::{
        FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, FOFX_RECYCLEONDELETE,
        FileOperation, IFileOperation, IShellItem, SHCreateItemFromParsingName,
    };
    use windows::core::PCWSTR;

    pub(super) fn trash_item(canonical_path: &Path) -> Result<PathBuf, SysError> {
        let wide = to_wide_nul(canonical_path.as_os_str());
        // SAFETY: STA COM lifecycle balanced cleanly within this call.
        let init_hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        let should_uninit = init_hr.is_ok();
        let res = (|| -> Result<PathBuf, SysError> {
            // SAFETY: create standard Windows Shell `IFileOperation` COM object.
            let op: IFileOperation = unsafe { CoCreateInstance(&FileOperation, None, CLSCTX_ALL) }
                .map_err(|e| SysError::Foundation(format!("CoCreateInstance(FileOperation): {e}")))?;
            // FOF_ALLOWUNDO + FOFX_RECYCLEONDELETE guarantees Recycle Bin only (never silent unlink).
            let flags = FOF_ALLOWUNDO
                | FOF_NOCONFIRMATION
                | FOF_NOERRORUI
                | FOF_SILENT
                | FOFX_RECYCLEONDELETE;
            unsafe { op.SetOperationFlags(flags) }
                .map_err(|e| SysError::Foundation(format!("SetOperationFlags: {e}")))?;
            let item: IShellItem =
                unsafe { SHCreateItemFromParsingName(PCWSTR(wide.as_ptr()), None) }
                    .map_err(|e| SysError::Foundation(format!("SHCreateItemFromParsingName: {e}")))?;
            unsafe { op.DeleteItem(&item, None) }
                .map_err(|e| SysError::Foundation(format!("DeleteItem: {e}")))?;
            unsafe { op.PerformOperations() }
                .map_err(|e| SysError::Foundation(format!("PerformOperations: {e}")))?;
            let aborted = unsafe { op.GetAnyOperationsAborted() }.map(|b| b.as_bool()).unwrap_or(false);
            if aborted {
                return Err(SysError::Foundation(
                    "Recycle Bin operation aborted by Windows Shell".to_string(),
                ));
            }
            if canonical_path.exists() {
                return Err(SysError::Foundation(
                    "Recycle Bin operation did not remove target path".to_string(),
                ));
            }
            Ok(canonical_path.to_path_buf())
        })();
        if should_uninit {
            // SAFETY: matches successful `CoInitializeEx` above.
            unsafe { CoUninitialize() };
        }
        res
    }

    pub(super) fn volume_available_important_bytes(path: &Path) -> Result<u64, SysError> {
        let wide = to_wide_nul(path.as_os_str());
        let mut avail: u64 = 0;
        let mut total: u64 = 0;
        let mut free: u64 = 0;
        // SAFETY: `wide` is NUL-terminated and output pointers are valid.
        unsafe {
            GetDiskFreeSpaceExW(
                PCWSTR(wide.as_ptr()),
                Some(&mut avail),
                Some(&mut total),
                Some(&mut free),
            )
        }
        .map_err(|_| SysError::last_os("GetDiskFreeSpaceExW"))?;
        Ok(avail)
    }
}
