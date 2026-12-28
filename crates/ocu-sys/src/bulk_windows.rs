//! Windows directory enumeration backend implementing `read_dir_bulk_while` via
//! `FindFirstFileExW` / `FindNextFileW`.

use crate::SysError;
use crate::bulk::{BulkAttrBuffer, BulkEntry, ObjType};
use crate::constants::SF_DATALESS;
use crate::fs_ops::DirHandleRef;
use crate::fs_ops_windows::{is_cloud_placeholder, is_reparse_point, query_handle_info, to_wide_nul};
use std::ffi::{OsStr, OsString};
use std::ops::ControlFlow;
use windows::Win32::Foundation::HANDLE;
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_DIRECTORY, FindClose, FindExInfoBasic, FindExSearchNameMatch,
    FindFirstFileExW, FindNextFileW, FIND_FIRST_EX_LARGE_FETCH, WIN32_FIND_DATAW,
};
use windows::core::PCWSTR;

struct FindGuard(HANDLE);

impl Drop for FindGuard {
    fn drop(&mut self) {
        if !self.0.is_invalid() {
            // SAFETY: handle returned by `FindFirstFileExW`.
            let _ = unsafe { FindClose(self.0) };
        }
    }
}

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

    let parent_dev = query_handle_info(dir.raw())
        .map(|i| i.dwVolumeSerialNumber as i32)
        .unwrap_or(0);

    let pattern = dir.path().join("*");
    let wide_pat = to_wide_nul(pattern.as_os_str());
    let mut data = WIN32_FIND_DATAW::default();
    // SAFETY: `wide_pat` is NUL-terminated and `data` is writable.
    let raw_find = unsafe {
        FindFirstFileExW(
            PCWSTR(wide_pat.as_ptr()),
            FindExInfoBasic,
            (&mut data as *mut WIN32_FIND_DATAW).cast::<core::ffi::c_void>(),
            FindExSearchNameMatch,
            None,
            FIND_FIRST_EX_LARGE_FETCH,
        )
    };
    let handle = match raw_find {
        Ok(h) => h,
        Err(_) => {
            let err = std::io::Error::last_os_error();
            // ERROR_FILE_NOT_FOUND (2) on empty dir is benign.
            if err.raw_os_error() == Some(2) {
                return Ok(0);
            }
            return Err(SysError::Io {
                op: "FindFirstFileExW",
                source: err,
            });
        }
    };
    let guard = FindGuard(handle);

    let mut visited = 0usize;
    let mut broke = false;
    loop {
        let name_len = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name_str = String::from_utf16_lossy(&data.cFileName[..name_len]);
        if name_str != "." && name_str != ".." && !name_str.is_empty() {
            let name_os = OsString::from(&name_str);
            let attrs = data.dwFileAttributes;
            let obj_type = if is_reparse_point(attrs) {
                ObjType::Symlink
            } else if (attrs & FILE_ATTRIBUTE_DIRECTORY.0) != 0 {
                ObjType::Directory
            } else {
                ObjType::Regular
            };
            let size = ((data.nFileSizeHigh as u64) << 32) | (data.nFileSizeLow as u64);
            let ft = ((data.ftLastWriteTime.dwHighDateTime as u64) << 32)
                | (data.ftLastWriteTime.dwLowDateTime as u64);
            const FILETIME_UNIX_EPOCH_SECS: i64 = 11_644_473_600;
            let mtime_secs = (ft / 10_000_000) as i64 - FILETIME_UNIX_EPOCH_SECS;
            let mtime_nsecs = ((ft % 10_000_000) as i64) * 100;
            let flags = if is_cloud_placeholder(attrs) {
                SF_DATALESS
            } else {
                0
            };

            let (file_id, link_count, dev) =
                if matches!(obj_type, ObjType::Regular | ObjType::Directory) {
                    let child_path = dir.path().join(&name_os);
                    crate::fs_ops::lstat_realdev(&child_path)
                        .map(|st| (st.ino, st.nlink as u32, st.real_dev))
                        .unwrap_or((0, 1, parent_dev))
                } else {
                    (0, 1, parent_dev)
                };

            visited += 1;
            let entry = BulkEntry {
                name: name_os.as_os_str(),
                dev,
                real_dev: dev,
                obj_type,
                mtime_secs,
                mtime_nsecs,
                owner_uid: 0,
                flags,
                gen_count: 0,
                file_id,
                entry_count: None,
                mount_status: 0,
                link_count,
                total_size: size,
                alloc_size: size.div_ceil(4096).saturating_mul(4096),
                clone_id: 0,
                ext_flags: 0,
                entry_error: None,
            };
            if visit(entry).is_break() {
                broke = true;
                break;
            }
        }

        // SAFETY: `guard.0` is valid and `data` is writable.
        if unsafe { FindNextFileW(guard.0, &mut data) }.is_err() {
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
