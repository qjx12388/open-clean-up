//! Process I/O policy and file descriptor limit controls.

use crate::SysError;

/// Disable automatic materialization (downloading) of dataless cloud files for this process.
/// - macOS: `setiopolicy_np(IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES, ..., OFF)` (Invariant I1).
/// - Linux / Windows: safe no-op (cloud placeholders are detected via metadata/attributes).
pub fn disable_dataless_materialization() -> Result<(), SysError> {
    #[cfg(target_os = "macos")]
    {
        use crate::constants::{
            IOPOL_MATERIALIZE_DATALESS_FILES_OFF, IOPOL_SCOPE_PROCESS,
            IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
        };
        unsafe extern "C" {
            fn setiopolicy_np(
                iotype: libc::c_int,
                scope: libc::c_int,
                policy: libc::c_int,
            ) -> libc::c_int;
        }
        // SAFETY: `setiopolicy_np` is a standard Darwin syscall accepting integer policy enums.
        let rc = unsafe {
            setiopolicy_np(
                IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
                IOPOL_SCOPE_PROCESS,
                IOPOL_MATERIALIZE_DATALESS_FILES_OFF,
            )
        };
        if rc != 0 {
            return Err(SysError::last_os("setiopolicy_np"));
        }
        Ok(())
    }
    #[cfg(not(target_os = "macos"))]
    {
        Ok(())
    }
}

/// Raise `RLIMIT_NOFILE` soft limit up to `target` (passing `0` queries without mutating).
/// Safe no-op on Windows.
pub fn raise_nofile_limit(target: u64) -> Result<u64, SysError> {
    #[cfg(unix)]
    #[allow(clippy::unnecessary_cast)]
    {
        let mut rl = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: `rl` is a valid mutable `libc::rlimit`.
        if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
            return Err(SysError::last_os("getrlimit(RLIMIT_NOFILE)"));
        }
        let cur = rl.rlim_cur as u64;
        if cur >= target {
            return Ok(cur);
        }

        let mut cap = target;
        if rl.rlim_max != libc::RLIM_INFINITY {
            cap = cap.min(rl.rlim_max as u64);
        }
        #[cfg(target_os = "macos")]
        if let Some(max_per_proc) = query_maxfilesperproc() {
            cap = cap.min(max_per_proc);
        }
        if cap <= cur {
            return Ok(cur);
        }

        rl.rlim_cur = cap as libc::rlim_t;
        // SAFETY: `rl` contains valid soft/hard bounds clamped to kernel limits.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) } != 0 {
            return Err(SysError::last_os("setrlimit(RLIMIT_NOFILE)"));
        }
        Ok(rl.rlim_cur as u64)
    }
    #[cfg(windows)]
    {
        let _ = target;
        Ok(2048)
    }
}

#[cfg(target_os = "macos")]
fn query_maxfilesperproc() -> Option<u64> {
    const NAME: &std::ffi::CStr = c"kern.maxfilesperproc";
    let mut val: libc::c_int = 0;
    let mut size = std::mem::size_of::<libc::c_int>();
    // SAFETY: `sysctlbyname` writes an integer into `val` bounded by `size`.
    let rc = unsafe {
        libc::sysctlbyname(
            NAME.as_ptr(),
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc == 0 && val > 0 {
        Some(val as u64)
    } else {
        None
    }
}
