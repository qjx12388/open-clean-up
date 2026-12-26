use crate::SysError;
use crate::constants::{
    IOPOL_MATERIALIZE_DATALESS_FILES_OFF, IOPOL_SCOPE_PROCESS,
    IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES,
};
use std::ffi::CStr;

unsafe extern "C" {
    fn setiopolicy_np(iotype: libc::c_int, scope: libc::c_int, policy: libc::c_int) -> libc::c_int;
}

/// Disable automatic materialization (downloading) of dataless iCloud/FileProvider files
/// for this entire process (Safety Invariant I1).
pub fn disable_dataless_materialization() -> Result<(), SysError> {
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

/// Raise `RLIMIT_NOFILE` soft limit up to `target`, clamped to both `rlim_max` and
/// `kern.maxfilesperproc` so Darwin never rejects the call with `EINVAL`.
pub fn raise_nofile_limit(target: u64) -> Result<u64, SysError> {
    let mut rl = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: `rl` is a valid mutable `libc::rlimit`.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return Err(SysError::last_os("getrlimit(RLIMIT_NOFILE)"));
    }

    if rl.rlim_cur >= target {
        return Ok(rl.rlim_cur);
    }

    let mut cap = target;
    if rl.rlim_max != libc::RLIM_INFINITY {
        cap = cap.min(rl.rlim_max);
    }
    if let Some(max_per_proc) = query_maxfilesperproc() {
        cap = cap.min(max_per_proc);
    }
    if cap <= rl.rlim_cur {
        return Ok(rl.rlim_cur);
    }

    rl.rlim_cur = cap;
    // SAFETY: `rl` contains valid soft/hard bounds clamped to kernel limits.
    if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &rl) } != 0 {
        return Err(SysError::last_os("setrlimit(RLIMIT_NOFILE)"));
    }
    Ok(rl.rlim_cur)
}

fn query_maxfilesperproc() -> Option<u64> {
    const NAME: &CStr = c"kern.maxfilesperproc";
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
