use crate::SysError;
use crate::constants::{
    PROC_PIDFDVNODEINFO, PROC_PIDLISTFDS, PROC_PIDPATHINFO_MAXSIZE, PROC_UID_ONLY, PROX_FDTYPE_VNODE,
};
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;
use std::path::PathBuf;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct ProcFdInfo {
    proc_fd: i32,
    proc_fdtype: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct ProcFileInfo {
    fi_openflags: u32,
    fi_status: u32,
    fi_offset: libc::off_t,
    fi_type: i32,
    fi_guardflags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VinfoStat {
    vst_dev: u32,
    vst_mode: u16,
    vst_nlink: u16,
    vst_ino: u64,
    vst_uid: libc::uid_t,
    vst_gid: libc::gid_t,
    vst_atime: i64,
    vst_atimensec: i64,
    vst_mtime: i64,
    vst_mtimensec: i64,
    vst_ctime: i64,
    vst_ctimensec: i64,
    vst_birthtime: i64,
    vst_birthtimensec: i64,
    vst_size: libc::off_t,
    vst_blocks: i64,
    vst_blksize: i32,
    vst_flags: u32,
    vst_gen: u32,
    vst_rdev: u32,
    vst_qspare: [i64; 2],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeInfo {
    vi_stat: VinfoStat,
    vi_type: libc::c_int,
    vi_pad: libc::c_int,
    vi_fsid: libc::fsid_t,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VnodeFdInfo {
    pfi: ProcFileInfo,
    pvi: VnodeInfo,
}

unsafe extern "C" {
    fn proc_listallpids(buffer: *mut libc::c_void, buffersize: libc::c_int) -> libc::c_int;
    fn proc_listpids(
        kind: u32,
        typeinfo: u32,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidpath(
        pid: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: u32,
    ) -> libc::c_int;
    fn proc_pidinfo(
        pid: libc::c_int,
        flavor: libc::c_int,
        arg: u64,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
    fn proc_pidfdinfo(
        pid: libc::c_int,
        fd: libc::c_int,
        flavor: libc::c_int,
        buffer: *mut libc::c_void,
        buffersize: libc::c_int,
    ) -> libc::c_int;
}

/// Enumerate all running processes and their executable paths via `libproc`.
/// Processes that exit mid-enumeration or deny path inspection are skipped cleanly.
pub fn list_running_process_paths() -> Result<Vec<(i32, PathBuf)>, SysError> {
    // Query required count first.
    // SAFETY: Passing NULL/0 queries the number of PIDs per `libproc`.
    let est = unsafe { proc_listallpids(std::ptr::null_mut(), 0) };
    if est < 0 {
        return Err(SysError::last_os("proc_listallpids(size)"));
    }

    let mut cap = (est as usize).saturating_add(128);
    let mut pids: Vec<libc::c_int>;
    let mut count: usize;
    let mut attempts = 0u8;
    loop {
        pids = vec![0; cap];
        let buf_bytes = i32::try_from(pids.len().saturating_mul(std::mem::size_of::<libc::c_int>()))
            .map_err(|_| SysError::BufferTooSmall)?;
        // SAFETY: `pids` is properly allocated for `buf_bytes`.
        let raw_count =
            unsafe { proc_listallpids(pids.as_mut_ptr().cast::<libc::c_void>(), buf_bytes) };
        if raw_count < 0 {
            return Err(SysError::last_os("proc_listallpids"));
        }
        count = (raw_count as usize).min(pids.len());
        if count < pids.len() || attempts >= 1 {
            break;
        }
        cap = cap.saturating_mul(2);
        attempts += 1;
    }

    let mut path_buf = vec![0u8; PROC_PIDPATHINFO_MAXSIZE];
    let mut results = Vec::with_capacity(count);
    for &pid in &pids[..count] {
        if pid <= 0 {
            continue;
        }
        // SAFETY: `path_buf` has `PROC_PIDPATHINFO_MAXSIZE` bytes.
        let len = unsafe {
            proc_pidpath(
                pid,
                path_buf.as_mut_ptr().cast::<libc::c_void>(),
                path_buf.len() as u32,
            )
        };
        if len > 0 {
            let len = (len as usize).min(path_buf.len());
            let pb = PathBuf::from(OsString::from_vec(path_buf[..len].to_vec()));
            results.push((pid, pb));
        }
    }

    Ok(results)
}

/// Fallback busy-file detector for when `AT_NODELETEBUSY` is unavailable:
/// checks whether any process owned by the current effective UID currently holds an open
/// vnode descriptor matching `(target_dev, target_ino)`.
///
/// Note: `vinfo_stat.vst_dev` reports the POSIX synthetic `st_dev`; callers comparing against
/// `RealStat` should pass `synth_dev`.
pub fn has_open_fd_for_uid(target_dev: i32, target_ino: u64) -> Result<bool, SysError> {
    // SAFETY: `geteuid()` is always safe and cannot fail.
    let uid = unsafe { libc::geteuid() };

    // SAFETY: Passing NULL/0 queries buffer size in bytes for `proc_listpids`.
    let bytes_needed = unsafe { proc_listpids(PROC_UID_ONLY, uid, std::ptr::null_mut(), 0) };
    if bytes_needed <= 0 {
        return Ok(false);
    }

    let mut pid_slots =
        (bytes_needed as usize / std::mem::size_of::<libc::c_int>()).saturating_add(64);
    let mut pids: Vec<libc::c_int>;
    let mut pid_count: usize;
    let mut pid_attempts = 0u8;
    loop {
        pids = vec![0; pid_slots];
        let pid_buf_bytes =
            i32::try_from(pids.len().saturating_mul(std::mem::size_of::<libc::c_int>()))
                .map_err(|_| SysError::BufferTooSmall)?;
        // SAFETY: `pids` is properly allocated.
        let bytes_filled = unsafe {
            proc_listpids(
                PROC_UID_ONLY,
                uid,
                pids.as_mut_ptr().cast::<libc::c_void>(),
                pid_buf_bytes,
            )
        };
        if bytes_filled <= 0 {
            return Ok(false);
        }
        pid_count =
            (bytes_filled as usize / std::mem::size_of::<libc::c_int>()).min(pids.len());
        if pid_count < pids.len() || pid_attempts >= 1 {
            break;
        }
        pid_slots = pid_slots.saturating_mul(2);
        pid_attempts += 1;
    }

    let target_dev_u32 = target_dev as u32;

    let mut fds: Vec<ProcFdInfo> = Vec::new();
    for &pid in &pids[..pid_count] {
        if pid <= 0 {
            continue;
        }
        // SAFETY: Query FD buffer size for `pid`.
        let fd_bytes =
            unsafe { proc_pidinfo(pid, PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if fd_bytes <= 0 {
            continue;
        }
        let mut fd_slots =
            (fd_bytes as usize / std::mem::size_of::<ProcFdInfo>()).saturating_add(16);
        let mut fd_count: usize;
        let mut fd_attempts = 0u8;
        loop {
            fds.resize(fd_slots, ProcFdInfo::default());
            let Ok(cap_bytes) =
                i32::try_from(fds.len().saturating_mul(std::mem::size_of::<ProcFdInfo>()))
            else {
                fd_count = 0;
                break;
            };
            // SAFETY: `fds` has `cap_bytes` capacity.
            let filled = unsafe {
                proc_pidinfo(
                    pid,
                    PROC_PIDLISTFDS,
                    0,
                    fds.as_mut_ptr().cast::<libc::c_void>(),
                    cap_bytes,
                )
            };
            if filled <= 0 {
                fd_count = 0;
                break;
            }
            fd_count = (filled as usize / std::mem::size_of::<ProcFdInfo>()).min(fds.len());
            if fd_count < fds.len() || fd_attempts >= 1 {
                break;
            }
            fd_slots = fd_slots.saturating_mul(2);
            fd_attempts += 1;
        }

        for fd_info in &fds[..fd_count] {
            if fd_info.proc_fdtype != PROX_FDTYPE_VNODE {
                continue;
            }
            let mut vinfo: VnodeFdInfo = unsafe { std::mem::zeroed() };
            let vinfo_size = std::mem::size_of::<VnodeFdInfo>() as libc::c_int;
            // SAFETY: `vinfo` has exact size `PROC_PIDFDVNODEINFO_SIZE`.
            let ret = unsafe {
                proc_pidfdinfo(
                    pid,
                    fd_info.proc_fd,
                    PROC_PIDFDVNODEINFO,
                    (&mut vinfo as *mut VnodeFdInfo).cast::<libc::c_void>(),
                    vinfo_size,
                )
            };
            if ret == vinfo_size
                && vinfo.pvi.vi_stat.vst_ino == target_ino
                && vinfo.pvi.vi_stat.vst_dev == target_dev_u32
            {
                return Ok(true);
            }
        }
    }

    Ok(false)
}
