//! Cross-platform process inspection, live CPU/RAM sampling, open-file detection, and signals.

use crate::SysError;
use std::path::PathBuf;

/// Normalized live process sample returned across macOS, Linux, and Windows.
#[derive(Debug, Clone)]
pub struct ProcessSample {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub state: String,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub elapsed: String,
    pub comm: String,
    pub exe_path: Option<PathBuf>,
}

/// Enumerate running processes and their executable paths.
pub fn list_running_process_paths() -> Result<Vec<(i32, PathBuf)>, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::list_running_process_paths()
    }
    #[cfg(target_os = "linux")]
    {
        linux::list_running_process_paths()
    }
    #[cfg(windows)]
    {
        windows_impl::list_running_process_paths()
    }
}

/// Check whether any process owned by the current effective UID currently holds `(target_dev, target_ino)`.
pub fn has_open_fd_for_uid(target_dev: i32, target_ino: u64) -> Result<bool, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::has_open_fd_for_uid(target_dev, target_ino)
    }
    #[cfg(target_os = "linux")]
    {
        linux::has_open_fd_for_uid(target_dev, target_ino)
    }
    #[cfg(windows)]
    {
        let _ = (target_dev, target_ino);
        Ok(false)
    }
}

/// Return `(total_ram_bytes, logical_cpu_cores)` for the local host.
pub fn system_ram_and_cores() -> (u64, u32) {
    #[cfg(target_os = "macos")]
    {
        macos::system_ram_and_cores()
    }
    #[cfg(target_os = "linux")]
    {
        linux::system_ram_and_cores()
    }
    #[cfg(windows)]
    {
        windows_impl::system_ram_and_cores()
    }
}

/// Sample live processes with CPU%, RSS memory, state, parent PID, and executable path.
pub fn sample_live_processes() -> Result<Vec<ProcessSample>, SysError> {
    #[cfg(target_os = "macos")]
    {
        macos::sample_live_processes()
    }
    #[cfg(target_os = "linux")]
    {
        linux::sample_live_processes()
    }
    #[cfg(windows)]
    {
        windows_impl::sample_live_processes()
    }
}

/// Send graceful (`force == false`) or forceful (`force == true`) termination signal to `pid`.
pub fn send_process_signal(pid: i32, force: bool) -> Result<(), SysError> {
    #[cfg(unix)]
    {
        let sig = if force { "-KILL" } else { "-TERM" };
        let status = std::process::Command::new("/bin/kill")
            .args([sig, &pid.to_string()])
            .status()
            .map_err(|source| SysError::Io { op: "kill", source })?;
        if !status.success() {
            return Err(SysError::Foundation(format!(
                "kill {sig} {pid} exited with {status}"
            )));
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_impl::send_process_signal(pid, force)
    }
}

#[cfg(unix)]
fn parse_ps_lines(stdout: &str, pid_paths: &std::collections::HashMap<i32, PathBuf>) -> Vec<ProcessSample> {
    let mut out = Vec::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut fields = Vec::with_capacity(8);
        let mut rest = trimmed;
        let mut ok = true;
        for _ in 0..7 {
            rest = rest.trim_start();
            let Some(pos) = rest.find(char::is_whitespace) else {
                ok = false;
                break;
            };
            fields.push(&rest[..pos]);
            rest = &rest[pos..];
        }
        if !ok {
            continue;
        }
        let comm = rest.trim().to_string();
        if comm.is_empty() {
            continue;
        }
        let Ok(pid) = fields[0].parse::<i32>() else {
            continue;
        };
        let ppid = fields[1].parse::<i32>().unwrap_or(0);
        let uid = fields[2].parse::<u32>().unwrap_or(0);
        let state = fields[3].to_string();
        let cpu_percent = fields[4].parse::<f32>().unwrap_or(0.0).max(0.0);
        let rss_kib = fields[5].parse::<u64>().unwrap_or(0);
        let elapsed = fields[6].to_string();
        let exe_path = pid_paths
            .get(&pid)
            .cloned()
            .or_else(|| comm.starts_with('/').then(|| PathBuf::from(&comm)));
        out.push(ProcessSample {
            pid,
            ppid,
            uid,
            state,
            cpu_percent,
            rss_bytes: rss_kib.saturating_mul(1024),
            elapsed,
            comm,
            exe_path,
        });
    }
    out
}

#[cfg(target_os = "macos")]
mod macos {
    use super::{ProcessSample, parse_ps_lines};
    use crate::SysError;
    use crate::constants::{
        PROC_PIDFDVNODEINFO, PROC_PIDLISTFDS, PROC_PIDPATHINFO_MAXSIZE, PROC_UID_ONLY,
        PROX_FDTYPE_VNODE,
    };
    use std::collections::HashMap;
    use std::ffi::OsString;
    use std::os::unix::ffi::OsStringExt;
    use std::path::PathBuf;
    use std::process::Command;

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

    pub(super) fn list_running_process_paths() -> Result<Vec<(i32, PathBuf)>, SysError> {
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
            let len = unsafe {
                proc_pidpath(
                    pid,
                    path_buf.as_mut_ptr().cast::<libc::c_void>(),
                    path_buf.len() as u32,
                )
            };
            if len > 0 {
                let len = (len as usize).min(path_buf.len());
                results.push((pid, PathBuf::from(OsString::from_vec(path_buf[..len].to_vec()))));
            }
        }
        Ok(results)
    }

    pub(super) fn has_open_fd_for_uid(target_dev: i32, target_ino: u64) -> Result<bool, SysError> {
        let uid = unsafe { libc::geteuid() };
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

    pub(super) fn system_ram_and_cores() -> (u64, u32) {
        let query = |name: &str| -> Option<u64> {
            let out = Command::new("/usr/sbin/sysctl")
                .args(["-n", name])
                .output()
                .ok()?;
            out.status
                .success()
                .then(|| String::from_utf8_lossy(&out.stdout).trim().parse().ok())
                .flatten()
        };
        let ram = query("hw.memsize").unwrap_or(16 * 1024 * 1024 * 1024);
        let cores = query("hw.ncpu").unwrap_or(8) as u32;
        (ram, cores)
    }

    pub(super) fn sample_live_processes() -> Result<Vec<ProcessSample>, SysError> {
        let out = Command::new("/bin/ps")
            .args(["-axo", "pid=,ppid=,uid=,state=,pcpu=,rss=,etime=,comm="])
            .output()
            .map_err(|source| SysError::Io { op: "ps", source })?;
        if !out.status.success() {
            return Err(SysError::Foundation(format!("ps exited with {}", out.status)));
        }
        let paths: HashMap<i32, PathBuf> = list_running_process_paths()
            .unwrap_or_default()
            .into_iter()
            .collect();
        Ok(parse_ps_lines(&String::from_utf8_lossy(&out.stdout), &paths))
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::{ProcessSample, parse_ps_lines};
    use crate::SysError;
    use crate::fs_ops_linux::fold_dev;
    use std::collections::HashMap;
    use std::fs;
    use std::path::PathBuf;
    use std::process::Command;

    pub(super) fn list_running_process_paths() -> Result<Vec<(i32, PathBuf)>, SysError> {
        let mut out = Vec::new();
        let Ok(rd) = fs::read_dir("/proc") else {
            return Ok(out);
        };
        for entry in rd.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            if let Ok(exe) = fs::read_link(entry.path().join("exe")) {
                out.push((pid, exe));
            }
        }
        Ok(out)
    }

    pub(super) fn has_open_fd_for_uid(target_dev: i32, target_ino: u64) -> Result<bool, SysError> {
        use std::os::linux::fs::MetadataExt;
        let my_uid = unsafe { libc::geteuid() };
        let Ok(rd) = fs::read_dir("/proc") else {
            return Ok(false);
        };
        for entry in rd.flatten() {
            let Ok(pid) = entry.file_name().to_string_lossy().parse::<i32>() else {
                continue;
            };
            if pid <= 0 {
                continue;
            }
            let proc_dir = entry.path();
            let Ok(pmeta) = fs::metadata(&proc_dir) else {
                continue;
            };
            if pmeta.st_uid() != my_uid {
                continue;
            }
            let Ok(fds) = fs::read_dir(proc_dir.join("fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(meta) = fs::metadata(fd.path())
                    && fold_dev(meta.st_dev() as libc::dev_t) == target_dev
                    && meta.st_ino() == target_ino
                {
                    return Ok(true);
                }
            }
        }
        Ok(false)
    }

    pub(super) fn system_ram_and_cores() -> (u64, u32) {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4);
        let ram = fs::read_to_string("/proc/meminfo")
            .ok()
            .and_then(|s| {
                s.lines()
                    .find(|l| l.starts_with("MemTotal:"))
                    .and_then(|l| l.split_whitespace().nth(1))
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(|kib| kib.saturating_mul(1024))
            })
            .unwrap_or(16 * 1024 * 1024 * 1024);
        (ram, cores)
    }

    pub(super) fn sample_live_processes() -> Result<Vec<ProcessSample>, SysError> {
        let out = Command::new("ps")
            .args(["-axo", "pid=,ppid=,uid=,stat=,pcpu=,rss=,etime=,comm="])
            .output()
            .map_err(|source| SysError::Io { op: "ps", source })?;
        if !out.status.success() {
            return Err(SysError::Foundation(format!("ps exited with {}", out.status)));
        }
        let paths: HashMap<i32, PathBuf> = list_running_process_paths()
            .unwrap_or_default()
            .into_iter()
            .collect();
        Ok(parse_ps_lines(&String::from_utf8_lossy(&out.stdout), &paths))
    }
}

#[cfg(windows)]
mod windows_impl {
    use super::ProcessSample;
    use crate::SysError;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::time::{Duration, Instant};
    use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::ProcessStatus::{GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
    use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
    use windows::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
    };
    use windows::core::PWSTR;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                let _ = unsafe { CloseHandle(self.0) };
            }
        }
    }

    fn ft_to_100ns(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn query_proc_times(h: HANDLE) -> Option<u64> {
        let mut c = FILETIME::default();
        let mut e = FILETIME::default();
        let mut k = FILETIME::default();
        let mut u = FILETIME::default();
        unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) }.ok()?;
        Some(ft_to_100ns(k).saturating_add(ft_to_100ns(u)))
    }

    fn query_exe_path(h: HANDLE) -> Option<PathBuf> {
        let mut buf = vec![0u16; 1024];
        let mut len = buf.len() as u32;
        unsafe { QueryFullProcessImageNameW(h, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut len) }
            .ok()?;
        Some(PathBuf::from(String::from_utf16_lossy(&buf[..len as usize])))
    }

    fn query_rss(h: HANDLE) -> u64 {
        let mut pmc = PROCESS_MEMORY_COUNTERS::default();
        let cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
        if unsafe { GetProcessMemoryInfo(h, &mut pmc, cb) }.is_ok() {
            pmc.WorkingSetSize as u64
        } else {
            0
        }
    }

    fn snapshot_entries() -> Result<Vec<(i32, i32, String)>, SysError> {
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|_| SysError::last_os("CreateToolhelp32Snapshot"))?;
        let guard = HandleGuard(snap);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut out = Vec::new();
        if unsafe { Process32FirstW(guard.0, &mut entry) }.is_ok() {
            loop {
                let len = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
                out.push((entry.th32ProcessID as i32, entry.th32ParentProcessID as i32, name));
                if unsafe { Process32NextW(guard.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(out)
    }

    pub(super) fn list_running_process_paths() -> Result<Vec<(i32, PathBuf)>, SysError> {
        let entries = snapshot_entries()?;
        let mut out = Vec::with_capacity(entries.len());
        for (pid, _ppid, name) in entries {
            if pid <= 0 {
                continue;
            }
            if let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid as u32) } {
                let _g = HandleGuard(h);
                if let Some(exe) = query_exe_path(h) {
                    out.push((pid, exe));
                    continue;
                }
            }
            out.push((pid, PathBuf::from(name)));
        }
        Ok(out)
    }

    pub(super) fn system_ram_and_cores() -> (u64, u32) {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get() as u32)
            .unwrap_or(4);
        let mut mem = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        let ram = if unsafe { GlobalMemoryStatusEx(&mut mem) }.is_ok() {
            mem.ullTotalPhys
        } else {
            16 * 1024 * 1024 * 1024
        };
        (ram, cores)
    }

    pub(super) fn sample_live_processes() -> Result<Vec<ProcessSample>, SysError> {
        let entries = snapshot_entries()?;
        let t0 = Instant::now();
        let mut cpu_t0: HashMap<i32, u64> = HashMap::new();
        for (pid, _, _) in &entries {
            if *pid > 0
                && let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, *pid as u32) }
            {
                let _g = HandleGuard(h);
                if let Some(t) = query_proc_times(h) {
                    cpu_t0.insert(*pid, t);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(120));
        let elapsed_100ns = t0.elapsed().as_nanos() as f64 / 100.0;

        let mut out = Vec::with_capacity(entries.len());
        for (pid, ppid, name) in entries {
            let mut rss_bytes = 0u64;
            let mut exe_path = None;
            let mut cpu_percent = 0.0f32;
            if pid > 0
                && let Ok(h) = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid as u32) }
            {
                let _g = HandleGuard(h);
                rss_bytes = query_rss(h);
                exe_path = query_exe_path(h);
                if let (Some(prev), Some(curr)) = (cpu_t0.get(&pid), query_proc_times(h))
                    && curr >= *prev
                    && elapsed_100ns > 0.0
                {
                    cpu_percent = (((curr - *prev) as f64 / elapsed_100ns) * 100.0) as f32;
                }
            }
            out.push(ProcessSample {
                pid,
                ppid,
                uid: 0,
                state: "R".to_string(),
                cpu_percent,
                rss_bytes,
                elapsed: String::new(),
                comm: name,
                exe_path,
            });
        }
        Ok(out)
    }

    pub(super) fn send_process_signal(pid: i32, force: bool) -> Result<(), SysError> {
        if !force {
            let status = std::process::Command::new("taskkill")
                .args(["/PID", &pid.to_string()])
                .status()
                .map_err(|source| SysError::Io {
                    op: "taskkill",
                    source,
                })?;
            if !status.success() {
                return Err(SysError::Foundation(format!(
                    "taskkill /PID {pid} exited with {status}"
                )));
            }
            return Ok(());
        }
        let h = unsafe { OpenProcess(PROCESS_TERMINATE, false, pid as u32) }
            .map_err(|_| SysError::last_os("OpenProcess(PROCESS_TERMINATE)"))?;
        let _g = HandleGuard(h);
        unsafe { TerminateProcess(h, 1) }.map_err(|_| SysError::last_os("TerminateProcess"))
    }
}
