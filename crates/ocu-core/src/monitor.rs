//! Read-only abnormal process monitoring, macOS DiagnosticReports & Unified Log error analysis,
//! context-aware solution recommendations, and guarded user-process termination.
//!
//! Safety guarantees:
//! - Zero `unsafe` code (`#![forbid(unsafe_code)]` via crate root).
//! - Monitoring is strictly read-only with bounded file reads (16 KiB/report) and bounded log
//!   streaming (50,000 NDJSON lines).
//! - `terminate_user_process` re-verifies PID ownership, executable/process name, and system
//!   protection rules immediately before invoking `/bin/kill` to prevent PID-reuse accidents.

use crate::CoreError;
use ocu_sys::fs_ops::current_uid;
use ocu_sys::process::{sample_live_processes, send_process_signal, system_ram_and_cores};
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, Read};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

const MAX_DIAG_READ_BYTES: usize = 16 * 1024;
#[cfg(any(target_os = "macos", target_os = "linux"))]
const MAX_UNIFIED_LOG_LINES: usize = 50_000;
const MAX_MESSAGE_CHARS: usize = 200;
const GIB: u64 = 1024 * 1024 * 1024;
const MIB: u64 = 1024 * 1024;

#[cfg(target_os = "macos")]
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "kernel_task",
    "launchd",
    "windowserver",
    "loginwindow",
    "finder",
    "dock",
    "systemuiserver",
    "mds",
    "mds_stores",
    "coreaudiod",
    "bluetoothd",
    "opendirectoryd",
    "notifyd",
    "cfprefsd",
    "logd",
    "distnoted",
    "usereventagent",
    "powerd",
    "amfid",
    "endpointsecurityd",
    "open-clean-up",
    "open-clean-up-gui",
];

#[cfg(target_os = "macos")]
const PROTECTED_EXE_PREFIXES: &[&str] = &["/System/", "/sbin/", "/usr/sbin/", "/usr/libexec/"];

#[cfg(target_os = "linux")]
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "systemd",
    "init",
    "kthreadd",
    "dbus-daemon",
    "dbus-broker",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-resolved",
    "networkmanager",
    "gdm",
    "sddm",
    "lightdm",
    "xorg",
    "xwayland",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "pipewire",
    "wireplumber",
    "pulseaudio",
    "sshd",
    "open-clean-up",
    "open-clean-up-gui",
];

#[cfg(target_os = "linux")]
const PROTECTED_EXE_PREFIXES: &[&str] = &[
    "/usr/lib/systemd/",
    "/lib/systemd/",
    "/sbin/",
    "/usr/sbin/",
];

#[cfg(windows)]
const PROTECTED_PROCESS_NAMES: &[&str] = &[
    "system",
    "registry",
    "smss.exe",
    "csrss.exe",
    "wininit.exe",
    "services.exe",
    "lsass.exe",
    "svchost.exe",
    "winlogon.exe",
    "dwm.exe",
    "explorer.exe",
    "fontdrvhost.exe",
    "memory compression",
    "msmpeng.exe",
    "securityhealthservice.exe",
    "open-clean-up.exe",
    "open-clean-up-gui.exe",
];

#[cfg(windows)]
const PROTECTED_EXE_PREFIXES: &[&str] = &[r"c:\windows\system32\", r"c:\windows\syswow64\"];

/// Severity level for abnormal processes and error log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AlertSeverity {
    Info,
    Warning,
    Critical,
}

/// Classification of an abnormal live process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ProcessAnomalyKind {
    HighCpu,
    HighMemory,
    Zombie,
    UninterruptibleHang,
    ErrorStorm,
}

/// Classification of a macOS diagnostic report or Unified Log burst.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum LogEventKind {
    Crash,
    HangOrSpin,
    CpuResource,
    DiskWrites,
    Wakeups,
    MemoryJetsam,
    UnifiedError,
}

/// Stable recommendation identifier so GUIs can render localized titles and steps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RecommendationId {
    InspectOrQuitHighCpu,
    RestartOrResetHighMemory,
    InspectZombieParent,
    CheckDiskOrNetworkForHang,
    SpotlightReindexHint,
    ClearAppCachesOrReset,
    CheckCrashLogsAndUpdateApp,
    ReduceOpenTabsOrHelpers,
    CheckMemoryPressureCloseHeavyApps,
    DisableFaultyLaunchAgent,
    InspectSystemDaemonErrorBurst,
    ThinSnapshotsOrFreeDiskSpace,
}

/// Actionable troubleshooting guidance attached to every anomaly or error log entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recommendation {
    pub id: RecommendationId,
    pub title: String,
    pub steps: String,
    pub command_hint: Option<String>,
}

/// Abnormal running process flagged by CPU, memory, state, or correlated error/crash activity.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AbnormalProcess {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub name: String,
    pub app_name: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub state: String,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub memory_percent: f32,
    pub elapsed: String,
    pub is_system_protected: bool,
    pub anomaly: ProcessAnomalyKind,
    pub severity: AlertSeverity,
    pub recent_error_count: u64,
    pub recent_crash_count: u64,
    pub summary: String,
    pub recommendation: Recommendation,
}

/// Aggregated macOS crash/diagnostic report or Unified Log error/fault burst.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ErrorLogEntry {
    pub id: String,
    pub source: String,
    pub kind: LogEventKind,
    pub severity: AlertSeverity,
    pub process_name: String,
    pub app_name: Option<String>,
    pub pid: Option<i32>,
    pub count: u64,
    pub fault_count: u64,
    pub timestamp: String,
    pub timestamp_epoch: u64,
    pub report_path: Option<PathBuf>,
    pub subsystem: Option<String>,
    pub message: String,
    pub recommendation: Recommendation,
}

/// Thresholds and windows controlling [`run_monitor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorConfig {
    pub cpu_warn_pct: f32,
    pub cpu_crit_pct: f32,
    /// `0` enables auto threshold (`min(2 GiB, 15% total RAM)` clamped `>= 1 GiB`).
    pub mem_warn_bytes: u64,
    /// `0` enables auto threshold (`min(4 GiB, 25% total RAM)` clamped `>= 2 GiB`).
    pub mem_crit_bytes: u64,
    pub unified_log_minutes: u32,
    pub unified_log_min_burst: u64,
    pub diag_lookback_days: u64,
    pub include_unified_log: bool,
    pub max_processes: usize,
    pub max_log_entries: usize,
}

impl Default for MonitorConfig {
    fn default() -> Self {
        Self {
            cpu_warn_pct: 80.0,
            cpu_crit_pct: 150.0,
            mem_warn_bytes: 0,
            mem_crit_bytes: 0,
            unified_log_minutes: 10,
            unified_log_min_burst: 10,
            diag_lookback_days: 7,
            include_unified_log: true,
            max_processes: 40,
            max_log_entries: 50,
        }
    }
}

/// Full point-in-time snapshot produced by [`run_monitor`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MonitorReport {
    pub sampled_at_epoch: u64,
    pub total_ram_bytes: u64,
    pub cpu_cores: u32,
    pub total_processes_scanned: usize,
    pub abnormal_processes: Vec<AbnormalProcess>,
    pub error_logs: Vec<ErrorLogEntry>,
    pub critical_count: usize,
    pub warning_count: usize,
    pub diag_reports_scanned: usize,
    pub unified_log_events_scanned: u64,
    pub unified_log_window_mins: u32,
    pub elapsed_ms: u64,
    pub warnings: Vec<String>,
}

/// Parsed raw row from `/bin/ps`.
#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: i32,
    pub ppid: i32,
    pub uid: u32,
    pub state: String,
    pub cpu_percent: f32,
    pub rss_bytes: u64,
    pub memory_percent: f32,
    pub elapsed: String,
    pub name: String,
    pub app_name: Option<String>,
    pub executable_path: Option<PathBuf>,
    pub is_system_protected: bool,
}

/// Return `true` when terminating `pid` must be refused to protect macOS or other users.
pub fn is_protected_process(
    pid: i32,
    uid: u32,
    active_uid: u32,
    self_pid: i32,
    name: &str,
    exe_path: Option<&Path>,
) -> bool {
    #[cfg(unix)]
    if pid <= 1 || pid == self_pid || uid == 0 || uid != active_uid {
        return true;
    }
    #[cfg(windows)]
    {
        let _ = (uid, active_uid);
        if pid <= 4 || pid == self_pid {
            return true;
        }
    }
    let lower = name.trim().to_ascii_lowercase();
    if PROTECTED_PROCESS_NAMES.contains(&lower.as_str()) {
        return true;
    }
    if let Some(path) = exe_path {
        let s = path.to_string_lossy();
        #[cfg(windows)]
        let matched = {
            let sl = s.to_ascii_lowercase();
            PROTECTED_EXE_PREFIXES.iter().any(|p| sl.starts_with(p))
        };
        #[cfg(not(windows))]
        let matched = PROTECTED_EXE_PREFIXES.iter().any(|p| s.starts_with(p));
        if matched {
            return true;
        }
    }
    false
}

fn is_system_image_path(path: &str) -> bool {
    #[cfg(windows)]
    {
        let lower = path.to_ascii_lowercase();
        PROTECTED_EXE_PREFIXES.iter().any(|p| lower.starts_with(p))
    }
    #[cfg(not(windows))]
    {
        PROTECTED_EXE_PREFIXES.iter().any(|p| path.starts_with(p))
    }
}

/// Extract `Foo` from `.../Foo.app/Contents/...` when present.
pub fn extract_app_name(path: &str) -> Option<String> {
    let idx = path.find(".app/Contents/")?;
    let before = &path[..idx];
    let name = before.rsplit('/').next()?.trim();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

fn effective_mem_thresholds(config: &MonitorConfig, total_ram: u64) -> (u64, u64) {
    let warn = if config.mem_warn_bytes > 0 {
        config.mem_warn_bytes
    } else {
        let pct = (total_ram.saturating_mul(15)) / 100;
        pct.clamp(GIB, 2 * GIB)
    };
    let crit = if config.mem_crit_bytes > 0 {
        config.mem_crit_bytes.max(warn)
    } else {
        let pct = (total_ram.saturating_mul(25)) / 100;
        pct.clamp(2 * GIB, 4 * GIB).max(warn)
    };
    (warn, crit)
}

fn path_basename(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches(['/', '\\']);
    trimmed
        .rsplit(['/', '\\'])
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Parse `/bin/ps -axo pid=,ppid=,uid=,state=,pcpu=,rss=,etime=,comm=` output cleanly,
/// preserving spaces inside the trailing `comm=` command column.
pub fn parse_ps_output(
    stdout: &str,
    pid_paths: &FxHashMap<i32, PathBuf>,
    total_ram: u64,
    active_uid: u32,
    self_pid: i32,
) -> Vec<RawProcessInfo> {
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
        let comm = rest.trim();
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
        let rss_bytes = rss_kib.saturating_mul(1024);
        let memory_percent = if total_ram > 0 {
            ((rss_bytes as f64 / total_ram as f64) * 100.0) as f32
        } else {
            0.0
        };
        let elapsed = fields[6].to_string();

        let exe_path = pid_paths
            .get(&pid)
            .cloned()
            .or_else(|| comm.starts_with('/').then(|| PathBuf::from(comm)));
        let app_name = exe_path
            .as_deref()
            .and_then(|p| extract_app_name(&p.to_string_lossy()))
            .or_else(|| extract_app_name(comm));
        let name = exe_path
            .as_deref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| path_basename(comm));
        let is_system_protected =
            is_protected_process(pid, uid, active_uid, self_pid, &name, exe_path.as_deref());

        out.push(RawProcessInfo {
            pid,
            ppid,
            uid,
            state,
            cpu_percent,
            rss_bytes,
            memory_percent,
            elapsed,
            name,
            app_name,
            executable_path: exe_path,
            is_system_protected,
        });
    }
    out
}

fn is_browser_or_electron(name: &str, app_name: Option<&str>) -> bool {
    let haystack = format!("{} {}", name, app_name.unwrap_or("")).to_ascii_lowercase();
    [
        "chrome",
        "safari",
        "arc",
        "firefox",
        "brave",
        "edge",
        "helper (renderer)",
        "helper (gpu)",
        "electron",
        "webkit",
        "slack",
        "discord",
        "spotify",
        "code helper",
    ]
    .iter()
    .any(|kw| haystack.contains(kw))
}

fn is_spotlight_process(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "mds" | "mds_stores" | "corespotlightd" | "mdworker" | "mdworker_shared"
    )
}

fn is_system_daemon_name(name: &str, app_name: Option<&str>) -> bool {
    if app_name.is_some() {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    PROTECTED_PROCESS_NAMES.contains(&lower.as_str())
        || lower.ends_with('d')
        || lower.starts_with("com.apple.")
}

fn matching_launch_agent(
    name: &str,
    app_name: Option<&str>,
    launch_agent_labels: &[String],
) -> Option<String> {
    let name_low = name.to_ascii_lowercase();
    let app_low = app_name.map(|a| a.to_ascii_lowercase());
    launch_agent_labels.iter().find_map(|label| {
        let lbl_low = label.to_ascii_lowercase();
        let tail = lbl_low.rsplit('.').next().unwrap_or(&lbl_low);
        if (name_low.len() >= 4 && (lbl_low.contains(&name_low) || tail == name_low))
            || app_low
                .as_deref()
                .is_some_and(|a| a.len() >= 4 && lbl_low.contains(a))
        {
            Some(label.clone())
        } else {
            None
        }
    })
}

fn make_recommendation(id: RecommendationId, command_hint: Option<String>) -> Recommendation {
    let (title, steps) = match id {
        RecommendationId::InspectOrQuitHighCpu => (
            "Reduce CPU load or quit runaway process",
            "Check active work inside the app. If it is stuck, quit it cleanly (or Force Quit only if unresponsive).",
        ),
        RecommendationId::RestartOrResetHighMemory => (
            "Restart app to reclaim memory",
            "Close unused documents or restart the app to release leaked memory. Resetting caches can help if usage keeps climbing.",
        ),
        RecommendationId::InspectZombieParent => (
            "Restart the parent app to reap zombie process",
            "Zombie processes consume no CPU/RAM and wait on their parent. Quit or relaunch the parent app (PID shown as PPID).",
        ),
        RecommendationId::CheckDiskOrNetworkForHang => (
            "Check slow disk, network mount, or Spotlight I/O",
            "Uninterruptible sleep (U) usually indicates blocked I/O. Wait for external drives or network shares to respond before restarting.",
        ),
        RecommendationId::SpotlightReindexHint => (
            "Wait for Spotlight indexing or exclude large build folders",
            "Spotlight daemons spike after large installs or builds. Add target/node_modules directories to Spotlight Privacy if indexing loops.",
        ),
        RecommendationId::ClearAppCachesOrReset => (
            "Clear regenerable app caches or reset app data",
            "Open Cleanup to clear stale caches safely via Trash, or inspect the app's footprint in Applications.",
        ),
        RecommendationId::CheckCrashLogsAndUpdateApp => (
            "Update app and inspect the latest crash report",
            "Repeated crashes often stem from outdated builds or corrupted preferences. Reveal the report, update the app, or reset its caches in Applications.",
        ),
        RecommendationId::ReduceOpenTabsOrHelpers => (
            "Close idle browser tabs, extensions, or helper windows",
            "Browser and Electron renderer/GPU helpers accumulate memory and CPU quickly. Close heavy tabs or disable misbehaving extensions.",
        ),
        RecommendationId::CheckMemoryPressureCloseHeavyApps => (
            "Free memory pressure by closing heavy apps",
            "macOS Jetsam fired under memory pressure. Quit unused memory-intensive apps or browsers and avoid forced RAM purges.",
        ),
        RecommendationId::DisableFaultyLaunchAgent => (
            "Disable or inspect the matching LaunchAgent",
            "This background item matches a user LaunchAgent. Open LaunchAgents & Maintenance to disable it safely if no longer needed.",
        ),
        RecommendationId::InspectSystemDaemonErrorBurst => (
            "Review system daemon log burst (do not force quit)",
            "Short bursts from macOS system daemons are often transient. Do not kill root daemons; reboot or update macOS if the burst persists continuously.",
        ),
        RecommendationId::ThinSnapshotsOrFreeDiskSpace => (
            "Free disk space or thin local APFS snapshots",
            "Excessive disk writes or low free space degrade performance. Run Cleanup or thin Time Machine local snapshots in LaunchAgents & Maintenance.",
        ),
    };
    Recommendation {
        id,
        title: title.to_string(),
        steps: steps.to_string(),
        command_hint,
    }
}

fn recommend_for_process(
    proc_info: &RawProcessInfo,
    anomaly: ProcessAnomalyKind,
    launch_agent_labels: &[String],
) -> Recommendation {
    let app_ref = proc_info.app_name.as_deref();
    if is_spotlight_process(&proc_info.name)
        && matches!(
            anomaly,
            ProcessAnomalyKind::HighCpu
                | ProcessAnomalyKind::HighMemory
                | ProcessAnomalyKind::ErrorStorm
        )
    {
        return make_recommendation(
            RecommendationId::SpotlightReindexHint,
            Some("mdutil -s /".to_string()),
        );
    }
    match anomaly {
        ProcessAnomalyKind::Zombie => make_recommendation(
            RecommendationId::InspectZombieParent,
            (proc_info.ppid > 1).then(|| format!("ps -p {} -o pid,comm", proc_info.ppid)),
        ),
        ProcessAnomalyKind::UninterruptibleHang => {
            make_recommendation(RecommendationId::CheckDiskOrNetworkForHang, None)
        }
        ProcessAnomalyKind::HighCpu => {
            if is_browser_or_electron(&proc_info.name, app_ref) {
                make_recommendation(RecommendationId::ReduceOpenTabsOrHelpers, None)
            } else if proc_info.is_system_protected {
                make_recommendation(RecommendationId::InspectSystemDaemonErrorBurst, None)
            } else {
                make_recommendation(
                    RecommendationId::InspectOrQuitHighCpu,
                    Some(format!("kill -TERM {}", proc_info.pid)),
                )
            }
        }
        ProcessAnomalyKind::HighMemory => {
            if is_browser_or_electron(&proc_info.name, app_ref) {
                make_recommendation(RecommendationId::ReduceOpenTabsOrHelpers, None)
            } else if proc_info.is_system_protected {
                make_recommendation(RecommendationId::InspectSystemDaemonErrorBurst, None)
            } else {
                make_recommendation(RecommendationId::RestartOrResetHighMemory, None)
            }
        }
        ProcessAnomalyKind::ErrorStorm => {
            if let Some(label) = matching_launch_agent(&proc_info.name, app_ref, launch_agent_labels)
            {
                make_recommendation(RecommendationId::DisableFaultyLaunchAgent, Some(label))
            } else if proc_info.is_system_protected {
                make_recommendation(RecommendationId::InspectSystemDaemonErrorBurst, None)
            } else {
                make_recommendation(RecommendationId::CheckCrashLogsAndUpdateApp, None)
            }
        }
    }
}

fn recommend_for_log(
    kind: LogEventKind,
    process_name: &str,
    app_name: Option<&str>,
    is_system_path: bool,
    launch_agent_labels: &[String],
) -> Recommendation {
    if is_spotlight_process(process_name) {
        return make_recommendation(
            RecommendationId::SpotlightReindexHint,
            Some("mdutil -s /".to_string()),
        );
    }
    match kind {
        LogEventKind::MemoryJetsam => {
            make_recommendation(RecommendationId::CheckMemoryPressureCloseHeavyApps, None)
        }
        LogEventKind::DiskWrites => {
            make_recommendation(RecommendationId::ThinSnapshotsOrFreeDiskSpace, None)
        }
        LogEventKind::Crash | LogEventKind::HangOrSpin => {
            if let Some(label) = matching_launch_agent(process_name, app_name, launch_agent_labels)
            {
                make_recommendation(RecommendationId::DisableFaultyLaunchAgent, Some(label))
            } else {
                make_recommendation(RecommendationId::CheckCrashLogsAndUpdateApp, None)
            }
        }
        LogEventKind::CpuResource | LogEventKind::Wakeups => {
            if is_browser_or_electron(process_name, app_name) {
                make_recommendation(RecommendationId::ReduceOpenTabsOrHelpers, None)
            } else if is_system_path || is_system_daemon_name(process_name, app_name) {
                make_recommendation(RecommendationId::InspectSystemDaemonErrorBurst, None)
            } else {
                make_recommendation(RecommendationId::InspectOrQuitHighCpu, None)
            }
        }
        LogEventKind::UnifiedError => {
            if let Some(label) = matching_launch_agent(process_name, app_name, launch_agent_labels)
            {
                make_recommendation(RecommendationId::DisableFaultyLaunchAgent, Some(label))
            } else if is_system_path || is_system_daemon_name(process_name, app_name) {
                make_recommendation(RecommendationId::InspectSystemDaemonErrorBurst, None)
            } else if is_browser_or_electron(process_name, app_name) {
                make_recommendation(RecommendationId::ReduceOpenTabsOrHelpers, None)
            } else {
                make_recommendation(RecommendationId::ClearAppCachesOrReset, None)
            }
        }
    }
}

fn sanitize_excerpt(raw: &str) -> String {
    let collapsed: String = raw
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    let mut out = String::new();
    for (i, ch) in collapsed.chars().enumerate() {
        if i >= MAX_MESSAGE_CHARS {
            out.push('…');
            break;
        }
        out.push(ch);
    }
    out
}

/// Convert a civil date (`year`, `month` 1..=12, `day` 1..=31) to days since 1970-01-01.
fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = year - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Parse timestamps like `"2026-12-27 18:09:42.092340-0800"` or `"2026-12-22 02:21:12.00 -0800"`.
fn parse_macos_timestamp_epoch(raw: &str) -> Option<u64> {
    let s = raw.trim();
    if s.len() < 19 {
        return None;
    }
    let year: i64 = s.get(0..4)?.parse().ok()?;
    let month: i64 = s.get(5..7)?.parse().ok()?;
    let day: i64 = s.get(8..10)?.parse().ok()?;
    let hour: i64 = s.get(11..13)?.parse().ok()?;
    let min: i64 = s.get(14..16)?.parse().ok()?;
    let sec: i64 = s.get(17..19)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }
    let mut epoch = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + min * 60 + sec;
    let tail = &s[19..];
    if let Some(pos) = tail.rfind(['+', '-']) {
        let off = &tail[pos..];
        let sign = if off.starts_with('-') { -1i64 } else { 1i64 };
        let digits: String = off[1..].chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 4 {
            let oh: i64 = digits[0..2].parse().ok()?;
            let om: i64 = digits[2..4].parse().ok()?;
            // Local timestamp minus offset = UTC epoch.
            epoch -= sign * (oh * 3_600 + om * 60);
        }
    }
    u64::try_from(epoch).ok()
}

fn classify_diag_event(file_name: &str, event_field: Option<&str>, bug_type: Option<&str>) -> LogEventKind {
    let fn_low = file_name.to_ascii_lowercase();
    let ev_low = event_field.unwrap_or("").to_ascii_lowercase();
    if fn_low.contains("jetsam") || bug_type == Some("298") || ev_low.contains("jetsam") {
        LogEventKind::MemoryJetsam
    } else if fn_low.contains("cpu_resource") || ev_low.contains("cpu usage") {
        LogEventKind::CpuResource
    } else if fn_low.contains("disk_writes")
        || fn_low.contains("diskwrites")
        || ev_low.contains("disk writes")
    {
        LogEventKind::DiskWrites
    } else if fn_low.contains("wakeups") || ev_low.contains("wakeups") {
        LogEventKind::Wakeups
    } else if fn_low.ends_with(".hang")
        || fn_low.ends_with(".spin")
        || fn_low.ends_with(".shutdownstall")
        || ev_low.contains("hang")
        || ev_low.contains("spin")
        || ev_low.contains("stall")
    {
        LogEventKind::HangOrSpin
    } else {
        LogEventKind::Crash
    }
}

fn diag_severity(kind: LogEventKind, count: u64) -> AlertSeverity {
    match kind {
        LogEventKind::Crash | LogEventKind::MemoryJetsam => AlertSeverity::Critical,
        LogEventKind::HangOrSpin => {
            if count >= 2 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            }
        }
        LogEventKind::CpuResource | LogEventKind::DiskWrites | LogEventKind::Wakeups => {
            if count >= 3 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            }
        }
        LogEventKind::UnifiedError => AlertSeverity::Warning,
    }
}

fn parse_diag_header_text(
    file_name: &str,
    content: &str,
    mtime_epoch: u64,
) -> Option<(ErrorLogEntry, bool)> {
    // Handle macOS JSON-header `.ips` format first.
    if file_name.to_ascii_lowercase().ends_with(".ips")
        && let Some(first_line) = content.lines().next()
        && first_line.trim_start().starts_with('{')
        && let Ok(hdr) = serde_json::from_str::<Value>(first_line)
    {
        let bug_type = hdr.get("bug_type").and_then(Value::as_str);
        let raw_name = hdr
            .get("app_name")
            .or_else(|| hdr.get("name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| file_name.split(['-', '_']).next().unwrap_or(file_name));
        let process_name = if raw_name.eq_ignore_ascii_case("jetsamevent") {
            "JetsamEvent".to_string()
        } else {
            raw_name.to_string()
        };
        let ts = hdr
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let ts_epoch = parse_macos_timestamp_epoch(&ts).unwrap_or(mtime_epoch);
        let kind = classify_diag_event(file_name, None, bug_type);
        let sev = diag_severity(kind, 1);
        let msg = if kind == LogEventKind::MemoryJetsam {
            "macOS Jetsam terminated process(es) due to memory pressure".to_string()
        } else {
            let ver = hdr.get("app_version").and_then(Value::as_str).unwrap_or("");
            let base = if ver.is_empty() {
                format!("Diagnostic report ({file_name})")
            } else {
                format!("Diagnostic report v{ver} ({file_name})")
            };
            sanitize_excerpt(&base)
        };
        let app_name = None;
        let rec = recommend_for_log(kind, &process_name, app_name.as_deref(), false, &[]);
        return Some((
            ErrorLogEntry {
                id: format!("diag:{}:{kind:?}", process_name.to_ascii_lowercase()),
                source: "DiagnosticReports".to_string(),
                kind,
                severity: sev,
                process_name,
                app_name,
                pid: None,
                count: 1,
                fault_count: u64::from(matches!(
                    kind,
                    LogEventKind::Crash | LogEventKind::MemoryJetsam
                )),
                timestamp: ts,
                timestamp_epoch: ts_epoch,
                report_path: None,
                subsystem: bug_type.map(|b| format!("bug_type:{b}")),
                message: msg,
                recommendation: rec,
            },
            false,
        ));
    }

    // Parse text `.diag`, `.crash`, `.hang`, `.spin`, `.shutdownStall` headers.
    let mut command: Option<String> = None;
    let mut path_val: Option<String> = None;
    let mut pid: Option<i32> = None;
    let mut ts = String::new();
    let mut event: Option<String> = None;
    let mut detail: Option<String> = None;

    for line in content.lines().take(80) {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        if val.is_empty() {
            continue;
        }
        match key {
            "Command" | "Process" if command.is_none() => {
                let clean = val.split(" [").next().unwrap_or(val).trim();
                command = Some(clean.to_string());
            }
            "Path" if path_val.is_none() => path_val = Some(val.to_string()),
            "PID" if pid.is_none() => pid = val.parse::<i32>().ok(),
            "Date/Time" if ts.is_empty() => ts = val.to_string(),
            "Event" if event.is_none() => event = Some(val.to_string()),
            "CPU" | "Writes" | "Wakeups" | "Exception Type" | "Termination Reason"
                if detail.is_none() =>
            {
                detail = Some(format!("{key}: {val}"));
            }
            _ => {}
        }
    }

    let process_name = command.unwrap_or_else(|| {
        file_name
            .split('_')
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or(file_name)
            .to_string()
    });
    let app_name = path_val.as_deref().and_then(extract_app_name);
    let kind = classify_diag_event(file_name, event.as_deref(), None);
    let sev = diag_severity(kind, 1);
    let ts_epoch = parse_macos_timestamp_epoch(&ts).unwrap_or(mtime_epoch);
    let message = sanitize_excerpt(
        detail
            .as_deref()
            .or(event.as_deref())
            .unwrap_or(file_name),
    );
    let is_sys_path = path_val.as_deref().is_some_and(is_system_image_path);
    let rec = recommend_for_log(kind, &process_name, app_name.as_deref(), is_sys_path, &[]);

    Some((
        ErrorLogEntry {
            id: format!("diag:{}:{kind:?}", process_name.to_ascii_lowercase()),
            source: "DiagnosticReports".to_string(),
            kind,
            severity: sev,
            process_name,
            app_name,
            pid,
            count: 1,
            fault_count: u64::from(matches!(
                kind,
                LogEventKind::Crash | LogEventKind::MemoryJetsam
            )),
            timestamp: ts,
            timestamp_epoch: ts_epoch,
            report_path: None,
            subsystem: event,
            message,
            recommendation: rec,
        },
        is_sys_path,
    ))
}

/// Scan macOS `DiagnosticReports` directories for recent crash/hang/resource reports,
/// grouping duplicate `(process_name, kind)` entries and keeping the newest report path.
pub fn scan_diagnostic_reports_in_dirs(
    dirs: &[PathBuf],
    lookback_days: u64,
    launch_agent_labels: &[String],
    cancel: &AtomicBool,
    warnings: &mut Vec<String>,
) -> (usize, Vec<ErrorLogEntry>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now.saturating_sub(lookback_days.saturating_mul(86_400));
    let mut scanned = 0usize;
    let mut grouped: HashMap<String, ErrorLogEntry> = HashMap::new();

    for dir in dirs {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let entries = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                warnings.push(format!("Skipped {}: {err}", dir.display()));
                continue;
            }
        };
        for item in entries.flatten() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let path = item.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.file_type().is_file() {
                continue;
            }
            let file_name = item.file_name().to_string_lossy().into_owned();
            let fn_low = file_name.to_ascii_lowercase();
            let supported = [
                ".ips",
                ".diag",
                ".crash",
                ".hang",
                ".spin",
                ".shutdownstall",
            ]
            .iter()
            .any(|ext| fn_low.ends_with(ext));
            if !supported {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if lookback_days > 0 && mtime > 0 && mtime < cutoff {
                continue;
            }
            scanned += 1;

            let Ok(file) = File::open(&path) else {
                continue;
            };
            let mut buf = Vec::with_capacity(4096);
            if file
                .take(MAX_DIAG_READ_BYTES as u64)
                .read_to_end(&mut buf)
                .is_err()
            {
                continue;
            }
            let text = String::from_utf8_lossy(&buf);
            let Some((mut entry, is_sys_path)) = parse_diag_header_text(&file_name, &text, mtime)
            else {
                continue;
            };
            entry.report_path = Some(path);
            entry.recommendation = recommend_for_log(
                entry.kind,
                &entry.process_name,
                entry.app_name.as_deref(),
                is_sys_path,
                launch_agent_labels,
            );

            let key = entry.id.clone();
            if let Some(existing) = grouped.get_mut(&key) {
                existing.count = existing.count.saturating_add(1);
                existing.fault_count = existing.fault_count.saturating_add(entry.fault_count);
                if entry.timestamp_epoch >= existing.timestamp_epoch {
                    existing.timestamp = entry.timestamp;
                    existing.timestamp_epoch = entry.timestamp_epoch;
                    existing.report_path = entry.report_path;
                    existing.message = entry.message;
                }
                existing.severity = diag_severity(existing.kind, existing.count);
            } else {
                grouped.insert(key, entry);
            }
        }
    }

    (scanned, grouped.into_values().collect())
}

struct LogAgg {
    process_name: String,
    app_name: Option<String>,
    is_system_path: bool,
    pid: Option<i32>,
    error_count: u64,
    fault_count: u64,
    latest_ts: String,
    latest_epoch: u64,
    sample_msg: String,
    subsystems: FxHashMap<String, u64>,
}

/// Stream NDJSON lines emitted by `/usr/bin/log show --style ndjson` and aggregate per-process
/// error and fault bursts. Returns `(events_scanned, entries, per_pid_counts)`.
pub fn parse_unified_log_ndjson<R: BufRead>(
    mut reader: R,
    min_burst: u64,
    max_lines: usize,
    launch_agent_labels: &[String],
    cancel: &AtomicBool,
) -> (u64, Vec<ErrorLogEntry>, FxHashMap<i32, (u64, u64)>) {
    let mut events_scanned = 0u64;
    let mut agg_map: HashMap<String, LogAgg> = HashMap::new();
    let mut per_pid: FxHashMap<i32, (u64, u64)> = FxHashMap::default();
    let mut line = String::new();

    for _ in 0..max_lines {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let msg_type = val.get("messageType").and_then(Value::as_str).unwrap_or("");
        let is_fault = msg_type.eq_ignore_ascii_case("Fault");
        let is_error = msg_type.eq_ignore_ascii_case("Error");
        if !is_fault && !is_error {
            continue;
        }
        events_scanned = events_scanned.saturating_add(1);

        let img_path = val
            .get("processImagePath")
            .and_then(Value::as_str)
            .unwrap_or("");
        let pid = val
            .get("processID")
            .and_then(Value::as_i64)
            .and_then(|v| i32::try_from(v).ok());
        let process_name = if !img_path.is_empty() {
            path_basename(img_path)
        } else if let Some(p) = pid {
            format!("pid:{p}")
        } else {
            "unknown".to_string()
        };
        let key = process_name.to_ascii_lowercase();
        let app_name = extract_app_name(img_path);
        let ts = val
            .get("timestamp")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let ts_epoch = parse_macos_timestamp_epoch(&ts).unwrap_or(0);
        let subsystem = val
            .get("subsystem")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let msg = val
            .get("eventMessage")
            .and_then(Value::as_str)
            .unwrap_or("");

        let entry = agg_map.entry(key).or_insert_with(|| LogAgg {
            process_name,
            app_name,
            is_system_path: is_system_image_path(img_path),
            pid,
            error_count: 0,
            fault_count: 0,
            latest_ts: String::new(),
            latest_epoch: 0,
            sample_msg: String::new(),
            subsystems: FxHashMap::default(),
        });
        entry.is_system_path |= is_system_image_path(img_path);
        if is_fault {
            entry.fault_count = entry.fault_count.saturating_add(1);
            if let Some(p) = pid
                && p > 0
            {
                let slot = per_pid.entry(p).or_insert((0, 0));
                slot.1 = slot.1.saturating_add(1);
            }
        } else {
            entry.error_count = entry.error_count.saturating_add(1);
            if let Some(p) = pid
                && p > 0
            {
                let slot = per_pid.entry(p).or_insert((0, 0));
                slot.0 = slot.0.saturating_add(1);
            }
        }
        if ts_epoch >= entry.latest_epoch {
            entry.latest_epoch = ts_epoch;
            entry.latest_ts = ts;
            if pid.is_some() {
                entry.pid = pid;
            }
            if !msg.is_empty() {
                entry.sample_msg = sanitize_excerpt(msg);
            }
        }
        if let Some(sub) = subsystem {
            *entry.subsystems.entry(sub.to_string()).or_insert(0) += 1;
        }
    }

    let mut entries = Vec::new();

    for (key, agg) in agg_map {
        let total = agg.error_count.saturating_add(agg.fault_count);
        if agg.fault_count == 0 && total < min_burst {
            continue;
        }
        let is_daemon = agg.is_system_path
            || is_system_daemon_name(&agg.process_name, agg.app_name.as_deref());
        let severity = if agg.fault_count >= 5 || (!is_daemon && total >= 100) || (is_daemon && total >= 1000) {
            AlertSeverity::Critical
        } else if agg.fault_count >= 1 || (!is_daemon && total >= 25) || (is_daemon && total >= 150) {
            AlertSeverity::Warning
        } else {
            AlertSeverity::Info
        };
        let top_subsystem = agg
            .subsystems
            .into_iter()
            .max_by_key(|(_, count)| *count)
            .map(|(name, _)| name);
        let rec = recommend_for_log(
            LogEventKind::UnifiedError,
            &agg.process_name,
            agg.app_name.as_deref(),
            agg.is_system_path,
            launch_agent_labels,
        );
        let message = if agg.sample_msg.is_empty() {
            format!("{total} error/fault events recorded")
        } else {
            agg.sample_msg
        };
        entries.push(ErrorLogEntry {
            id: format!("log:{key}"),
            source: "UnifiedLog".to_string(),
            kind: LogEventKind::UnifiedError,
            severity,
            process_name: agg.process_name,
            app_name: agg.app_name,
            pid: agg.pid,
            count: total,
            fault_count: agg.fault_count,
            timestamp: agg.latest_ts,
            timestamp_epoch: agg.latest_epoch,
            report_path: None,
            subsystem: top_subsystem,
            message,
            recommendation: rec,
        });
    }

    (events_scanned, entries, per_pid)
}

/// Stream NDJSON lines emitted by Linux `journalctl -p err..emerg -o json --no-pager` and
/// aggregate per-process error/critical bursts. Returns `(events_scanned, entries, per_pid_counts)`.
pub fn parse_journalctl_ndjson<R: BufRead>(
    mut reader: R,
    min_burst: u64,
    max_lines: usize,
    cancel: &AtomicBool,
) -> (u64, Vec<ErrorLogEntry>, FxHashMap<i32, (u64, u64)>) {
    let mut events_scanned = 0u64;
    let mut agg_map: HashMap<String, LogAgg> = HashMap::new();
    let mut per_pid: FxHashMap<i32, (u64, u64)> = FxHashMap::default();
    let mut line = String::new();

    for _ in 0..max_lines {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        line.clear();
        let Ok(n) = reader.read_line(&mut line) else {
            break;
        };
        if n == 0 {
            break;
        }
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let priority = val
            .get("PRIORITY")
            .and_then(|v| v.as_str().and_then(|s| s.parse::<u8>().ok()).or_else(|| v.as_u64().map(|n| n as u8)))
            .unwrap_or(6);
        if priority > 3 {
            continue;
        }
        events_scanned = events_scanned.saturating_add(1);
        let is_fault = priority <= 2;

        let exe = val.get("_EXE").and_then(Value::as_str).unwrap_or("");
        let comm = val
            .get("_COMM")
            .or_else(|| val.get("SYSLOG_IDENTIFIER"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let pid = val
            .get("_PID")
            .and_then(|v| v.as_str().and_then(|s| s.parse::<i32>().ok()).or_else(|| v.as_i64().and_then(|n| i32::try_from(n).ok())));
        let process_name = if !comm.is_empty() {
            comm.to_string()
        } else if !exe.is_empty() {
            path_basename(exe)
        } else {
            "unknown".to_string()
        };
        let key = process_name.to_ascii_lowercase();
        let ts_epoch = val
            .get("__REALTIME_TIMESTAMP")
            .and_then(|v| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            .map(|us| us / 1_000_000)
            .unwrap_or(0);
        let subsystem = val
            .get("_SYSTEMD_UNIT")
            .or_else(|| val.get("SYSLOG_IDENTIFIER"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty());
        let msg = val
            .get("MESSAGE")
            .and_then(Value::as_str)
            .unwrap_or("");
        let is_sys = is_system_image_path(exe);

        let entry = agg_map.entry(key).or_insert_with(|| LogAgg {
            process_name,
            app_name: None,
            is_system_path: is_sys,
            pid,
            error_count: 0,
            fault_count: 0,
            latest_ts: String::new(),
            latest_epoch: 0,
            sample_msg: String::new(),
            subsystems: FxHashMap::default(),
        });
        entry.is_system_path |= is_sys;
        if is_fault {
            entry.fault_count = entry.fault_count.saturating_add(1);
            if let Some(p) = pid
                && p > 0
            {
                let slot = per_pid.entry(p).or_insert((0, 0));
                slot.1 = slot.1.saturating_add(1);
            }
        } else {
            entry.error_count = entry.error_count.saturating_add(1);
            if let Some(p) = pid
                && p > 0
            {
                let slot = per_pid.entry(p).or_insert((0, 0));
                slot.0 = slot.0.saturating_add(1);
            }
        }
        if ts_epoch >= entry.latest_epoch {
            entry.latest_epoch = ts_epoch;
            entry.latest_ts = ts_epoch.to_string();
            if pid.is_some() {
                entry.pid = pid;
            }
            if !msg.is_empty() {
                entry.sample_msg = sanitize_excerpt(msg);
            }
        }
        if let Some(sub) = subsystem {
            *entry.subsystems.entry(sub.to_string()).or_insert(0) += 1;
        }
    }

    let mut entries = Vec::new();
    for (key, agg) in agg_map {
        let total = agg.error_count.saturating_add(agg.fault_count);
        if agg.fault_count == 0 && total < min_burst {
            continue;
        }
        let severity = if agg.fault_count >= 5 || total >= 100 {
            AlertSeverity::Critical
        } else if agg.fault_count >= 1 || total >= 25 {
            AlertSeverity::Warning
        } else {
            AlertSeverity::Info
        };
        let top_subsystem = agg
            .subsystems
            .into_iter()
            .max_by_key(|(_, c)| *c)
            .map(|(n, _)| n);
        let rec = recommend_for_log(
            LogEventKind::UnifiedError,
            &agg.process_name,
            None,
            agg.is_system_path,
            &[],
        );
        entries.push(ErrorLogEntry {
            id: format!("journal:{key}"),
            source: "journald".to_string(),
            kind: LogEventKind::UnifiedError,
            severity,
            process_name: agg.process_name,
            app_name: None,
            pid: agg.pid,
            count: total,
            fault_count: agg.fault_count,
            timestamp: agg.latest_ts,
            timestamp_epoch: agg.latest_epoch,
            report_path: None,
            subsystem: top_subsystem,
            message: if agg.sample_msg.is_empty() {
                format!("{total} journal error/critical events")
            } else {
                agg.sample_msg
            },
            recommendation: rec,
        });
    }
    (events_scanned, entries, per_pid)
}

fn xml_attr<'a>(fragment: &'a str, attr: &str) -> Option<&'a str> {
    let needle = format!("{attr}='");
    if let Some(start) = fragment.find(&needle) {
        let rest = &fragment[start + needle.len()..];
        return rest.split('\'').next();
    }
    let needle_dq = format!("{attr}=\"");
    if let Some(start) = fragment.find(&needle_dq) {
        let rest = &fragment[start + needle_dq.len()..];
        return rest.split('"').next();
    }
    None
}

fn xml_tag_text<'a>(fragment: &'a str, tag: &str) -> Option<&'a str> {
    let open = format!("<{tag}>");
    let close = format!("</{tag}>");
    let start = fragment.find(&open)? + open.len();
    let end = fragment[start..].find(&close)?;
    Some(&fragment[start..start + end])
}

/// Parse XML output from Windows `wevtutil qe Application /f:xml` into aggregated error entries.
pub fn parse_wevtutil_xml(xml: &str, min_burst: u64) -> (u64, Vec<ErrorLogEntry>) {
    let mut events_scanned = 0u64;
    let mut agg_map: HashMap<String, LogAgg> = HashMap::new();

    for chunk in xml.split("<Event ").skip(1) {
        let end = chunk.find("</Event>").unwrap_or(chunk.len());
        let ev = &chunk[..end];
        let level = xml_tag_text(ev, "Level")
            .and_then(|s| s.trim().parse::<u8>().ok())
            .unwrap_or(4);
        if level != 1 && level != 2 {
            continue;
        }
        events_scanned = events_scanned.saturating_add(1);
        let is_fault = level == 1;
        let provider = ev
            .find("<Provider")
            .and_then(|i| xml_attr(&ev[i..], "Name"))
            .unwrap_or("Application")
            .to_string();
        let ts = ev
            .find("<TimeCreated")
            .and_then(|i| xml_attr(&ev[i..], "SystemTime"))
            .unwrap_or("")
            .to_string();
        let ts_epoch = parse_macos_timestamp_epoch(&ts.replace('T', " ")).unwrap_or(0);
        let msg = xml_tag_text(ev, "Data").unwrap_or("").trim();
        let key = provider.to_ascii_lowercase();

        let entry = agg_map.entry(key).or_insert_with(|| LogAgg {
            process_name: provider.clone(),
            app_name: None,
            is_system_path: false,
            pid: None,
            error_count: 0,
            fault_count: 0,
            latest_ts: String::new(),
            latest_epoch: 0,
            sample_msg: String::new(),
            subsystems: FxHashMap::default(),
        });
        if is_fault {
            entry.fault_count = entry.fault_count.saturating_add(1);
        } else {
            entry.error_count = entry.error_count.saturating_add(1);
        }
        if ts_epoch >= entry.latest_epoch {
            entry.latest_epoch = ts_epoch;
            entry.latest_ts = ts;
            if !msg.is_empty() {
                entry.sample_msg = sanitize_excerpt(msg);
            }
        }
    }

    let mut entries = Vec::new();
    for (key, agg) in agg_map {
        let total = agg.error_count.saturating_add(agg.fault_count);
        if agg.fault_count == 0 && total < min_burst {
            continue;
        }
        let severity = if agg.fault_count >= 1 || total >= 25 {
            AlertSeverity::Critical
        } else {
            AlertSeverity::Warning
        };
        let rec = recommend_for_log(LogEventKind::UnifiedError, &agg.process_name, None, false, &[]);
        entries.push(ErrorLogEntry {
            id: format!("evtx:{key}"),
            source: "EventLog".to_string(),
            kind: LogEventKind::UnifiedError,
            severity,
            process_name: agg.process_name,
            app_name: None,
            pid: None,
            count: total,
            fault_count: agg.fault_count,
            timestamp: agg.latest_ts,
            timestamp_epoch: agg.latest_epoch,
            report_path: None,
            subsystem: Some("Application".to_string()),
            message: if agg.sample_msg.is_empty() {
                format!("{total} Windows Application error event(s)")
            } else {
                agg.sample_msg
            },
            recommendation: rec,
        });
    }
    (events_scanned, entries)
}

#[cfg(target_os = "linux")]
fn scan_linux_crash_files(
    dir: &Path,
    lookback_days: u64,
    cancel: &AtomicBool,
) -> (usize, Vec<ErrorLogEntry>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now.saturating_sub(lookback_days.saturating_mul(86_400));
    let mut scanned = 0usize;
    let mut grouped: HashMap<String, ErrorLogEntry> = HashMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return (0, Vec::new());
    };
    for item in rd.flatten() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let path = item.path();
        if path.extension().and_then(|e| e.to_str()) != Some("crash") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if lookback_days > 0 && mtime > 0 && mtime < cutoff {
            continue;
        }
        scanned += 1;
        let Ok(file) = File::open(&path) else {
            continue;
        };
        let mut buf = Vec::with_capacity(2048);
        if file.take(MAX_DIAG_READ_BYTES as u64).read_to_end(&mut buf).is_err() {
            continue;
        }
        let text = String::from_utf8_lossy(&buf);
        let mut exe = String::new();
        for line in text.lines().take(60) {
            if let Some(v) = line.strip_prefix("ExecutablePath:") {
                exe = v.trim().to_string();
                break;
            }
        }
        let proc_name = if !exe.is_empty() {
            path_basename(&exe)
        } else {
            path.file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "crash".to_string())
        };
        let key = format!("apport:{}", proc_name.to_ascii_lowercase());
        if let Some(existing) = grouped.get_mut(&key) {
            existing.count = existing.count.saturating_add(1);
            existing.fault_count = existing.fault_count.saturating_add(1);
            if mtime >= existing.timestamp_epoch {
                existing.timestamp_epoch = mtime;
                existing.report_path = Some(path);
            }
        } else {
            let rec = recommend_for_log(LogEventKind::Crash, &proc_name, None, false, &[]);
            grouped.insert(
                key.clone(),
                ErrorLogEntry {
                    id: key,
                    source: "Apport".to_string(),
                    kind: LogEventKind::Crash,
                    severity: AlertSeverity::Critical,
                    process_name: proc_name,
                    app_name: None,
                    pid: None,
                    count: 1,
                    fault_count: 1,
                    timestamp: mtime.to_string(),
                    timestamp_epoch: mtime,
                    report_path: Some(path),
                    subsystem: None,
                    message: format!("Crash report ({})", item.file_name().to_string_lossy()),
                    recommendation: rec,
                },
            );
        }
    }
    (scanned, grouped.into_values().collect())
}

#[cfg(windows)]
fn scan_windows_crash_dumps(
    home: &Path,
    lookback_days: u64,
    cancel: &AtomicBool,
) -> (usize, Vec<ErrorLogEntry>) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now.saturating_sub(lookback_days.saturating_mul(86_400));
    let mut scanned = 0usize;
    let mut grouped: HashMap<String, ErrorLogEntry> = HashMap::new();

    let dumps_dir = std::env::var_os("LOCALAPPDATA")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("AppData/Local"))
        .join("CrashDumps");

    if let Ok(rd) = fs::read_dir(&dumps_dir) {
        for item in rd.flatten() {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let path = item.path();
            if !path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("dmp"))
            {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if lookback_days > 0 && mtime > 0 && mtime < cutoff {
                continue;
            }
            scanned += 1;
            let file_name = item.file_name().to_string_lossy().into_owned();
            let proc_name = file_name
                .strip_suffix(".dmp")
                .or_else(|| file_name.strip_suffix(".DMP"))
                .unwrap_or(&file_name)
                .rsplit_once('.')
                .map(|(head, _pid)| head)
                .unwrap_or(&file_name)
                .to_string();
            let key = format!("dump:{}", proc_name.to_ascii_lowercase());
            if let Some(existing) = grouped.get_mut(&key) {
                existing.count = existing.count.saturating_add(1);
                existing.fault_count = existing.fault_count.saturating_add(1);
                if mtime >= existing.timestamp_epoch {
                    existing.timestamp_epoch = mtime;
                    existing.report_path = Some(path);
                }
            } else {
                let rec = recommend_for_log(LogEventKind::Crash, &proc_name, None, false, &[]);
                grouped.insert(
                    key.clone(),
                    ErrorLogEntry {
                        id: key,
                        source: "CrashDumps".to_string(),
                        kind: LogEventKind::Crash,
                        severity: AlertSeverity::Critical,
                        process_name: proc_name,
                        app_name: None,
                        pid: None,
                        count: 1,
                        fault_count: 1,
                        timestamp: mtime.to_string(),
                        timestamp_epoch: mtime,
                        report_path: Some(path),
                        subsystem: None,
                        message: format!("Windows crash dump ({file_name})"),
                        recommendation: rec,
                    },
                );
            }
        }
    }

    let wer_root = Path::new(r"C:\ProgramData\Microsoft\Windows\WER\ReportArchive");
    if let Ok(rd) = fs::read_dir(wer_root) {
        for item in rd.flatten().take(200) {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            let report = item.path().join("Report.wer");
            if !report.is_file() {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&report) else {
                continue;
            };
            let mtime = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map(|d| d.as_secs())
                .unwrap_or(0);
            if lookback_days > 0 && mtime > 0 && mtime < cutoff {
                continue;
            }
            scanned += 1;
            let Ok(file) = File::open(&report) else {
                continue;
            };
            let mut buf = Vec::with_capacity(2048);
            if file.take(MAX_DIAG_READ_BYTES as u64).read_to_end(&mut buf).is_err() {
                continue;
            }
            let text = String::from_utf8_lossy(&buf);
            let mut app_name = String::new();
            let mut ev_type = String::new();
            for line in text.lines().take(120) {
                if let Some(v) = line.strip_prefix("AppName=") {
                    app_name = v.trim().to_string();
                } else if let Some(v) = line.strip_prefix("EventType=") {
                    ev_type = v.trim().to_string();
                }
            }
            if app_name.is_empty() {
                continue;
            }
            let key = format!("wer:{}", app_name.to_ascii_lowercase());
            if let Some(existing) = grouped.get_mut(&key) {
                existing.count = existing.count.saturating_add(1);
                existing.fault_count = existing.fault_count.saturating_add(1);
            } else {
                let rec = recommend_for_log(LogEventKind::Crash, &app_name, None, false, &[]);
                grouped.insert(
                    key.clone(),
                    ErrorLogEntry {
                        id: key,
                        source: "WER".to_string(),
                        kind: LogEventKind::Crash,
                        severity: AlertSeverity::Critical,
                        process_name: app_name,
                        app_name: None,
                        pid: None,
                        count: 1,
                        fault_count: 1,
                        timestamp: mtime.to_string(),
                        timestamp_epoch: mtime,
                        report_path: Some(report),
                        subsystem: (!ev_type.is_empty()).then_some(ev_type.clone()),
                        message: if ev_type.is_empty() {
                            "Windows Error Reporting crash".to_string()
                        } else {
                            format!("WER {ev_type}")
                        },
                        recommendation: rec,
                    },
                );
            }
        }
    }

    (scanned, grouped.into_values().collect())
}

fn format_rss(bytes: u64) -> String {
    if bytes >= GIB {
        format!("{:.2} GiB", bytes as f64 / GIB as f64)
    } else if bytes >= MIB {
        format!("{:.1} MiB", bytes as f64 / MIB as f64)
    } else {
        format!("{} KiB", bytes / 1024)
    }
}

/// Execute a read-only snapshot of live abnormal processes, DiagnosticReports, and
/// Unified Log error/fault bursts, correlated with actionable recommendations.
pub fn run_monitor(
    home: &Path,
    config: &MonitorConfig,
    launch_agent_labels: &[String],
    cancel: &AtomicBool,
) -> Result<MonitorReport, CoreError> {
    let started = Instant::now();
    let sampled_at_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let mut warnings = Vec::new();

    let (total_ram_bytes, cpu_cores) = system_ram_and_cores();
    let (mem_warn, mem_crit) = effective_mem_thresholds(config, total_ram_bytes);

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    // 1. Sample live processes via cross-platform `ocu_sys::process::sample_live_processes`.
    let samples = sample_live_processes()?;
    let active_uid = current_uid();
    let self_pid = std::process::id() as i32;
    let raw_procs: Vec<RawProcessInfo> = samples
        .into_iter()
        .map(|s| {
            let memory_percent = if total_ram_bytes > 0 {
                ((s.rss_bytes as f64 / total_ram_bytes as f64) * 100.0) as f32
            } else {
                0.0
            };
            let app_name = s
                .exe_path
                .as_deref()
                .and_then(|p| extract_app_name(&p.to_string_lossy()))
                .or_else(|| extract_app_name(&s.comm));
            let name = s
                .exe_path
                .as_deref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path_basename(&s.comm));
            let is_system_protected = is_protected_process(
                s.pid,
                s.uid,
                active_uid,
                self_pid,
                &name,
                s.exe_path.as_deref(),
            );
            RawProcessInfo {
                pid: s.pid,
                ppid: s.ppid,
                uid: s.uid,
                state: s.state,
                cpu_percent: s.cpu_percent,
                rss_bytes: s.rss_bytes,
                memory_percent,
                elapsed: s.elapsed,
                name,
                app_name,
                executable_path: s.exe_path,
                is_system_protected,
            }
        })
        .collect();
    let total_processes_scanned = raw_procs.len();

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    // 2. Scan platform crash / diagnostic reports.
    #[cfg(target_os = "macos")]
    let (diag_reports_scanned, mut error_logs) = {
        let diag_dirs = vec![
            home.join("Library/Logs/DiagnosticReports"),
            PathBuf::from("/Library/Logs/DiagnosticReports"),
        ];
        scan_diagnostic_reports_in_dirs(
            &diag_dirs,
            config.diag_lookback_days,
            launch_agent_labels,
            cancel,
            &mut warnings,
        )
    };
    #[cfg(target_os = "linux")]
    let (diag_reports_scanned, mut error_logs) = {
        let _ = (home, launch_agent_labels);
        scan_linux_crash_files(Path::new("/var/crash"), config.diag_lookback_days, cancel)
    };
    #[cfg(windows)]
    let (diag_reports_scanned, mut error_logs) = {
        let _ = launch_agent_labels;
        scan_windows_crash_dumps(home, config.diag_lookback_days, cancel)
    };

    let mut crash_counts: FxHashMap<String, u64> = FxHashMap::default();
    for entry in &error_logs {
        if matches!(entry.kind, LogEventKind::Crash | LogEventKind::HangOrSpin) {
            *crash_counts
                .entry(entry.process_name.to_ascii_lowercase())
                .or_insert(0) += entry.count;
        }
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    // 3. Stream recent platform error/fault logs (optional).
    let mut unified_log_events_scanned = 0u64;
    #[cfg_attr(windows, allow(unused_mut))]
    let mut log_counts_by_pid: FxHashMap<i32, (u64, u64)> = FxHashMap::default();
    if config.include_unified_log {
        #[cfg(target_os = "macos")]
        {
            let last_arg = format!("{}m", config.unified_log_minutes.max(1));
            match Command::new("/usr/bin/log")
                .args([
                    "show",
                    "--style",
                    "ndjson",
                    "--last",
                    &last_arg,
                    "--predicate",
                    "(messageType == 16 OR messageType == 17) AND processID > 0",
                ])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(stdout) = child.stdout.take() {
                        let (scanned, mut log_entries, counts) = parse_unified_log_ndjson(
                            BufReader::new(stdout),
                            config.unified_log_min_burst,
                            MAX_UNIFIED_LOG_LINES,
                            launch_agent_labels,
                            cancel,
                        );
                        unified_log_events_scanned = scanned;
                        error_logs.append(&mut log_entries);
                        log_counts_by_pid = counts;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(CoreError::Cancelled);
                    }
                    if unified_log_events_scanned >= MAX_UNIFIED_LOG_LINES as u64 {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                }
                Err(err) => {
                    warnings.push(format!("Unified log unavailable: {err}"));
                }
            }
        }
        #[cfg(target_os = "linux")]
        {
            let since_arg = format!("{} minutes ago", config.unified_log_minutes.max(1));
            match Command::new("journalctl")
                .args(["-p", "err..emerg", "--since", &since_arg, "-o", "json", "--no-pager"])
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
            {
                Ok(mut child) => {
                    if let Some(stdout) = child.stdout.take() {
                        let (scanned, mut log_entries, counts) = parse_journalctl_ndjson(
                            BufReader::new(stdout),
                            config.unified_log_min_burst,
                            MAX_UNIFIED_LOG_LINES,
                            cancel,
                        );
                        unified_log_events_scanned = scanned;
                        error_logs.append(&mut log_entries);
                        log_counts_by_pid = counts;
                    }
                    if cancel.load(Ordering::Relaxed) {
                        let _ = child.kill();
                        let _ = child.wait();
                        return Err(CoreError::Cancelled);
                    }
                    if unified_log_events_scanned >= MAX_UNIFIED_LOG_LINES as u64 {
                        let _ = child.kill();
                    }
                    let _ = child.wait();
                }
                Err(err) => {
                    warnings.push(format!("journalctl unavailable: {err}"));
                }
            }
        }
        #[cfg(windows)]
        {
            let ms = (config.unified_log_minutes.max(1) as u64).saturating_mul(60_000);
            let query = format!(
                "*[System[(Level=1 or Level=2) and TimeCreated[timediff(@SystemTime) <= {ms}]]]"
            );
            let q_arg = format!("/q:{query}");
            match Command::new("wevtutil")
                .args(["qe", "Application", &q_arg, "/c:500", "/rd:true", "/f:xml"])
                .output()
            {
                Ok(out) if out.status.success() => {
                    let xml = String::from_utf8_lossy(&out.stdout);
                    let (scanned, mut log_entries) =
                        parse_wevtutil_xml(&xml, config.unified_log_min_burst);
                    unified_log_events_scanned = scanned;
                    error_logs.append(&mut log_entries);
                }
                Ok(out) => {
                    warnings.push(format!("wevtutil exited with {}", out.status));
                }
                Err(err) => {
                    warnings.push(format!("Windows Event Log unavailable: {err}"));
                }
            }
        }
    }

    // 4. Classify abnormal processes and correlate exact-PID error/crash counts.
    let mut abnormal_processes = Vec::new();
    for p in raw_procs {
        let key = p.name.to_ascii_lowercase();
        let (err_cnt, fault_cnt) = log_counts_by_pid.get(&p.pid).copied().unwrap_or((0, 0));
        let crash_cnt = crash_counts.get(&key).copied().unwrap_or(0);
        let total_errs = err_cnt.saturating_add(fault_cnt);

        let is_zombie = p.state.starts_with('Z');
        #[cfg(target_os = "macos")]
        let is_hung = p.state.starts_with('U');
        #[cfg(target_os = "linux")]
        let is_hung = p.state.starts_with('D');
        #[cfg(windows)]
        let is_hung = false;
        let high_cpu = p.cpu_percent >= config.cpu_warn_pct;
        let high_mem = p.rss_bytes >= mem_warn;
        // Raise error-storm bar on protected macOS daemons so transient OS chatter doesn't drown
        // out genuinely misbehaving user apps.
        let error_storm = if p.is_system_protected {
            fault_cnt >= 10 || total_errs >= 500 || crash_cnt >= 2
        } else {
            total_errs >= 25 || fault_cnt >= 5 || crash_cnt >= 1
        };

        let chosen = if is_zombie {
            Some((
                ProcessAnomalyKind::Zombie,
                AlertSeverity::Warning,
                format!("Zombie state ({}) waiting on parent PID {}", p.state, p.ppid),
            ))
        } else if is_hung {
            Some((
                ProcessAnomalyKind::UninterruptibleHang,
                AlertSeverity::Warning,
                format!("Uninterruptible I/O wait (state {})", p.state),
            ))
        } else if high_cpu {
            let sev = if p.cpu_percent >= config.cpu_crit_pct {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            Some((
                ProcessAnomalyKind::HighCpu,
                sev,
                format!(
                    "CPU {:.1}% • RAM {}",
                    p.cpu_percent,
                    format_rss(p.rss_bytes)
                ),
            ))
        } else if high_mem {
            let sev = if p.rss_bytes >= mem_crit {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            Some((
                ProcessAnomalyKind::HighMemory,
                sev,
                format!(
                    "RAM {} ({:.1}%) • CPU {:.1}%",
                    format_rss(p.rss_bytes),
                    p.memory_percent,
                    p.cpu_percent
                ),
            ))
        } else if error_storm {
            let sev = if p.is_system_protected {
                if fault_cnt >= 25 || total_errs >= 1500 {
                    AlertSeverity::Critical
                } else {
                    AlertSeverity::Warning
                }
            } else if fault_cnt >= 5 || total_errs >= 100 || crash_cnt >= 2 {
                AlertSeverity::Critical
            } else {
                AlertSeverity::Warning
            };
            let msg = if crash_cnt > 0 && total_errs > 0 {
                format!("{crash_cnt} crash/hang report(s) and {total_errs} recent error/fault log(s)")
            } else if crash_cnt > 0 {
                format!("{crash_cnt} recent crash/hang report(s)")
            } else {
                format!("{total_errs} recent error/fault log(s) ({fault_cnt} fault)")
            };
            Some((ProcessAnomalyKind::ErrorStorm, sev, msg))
        } else {
            None
        };

        if let Some((anomaly, severity, summary)) = chosen {
            let recommendation = recommend_for_process(&p, anomaly, launch_agent_labels);
            abnormal_processes.push(AbnormalProcess {
                pid: p.pid,
                ppid: p.ppid,
                uid: p.uid,
                name: p.name,
                app_name: p.app_name,
                executable_path: p.executable_path,
                state: p.state,
                cpu_percent: p.cpu_percent,
                rss_bytes: p.rss_bytes,
                memory_percent: p.memory_percent,
                elapsed: p.elapsed,
                is_system_protected: p.is_system_protected,
                anomaly,
                severity,
                recent_error_count: total_errs,
                recent_crash_count: crash_cnt,
                summary,
                recommendation,
            });
        }
    }

    abnormal_processes.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| {
                b.cpu_percent
                    .partial_cmp(&a.cpu_percent)
                    .unwrap_or(std::cmp::Ordering::Equal)
            })
            .then_with(|| b.rss_bytes.cmp(&a.rss_bytes))
    });
    abnormal_processes.truncate(config.max_processes);

    error_logs.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| b.timestamp_epoch.cmp(&a.timestamp_epoch))
            .then_with(|| b.count.cmp(&a.count))
    });
    error_logs.truncate(config.max_log_entries);

    let critical_count = abnormal_processes
        .iter()
        .filter(|p| p.severity == AlertSeverity::Critical)
        .count()
        + error_logs
            .iter()
            .filter(|e| e.severity == AlertSeverity::Critical)
            .count();
    let warning_count = abnormal_processes
        .iter()
        .filter(|p| p.severity == AlertSeverity::Warning)
        .count()
        + error_logs
            .iter()
            .filter(|e| e.severity == AlertSeverity::Warning)
            .count();

    Ok(MonitorReport {
        sampled_at_epoch,
        total_ram_bytes,
        cpu_cores,
        total_processes_scanned,
        abnormal_processes,
        error_logs,
        critical_count,
        warning_count,
        diag_reports_scanned,
        unified_log_events_scanned,
        unified_log_window_mins: if config.include_unified_log {
            config.unified_log_minutes.max(1)
        } else {
            0
        },
        elapsed_ms: started.elapsed().as_millis() as u64,
        warnings,
    })
}

/// Safely terminate a user-owned, non-protected process after re-checking its live PID,
/// UID, executable/name match, and system protection status to guard against PID reuse.
pub fn terminate_user_process(
    pid: i32,
    expected_name: &str,
    force: bool,
) -> Result<String, CoreError> {
    let self_pid = std::process::id() as i32;
    let active_uid = current_uid();
    #[cfg(unix)]
    let bad_pid = pid <= 1 || pid == self_pid;
    #[cfg(windows)]
    let bad_pid = pid <= 4 || pid == self_pid;
    if bad_pid {
        return Err(CoreError::Config(format!(
            "Refusing to terminate protected PID {pid}"
        )));
    }

    let samples = sample_live_processes()?;
    let Some(sample) = samples.into_iter().find(|p| p.pid == pid) else {
        return Err(CoreError::Command(format!(
            "Process {pid} is no longer running"
        )));
    };
    let name = sample
        .exe_path
        .as_deref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path_basename(&sample.comm));
    let protected = is_protected_process(
        sample.pid,
        sample.uid,
        active_uid,
        self_pid,
        &name,
        sample.exe_path.as_deref(),
    );
    if !name.eq_ignore_ascii_case(expected_name.trim()) {
        return Err(CoreError::Config(format!(
            "PID {pid} changed identity (expected '{expected_name}', found '{name}')"
        )));
    }
    if protected {
        return Err(CoreError::Config(format!(
            "Refusing to terminate protected process '{name}' (PID {pid})"
        )));
    }
    if sample.state.starts_with('Z') {
        return Err(CoreError::Config(format!(
            "Process '{name}' (PID {pid}) is already a zombie (state {}); restart parent PID {} instead",
            sample.state, sample.ppid
        )));
    }

    send_process_signal(pid, force)?;
    Ok(format!(
        "Sent {} to {name} (PID {pid})",
        if force { "SIGKILL" } else { "SIGTERM" }
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    #[cfg(target_os = "macos")]
    fn test_parse_ps_output_classifies_anomalies_and_protects_system() {
        let sample = "\
    1     0     0 Ss     0.1   27312 05-12:48:54 /sbin/launchd
  414     1    88 Rs    21.7  233200 05-12:48:38 /System/Library/PrivateFrameworks/SkyLight.framework/Resources/WindowServer
 1200     1   501 S    165.4  527648 01:02:03 /Applications/My App.app/Contents/MacOS/My App
 1201   500   501 Z      0.0       0 00:01:00 <defunct>
 1202     1   501 U      0.5   10240 00:05:00 /opt/homebrew/bin/rsync
 9999     1   501 S      0.2   10240 00:00:10 /usr/local/bin/open-clean-up-gui
";
        let procs = parse_ps_output(sample, &FxHashMap::default(), 16 * GIB, 501, 9999);
        assert_eq!(procs.len(), 6);

        let launchd = procs.iter().find(|p| p.pid == 1).unwrap();
        assert!(launchd.is_system_protected);

        let ws = procs.iter().find(|p| p.pid == 414).unwrap();
        assert!(ws.is_system_protected);

        let my_app = procs.iter().find(|p| p.pid == 1200).unwrap();
        assert!(!my_app.is_system_protected);
        assert_eq!(my_app.app_name.as_deref(), Some("My App"));
        assert_eq!(my_app.name, "My App");
        assert!((my_app.cpu_percent - 165.4).abs() < 0.01);

        let zombie = procs.iter().find(|p| p.pid == 1201).unwrap();
        assert!(zombie.state.starts_with('Z'));

        let self_proc = procs.iter().find(|p| p.pid == 9999).unwrap();
        assert!(self_proc.is_system_protected);
    }

    #[test]
    fn test_scan_diagnostic_reports_ips_and_diag_grouping_and_recommendations() {
        let dir = tempfile::tempdir().unwrap();
        let ips1 = r#"{"app_name":"CrashyApp","timestamp":"2026-12-27 10:00:00.00 -0800","app_version":"1.2.3","bug_type":"309"}
{"uptime":100}"#;
        let ips2 = r#"{"app_name":"CrashyApp","timestamp":"2026-12-27 11:00:00.00 -0800","app_version":"1.2.4","bug_type":"309"}
{"uptime":200}"#;
        let diag = "\
Date/Time: 2026-12-27 09:00:00.000 -0800
Command: mds_stores
Path: /System/Library/Frameworks/CoreServices.framework/Support/mds_stores
Event: disk writes
Writes: 2147 MB dirtied
";
        fs::write(dir.path().join("CrashyApp-2026-12-27-100000.ips"), ips1).unwrap();
        fs::write(dir.path().join("CrashyApp-2026-12-27-110000.ips"), ips2).unwrap();
        fs::write(dir.path().join("mds_stores_2026-12-27.diag"), diag).unwrap();

        let mut warnings = Vec::new();
        let cancel = AtomicBool::new(false);
        let (scanned, entries) = scan_diagnostic_reports_in_dirs(
            &[dir.path().to_path_buf()],
            0,
            &[],
            &cancel,
            &mut warnings,
        );
        assert_eq!(scanned, 3);
        assert_eq!(entries.len(), 2);

        let crash = entries.iter().find(|e| e.process_name == "CrashyApp").unwrap();
        assert_eq!(crash.count, 2);
        assert_eq!(crash.severity, AlertSeverity::Critical);
        assert_eq!(
            crash.recommendation.id,
            RecommendationId::CheckCrashLogsAndUpdateApp
        );
        assert!(crash.message.contains("1.2.4"));

        let mds = entries.iter().find(|e| e.process_name == "mds_stores").unwrap();
        assert_eq!(mds.kind, LogEventKind::DiskWrites);
        assert_eq!(mds.recommendation.id, RecommendationId::SpotlightReindexHint);
    }

    #[test]
    #[cfg(target_os = "macos")]
    fn test_parse_unified_log_ndjson_burst_aggregation_and_noise_filtering() {
        let mut lines = String::new();
        for i in 0..12 {
            lines.push_str(&format!(
                r#"{{"messageType":"Error","processImagePath":"/Applications/Demo.app/Contents/MacOS/Demo","processID":555,"timestamp":"2026-12-27 12:00:{i:02}.000-0800","subsystem":"com.demo.net","eventMessage":"Connection failed attempt {i}"}}"#
            ));
            lines.push('\n');
        }
        // Single error below burst threshold should be filtered out.
        lines.push_str(r#"{"messageType":"Error","processImagePath":"/usr/bin/quiet","processID":600,"timestamp":"2026-12-27 12:01:00.000-0800","eventMessage":"one-off"}"#);
        lines.push('\n');
        // Single fault should always be emitted.
        lines.push_str(r#"{"messageType":"Fault","processImagePath":"/usr/libexec/faultyd","processID":700,"timestamp":"2026-12-27 12:02:00.000-0800","eventMessage":"bad state"}"#);
        lines.push('\n');
        // System app under /System/ should use daemon thresholds and system-daemon recommendation.
        for i in 0..160 {
            lines.push_str(&format!(
                r#"{{"messageType":"Error","processImagePath":"/System/Library/CoreServices/ControlCenter.app/Contents/MacOS/ControlCenter","processID":800,"timestamp":"2026-12-27 12:03:{:02}.000-0800","subsystem":"com.apple.controlcenter","eventMessage":"MTU failure {i}"}}"#,
                i % 60
            ));
            lines.push('\n');
        }

        let cancel = AtomicBool::new(false);
        let (scanned, entries, counts) = parse_unified_log_ndjson(
            Cursor::new(lines.as_bytes()),
            10,
            500,
            &[],
            &cancel,
        );
        assert_eq!(scanned, 174);
        assert_eq!(entries.len(), 3);
        assert_eq!(counts.get(&555).copied(), Some((12, 0)));
        assert_eq!(counts.get(&600).copied(), Some((1, 0)));
        assert_eq!(counts.get(&700).copied(), Some((0, 1)));
        assert_eq!(counts.get(&800).copied(), Some((160, 0)));

        let demo = entries.iter().find(|e| e.process_name == "Demo").unwrap();
        assert_eq!(demo.count, 12);
        assert_eq!(demo.app_name.as_deref(), Some("Demo"));
        assert_eq!(demo.severity, AlertSeverity::Info);

        let fault = entries.iter().find(|e| e.process_name == "faultyd").unwrap();
        assert_eq!(fault.fault_count, 1);
        assert_eq!(fault.severity, AlertSeverity::Warning);
        assert_eq!(
            fault.recommendation.id,
            RecommendationId::InspectSystemDaemonErrorBurst
        );

        let cc = entries
            .iter()
            .find(|e| e.process_name == "ControlCenter")
            .unwrap();
        assert_eq!(cc.count, 160);
        assert_eq!(cc.severity, AlertSeverity::Warning);
        assert_eq!(
            cc.recommendation.id,
            RecommendationId::InspectSystemDaemonErrorBurst
        );
    }

    #[test]
    fn test_terminate_user_process_refuses_protected_pids() {
        assert!(terminate_user_process(1, "launchd", false).is_err());
        assert!(terminate_user_process(0, "kernel_task", false).is_err());
        let self_pid = std::process::id() as i32;
        assert!(terminate_user_process(self_pid, "ocu_core", false).is_err());
    }

    #[test]
    fn test_recommend_for_process_protects_system_and_spotlight_high_memory() {
        let mk = |name: &str, protected: bool| RawProcessInfo {
            pid: 500,
            ppid: 1,
            uid: if protected { 0 } else { 501 },
            state: "S".to_string(),
            cpu_percent: 5.0,
            rss_bytes: 3 * GIB,
            memory_percent: 18.0,
            elapsed: "01:00".to_string(),
            name: name.to_string(),
            app_name: None,
            executable_path: None,
            is_system_protected: protected,
        };
        assert_eq!(
            recommend_for_process(&mk("mdworker_shared", true), ProcessAnomalyKind::HighMemory, &[])
                .id,
            RecommendationId::SpotlightReindexHint
        );
        assert_eq!(
            recommend_for_process(&mk("logd", true), ProcessAnomalyKind::HighMemory, &[]).id,
            RecommendationId::InspectSystemDaemonErrorBurst
        );
        assert_eq!(
            recommend_for_process(&mk("MyWorker", false), ProcessAnomalyKind::HighMemory, &[]).id,
            RecommendationId::RestartOrResetHighMemory
        );
    }

    #[test]
    #[cfg(unix)]
    fn test_terminate_user_process_verifies_name_and_terminates_own_child() {
        struct ChildGuard(Option<std::process::Child>);
        impl Drop for ChildGuard {
            fn drop(&mut self) {
                if let Some(mut c) = self.0.take() {
                    let _ = c.kill();
                    let _ = c.wait();
                }
            }
        }

        let child = Command::new("sleep")
            .arg("60")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id() as i32;
        let mut guard = ChildGuard(Some(child));

        assert!(terminate_user_process(pid, "wrong_name", false).is_err());
        assert!(
            guard
                .0
                .as_mut()
                .unwrap()
                .try_wait()
                .unwrap()
                .is_none(),
            "wrong name must not terminate child"
        );

        terminate_user_process(pid, "sleep", false).expect("terminate sleep child");
        let status = guard.0.take().unwrap().wait().expect("reap sleep child");
        assert!(!status.success());
    }

    #[test]
    fn test_parse_journalctl_ndjson() {
        let mut lines = String::new();
        for i in 0..12 {
            lines.push_str(&format!(
                r#"{{"PRIORITY":"3","_COMM":"myworker","_EXE":"/usr/bin/myworker","_PID":"4242","_SYSTEMD_UNIT":"myworker.service","__REALTIME_TIMESTAMP":"1766860800000000","MESSAGE":"boom {i}"}}"#
            ));
            lines.push('\n');
        }
        lines.push_str(
            r#"{"PRIORITY":"2","_COMM":"critapp","_EXE":"/opt/critapp","_PID":"5000","__REALTIME_TIMESTAMP":"1766860900000000","MESSAGE":"fatal"}"#,
        );
        lines.push('\n');
        let cancel = AtomicBool::new(false);
        let (scanned, entries, counts) =
            parse_journalctl_ndjson(Cursor::new(lines.as_bytes()), 10, 500, &cancel);
        assert_eq!(scanned, 13);
        assert_eq!(entries.len(), 2);
        assert_eq!(counts.get(&4242).copied(), Some((12, 0)));
        assert_eq!(counts.get(&5000).copied(), Some((0, 1)));
    }

    #[test]
    fn test_parse_wevtutil_xml() {
        let mut xml = String::new();
        for i in 0..10 {
            xml.push_str(&format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='AppErr'/><Level>2</Level><TimeCreated SystemTime='2026-12-27T12:00:00.000Z'/></System><EventData><Data>Error {i}</Data></EventData></Event>"
            ));
        }
        xml.push_str(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='CritSvc'/><Level>1</Level><TimeCreated SystemTime='2026-12-27T12:01:00.000Z'/></System><EventData><Data>Crash</Data></EventData></Event>",
        );
        let (scanned, entries) = parse_wevtutil_xml(&xml, 10);
        assert_eq!(scanned, 11);
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().any(|e| e.process_name == "AppErr" && e.count == 10));
        assert!(entries.iter().any(|e| e.process_name == "CritSvc" && e.fault_count == 1));
    }
}
