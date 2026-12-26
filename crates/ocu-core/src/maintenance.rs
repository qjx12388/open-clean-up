//! System diagnostics (`doctor`) and opt-in modern macOS maintenance commands.
//!
//! Deliberately excludes legacy/counterproductive macOS myths:
//! - NO `periodic` daily/weekly/monthly scripts (deprecated & removed in macOS Sequoia 15+).
//! - NO "Free Up RAM" / `purge` (counterproductive on macOS dynamic unified buffer cache).
//! - NO "Repair Disk Permissions" (obsolete under SIP/SSV).

use crate::CoreError;
use crate::config::{AppConfig, config_path};
use ocu_safety::PolicyRoots;
use ocu_sys::MacOsCaps;
use ocu_sys::fs_ops::{fstatfs_info, lstat_realdev, open_dir_nofollow_any, p_core_count};
use ocu_sys::iopolicy::raise_nofile_limit;
use ocu_sys::snapshots::{list_apfs_local_snapshots, probe_full_disk_access};
use ocu_sys::trash::volume_available_important_bytes;
use serde::{Deserialize, Serialize};
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Serializable view of [`ocu_sys::MacOsCaps`] for CLI/JSON `doctor` diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MacOsCapsReport {
    pub resolve_beneath: bool,
    pub nofollow_any: bool,
    pub at_realdev: bool,
    pub at_symlink_nofollow_any: bool,
    pub at_resolve_beneath: bool,
    pub at_nodeletebusy: bool,
    pub at_unique: bool,
}

impl From<&MacOsCaps> for MacOsCapsReport {
    fn from(c: &MacOsCaps) -> Self {
        Self {
            resolve_beneath: c.resolve_beneath,
            nofollow_any: c.nofollow_any,
            at_realdev: c.at_realdev,
            at_symlink_nofollow_any: c.at_symlink_nofollow_any,
            at_resolve_beneath: c.at_resolve_beneath,
            at_nodeletebusy: c.at_nodeletebusy,
            at_unique: c.at_unique,
        }
    }
}

/// Strictly read-only diagnostic snapshot of the local macOS host environment.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DoctorReport {
    pub macos_version: String,
    pub arch: String,
    pub sip_enabled: Option<bool>,
    pub fda_granted: bool,
    pub nofile_limit: Option<u64>,
    pub p_cores: usize,
    pub caps: MacOsCapsReport,
    pub ssv_real_dev: Option<i32>,
    pub data_real_dev: Option<i32>,
    pub local_snapshots: Vec<String>,
    pub strict_free_bytes: Option<u64>,
    pub important_available_bytes: Option<u64>,
    pub config_path: Option<PathBuf>,
    pub config_ok: bool,
    pub config_error: Option<String>,
    pub audit_dir: PathBuf,
}

/// Run a strictly read-only environment & safety diagnostic (`doctor`) with zero TCC prompts.
pub fn run_doctor(roots: &PolicyRoots, config: &AppConfig) -> DoctorReport {
    let macos_version = query_macos_version();
    let arch = std::env::consts::ARCH.to_string();
    let sip_enabled = query_sip_enabled();
    let fda_granted = probe_full_disk_access();
    // Passing target = 0 queries `getrlimit(RLIMIT_NOFILE)` without mutating limits.
    let nofile_limit = raise_nofile_limit(0).ok();
    let p_cores = p_core_count();
    let caps = MacOsCapsReport::from(MacOsCaps::detect());

    let ssv_real_dev = roots
        .ssv_real_dev()
        .or_else(|| lstat_realdev(Path::new("/")).ok().map(|st| st.real_dev));
    let data_real_dev = lstat_realdev(Path::new("/System/Volumes/Data"))
        .ok()
        .map(|st| st.real_dev);

    let local_snapshots =
        list_apfs_local_snapshots(Path::new("/System/Volumes/Data")).unwrap_or_default();

    let strict_free_bytes = open_dir_nofollow_any(Path::new("/System/Volumes/Data"))
        .ok()
        .and_then(|fd| fstatfs_info(fd.as_fd()).ok())
        .map(|m| m.bavail_bytes);

    let important_available_bytes = volume_available_important_bytes(Path::new("/")).ok();

    let cfg_path = config_path();
    let (config_ok, config_error) = match &cfg_path {
        Some(p) if p.exists() => match AppConfig::load_from(p) {
            Ok(_) => (true, None),
            Err(e) => (false, Some(e.to_string())),
        },
        _ => (true, None),
    };

    let audit_dir = config.resolved_audit_dir(roots.home());

    DoctorReport {
        macos_version,
        arch,
        sip_enabled,
        fda_granted,
        nofile_limit,
        p_cores,
        caps,
        ssv_real_dev,
        data_real_dev,
        local_snapshots,
        strict_free_bytes,
        important_available_bytes,
        config_path: cfg_path,
        config_ok,
        config_error,
        audit_dir,
    }
}

/// Real, modern macOS troubleshooting & maintenance actions (no legacy myths).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum MaintenanceAction {
    /// Thin local APFS Time Machine snapshots on `/` using `tmutil thinlocalsnapshots`.
    ThinSnapshots { bytes: u64, urgency: u8 },
    /// Flush macOS DNS resolver cache (`dscacheutil -flushcache` + `killall -HUP mDNSResponder`).
    FlushDns,
    /// Reset QuickLook thumbnail/preview generator cache (`qlmanage -r cache`).
    ResetQuickLook,
}

impl MaintenanceAction {
    /// Return the exact human-readable command line that will be executed when `apply == true`.
    pub fn preview_command(&self) -> String {
        match *self {
            Self::ThinSnapshots { bytes, urgency } => {
                let urg = urgency.clamp(1, 4);
                format!("sudo /usr/bin/tmutil thinlocalsnapshots / {bytes} {urg}")
            }
            Self::FlushDns => {
                "/usr/bin/dscacheutil -flushcache && sudo /usr/bin/killall -HUP mDNSResponder"
                    .to_string()
            }
            Self::ResetQuickLook => "/usr/bin/qlmanage -r cache".to_string(),
        }
    }

    /// Return `true` if applying this maintenance action typically requires elevated privileges.
    pub fn requires_root(&self) -> bool {
        matches!(self, Self::ThinSnapshots { .. } | Self::FlushDns)
    }

    /// Short explanation of what the maintenance action does.
    pub fn description(&self) -> &'static str {
        match self {
            Self::ThinSnapshots { .. } => {
                "Request APFS/Time Machine to thin local snapshots so purgeable space is reclaimed."
            }
            Self::FlushDns => {
                "Flush macOS DNS cache and signal mDNSResponder to reload resolver state."
            }
            Self::ResetQuickLook => {
                "Reset the user QuickLook thumbnail and preview cache via qlmanage."
            }
        }
    }
}

/// Outcome of previewing or applying a [`MaintenanceAction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MaintenanceResult {
    pub action: MaintenanceAction,
    pub applied: bool,
    pub command: String,
    pub success: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Preview (`apply == false`) or execute (`apply == true`) a [`MaintenanceAction`].
///
/// When `apply == false`, executes **zero** external commands and returns the exact preview command.
pub fn run_maintenance(
    action: MaintenanceAction,
    apply: bool,
) -> Result<MaintenanceResult, CoreError> {
    let command = action.preview_command();
    if !apply {
        return Ok(MaintenanceResult {
            action,
            applied: false,
            command,
            success: true,
            stdout: String::new(),
            stderr: String::new(),
        });
    }

    match action {
        MaintenanceAction::ThinSnapshots { bytes, urgency } => {
            let urg = urgency.clamp(1, 4);
            let out = Command::new("/usr/bin/tmutil")
                .arg("thinlocalsnapshots")
                .arg("/")
                .arg(bytes.to_string())
                .arg(urg.to_string())
                .output()
                .map_err(|e| CoreError::Command(format!("failed to spawn tmutil: {e}")))?;
            Ok(MaintenanceResult {
                action,
                applied: true,
                command,
                success: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            })
        }
        MaintenanceAction::FlushDns => {
            let out1 = Command::new("/usr/bin/dscacheutil")
                .arg("-flushcache")
                .output()
                .map_err(|e| CoreError::Command(format!("failed to spawn dscacheutil: {e}")))?;
            let out2 = Command::new("/usr/bin/killall")
                .arg("-HUP")
                .arg("mDNSResponder")
                .output()
                .map_err(|e| CoreError::Command(format!("failed to spawn killall: {e}")))?;

            let stdout = join_non_empty(
                String::from_utf8_lossy(&out1.stdout).trim(),
                String::from_utf8_lossy(&out2.stdout).trim(),
            );
            let stderr = join_non_empty(
                String::from_utf8_lossy(&out1.stderr).trim(),
                String::from_utf8_lossy(&out2.stderr).trim(),
            );
            Ok(MaintenanceResult {
                action,
                applied: true,
                command,
                success: out1.status.success() && out2.status.success(),
                stdout,
                stderr,
            })
        }
        MaintenanceAction::ResetQuickLook => {
            let out = Command::new("/usr/bin/qlmanage")
                .arg("-r")
                .arg("cache")
                .output()
                .map_err(|e| CoreError::Command(format!("failed to spawn qlmanage: {e}")))?;
            Ok(MaintenanceResult {
                action,
                applied: true,
                command,
                success: out.status.success(),
                stdout: String::from_utf8_lossy(&out.stdout).trim().to_string(),
                stderr: String::from_utf8_lossy(&out.stderr).trim().to_string(),
            })
        }
    }
}

fn query_macos_version() -> String {
    let ver = Command::new("/usr/bin/sw_vers")
        .arg("-productVersion")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    let build = Command::new("/usr/bin/sw_vers")
        .arg("-buildVersion")
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty());

    match (ver, build) {
        (Some(v), Some(b)) => format!("{v} ({b})"),
        (Some(v), None) => v,
        _ => "unknown".to_string(),
    }
}

fn query_sip_enabled() -> Option<bool> {
    let out = Command::new("/usr/bin/csrutil").arg("status").output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
    .to_ascii_lowercase();
    if combined.contains("enabled") {
        Some(true)
    } else if combined.contains("disabled") {
        Some(false)
    } else {
        None
    }
}

fn join_non_empty(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => String::new(),
        (false, true) => a.to_string(),
        (true, false) => b.to_string(),
        (false, false) => format!("{a}\n{b}"),
    }
}
