//! System diagnostics (`doctor`) and opt-in modern macOS maintenance commands.
//!
//! Deliberately excludes legacy/counterproductive macOS myths:
//! - NO `periodic` daily/weekly/monthly scripts (deprecated & removed in macOS Sequoia 15+).
//! - NO "Free Up RAM" / `purge` (counterproductive on macOS dynamic unified buffer cache).
//! - NO "Repair Disk Permissions" (obsolete under SIP/SSV).

use crate::CoreError;
use crate::config::{AppConfig, config_path};
use ocu_safety::{BlockedReason, PolicyRoots, RelativeNoDotDot};
use ocu_sys::MacOsCaps;
use ocu_sys::fs_ops::{
    current_uid, fd_getpath, fstat_fd_realdev, fstatfs_info, lstat_realdev,
    open_dir_nofollow_any, openat_file_nocache_nofollow, p_core_count,
};
use ocu_sys::iopolicy::raise_nofile_limit;
use ocu_sys::snapshots::{list_apfs_local_snapshots, probe_full_disk_access};
use ocu_sys::trash::volume_available_important_bytes;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::io::{BufReader, Read};
use std::os::fd::AsFd;
use std::path::{Component, Path, PathBuf};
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
    pub total_disk_bytes: Option<u64>,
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

    let (strict_free_bytes, total_disk_bytes) =
        open_dir_nofollow_any(Path::new("/System/Volumes/Data"))
            .ok()
            .and_then(|fd| fstatfs_info(fd.as_fd()).ok())
            .map_or((None, None), |m| (Some(m.bavail_bytes), Some(m.total_bytes)));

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
        total_disk_bytes,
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

// =============================================================================
// LaunchAgents inspector & fail-closed user-agent toggle
// =============================================================================

/// Maximum LaunchAgent `.plist` size read into memory (1 MiB) to prevent unbounded allocation.
const MAX_LAUNCH_AGENT_PLIST_BYTES: u64 = 1_048_576;

/// Scope of a discovered macOS LaunchAgent `.plist`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LaunchAgentScope {
    /// Per-user login/background agent under `~/Library/LaunchAgents`.
    User,
    /// Machine-wide agent under `/Library/LaunchAgents` (read-only in GUI).
    Global,
}

/// Metadata parsed read-only from a macOS LaunchAgent `.plist`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LaunchAgentItem {
    pub label: String,
    pub program: Option<String>,
    pub plist_path: PathBuf,
    pub scope: LaunchAgentScope,
    pub run_at_load: bool,
    pub keep_alive: bool,
    pub disabled: bool,
    pub is_apple: bool,
}

/// Return `true` if `name` matches any Apple-owned LaunchAgent/container identifier prefix:
/// `com.apple.*`, `group.com.apple.*`, `systemgroup.com.apple.*`, or
/// `<10-char-TeamID>.{com.apple.,group.com.apple.,groups.com.apple.}*`.
fn is_apple_launch_agent_name(name: &str) -> bool {
    let norm = name.trim().to_ascii_lowercase();
    if norm.starts_with("com.apple.")
        || norm.starts_with("group.com.apple.")
        || norm.starts_with("systemgroup.com.apple.")
    {
        return true;
    }
    if let Some((prefix, rest)) = norm.split_once('.')
        && prefix.len() == 10
        && prefix.bytes().all(|b| b.is_ascii_alphanumeric())
        && (rest.starts_with("com.apple.")
            || rest.starts_with("groups.com.apple.")
            || rest.starts_with("group.com.apple."))
    {
        return true;
    }
    false
}

fn query_user_launchd_disabled_overrides() -> FxHashMap<String, bool> {
    let domain = format!("gui/{}", current_uid());
    let Ok(out) = Command::new("/bin/launchctl")
        .arg("print-disabled")
        .arg(&domain)
        .output()
    else {
        return FxHashMap::default();
    };
    if !out.status.success() {
        return FxHashMap::default();
    }
    parse_launchctl_print_disabled(&String::from_utf8_lossy(&out.stdout))
}

fn parse_launchctl_print_disabled(output: &str) -> FxHashMap<String, bool> {
    let mut map = FxHashMap::default();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        let Some((lhs, rhs)) = line.split_once("=>") else {
            continue;
        };
        let label = lhs.trim().trim_matches('"');
        if label.is_empty() {
            continue;
        }
        let state = rhs.trim().trim_end_matches(';');
        match state {
            "disabled" | "true" => {
                map.insert(label.to_string(), true);
            }
            "enabled" | "false" => {
                map.insert(label.to_string(), false);
            }
            _ => {}
        }
    }
    map
}

/// Strictly read-only scan of `<home>/Library/LaunchAgents` (`User`) and `/Library/LaunchAgents`
/// (`Global`), anchored on open directory fds with `O_NOFOLLOW | O_NONBLOCK | O_RESOLVE_BENEATH`
/// and a 1 MiB size cap (skipping symlinks, FIFOs, dataless stubs, and oversized plists).
///
/// Merges live `launchctl print-disabled gui/<uid>` overrides into `User` items' `disabled` state
/// (failing softly to the plist's `Disabled` key if `launchctl` is unavailable).
///
/// Results are sorted: user non-Apple first, then user Apple, then global, alphabetically by `label`.
pub fn list_launch_agents(home: &Path) -> Vec<LaunchAgentItem> {
    let user_overrides = query_user_launchd_disabled_overrides();
    let mut items = Vec::new();
    scan_launch_agents_dir(
        &home.join("Library/LaunchAgents"),
        LaunchAgentScope::User,
        Some(&user_overrides),
        &mut items,
    );
    scan_launch_agents_dir(
        Path::new("/Library/LaunchAgents"),
        LaunchAgentScope::Global,
        None,
        &mut items,
    );

    items.sort_by(|a, b| {
        let rank = |item: &LaunchAgentItem| match (item.scope, item.is_apple) {
            (LaunchAgentScope::User, false) => 0u8,
            (LaunchAgentScope::User, true) => 1u8,
            (LaunchAgentScope::Global, _) => 2u8,
        };
        rank(a)
            .cmp(&rank(b))
            .then_with(|| {
                a.label
                    .to_ascii_lowercase()
                    .cmp(&b.label.to_ascii_lowercase())
            })
            .then_with(|| a.label.cmp(&b.label))
            .then_with(|| a.plist_path.cmp(&b.plist_path))
    });

    items
}

fn scan_launch_agents_dir(
    dir: &Path,
    scope: LaunchAgentScope,
    disabled_overrides: Option<&FxHashMap<String, bool>>,
    out: &mut Vec<LaunchAgentItem>,
) {
    let Ok(dir_fd) = open_dir_nofollow_any(dir) else {
        return;
    };
    let Ok(dir_stat) = fstat_fd_realdev(dir_fd.as_fd()) else {
        return;
    };
    let Ok(canon_dir) = fd_getpath(dir_fd.as_fd()) else {
        return;
    };
    let Ok(entries) = std::fs::read_dir(&canon_dir) else {
        return;
    };

    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if !name_str.to_ascii_lowercase().ends_with(".plist") {
            continue;
        }

        // Anchor directly on `dir_fd` with `O_NOFOLLOW | O_NONBLOCK | O_RESOLVE_BENEATH` so
        // swapped symlinks and FIFOs can never be followed or block the scanner.
        let Ok(file) = openat_file_nocache_nofollow(dir_fd.as_fd(), &file_name) else {
            continue;
        };
        let Ok(st) = fstat_fd_realdev(file.as_fd()) else {
            continue;
        };
        if !st.is_file()
            || st.is_symlink()
            || st.is_dataless()
            || st.real_dev != dir_stat.real_dev
            || st.size > MAX_LAUNCH_AGENT_PLIST_BYTES
        {
            continue;
        }

        let plist_path = fd_getpath(file.as_fd()).unwrap_or_else(|_| canon_dir.join(&file_name));
        let Ok(val) =
            plist::Value::from_reader(BufReader::new(file.take(MAX_LAUNCH_AGENT_PLIST_BYTES)))
        else {
            continue;
        };
        let Some(dict) = val.as_dictionary() else {
            continue;
        };

        let label = dict
            .get("Label")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| {
                plist_path
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .unwrap_or_default()
                    .to_string()
            });
        if label.is_empty() {
            continue;
        }

        let program = dict
            .get("Program")
            .and_then(|v| v.as_string())
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .or_else(|| {
                dict.get("ProgramArguments")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_string())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
            });

        let run_at_load = dict
            .get("RunAtLoad")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let keep_alive = match dict.get("KeepAlive") {
            Some(plist::Value::Boolean(b)) => *b,
            Some(plist::Value::Dictionary(d)) => !d.is_empty(),
            _ => false,
        };
        let plist_disabled = dict
            .get("Disabled")
            .and_then(|v| v.as_boolean())
            .unwrap_or(false);
        let disabled = disabled_overrides
            .and_then(|m| m.get(&label).copied())
            .unwrap_or(plist_disabled);
        let is_apple = is_apple_launch_agent_name(&label) || is_apple_launch_agent_name(name_str);

        out.push(LaunchAgentItem {
            label,
            program,
            plist_path,
            scope,
            run_at_load,
            keep_alive,
            disabled,
            is_apple,
        });
    }
}

fn shell_single_quote(s: &str) -> String {
    let escaped = s.replace('\'', "'\\''");
    format!("'{escaped}'")
}

/// Format the exact `/bin/launchctl` command preview for toggling a per-user LaunchAgent.
pub fn preview_toggle_launch_agent(label: &str, plist_path: &Path, enable: bool) -> String {
    let uid = current_uid();
    let quoted_path = shell_single_quote(&plist_path.display().to_string());
    if enable {
        format!("/bin/launchctl enable gui/{uid}/{label} && /bin/launchctl bootstrap gui/{uid} {quoted_path}")
    } else {
        format!("/bin/launchctl disable gui/{uid}/{label} && /bin/launchctl bootout gui/{uid} {quoted_path}")
    }
}

fn validate_user_launch_agent_label(label: &str) -> Result<(), CoreError> {
    if label.is_empty() || label.len() > 255 {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "invalid LaunchAgent label length: {label:?}"
        ))));
    }
    if label.starts_with('.') || label.starts_with('-') {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent label must not start with '.' or '-': {label:?}"
        ))));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent label contains disallowed characters: {label:?}"
        ))));
    }
    if is_apple_launch_agent_name(label) {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "refusing to toggle Apple LaunchAgent: {label:?}"
        ))));
    }
    if label.to_ascii_lowercase().contains("open-clean-up") {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "refusing to toggle open-clean-up LaunchAgent: {label:?}"
        ))));
    }
    Ok(())
}

/// Fail-closed enable/disable toggle for a per-user third-party LaunchAgent inside
/// `<home>/Library/LaunchAgents`.
///
/// Anchors the target `.plist` directly on the verified `<home>/Library/LaunchAgents` directory fd
/// (`openat_file_nocache_nofollow`), verifies mount/SSV/ownership/hardlink/size/flags, parses the
/// opened plist fd to confirm `<key>Label</key>` exactly matches `label`, and blocks all Apple
/// prefixes (`com.apple.*`, `group.com.apple.*`, `systemgroup.com.apple.*`,
/// `<TeamID>.{com.apple.,groups.com.apple.}`), `open-clean-up`, invalid labels, symlinks, `..`,
/// and any path outside canonical `<home>/Library/LaunchAgents`.
pub fn toggle_user_launch_agent(
    home: &Path,
    label: &str,
    plist_path: &Path,
    enable: bool,
) -> Result<String, CoreError> {
    validate_user_launch_agent_label(label)?;

    // Reject any `..` component lexically before touching the filesystem.
    if plist_path
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "parent traversal disallowed in LaunchAgent path: {plist_path:?}"
        ))));
    }

    let Some(file_name) = plist_path.file_name().and_then(|n| n.to_str()) else {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "invalid LaunchAgent plist filename: {plist_path:?}"
        ))));
    };
    let rel_name = RelativeNoDotDot::single(file_name)?;
    if file_name.starts_with('.')
        || file_name.starts_with('-')
        || !file_name.to_ascii_lowercase().ends_with(".plist")
        || is_apple_launch_agent_name(file_name)
        || file_name.to_ascii_lowercase().contains("open-clean-up")
    {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "disallowed LaunchAgent plist filename: {file_name:?}"
        ))));
    }

    let Some(parent) = plist_path.parent() else {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent plist has no parent directory: {plist_path:?}"
        ))));
    };

    let uid = current_uid();

    // Open canonical `<home>/Library/LaunchAgents` refusing symlinks and verify mount + ownership.
    let expected_dir = home.join("Library/LaunchAgents");
    let expected_fd = open_dir_nofollow_any(&expected_dir).map_err(|e| {
        CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "cannot verify user LaunchAgents directory {expected_dir:?}: {e}"
        )))
    })?;
    let mnt = fstatfs_info(expected_fd.as_fd())?;
    if !mnt.is_local || mnt.is_rdonly {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "user LaunchAgents mount must be local and writable: {expected_dir:?}"
        ))));
    }
    let dir_stat = fstat_fd_realdev(expected_fd.as_fd())?;
    if let Ok(ssv_stat) = lstat_realdev(Path::new("/"))
        && dir_stat.real_dev == ssv_stat.real_dev
    {
        return Err(CoreError::Blocked(BlockedReason::SealedSystemVolume));
    }
    if dir_stat.uid != uid || dir_stat.has_protected_flags() || dir_stat.is_dataless() {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "user LaunchAgents directory failed ownership/flag verification: {expected_dir:?}"
        ))));
    }
    let canon_dir = fd_getpath(expected_fd.as_fd())?;

    // Verify `plist_path.parent()` resolves to the exact same `(real_dev, ino)` AND canonical path.
    let parent_fd = open_dir_nofollow_any(parent).map_err(|e| {
        CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "cannot verify LaunchAgent parent {parent:?}: {e}"
        )))
    })?;
    let parent_stat = fstat_fd_realdev(parent_fd.as_fd())?;
    let canon_parent = fd_getpath(parent_fd.as_fd())?;
    if parent_stat.real_dev != dir_stat.real_dev
        || parent_stat.ino != dir_stat.ino
        || canon_parent != canon_dir
    {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent path {plist_path:?} is outside canonical user LaunchAgents directory {canon_dir:?}"
        ))));
    }

    // Open target `.plist` anchored on `expected_fd` (`O_NOFOLLOW | O_NONBLOCK | O_RESOLVE_BENEATH`).
    let file =
        openat_file_nocache_nofollow(expected_fd.as_fd(), OsStr::new(rel_name.file_name()))
            .map_err(|e| {
                CoreError::Blocked(BlockedReason::DenylistedPath(format!(
                    "refusing LaunchAgent plist {file_name:?}: {e}"
                )))
            })?;
    let file_stat = fstat_fd_realdev(file.as_fd())?;
    if !file_stat.is_file()
        || file_stat.is_symlink()
        || file_stat.has_protected_flags()
        || file_stat.is_dataless()
        || file_stat.real_dev != dir_stat.real_dev
        || file_stat.uid != uid
        || file_stat.nlink != 1
        || file_stat.size > MAX_LAUNCH_AGENT_PLIST_BYTES
    {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent plist failed safety attribute/ownership/hardlink/size checks: {file_name:?}"
        ))));
    }

    let verified_plist = fd_getpath(file.as_fd())?;
    if verified_plist.parent() != Some(canon_dir.as_path()) {
        return Err(CoreError::Blocked(BlockedReason::ToctouSymlinkOrEscape(
            format!(
                "opened LaunchAgent fd escaped canonical directory: {:?}",
                verified_plist
            ),
        )));
    }

    // Parse the opened plist fd (bounded at 1 MiB) and confirm internal `<key>Label</key>` matches `label`.
    let val = plist::Value::from_reader(BufReader::new(file.take(MAX_LAUNCH_AGENT_PLIST_BYTES)))
        .map_err(|e| {
            CoreError::Blocked(BlockedReason::DenylistedPath(format!(
                "LaunchAgent plist is not a valid plist: {e}"
            )))
        })?;
    let Some(plist_label) = val
        .as_dictionary()
        .and_then(|d| d.get("Label"))
        .and_then(|v| v.as_string())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent plist missing non-empty Label key: {verified_plist:?}"
        ))));
    };
    if plist_label != label {
        return Err(CoreError::Blocked(BlockedReason::DenylistedPath(format!(
            "LaunchAgent label mismatch: requested {label:?} but plist declares {plist_label:?}"
        ))));
    }
    validate_user_launch_agent_label(plist_label)?;

    let domain = format!("gui/{uid}");
    let service_target = format!("{domain}/{label}");

    if enable {
        let out_enable = Command::new("/bin/launchctl")
            .arg("enable")
            .arg(&service_target)
            .output()
            .map_err(|e| CoreError::Command(format!("failed to spawn launchctl enable: {e}")))?;
        if !out_enable.status.success() {
            let detail = join_non_empty(
                String::from_utf8_lossy(&out_enable.stdout).trim(),
                String::from_utf8_lossy(&out_enable.stderr).trim(),
            );
            return Err(CoreError::Command(format!(
                "launchctl enable {service_target} failed ({:?}): {detail}",
                out_enable.status.code()
            )));
        }

        let out_boot = Command::new("/bin/launchctl")
            .arg("bootstrap")
            .arg(&domain)
            .arg(&verified_plist)
            .output()
            .map_err(|e| CoreError::Command(format!("failed to spawn launchctl bootstrap: {e}")))?;
        let boot_msg = join_non_empty(
            String::from_utf8_lossy(&out_boot.stdout).trim(),
            String::from_utf8_lossy(&out_boot.stderr).trim(),
        );
        if !out_boot.status.success() {
            return Err(CoreError::Command(format!(
                "launchctl bootstrap {domain} {} failed ({:?}): {boot_msg}",
                verified_plist.display(),
                out_boot.status.code()
            )));
        }

        if boot_msg.is_empty() {
            Ok(format!("Enabled and bootstrapped {service_target}."))
        } else {
            Ok(format!("Enabled and bootstrapped {service_target}: {boot_msg}"))
        }
    } else {
        let out_disable = Command::new("/bin/launchctl")
            .arg("disable")
            .arg(&service_target)
            .output()
            .map_err(|e| CoreError::Command(format!("failed to spawn launchctl disable: {e}")))?;
        if !out_disable.status.success() {
            let detail = join_non_empty(
                String::from_utf8_lossy(&out_disable.stdout).trim(),
                String::from_utf8_lossy(&out_disable.stderr).trim(),
            );
            return Err(CoreError::Command(format!(
                "launchctl disable {service_target} failed ({:?}): {detail}",
                out_disable.status.code()
            )));
        }

        let out_bootout = Command::new("/bin/launchctl")
            .arg("bootout")
            .arg(&domain)
            .arg(&verified_plist)
            .output()
            .map_err(|e| CoreError::Command(format!("failed to spawn launchctl bootout: {e}")))?;
        let bootout_msg = join_non_empty(
            String::from_utf8_lossy(&out_bootout.stdout).trim(),
            String::from_utf8_lossy(&out_bootout.stderr).trim(),
        );

        // Exit codes 3 (ESRCH / not loaded) and 5 (EIO / already unloaded) are benign after disable.
        if out_bootout.status.success() || matches!(out_bootout.status.code(), Some(3) | Some(5)) {
            if bootout_msg.is_empty() {
                Ok(format!("Disabled and unloaded {service_target}."))
            } else {
                Ok(format!("Disabled {service_target} ({bootout_msg})."))
            }
        } else {
            Ok(format!(
                "Disabled {service_target}; bootout exited {:?}: {bootout_msg}",
                out_bootout.status.code()
            ))
        }
    }
}
