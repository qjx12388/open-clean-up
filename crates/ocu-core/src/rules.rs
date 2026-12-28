//! Declarative macOS cleanup rules, parallel rule scanner, and `DeletionPermit` authorization.
//!
//! Every rule is strictly allowlist-scoped, verified through `ocu_safety::VerifiedRootDir` +
//! `ocu_safety::SafetyGate`, and aligned with modern macOS security invariants:
//! - Zero `.lproj` language stripping or Universal Binary (`lipo`) thinning.
//! - Zero browser cookies, passwords (`Login Data`), history, bookmarks, extensions, or IndexedDB.
//! - Zero `~/.cargo/bin`, `~/.cargo/credentials*`, or raw `rm -rf` of Docker/OrbStack/Colima VMs.
//! - Zero double-counting between generic `~/Library/Caches/*` and specialized developer/browser rules.

use crate::CoreError;
use crate::config::AppConfig;
use crate::scanner::{
    ScanProgress, run_in_scan_pool, scan_subtree_summary, scan_subtree_summary_beneath,
};
use crossbeam_channel::Sender;
use ocu_safety::{
    AllowlistScope, BlockedReason, CanonicalPath, DeleteMode, DeleteScope, DeletionPermit,
    FileKind, PolicyRoots, RelativeNoDotDot, SafetyError, SafetyGate, SafetyTier, ScanEntry,
    VerifiedRootDir, normalize_component,
};
use ocu_sys::bulk::{BulkAttrBuffer, BulkEntry, ObjType, read_dir_bulk};
use ocu_sys::constants::{
    DIR_MNTSTATUS_MNTPOINT, DIR_MNTSTATUS_TRIGGER, EF_IS_SYNC_ROOT, PROTECTED_BSD_FLAGS,
    SF_DATALESS,
};
use ocu_sys::fs_ops::{
    current_uid, fstatat_realdev, fstatfs_info, open_dir_nofollow_any, openat_file_nocache_nofollow,
};
use ocu_sys::snapshots::list_apfs_local_snapshots;
use rayon::prelude::*;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use std::ffi::OsStr;
use std::fmt;
use std::io::BufReader;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

/// 24-hour staleness threshold (seconds) for temp directory cleanup.
pub const STALE_TEMP_AGE_SECS: u64 = 24 * 60 * 60;

/// Grace period (seconds) before treating a recently modified `.plist` as broken.
const RECENT_PLIST_GRACE_SECS: u64 = 60;

/// High-level cleanup rule categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    SystemUserJunk,
    Developer,
    Browsers,
    Trash,
}

impl RuleCategory {
    pub const ALL: &'static [Self] = &[
        Self::SystemUserJunk,
        Self::Developer,
        Self::Browsers,
        Self::Trash,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SystemUserJunk => "system_user_junk",
            Self::Developer => "developer",
            Self::Browsers => "browsers",
            Self::Trash => "trash",
        }
    }
}

impl fmt::Display for RuleCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Logical root base resolved against [`PolicyRoots`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RootBase {
    /// Relative to `PolicyRoots::home()`.
    Home(&'static str),
    /// Exact absolute system path (e.g. `/Library/Caches`, `/private/tmp`).
    Absolute(&'static str),
    /// Per-user platform temp directory (`DARWIN_USER_TEMP_DIR` / `$TMPDIR` / `%TEMP%`).
    DarwinTempDir,
    /// Environment variable base directory with optional relative suffix, falling back to `home/fallback_rel`.
    EnvOrHome {
        env: &'static str,
        suffix: &'static str,
        fallback_rel: &'static str,
    },
    /// Environment variable base directory with optional relative suffix, falling back to `fallback_abs`.
    EnvOrAbs {
        env: &'static str,
        suffix: &'static str,
        fallback_abs: &'static str,
    },
}

impl RootBase {
    /// Resolve this base path against `roots`.
    pub fn resolve(self, roots: &PolicyRoots) -> Option<PathBuf> {
        match self {
            Self::Home(rel) => {
                if rel.is_empty() {
                    Some(roots.home().to_path_buf())
                } else {
                    Some(roots.home().join(rel))
                }
            }
            Self::Absolute(abs) => Some(PathBuf::from(abs)),
            Self::DarwinTempDir => roots.darwin_temp_dir().map(Path::to_path_buf),
            Self::EnvOrHome {
                env,
                suffix,
                fallback_rel,
            } => {
                if let Some(val) = std::env::var_os(env).filter(|v| !v.is_empty()) {
                    let mut p = PathBuf::from(val);
                    if !suffix.is_empty() {
                        p.push(suffix);
                    }
                    Some(p)
                } else if fallback_rel.is_empty() {
                    Some(roots.home().to_path_buf())
                } else {
                    Some(roots.home().join(fallback_rel))
                }
            }
            Self::EnvOrAbs {
                env,
                suffix,
                fallback_abs,
            } => {
                if let Some(val) = std::env::var_os(env).filter(|v| !v.is_empty()) {
                    let mut p = PathBuf::from(val);
                    if !suffix.is_empty() {
                        p.push(suffix);
                    }
                    Some(p)
                } else {
                    Some(PathBuf::from(fallback_abs))
                }
            }
        }
    }
}

/// How a rule target locates and validates cleanable candidates.
#[derive(Debug, Clone)]
pub enum RuleTarget {
    /// Enumerate direct children of `base` and emit each eligible child as a candidate.
    ChildrenOf {
        base: RootBase,
        allowlist_scope: AllowlistScope,
        delete_scope: DeleteScope,
        skip_apple_prefix: bool,
        skip_names: &'static [&'static str],
        min_age_secs: Option<u64>,
        regular_files_only: bool,
        current_uid_only: bool,
    },
    /// Target a single monolithic tool-owned cache directory (`parent_base/child_name`) as ONE
    /// atomic candidate instead of enumerating thousands of internal hash-sharded entries.
    WholeDir {
        parent_base: RootBase,
        child_name: &'static str,
        allowlist_scope: AllowlistScope,
        delete_scope: DeleteScope,
    },
    /// Chromium browser profile cache subdirectories (`Cache`, `Code Cache`, `GPUCache`,
    /// `Service Worker/CacheStorage`) inside every profile under `user_data_base`.
    /// NEVER touches Cookies, Login Data, History, Bookmarks, Extensions, or IndexedDB.
    ChromiumProfileCaches {
        user_data_base: RootBase,
    },
    /// Firefox per-profile `cache2` directories under `~/Library/Caches/Firefox/Profiles/*/cache2`.
    FirefoxProfileCaches {
        profiles_base: RootBase,
    },
    /// Validate `.plist` files in `~/Library/Preferences` and report only genuinely unparseable ones.
    BrokenPlists {
        base: RootBase,
    },
    /// Validate `.plist` files in `~/Library/LaunchAgents` and report only those whose absolute
    /// `Program` / `ProgramArguments[0]` executable does not exist on disk.
    DanglingLaunchAgents {
        base: RootBase,
    },
    /// Mounted local writable external volume Trashes: `/Volumes/<vol>/.Trashes/<uid>/*`.
    VolumeTrashes,
    /// Read-only size probe for `SafetyTier::Manual` info-only items (never deletable by gate).
    ManualPath {
        base: RootBase,
    },
}

/// Declarative definition of a macOS cleanup rule.
#[derive(Debug, Clone)]
pub struct CleanupRule {
    pub id: &'static str,
    pub name: &'static str,
    pub category: RuleCategory,
    pub tier: SafetyTier,
    pub description: &'static str,
    pub targets: Vec<RuleTarget>,
    pub running_app_names: Vec<&'static str>,
    pub chmod_readonly: bool,
    pub permanent_only: bool,
    pub requires_root: bool,
    pub requires_fda_hint: bool,
    pub command_hint: Option<&'static str>,
}

/// Filter controlling which rules are scanned.
#[derive(Debug, Clone)]
pub struct RuleFilter {
    /// If non-empty, include only rules in these categories.
    pub categories: Vec<RuleCategory>,
    /// If non-empty, include only rules whose `id` matches (case-insensitive).
    pub rule_ids: Vec<String>,
    /// Maximum safety tier for cleanable candidates (`Safe`, `Moderate`, or `Risky`).
    /// Defaults to `Some(SafetyTier::Risky)` (all deletable tiers).
    pub max_tier: Option<SafetyTier>,
    /// Whether to also collect `SafetyTier::Manual` informational entries.
    pub include_manual: bool,
    /// Whether to include rules flagged `requires_root == true`.
    pub include_root_rules: bool,
}

impl Default for RuleFilter {
    fn default() -> Self {
        Self {
            categories: Vec::new(),
            rule_ids: Vec::new(),
            max_tier: Some(SafetyTier::Risky),
            include_manual: true,
            include_root_rules: false,
        }
    }
}

impl RuleFilter {
    /// Preset for Smart Scan: `Safe` tier only, plus manual informational items.
    pub fn smart_scan() -> Self {
        Self {
            categories: Vec::new(),
            rule_ids: Vec::new(),
            max_tier: Some(SafetyTier::Safe),
            include_manual: true,
            include_root_rules: false,
        }
    }

    /// Preset for a single category up to `max_tier`.
    pub fn category(category: RuleCategory, max_tier: SafetyTier) -> Self {
        Self {
            categories: vec![category],
            rule_ids: Vec::new(),
            max_tier: Some(max_tier),
            include_manual: true,
            include_root_rules: false,
        }
    }

    pub fn matches_rule(&self, rule: &CleanupRule) -> bool {
        if !self.categories.is_empty() && !self.categories.contains(&rule.category) {
            return false;
        }
        if !self.rule_ids.is_empty()
            && !self
                .rule_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(rule.id))
        {
            return false;
        }
        if rule.tier == SafetyTier::Manual {
            return self.include_manual;
        }
        if rule.tier == SafetyTier::Blocked {
            return false;
        }
        if rule.requires_root && !self.include_root_rules && current_uid() != 0 {
            return false;
        }
        if let Some(max_t) = self.max_tier
            && rule.tier > max_t
        {
            return false;
        }
        true
    }
}

/// Concrete cleanable candidate discovered during rule scanning.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanCandidate {
    pub rule_id: String,
    pub rule_name: String,
    pub category: RuleCategory,
    pub tier: SafetyTier,
    pub path: PathBuf,
    pub anchor_root: PathBuf,
    pub rel_path: RelativeNoDotDot,
    pub allowlist_scope: AllowlistScope,
    pub delete_scope: DeleteScope,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub running_app_warning: Option<String>,
    pub fda_required: bool,
    pub manual_hint: Option<String>,
    pub chmod_readonly: bool,
    pub permanent_only: bool,
    pub age_secs: Option<u64>,
    pub is_broken_plist_or_dangling: bool,
    pub scan_entry: ScanEntry,
}

/// Informational `SafetyTier::Manual` item (size reported read-only; NEVER auto-deleted).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualItem {
    pub rule_id: String,
    pub rule_name: String,
    pub category: RuleCategory,
    pub path: PathBuf,
    pub alloc_bytes: u64,
    pub logical_bytes: u64,
    pub file_count: u64,
    pub description: String,
    pub command_hint: Option<String>,
}

/// Note about a rule or target skipped because its owning application is currently running.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedRunning {
    pub rule_id: String,
    pub rule_name: String,
    pub path: Option<PathBuf>,
    pub running_app: String,
}

/// Note about a path skipped due to macOS permissions / Full Disk Access.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkippedPermission {
    pub rule_id: String,
    pub rule_name: String,
    pub path: PathBuf,
    pub fda_hint: bool,
    pub error: String,
}

/// Aggregated result of running [`scan_rules`].
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScanReport {
    pub candidates: Vec<ScanCandidate>,
    pub manual_items: Vec<ManualItem>,
    pub skipped_running: Vec<SkippedRunning>,
    pub skipped_permission_denied: Vec<SkippedPermission>,
    pub local_snapshots: Vec<String>,
    pub elapsed_ms: u64,
    pub total_reclaimable_alloc_bytes: u64,
    pub total_reclaimable_logical_bytes: u64,
}

/// Cache of opened [`VerifiedRootDir`] anchors so callers can authorize multiple candidates
/// into `Vec<DeletionPermit<'_>>` without reopening parent directories or introducing lifetimes issues.
#[derive(Debug, Default)]
pub struct VerifiedRootCache {
    roots: FxHashMap<(PathBuf, AllowlistScope), VerifiedRootDir>,
}

impl VerifiedRootCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Ensure `(anchor_root, scope)` is open and verified in this cache.
    pub fn ensure_open(
        &mut self,
        anchor_root: &Path,
        scope: AllowlistScope,
        gate: &SafetyGate,
    ) -> Result<(), SafetyError> {
        let key = (anchor_root.to_path_buf(), scope);
        if self.roots.contains_key(&key) {
            return Ok(());
        }
        let verified = VerifiedRootDir::open(anchor_root, scope, gate)?;
        self.roots.insert(key, verified);
        Ok(())
    }

    /// Retrieve an already-opened [`VerifiedRootDir`].
    pub fn get(&self, anchor_root: &Path, scope: AllowlistScope) -> Option<&VerifiedRootDir> {
        self.roots.get(&(anchor_root.to_path_buf(), scope))
    }

    pub fn len(&self) -> usize {
        self.roots.len()
    }

    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }
}

/// Open and verify every distinct anchor root referenced by `candidates`.
pub fn prepare_roots_for_candidates(
    candidates: &[ScanCandidate],
    gate: &SafetyGate,
) -> (VerifiedRootCache, Vec<(usize, SafetyError)>) {
    let mut cache = VerifiedRootCache::new();
    let mut errors = Vec::new();
    for (idx, c) in candidates.iter().enumerate() {
        if let Err(err) = cache.ensure_open(&c.anchor_root, c.allowlist_scope, gate) {
            errors.push((idx, err));
        }
    }
    (cache, errors)
}

/// Authorize a single [`ScanCandidate`] into an unforgeable [`DeletionPermit`] via `gate`.
pub fn authorize_candidate<'a>(
    cache: &'a VerifiedRootCache,
    candidate: &ScanCandidate,
    gate: &SafetyGate,
    mode: DeleteMode,
) -> Result<DeletionPermit<'a>, BlockedReason> {
    if candidate.tier == SafetyTier::Manual || candidate.tier == SafetyTier::Blocked {
        return Err(BlockedReason::TierNotDeletable(candidate.tier));
    }
    if candidate.permanent_only && mode == DeleteMode::Trash {
        return Err(BlockedReason::IoFailed(format!(
            "rule {:?} requires Permanent mode (cannot move to Trash)",
            candidate.rule_id
        )));
    }
    let root = cache
        .get(&candidate.anchor_root, candidate.allowlist_scope)
        .ok_or_else(|| {
            BlockedReason::IoFailed(format!(
                "anchor root {:?} not prepared in VerifiedRootCache",
                candidate.anchor_root
            ))
        })?;
    gate.authorize(
        root,
        candidate.scan_entry.clone(),
        mode,
        candidate.tier,
        candidate.delete_scope,
        false,
    )
}

/// Authorize a slice of [`ScanCandidate`]s in batch against a prepared [`VerifiedRootCache`].
pub fn authorize_candidates<'a>(
    cache: &'a VerifiedRootCache,
    candidates: &[ScanCandidate],
    gate: &SafetyGate,
    mode: DeleteMode,
) -> Vec<(usize, Result<DeletionPermit<'a>, BlockedReason>)> {
    candidates
        .iter()
        .enumerate()
        .map(|(idx, c)| (idx, authorize_candidate(cache, c, gate, mode)))
        .collect()
}

/// Direct children of `~/Library/Caches` owned by specialized Developer/Browser rules so
/// `user-app-caches` never double-counts them.
#[cfg(target_os = "macos")]
const SPECIALIZED_USER_CACHE_ENTRIES: &[&str] = &[
    "Homebrew",
    "pip",
    "uv",
    "Yarn",
    "org.swift.swiftpm",
    "CocoaPods",
    "go-build",
    "JetBrains",
    "Google",
    "Microsoft Edge",
    "BraveSoftware",
    "company.thebrowser.Browser",
    "Firefox",
    "com.apple.Safari",
    "open-clean-up",
];

/// Direct children of `~/Library/Logs` owned by specialized rules.
#[cfg(target_os = "macos")]
const SPECIALIZED_USER_LOG_ENTRIES: &[&str] = &["DiagnosticReports", "open-clean-up"];

/// Safe Chromium profile cache subdirectories (NEVER includes Cookies, Login Data, History,
/// Bookmarks, Extensions, IndexedDB, Local Storage, or Preferences).
const CHROMIUM_SAFE_CACHE_SUBDIRS: &[&str] = &[
    "Cache",
    "Code Cache",
    "GPUCache",
    "Service Worker/CacheStorage",
];

/// Return the declarative cleanup rule catalog for the current platform.
pub fn builtin_rules() -> Vec<CleanupRule> {
    #[cfg(target_os = "macos")]
    {
        builtin_rules_macos()
    }
    #[cfg(target_os = "linux")]
    {
        crate::rules_linux::builtin_rules_linux()
    }
    #[cfg(windows)]
    {
        crate::rules_windows::builtin_rules_windows()
    }
}

/// Return the complete declarative macOS cleanup rule catalog (~43 rules).
#[cfg(target_os = "macos")]
fn builtin_rules_macos() -> Vec<CleanupRule> {
    vec![
        // =====================================================================
        // 1. System & User Junk (10 rules)
        // =====================================================================
        CleanupRule {
            id: "user-app-caches",
            name: "User Application Caches",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "Third-party application caches under ~/Library/Caches (skips Apple & running apps).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Caches"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: SPECIALIZED_USER_CACHE_ENTRIES,
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "user-app-logs",
            name: "User Application Logs",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "Application log files and directories under ~/Library/Logs.",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Logs"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: SPECIALIZED_USER_LOG_ENTRIES,
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "user-diagnostic-reports",
            name: "User Crash & Diagnostic Reports",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "Historical crash logs (.ips/.crash) in ~/Library/Logs/DiagnosticReports.",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Logs/DiagnosticReports"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "mail-downloads",
            name: "Apple Mail Cached Attachments",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "Locally cached Mail attachments (never touches ~/Library/Mail databases).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Containers/com.apple.mail/Data/Library/Mail Downloads"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec!["Mail"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: true,
            command_hint: None,
        },
        CleanupRule {
            id: "darwin-user-temp",
            name: "Per-User Temporary Files ($TMPDIR)",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "Stale temporary files older than 24 hours in DARWIN_USER_TEMP_DIR.",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::DarwinTempDir,
                allowlist_scope: AllowlistScope::TempDir,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: &[],
                min_age_secs: Some(STALE_TEMP_AGE_SECS),
                regular_files_only: false,
                current_uid_only: true,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "system-tmp-user-files",
            name: "Stale User Files in /private/tmp",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Safe,
            description: "User-owned regular files older than 24 hours in /private/tmp (permanent delete only due to sticky world-writable parent).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Absolute("/private/tmp"),
                allowlist_scope: AllowlistScope::TempDir,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: &[],
                min_age_secs: Some(STALE_TEMP_AGE_SECS),
                regular_files_only: true,
                current_uid_only: true,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: true,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "broken-plists",
            name: "Corrupt Preference Files (.plist)",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Risky,
            description: "Unparseable third-party .plist files in ~/Library/Preferences (skips Apple & running apps).",
            targets: vec![RuleTarget::BrokenPlists {
                base: RootBase::Home("Library/Preferences"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "dangling-launch-agents",
            name: "Dangling User LaunchAgents",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Risky,
            description: "Third-party ~/Library/LaunchAgents/*.plist files pointing to missing executables.",
            targets: vec![RuleTarget::DanglingLaunchAgents {
                base: RootBase::Home("Library/LaunchAgents"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "system-caches",
            name: "System-Wide Caches (/Library/Caches)",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Risky,
            description: "Non-Apple system caches under /Library/Caches (requires elevated privileges).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Absolute("/Library/Caches"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: true,
            requires_root: true,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "system-logs",
            name: "System-Wide Logs (/Library/Logs)",
            category: RuleCategory::SystemUserJunk,
            tier: SafetyTier::Risky,
            description: "System-wide log files under /Library/Logs (requires elevated privileges).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Absolute("/Library/Logs"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: true,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: true,
            requires_root: true,
            requires_fda_hint: false,
            command_hint: None,
        },
        // =====================================================================
        // 2. Developer Cleanup (25 rules)
        // =====================================================================
        CleanupRule {
            id: "xcode-derived-data",
            name: "Xcode DerivedData",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Regenerable Xcode build outputs, module caches, and indexes.",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Developer/Xcode/DerivedData"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec!["Xcode", "xcodebuild"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "xcode-device-support",
            name: "Xcode DeviceSupport Symbols",
            category: RuleCategory::Developer,
            tier: SafetyTier::Moderate,
            description: "Cached iOS/watchOS/tvOS/visionOS device debug symbols (re-extracted on device attach).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Developer/Xcode/iOS DeviceSupport"),
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Developer/Xcode/watchOS DeviceSupport"),
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Developer/Xcode/tvOS DeviceSupport"),
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Developer/Xcode/visionOS DeviceSupport"),
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
            ],
            running_app_names: vec!["Xcode"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "xcode-archives",
            name: "Xcode Archives",
            category: RuleCategory::Developer,
            tier: SafetyTier::Risky,
            description: "Archived app builds (contains .dSYM crash symbolication files; review before deleting).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Developer/Xcode/Archives"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec!["Xcode"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "core-simulator-caches",
            name: "CoreSimulator Caches",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Regenerable CoreSimulator dyld & runtime caches.",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Developer/CoreSimulator/Caches"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec!["Simulator", "Xcode"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "core-simulator-devices",
            name: "CoreSimulator Devices (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "Simulator device images. Prune unavailable devices safely via simctl instead of raw deletion.",
            targets: vec![RuleTarget::ManualPath {
                base: RootBase::Home("Library/Developer/CoreSimulator/Devices"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("xcrun simctl delete unavailable"),
        },
        CleanupRule {
            id: "homebrew-cache",
            name: "Homebrew Download Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Downloaded Homebrew bottles, casks, and API cache.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "Homebrew",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["brew"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("brew cleanup --prune=all"),
        },
        CleanupRule {
            id: "cargo-registry-cache",
            name: "Cargo Registry Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Downloaded .crate archives under ~/.cargo/registry/cache (never touches ~/.cargo/bin or credentials).",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".cargo/registry"),
                child_name: "cache",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["cargo"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "cargo-registry-src",
            name: "Cargo Registry Unpacked Sources",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Unpacked crate source trees under ~/.cargo/registry/src.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".cargo/registry"),
                child_name: "src",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["cargo"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "cargo-git-checkouts",
            name: "Cargo Git Checkouts",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Cached git dependency checkouts under ~/.cargo/git/checkouts.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".cargo/git"),
                child_name: "checkouts",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["cargo"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "npm-cache",
            name: "npm Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "npm content-addressable package cache under ~/.npm/_cacache.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".npm"),
                child_name: "_cacache",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["npm"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("npm cache clean --force"),
        },
        CleanupRule {
            id: "yarn-cache",
            name: "Yarn Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Yarn Classic and Yarn Berry package caches.",
            targets: vec![
                RuleTarget::WholeDir {
                    parent_base: RootBase::Home("Library/Caches"),
                    child_name: "Yarn",
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                },
                RuleTarget::WholeDir {
                    parent_base: RootBase::Home(".cache"),
                    child_name: "yarn",
                    allowlist_scope: AllowlistScope::CacheOrLog,
                    delete_scope: DeleteScope::AutomatedJunk,
                },
            ],
            running_app_names: vec!["yarn"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("yarn cache clean"),
        },
        CleanupRule {
            id: "pnpm-store",
            name: "pnpm Store",
            category: RuleCategory::Developer,
            tier: SafetyTier::Moderate,
            description: "Global pnpm content-addressable package store (forces re-download on next install).",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/pnpm"),
                child_name: "store",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["pnpm"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("pnpm store prune"),
        },
        CleanupRule {
            id: "bun-cache",
            name: "Bun Install Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Cached packages under ~/.bun/install/cache.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".bun/install"),
                child_name: "cache",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["bun"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("bun pm cache rm"),
        },
        CleanupRule {
            id: "pip-cache",
            name: "Python pip Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Downloaded wheel and HTTP caches under ~/Library/Caches/pip.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "pip",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["pip", "pip3"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("pip cache purge"),
        },
        CleanupRule {
            id: "uv-cache",
            name: "Python uv Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Cached wheels and environments under ~/Library/Caches/uv.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "uv",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["uv"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("uv cache clean"),
        },
        CleanupRule {
            id: "swiftpm-cache",
            name: "SwiftPM Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Swift Package Manager downloaded repository cache.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "org.swift.swiftpm",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["swift", "Xcode"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "cocoapods-cache",
            name: "CocoaPods Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "CocoaPods downloaded pod archive cache.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "CocoaPods",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["pod"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("pod cache clean --all"),
        },
        CleanupRule {
            id: "go-build-cache",
            name: "Go Build Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Compiled Go object cache under ~/Library/Caches/go-build.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home("Library/Caches"),
                child_name: "go-build",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["go"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("go clean -cache"),
        },
        CleanupRule {
            id: "go-mod-cache",
            name: "Go Module Cache",
            category: RuleCategory::Developer,
            tier: SafetyTier::Moderate,
            description: "Downloaded Go modules under ~/go/pkg/mod (uses read-only mode bits).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("go/pkg/mod"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec!["go"],
            chmod_readonly: true,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("go clean -modcache"),
        },
        CleanupRule {
            id: "gradle-caches",
            name: "Gradle Build Caches",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Gradle build and artifact caches under ~/.gradle/caches.",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".gradle"),
                child_name: "caches",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["gradle", "GradleDaemon"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "maven-repo",
            name: "Maven Local Repository",
            category: RuleCategory::Developer,
            tier: SafetyTier::Moderate,
            description: "Cached Maven dependencies under ~/.m2/repository (slow to re-download).",
            targets: vec![RuleTarget::WholeDir {
                parent_base: RootBase::Home(".m2"),
                child_name: "repository",
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
            }],
            running_app_names: vec!["mvn"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "jetbrains-caches",
            name: "JetBrains IDE Caches",
            category: RuleCategory::Developer,
            tier: SafetyTier::Safe,
            description: "Re-indexable JetBrains IDE caches (preserves Application Support settings & plugins).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home("Library/Caches/JetBrains"),
                allowlist_scope: AllowlistScope::CacheOrLog,
                delete_scope: DeleteScope::AutomatedJunk,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: false,
            }],
            running_app_names: vec![
                "IntelliJ IDEA",
                "Android Studio",
                "PyCharm",
                "WebStorm",
                "CLion",
                "GoLand",
                "RustRover",
                "idea",
                "studio",
            ],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "docker-desktop-data",
            name: "Docker Desktop Data (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "Docker VM disk image and volumes. Never raw-delete; prune safely via Docker CLI.",
            targets: vec![RuleTarget::ManualPath {
                base: RootBase::Home("Library/Containers/com.docker.docker"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("docker system prune"),
        },
        CleanupRule {
            id: "orbstack-data",
            name: "OrbStack Data (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "OrbStack Linux VMs and container volumes. Prune via OrbStack/Docker CLI instead of raw deletion.",
            targets: vec![
                RuleTarget::ManualPath {
                    base: RootBase::Home(".orbstack"),
                },
                RuleTarget::ManualPath {
                    base: RootBase::Home("Library/Application Support/Dev.kdrag0n.OrbStack"),
                },
            ],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("docker system prune && orb list"),
        },
        CleanupRule {
            id: "colima-data",
            name: "Colima VM Data (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "Colima Lima VM images and container state. Prune via colima/docker CLI.",
            targets: vec![RuleTarget::ManualPath {
                base: RootBase::Home(".colima"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("colima status && docker system prune"),
        },
        CleanupRule {
            id: "ollama-models",
            name: "Ollama Local Models (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "Downloaded local LLM weights in ~/.ollama/models. Remove individual models via ollama CLI.",
            targets: vec![RuleTarget::ManualPath {
                base: RootBase::Home(".ollama/models"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("ollama list && ollama rm <model>"),
        },
        CleanupRule {
            id: "huggingface-cache",
            name: "HuggingFace Hub Cache (Manual)",
            category: RuleCategory::Developer,
            tier: SafetyTier::Manual,
            description: "Cached ML model weights and datasets in ~/.cache/huggingface.",
            targets: vec![RuleTarget::ManualPath {
                base: RootBase::Home(".cache/huggingface"),
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: Some("huggingface-cli delete-cache"),
        },
        // =====================================================================
        // 3. Browsers — Cache-Only (6 rules; NEVER cookies/passwords/history!)
        // =====================================================================
        CleanupRule {
            id: "safari-cache",
            name: "Safari Browser Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Safari disk caches only (preserves bookmarks, history, cookies, and passwords).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Caches/com.apple.Safari"),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChildrenOf {
                    base: RootBase::Home(
                        "Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari",
                    ),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
            ],
            running_app_names: vec!["Safari"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: true,
            command_hint: None,
        },
        CleanupRule {
            id: "chrome-cache",
            name: "Google Chrome Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Chrome HTTP/Code/GPU/ServiceWorker caches only (preserves logins, cookies, history, extensions).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Caches/Google/Chrome"),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChromiumProfileCaches {
                    user_data_base: RootBase::Home("Library/Application Support/Google/Chrome"),
                },
            ],
            running_app_names: vec!["Google Chrome"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "arc-cache",
            name: "Arc Browser Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Arc disk/profile caches only (preserves spaces, cookies, logins, and history).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Caches/company.thebrowser.Browser"),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChromiumProfileCaches {
                    user_data_base: RootBase::Home("Library/Application Support/Arc/User Data"),
                },
            ],
            running_app_names: vec!["Arc"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "edge-cache",
            name: "Microsoft Edge Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Microsoft Edge disk/profile caches only (preserves logins, cookies, and history).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Caches/Microsoft Edge"),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChromiumProfileCaches {
                    user_data_base: RootBase::Home("Library/Application Support/Microsoft Edge"),
                },
            ],
            running_app_names: vec!["Microsoft Edge"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "brave-cache",
            name: "Brave Browser Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Brave disk/profile caches only (preserves wallets, cookies, logins, and history).",
            targets: vec![
                RuleTarget::ChildrenOf {
                    base: RootBase::Home("Library/Caches/BraveSoftware/Brave-Browser"),
                    allowlist_scope: AllowlistScope::BrowserCache,
                    delete_scope: DeleteScope::BrowserCache,
                    skip_apple_prefix: false,
                    skip_names: &[],
                    min_age_secs: None,
                    regular_files_only: false,
                    current_uid_only: false,
                },
                RuleTarget::ChromiumProfileCaches {
                    user_data_base: RootBase::Home(
                        "Library/Application Support/BraveSoftware/Brave-Browser",
                    ),
                },
            ],
            running_app_names: vec!["Brave Browser"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "firefox-cache",
            name: "Firefox Cache",
            category: RuleCategory::Browsers,
            tier: SafetyTier::Safe,
            description: "Firefox per-profile cache2 directories only (preserves bookmarks, logins, cookies, history).",
            targets: vec![RuleTarget::FirefoxProfileCaches {
                profiles_base: RootBase::Home("Library/Caches/Firefox/Profiles"),
            }],
            running_app_names: vec!["Firefox", "firefox"],
            chmod_readonly: false,
            permanent_only: false,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        // =====================================================================
        // 4. Trash Bins (2 rules)
        // =====================================================================
        CleanupRule {
            id: "user-trash",
            name: "User Trash (~/.Trash)",
            category: RuleCategory::Trash,
            tier: SafetyTier::Risky,
            description: "Items currently waiting in the user's Trash bin (~/.Trash).",
            targets: vec![RuleTarget::ChildrenOf {
                base: RootBase::Home(".Trash"),
                allowlist_scope: AllowlistScope::TrashRoot,
                delete_scope: DeleteScope::TrashBin,
                skip_apple_prefix: false,
                skip_names: &[],
                min_age_secs: None,
                regular_files_only: false,
                current_uid_only: true,
            }],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: true,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
        CleanupRule {
            id: "volume-trashes",
            name: "External Volume Trashes",
            category: RuleCategory::Trash,
            tier: SafetyTier::Risky,
            description: "User Trash bins on mounted local writable external volumes (/Volumes/<vol>/.Trashes/<uid>).",
            targets: vec![RuleTarget::VolumeTrashes],
            running_app_names: vec![],
            chmod_readonly: false,
            permanent_only: true,
            requires_root: false,
            requires_fda_hint: false,
            command_hint: None,
        },
    ]
}

#[derive(Default)]
struct PerRuleOutput {
    candidates: Vec<ScanCandidate>,
    manual_items: Vec<ManualItem>,
    skipped_running: Vec<SkippedRunning>,
    skipped_permission_denied: Vec<SkippedPermission>,
}

/// Scan all matching declarative rules in parallel on [`scan_pool()`].
///
/// Missing roots (`ENOENT`) are silently skipped; permission denials (`EPERM`/`EACCES`) are
/// recorded gracefully in `ScanReport::skipped_permission_denied` without aborting the scan.
pub fn scan_rules(
    gate: &SafetyGate,
    roots: &PolicyRoots,
    config: &AppConfig,
    filter: &RuleFilter,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<ScanReport, CoreError> {
    let start = Instant::now();
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);

    let active_rules: Vec<CleanupRule> = builtin_rules()
        .into_iter()
        .filter(|r| !config.is_rule_excluded(r.id) && filter.matches_rule(r))
        .collect();

    let per_rule_results: Result<Vec<PerRuleOutput>, CoreError> = run_in_scan_pool(|| {
        active_rules
            .par_iter()
            .map(|rule| scan_single_rule(rule, gate, roots, now_secs, cancel, progress))
            .collect()
    });
    let per_rule_results = per_rule_results?;

    let mut report = ScanReport::default();
    for out in per_rule_results {
        report.candidates.extend(out.candidates);
        report.manual_items.extend(out.manual_items);
        report.skipped_running.extend(out.skipped_running);
        report
            .skipped_permission_denied
            .extend(out.skipped_permission_denied);
    }

    report.candidates.sort_by(|a, b| {
        b.alloc_bytes
            .cmp(&a.alloc_bytes)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.path.cmp(&b.path))
    });
    report.manual_items.sort_by(|a, b| {
        b.alloc_bytes
            .cmp(&a.alloc_bytes)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    report.total_reclaimable_alloc_bytes = report
        .candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes));
    report.total_reclaimable_logical_bytes = report
        .candidates
        .iter()
        .fold(0u64, |acc, c| acc.saturating_add(c.logical_bytes));

    report.local_snapshots =
        list_apfs_local_snapshots(Path::new("/System/Volumes/Data")).unwrap_or_default();
    report.elapsed_ms = start.elapsed().as_millis() as u64;

    Ok(report)
}

fn scan_single_rule(
    rule: &CleanupRule,
    gate: &SafetyGate,
    roots: &PolicyRoots,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
) -> Result<PerRuleOutput, CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let mut out = PerRuleOutput::default();

    // Check rule-level running app guard before scanning rule targets (e.g. Safari, Chrome, Xcode).
    if rule.tier != SafetyTier::Manual {
        for &app_name in &rule.running_app_names {
            if gate.running_processes().is_process_name_running(app_name)
                || gate.running_processes().is_bundle_id_running(app_name)
            {
                out.skipped_running.push(SkippedRunning {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: None,
                    running_app: app_name.to_string(),
                });
                return Ok(out);
            }
        }
    }

    for target in &rule.targets {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        match target {
            RuleTarget::ChildrenOf {
                base,
                allowlist_scope,
                delete_scope,
                skip_apple_prefix,
                skip_names,
                min_age_secs,
                regular_files_only,
                current_uid_only,
            } => {
                let Some(path) = base.resolve(roots) else {
                    continue;
                };
                scan_children_of(
                    rule,
                    &path,
                    *allowlist_scope,
                    *delete_scope,
                    *skip_apple_prefix,
                    skip_names,
                    *min_age_secs,
                    *regular_files_only,
                    *current_uid_only,
                    gate,
                    now_secs,
                    cancel,
                    progress,
                    &mut out,
                )?;
            }
            RuleTarget::WholeDir {
                parent_base,
                child_name,
                allowlist_scope,
                delete_scope,
            } => {
                let Some(parent_path) = parent_base.resolve(roots) else {
                    continue;
                };
                scan_whole_dir(
                    rule,
                    &parent_path,
                    child_name,
                    *allowlist_scope,
                    *delete_scope,
                    gate,
                    now_secs,
                    cancel,
                    progress,
                    &mut out,
                )?;
            }
            RuleTarget::ChromiumProfileCaches { user_data_base } => {
                let Some(base_path) = user_data_base.resolve(roots) else {
                    continue;
                };
                scan_chromium_profile_caches(
                    rule, &base_path, gate, now_secs, cancel, progress, &mut out,
                )?;
            }
            RuleTarget::FirefoxProfileCaches { profiles_base } => {
                let Some(base_path) = profiles_base.resolve(roots) else {
                    continue;
                };
                scan_firefox_profile_caches(
                    rule, &base_path, gate, now_secs, cancel, progress, &mut out,
                )?;
            }
            RuleTarget::BrokenPlists { base } => {
                let Some(base_path) = base.resolve(roots) else {
                    continue;
                };
                scan_broken_plists(rule, &base_path, gate, now_secs, cancel, &mut out)?;
            }
            RuleTarget::DanglingLaunchAgents { base } => {
                let Some(base_path) = base.resolve(roots) else {
                    continue;
                };
                scan_dangling_launch_agents(rule, &base_path, gate, now_secs, cancel, &mut out)?;
            }
            RuleTarget::VolumeTrashes => {
                scan_volume_trashes(rule, gate, now_secs, cancel, progress, &mut out)?;
            }
            RuleTarget::ManualPath { base } => {
                let Some(path) = base.resolve(roots) else {
                    continue;
                };
                scan_manual_path(rule, &path, gate, cancel, progress, &mut out)?;
            }
        }
    }

    Ok(out)
}

#[allow(clippy::too_many_arguments)]
fn scan_children_of(
    rule: &CleanupRule,
    dir_path: &Path,
    allowlist_scope: AllowlistScope,
    delete_scope: DeleteScope,
    skip_apple_prefix: bool,
    skip_names: &[&str],
    min_age_secs: Option<u64>,
    regular_files_only: bool,
    current_uid_only: bool,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let root = match VerifiedRootDir::open(dir_path, allowlist_scope, gate) {
        Ok(r) => r,
        Err(err) => {
            record_root_open_error(rule, dir_path, err, out);
            return Ok(());
        }
    };

    let euid = current_uid();
    let mut buf = BulkAttrBuffer::new_boxed();
    let mut raw_entries: Vec<(ScanEntry, Option<u32>, u32)> = Vec::new();

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let count = match read_dir_bulk(root.as_fd(), &mut buf, |entry| {
            if entry.entry_error.is_some() {
                return;
            }
            if let Some(se) = filter_direct_child(
                &root,
                &entry,
                skip_apple_prefix,
                skip_names,
                min_age_secs,
                regular_files_only,
                current_uid_only,
                euid,
                now_secs,
                gate,
            ) {
                raw_entries.push((se, entry.entry_count, entry.mount_status));
            }
        }) {
            Ok(n) => n,
            Err(err) => {
                if err.is_permission_denied() {
                    out.skipped_permission_denied.push(SkippedPermission {
                        rule_id: rule.id.to_string(),
                        rule_name: rule.name.to_string(),
                        path: root.canonical().as_path().to_path_buf(),
                        fda_hint: rule.requires_fda_hint,
                        error: err.to_string(),
                    });
                }
                break;
            }
        };
        if count == 0 {
            break;
        }
    }

    enum ChildOutcome {
        Candidate(Box<ScanCandidate>),
        SkippedRunning(SkippedRunning),
        SkippedPermission(SkippedPermission),
        Ignore,
    }

    let check_mode = if rule.permanent_only {
        DeleteMode::Permanent
    } else {
        DeleteMode::Trash
    };

    let outcomes: Result<Vec<ChildOutcome>, CoreError> = raw_entries
        .into_par_iter()
        .map(|(entry, entry_count, mount_status)| {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }

            // Skip mount points / automount triggers.
            if (mount_status & (DIR_MNTSTATUS_MNTPOINT | DIR_MNTSTATUS_TRIGGER)) != 0 {
                return Ok(ChildOutcome::Ignore);
            }

            let target_canonical = root.canonical().join_relative(&entry.rel_path);

            // Per-child running-app check (critical for `~/Library/Caches/*` and `~/Library/Logs/*`).
            if let Some(matched) = gate.running_processes().matched_running_app(
                entry.owner_bundle.as_deref(),
                entry.owner_app_name.as_deref(),
                None,
            ) {
                return Ok(ChildOutcome::SkippedRunning(SkippedRunning {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: Some(target_canonical.into_path_buf()),
                    running_app: matched,
                }));
            }

            // Verify candidate passes SafetyGate dry-check before exposing it to the user!
            if gate
                .authorize(
                    &root,
                    entry.clone(),
                    check_mode,
                    rule.tier,
                    delete_scope,
                    false,
                )
                .is_err()
            {
                return Ok(ChildOutcome::Ignore);
            }

            let age_secs = compute_age_secs(now_secs, entry.mtime_secs);
            let (alloc_bytes, logical_bytes, file_count) = match entry.kind {
                FileKind::Regular => (entry.alloc_bytes, entry.size_bytes, 1),
                FileKind::Directory => {
                    if entry_count == Some(0) {
                        (0, 0, 0)
                    } else {
                        match scan_subtree_summary_beneath(
                            &root,
                            entry.rel_path.as_path(),
                            &target_canonical,
                            gate,
                            cancel,
                            progress,
                        ) {
                            Ok(summary) => {
                                (summary.alloc_bytes, summary.logical_bytes, summary.file_count)
                            }
                            Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
                            Err(CoreError::Sys(err)) if err.is_permission_denied() => {
                                return Ok(ChildOutcome::SkippedPermission(SkippedPermission {
                                    rule_id: rule.id.to_string(),
                                    rule_name: rule.name.to_string(),
                                    path: target_canonical.into_path_buf(),
                                    fda_hint: rule.requires_fda_hint,
                                    error: err.to_string(),
                                }));
                            }
                            Err(_) => return Ok(ChildOutcome::Ignore),
                        }
                    }
                }
                _ => return Ok(ChildOutcome::Ignore),
            };

            Ok(ChildOutcome::Candidate(Box::new(ScanCandidate {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.to_string(),
                category: rule.category,
                tier: rule.tier,
                path: target_canonical.into_path_buf(),
                anchor_root: root.canonical().as_path().to_path_buf(),
                rel_path: entry.rel_path.clone(),
                allowlist_scope,
                delete_scope,
                alloc_bytes,
                logical_bytes,
                file_count,
                running_app_warning: None,
                fda_required: rule.requires_fda_hint,
                manual_hint: rule.command_hint.map(str::to_string),
                chmod_readonly: rule.chmod_readonly,
                permanent_only: rule.permanent_only,
                age_secs,
                is_broken_plist_or_dangling: false,
                scan_entry: entry,
            })))
        })
        .collect();

    for outcome in outcomes? {
        match outcome {
            ChildOutcome::Candidate(c) => out.candidates.push(*c),
            ChildOutcome::SkippedRunning(s) => out.skipped_running.push(s),
            ChildOutcome::SkippedPermission(p) => out.skipped_permission_denied.push(p),
            ChildOutcome::Ignore => {}
        }
    }

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn scan_whole_dir(
    rule: &CleanupRule,
    parent_path: &Path,
    child_name: &str,
    allowlist_scope: AllowlistScope,
    delete_scope: DeleteScope,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let parent_root = match VerifiedRootDir::open(parent_path, allowlist_scope, gate) {
        Ok(r) => r,
        Err(err) => {
            record_root_open_error(rule, parent_path, err, out);
            return Ok(());
        }
    };

    let Ok(rel_path) = RelativeNoDotDot::single(OsStr::new(child_name)) else {
        return Ok(());
    };
    let st = match fstatat_realdev(parent_root.as_fd(), rel_path.file_name()) {
        Ok(st) => st,
        Err(err) => {
            if err.is_permission_denied() {
                out.skipped_permission_denied.push(SkippedPermission {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: parent_root.canonical().as_path().join(child_name),
                    fda_hint: rule.requires_fda_hint,
                    error: err.to_string(),
                });
            }
            return Ok(());
        }
    };

    // Strictly reject symlinks, non-dir/non-regular, cross-mount, SSV, dataless, protected BSD flags.
    if st.is_symlink()
        || (!st.is_dir() && !st.is_file())
        || st.real_dev != parent_root.real_dev()
        || st.synth_dev != parent_root.st_dev()
        || gate.is_ssv_dev(st.real_dev)
        || st.is_dataless()
        || st.has_protected_flags()
    {
        return Ok(());
    }

    let target_canonical = parent_root.canonical().join_relative(&rel_path);
    if st.is_dir()
        && gate.should_prune_dir(&target_canonical, st.real_dev, st.ino, st.flags, 0)
    {
        return Ok(());
    }

    let (owner_bundle, owner_app_name) = infer_owner_identity(child_name);
    let entry = ScanEntry::from_real_stat(rel_path.clone(), &st, 0, owner_bundle, owner_app_name);

    if let Some(matched) = gate.running_processes().matched_running_app(
        entry.owner_bundle.as_deref(),
        entry.owner_app_name.as_deref(),
        None,
    ) {
        out.skipped_running.push(SkippedRunning {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.to_string(),
            path: Some(target_canonical.into_path_buf()),
            running_app: matched,
        });
        return Ok(());
    }

    let check_mode = if rule.permanent_only {
        DeleteMode::Permanent
    } else {
        DeleteMode::Trash
    };
    if gate
        .authorize(
            &parent_root,
            entry.clone(),
            check_mode,
            rule.tier,
            delete_scope,
            false,
        )
        .is_err()
    {
        return Ok(());
    }

    let (alloc_bytes, logical_bytes, file_count) = if st.is_dir() {
        match scan_subtree_summary_beneath(
            &parent_root,
            rel_path.as_path(),
            &target_canonical,
            gate,
            cancel,
            progress,
        ) {
            Ok(summary) => {
                if summary.file_count == 0
                    && summary.dir_count == 0
                    && summary.alloc_bytes == 0
                    && summary.logical_bytes == 0
                {
                    return Ok(());
                }
                (summary.alloc_bytes, summary.logical_bytes, summary.file_count)
            }
            Err(CoreError::Cancelled) => return Err(CoreError::Cancelled),
            Err(CoreError::Sys(err)) if err.is_permission_denied() => {
                out.skipped_permission_denied.push(SkippedPermission {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: target_canonical.into_path_buf(),
                    fda_hint: rule.requires_fda_hint,
                    error: err.to_string(),
                });
                return Ok(());
            }
            Err(_) => return Ok(()),
        }
    } else {
        (entry.alloc_bytes, entry.size_bytes, 1)
    };

    out.candidates.push(ScanCandidate {
        rule_id: rule.id.to_string(),
        rule_name: rule.name.to_string(),
        category: rule.category,
        tier: rule.tier,
        path: target_canonical.into_path_buf(),
        anchor_root: parent_root.canonical().as_path().to_path_buf(),
        rel_path,
        allowlist_scope,
        delete_scope,
        alloc_bytes,
        logical_bytes,
        file_count,
        running_app_warning: None,
        fda_required: rule.requires_fda_hint,
        manual_hint: rule.command_hint.map(str::to_string),
        chmod_readonly: rule.chmod_readonly,
        permanent_only: rule.permanent_only,
        age_secs: compute_age_secs(now_secs, entry.mtime_secs),
        is_broken_plist_or_dangling: false,
        scan_entry: entry,
    });

    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn filter_direct_child(
    root: &VerifiedRootDir,
    entry: &BulkEntry<'_>,
    skip_apple_prefix: bool,
    skip_names: &[&str],
    min_age_secs: Option<u64>,
    regular_files_only: bool,
    current_uid_only: bool,
    euid: u32,
    now_secs: i64,
    gate: &SafetyGate,
) -> Option<ScanEntry> {
    // Reject symlinks and special file kinds (sockets, FIFOs, devices).
    match entry.obj_type {
        ObjType::Regular => {}
        ObjType::Directory if !regular_files_only => {}
        _ => return None,
    }

    if current_uid_only && entry.owner_uid != euid {
        return None;
    }

    // Reject cross-mount, SSV, dataless, sync roots, and protected BSD flags immediately.
    if entry.real_dev != root.real_dev()
        || entry.dev != root.st_dev()
        || gate.is_ssv_dev(entry.real_dev)
        || (entry.flags & (SF_DATALESS | PROTECTED_BSD_FLAGS)) != 0
        || (entry.ext_flags & EF_IS_SYNC_ROOT) != 0
    {
        return None;
    }

    // Check staleness age when requested (e.g. >24h for $TMPDIR and /private/tmp).
    if let Some(min_age) = min_age_secs {
        let age = compute_age_secs(now_secs, entry.mtime_secs)?;
        if age < min_age {
            return None;
        }
    }

    let name_str = entry.name.to_str()?;
    let norm_name = normalize_component(name_str);

    if skip_apple_prefix && is_apple_owned_cache_name(&norm_name) {
        return None;
    }
    if skip_names
        .iter()
        .any(|&skip| normalize_component(skip) == norm_name)
    {
        return None;
    }

    let rel_path = RelativeNoDotDot::single(entry.name).ok()?;
    let target_canonical = root.canonical().join_relative(&rel_path);
    if entry.is_dir()
        && gate.should_prune_dir(
            &target_canonical,
            entry.real_dev,
            entry.file_id,
            entry.flags,
            entry.ext_flags,
        )
    {
        return None;
    }

    let (owner_bundle, owner_app_name) = infer_owner_identity(name_str);
    Some(ScanEntry::from_bulk(
        rel_path,
        entry,
        owner_bundle,
        owner_app_name,
    ))
}

fn scan_chromium_profile_caches(
    rule: &CleanupRule,
    user_data_dir: &Path,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let dirfd = match open_dir_nofollow_any(user_data_dir) {
        Ok(fd) => fd,
        Err(err) => {
            if err.is_permission_denied() {
                out.skipped_permission_denied.push(SkippedPermission {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: user_data_dir.to_path_buf(),
                    fda_hint: rule.requires_fda_hint,
                    error: err.to_string(),
                });
            }
            return Ok(());
        }
    };

    let Ok(base_canon) = CanonicalPath::from_open_fd(dirfd.as_handle()) else {
        return Ok(());
    };
    let mut profile_dirs = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(dirfd.as_handle(), &mut buf, |e| {
            if e.entry_error.is_none()
                && e.is_dir()
                && !e.is_dataless()
                && !e.is_sync_root()
                && let Some(name) = e.name.to_str()
                && is_chromium_profile_dir(name)
            {
                profile_dirs.push(base_canon.as_path().join(name));
            }
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    // Anchor strictly inside each safe cache subdirectory — NEVER anchor the profile root itself!
    for profile_dir in profile_dirs {
        for &cache_sub in CHROMIUM_SAFE_CACHE_SUBDIRS {
            let cache_dir = profile_dir.join(cache_sub);
            scan_children_of(
                rule,
                &cache_dir,
                AllowlistScope::BrowserCache,
                DeleteScope::BrowserCache,
                false,
                &[],
                None,
                false,
                false,
                gate,
                now_secs,
                cancel,
                progress,
                out,
            )?;
        }
    }

    Ok(())
}

fn scan_firefox_profile_caches(
    rule: &CleanupRule,
    profiles_dir: &Path,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let dirfd = match open_dir_nofollow_any(profiles_dir) {
        Ok(fd) => fd,
        Err(err) => {
            if err.is_permission_denied() {
                out.skipped_permission_denied.push(SkippedPermission {
                    rule_id: rule.id.to_string(),
                    rule_name: rule.name.to_string(),
                    path: profiles_dir.to_path_buf(),
                    fda_hint: rule.requires_fda_hint,
                    error: err.to_string(),
                });
            }
            return Ok(());
        }
    };

    let Ok(base_canon) = CanonicalPath::from_open_fd(dirfd.as_handle()) else {
        return Ok(());
    };
    let mut cache2_dirs = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(dirfd.as_handle(), &mut buf, |e| {
            if e.entry_error.is_none()
                && e.is_dir()
                && !e.is_dataless()
                && let Some(name) = e.name.to_str()
            {
                cache2_dirs.push(base_canon.as_path().join(name).join("cache2"));
            }
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for cache2 in cache2_dirs {
        scan_children_of(
            rule,
            &cache2,
            AllowlistScope::BrowserCache,
            DeleteScope::BrowserCache,
            false,
            &[],
            None,
            false,
            false,
            gate,
            now_secs,
            cancel,
            progress,
            out,
        )?;
    }

    Ok(())
}

fn scan_broken_plists(
    rule: &CleanupRule,
    prefs_dir: &Path,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let root = match VerifiedRootDir::open(prefs_dir, AllowlistScope::AppLeftoverRoot, gate) {
        Ok(r) => r,
        Err(err) => {
            record_root_open_error(rule, prefs_dir, err, out);
            return Ok(());
        }
    };

    let mut plist_entries: Vec<ScanEntry> = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(root.as_fd(), &mut buf, |e| {
            if e.entry_error.is_some() || !e.is_file() || e.is_dataless() || e.has_protected_flags()
            {
                return;
            }
            if e.real_dev != root.real_dev() || e.dev != root.st_dev() {
                return;
            }
            let Some(name) = e.name.to_str() else { return };
            let norm = normalize_component(name);
            if !norm.ends_with(".plist") || is_apple_owned_cache_name(&norm) {
                return;
            }
            // Skip files modified within the last 60 seconds to avoid catching mid-write plists.
            if let Some(age) = compute_age_secs(now_secs, e.mtime_secs)
                && age < RECENT_PLIST_GRACE_SECS
            {
                return;
            }
            let Ok(rel_path) = RelativeNoDotDot::single(e.name) else {
                return;
            };
            let stem = name.strip_suffix(".plist").unwrap_or(name);
            let (owner_bundle, owner_app_name) = infer_owner_identity(stem);
            plist_entries.push(ScanEntry::from_bulk(
                rel_path,
                &e,
                owner_bundle,
                owner_app_name,
            ));
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for entry in plist_entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let target_canonical = root.canonical().join_relative(&entry.rel_path);

        if let Some(matched) = gate.running_processes().matched_running_app(
            entry.owner_bundle.as_deref(),
            entry.owner_app_name.as_deref(),
            None,
        ) {
            out.skipped_running.push(SkippedRunning {
                rule_id: rule.id.to_string(),
                rule_name: rule.name.to_string(),
                path: Some(target_canonical.into_path_buf()),
                running_app: matched,
            });
            continue;
        }

        // Open safely via O_NOFOLLOW | O_NONBLOCK | F_NOCACHE and verify parseability.
        let file = match openat_file_nocache_nofollow(root.as_fd(), entry.rel_path.file_name()) {
            Ok(f) => f,
            Err(_) => continue,
        };
        if plist::Value::from_reader(BufReader::new(file)).is_ok() {
            continue;
        }

        // Only expose if SafetyGate approves.
        if gate
            .authorize(
                &root,
                entry.clone(),
                DeleteMode::Trash,
                rule.tier,
                DeleteScope::AppLeftover,
                false,
            )
            .is_err()
        {
            continue;
        }

        out.candidates.push(ScanCandidate {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.to_string(),
            category: rule.category,
            tier: rule.tier,
            path: target_canonical.into_path_buf(),
            anchor_root: root.canonical().as_path().to_path_buf(),
            rel_path: entry.rel_path.clone(),
            allowlist_scope: AllowlistScope::AppLeftoverRoot,
            delete_scope: DeleteScope::AppLeftover,
            alloc_bytes: entry.alloc_bytes,
            logical_bytes: entry.size_bytes,
            file_count: 1,
            running_app_warning: None,
            fda_required: false,
            manual_hint: None,
            chmod_readonly: false,
            permanent_only: false,
            age_secs: compute_age_secs(now_secs, entry.mtime_secs),
            is_broken_plist_or_dangling: true,
            scan_entry: entry,
        });
    }

    Ok(())
}

fn scan_dangling_launch_agents(
    rule: &CleanupRule,
    agents_dir: &Path,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let root = match VerifiedRootDir::open(agents_dir, AllowlistScope::AppLeftoverRoot, gate) {
        Ok(r) => r,
        Err(err) => {
            record_root_open_error(rule, agents_dir, err, out);
            return Ok(());
        }
    };

    let mut agent_entries: Vec<ScanEntry> = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(root.as_fd(), &mut buf, |e| {
            if e.entry_error.is_some() || !e.is_file() || e.is_dataless() || e.has_protected_flags()
            {
                return;
            }
            if e.real_dev != root.real_dev() || e.dev != root.st_dev() {
                return;
            }
            let Some(name) = e.name.to_str() else { return };
            let norm = normalize_component(name);
            if !norm.ends_with(".plist") || is_apple_owned_cache_name(&norm) {
                return;
            }
            let Ok(rel_path) = RelativeNoDotDot::single(e.name) else {
                return;
            };
            let stem = name.strip_suffix(".plist").unwrap_or(name);
            let (owner_bundle, owner_app_name) = infer_owner_identity(stem);
            agent_entries.push(ScanEntry::from_bulk(
                rel_path,
                &e,
                owner_bundle,
                owner_app_name,
            ));
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for entry in agent_entries {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let target_canonical = root.canonical().join_relative(&entry.rel_path);

        let file = match openat_file_nocache_nofollow(root.as_fd(), entry.rel_path.file_name()) {
            Ok(f) => f,
            Err(_) => continue,
        };
        let Ok(val) = plist::Value::from_reader(BufReader::new(file)) else {
            continue;
        };
        let Some(dict) = val.as_dictionary() else {
            continue;
        };

        // Respect Label running check as well.
        let label = dict.get("Label").and_then(|v| v.as_string());
        if let Some(lbl) = label
            && (is_apple_owned_cache_name(&normalize_component(lbl))
                || gate.running_processes().is_bundle_id_running(lbl)
                || gate.running_processes().is_process_name_running(lbl))
        {
            continue;
        }

        let program_path = dict
            .get("Program")
            .and_then(|v| v.as_string())
            .or_else(|| {
                dict.get("ProgramArguments")
                    .and_then(|v| v.as_array())
                    .and_then(|arr| arr.first())
                    .and_then(|v| v.as_string())
            });

        let Some(prog) = program_path else {
            continue;
        };
        // Only inspect absolute executable paths; ignore shell built-ins or relative wrappers.
        if !prog.starts_with('/') {
            continue;
        }
        // If executable exists (or we get EACCES instead of NotFound), it is NOT dangling.
        match std::fs::symlink_metadata(prog) {
            Ok(_) => continue,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => continue,
        }

        if gate
            .authorize(
                &root,
                entry.clone(),
                DeleteMode::Trash,
                rule.tier,
                DeleteScope::AppLeftover,
                false,
            )
            .is_err()
        {
            continue;
        }

        out.candidates.push(ScanCandidate {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.to_string(),
            category: rule.category,
            tier: rule.tier,
            path: target_canonical.into_path_buf(),
            anchor_root: root.canonical().as_path().to_path_buf(),
            rel_path: entry.rel_path.clone(),
            allowlist_scope: AllowlistScope::AppLeftoverRoot,
            delete_scope: DeleteScope::AppLeftover,
            alloc_bytes: entry.alloc_bytes,
            logical_bytes: entry.size_bytes,
            file_count: 1,
            running_app_warning: None,
            fda_required: false,
            manual_hint: Some(format!("Missing executable: {prog}")),
            chmod_readonly: false,
            permanent_only: false,
            age_secs: compute_age_secs(now_secs, entry.mtime_secs),
            is_broken_plist_or_dangling: true,
            scan_entry: entry,
        });
    }

    Ok(())
}

fn scan_volume_trashes(
    rule: &CleanupRule,
    gate: &SafetyGate,
    now_secs: i64,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let volumes_dir = Path::new("/Volumes");
    let Ok(vol_fd) = open_dir_nofollow_any(volumes_dir) else {
        return Ok(());
    };

    let uid_str = current_uid().to_string();
    let mut candidate_trashes: Vec<PathBuf> = Vec::new();
    let mut buf = BulkAttrBuffer::new_boxed();

    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let n = match read_dir_bulk(vol_fd.as_handle(), &mut buf, |e| {
            // Skip symlinks (e.g. `/Volumes/Macintosh HD -> /`), non-directories, dataless entries.
            if e.entry_error.is_none()
                && e.is_dir()
                && !e.is_dataless()
                && let Some(name) = e.name.to_str()
            {
                candidate_trashes.push(volumes_dir.join(name));
            }
        }) {
            Ok(n) => n,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
    }

    for vol_path in candidate_trashes {
        let Ok(fd) = open_dir_nofollow_any(&vol_path) else {
            continue;
        };
        let Ok(mnt) = fstatfs_info(fd.as_handle()) else {
            continue;
        };
        // Strictly skip non-local (SMB/NFS/AFP), read-only, or boot root mount.
        if !mnt.is_local || mnt.is_rdonly || mnt.mnt_on_name == Path::new("/") {
            continue;
        }
        let trash_uid_dir = vol_path.join(".Trashes").join(&uid_str);
        scan_children_of(
            rule,
            &trash_uid_dir,
            AllowlistScope::TrashRoot,
            DeleteScope::TrashBin,
            false,
            &[],
            None,
            false,
            true,
            gate,
            now_secs,
            cancel,
            progress,
            out,
        )?;
    }

    Ok(())
}

fn scan_manual_path(
    rule: &CleanupRule,
    path: &Path,
    gate: &SafetyGate,
    cancel: &AtomicBool,
    progress: Option<&Sender<ScanProgress>>,
    out: &mut PerRuleOutput,
) -> Result<(), CoreError> {
    let root = match VerifiedRootDir::open(path, AllowlistScope::UserAnalysisRoot, gate) {
        Ok(r) => r,
        Err(err) => {
            record_root_open_error(rule, path, err, out);
            return Ok(());
        }
    };
    let summary = scan_subtree_summary(&root, gate, cancel, progress)?;
    if summary.alloc_bytes == 0 && summary.logical_bytes == 0 && summary.file_count == 0 {
        return Ok(());
    }
    out.manual_items.push(ManualItem {
        rule_id: rule.id.to_string(),
        rule_name: rule.name.to_string(),
        category: rule.category,
        path: root.canonical().as_path().to_path_buf(),
        alloc_bytes: summary.alloc_bytes,
        logical_bytes: summary.logical_bytes,
        file_count: summary.file_count,
        description: rule.description.to_string(),
        command_hint: rule.command_hint.map(str::to_string),
    });
    Ok(())
}

fn record_root_open_error(
    rule: &CleanupRule,
    path: &Path,
    err: SafetyError,
    out: &mut PerRuleOutput,
) {
    if is_safety_missing_error(&err) {
        return;
    }
    if is_safety_permission_error(&err) {
        out.skipped_permission_denied.push(SkippedPermission {
            rule_id: rule.id.to_string(),
            rule_name: rule.name.to_string(),
            path: path.to_path_buf(),
            fda_hint: rule.requires_fda_hint,
            error: err.to_string(),
        });
    }
}

fn is_safety_missing_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Sys(s) if s.is_not_found())
}

fn is_safety_permission_error(err: &SafetyError) -> bool {
    matches!(err, SafetyError::Sys(s) if s.is_permission_denied())
}

fn is_apple_owned_cache_name(norm_name: &str) -> bool {
    norm_name.starts_with("com.apple.")
        || norm_name.starts_with("group.com.apple.")
        || norm_name.starts_with("systemgroup.com.apple.")
        || norm_name.starts_with("systemgroup.")
        || norm_name.contains(".com.apple.")
        || norm_name.starts_with(".globalpreferences")
        || norm_name.starts_with("loginwindow")
        || norm_name == "cloudkit"
        || norm_name == "familycircle"
        || norm_name == "geoservices"
        || norm_name == "passkit"
}

fn is_chromium_profile_dir(name: &str) -> bool {
    name == "Default"
        || name == "Guest Profile"
        || name == "System Profile"
        || name
            .strip_prefix("Profile ")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn compute_age_secs(now_secs: i64, mtime_secs: i64) -> Option<u64> {
    if now_secs <= 0 || mtime_secs <= 0 {
        return None;
    }
    Some(now_secs.saturating_sub(mtime_secs).max(0) as u64)
}

fn infer_owner_identity(name: &str) -> (Option<String>, Option<String>) {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if looks_like_bundle_id(trimmed) {
        (Some(trimmed.to_string()), None)
    } else {
        (None, Some(trimmed.to_string()))
    }
}

fn looks_like_bundle_id(s: &str) -> bool {
    let mut parts = s.split('.');
    let Some(first) = parts.next() else {
        return false;
    };
    let Some(second) = parts.next() else {
        return false;
    };
    !first.is_empty()
        && !second.is_empty()
        && first.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        && !s.contains(' ')
}

/// Inspect all `RuleTarget` relative/absolute paths declared in [`builtin_rules`] (useful for
/// policy verification tests ensuring no forbidden target ever slips into the catalog).
pub fn builtin_rule_declared_paths() -> Vec<(&'static str, String)> {
    let mut out = Vec::new();
    for rule in builtin_rules() {
        for t in &rule.targets {
            match t {
                RuleTarget::ChildrenOf { base, .. }
                | RuleTarget::BrokenPlists { base }
                | RuleTarget::DanglingLaunchAgents { base }
                | RuleTarget::ManualPath { base } => {
                    out.push((rule.id, describe_root_base(*base)));
                }
                RuleTarget::WholeDir {
                    parent_base,
                    child_name,
                    ..
                } => {
                    out.push((
                        rule.id,
                        format!("{}/{child_name}", describe_root_base(*parent_base)),
                    ));
                }
                RuleTarget::ChromiumProfileCaches { user_data_base } => {
                    let b = describe_root_base(*user_data_base);
                    for sub in CHROMIUM_SAFE_CACHE_SUBDIRS {
                        out.push((rule.id, format!("{b}/<Profile>/{sub}")));
                    }
                }
                RuleTarget::FirefoxProfileCaches { profiles_base } => {
                    let b = describe_root_base(*profiles_base);
                    out.push((rule.id, format!("{b}/<Profile>/cache2")));
                }
                RuleTarget::VolumeTrashes => {
                    out.push((rule.id, "/Volumes/<vol>/.Trashes/<uid>".to_string()));
                }
            }
        }
    }
    out
}

fn describe_root_base(base: RootBase) -> String {
    match base {
        RootBase::Home(rel) => format!("~/{rel}"),
        RootBase::Absolute(abs) => abs.to_string(),
        RootBase::DarwinTempDir => "$DARWIN_USER_TEMP_DIR".to_string(),
        RootBase::EnvOrHome {
            env,
            suffix,
            fallback_rel,
        } => {
            if suffix.is_empty() {
                format!("${env} (fallback ~/{fallback_rel})")
            } else {
                format!("${env}/{suffix} (fallback ~/{fallback_rel})")
            }
        }
        RootBase::EnvOrAbs {
            env,
            suffix,
            fallback_abs,
        } => {
            if suffix.is_empty() {
                format!("${env} (fallback {fallback_abs})")
            } else {
                format!("${env}/{suffix} (fallback {fallback_abs})")
            }
        }
    }
}
