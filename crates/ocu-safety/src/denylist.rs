//! Compiled-in immutable hard denylist (Safety Invariant I4).
//!
//! This denylist CANNOT be weakened, cleared, or overridden by user configuration or CLI flags.
//! User-supplied `extra_protected` paths are strictly append-only.
//!
//! All entries are stored in NFC + full Unicode case-folded canonical form AND existing critical
//! directories are additionally pinned by `(real_dev, ino)` in `SafetyGate` so neither string
//! aliasing, APFS case folding, Unicode NFD/NFC mismatch, nor firmlinks can bypass protection.

use crate::normalize::{is_same_or_descendant, is_strict_descendant, normalize_policy_key};
use crate::{AllowlistScope, CanonicalPath, DeleteScope, SafetyTier};
use std::path::{Path, PathBuf};

/// Reason why the immutable denylist rejected a path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenylistHit {
    /// Path lies within a permanently blocked system or critical user subtree.
    SubtreeBlocked(String),
    /// Path is a protected container/root directory itself (descendants may be allowed under
    /// narrow scopes, but the directory itself can never be deleted).
    RootProtected(String),
    /// Path is a user content directory (`~/Desktop`, `~/Documents`, etc.) blocked from
    /// automated cleanup scopes/tiers (only allowed under `DeleteScope::UserExplicitFile`).
    UserContentAutomatedBlocked(String),
    /// Path is an Apple-owned or system-critical entry inside a shared directory
    /// (e.g. `com.apple.*` in `Preferences`, `Containers`, `Group Containers`, `LaunchAgents`).
    AppleOwnedEntryBlocked(String),
}

/// Immutable compiled-in hard denylist anchored to a concrete `PolicyRoots` home & temp dirs.
#[derive(Debug, Clone)]
pub struct HardDenylist {
    /// Subtrees where the path AND every descendant are unconditionally blocked
    /// (unless matched by a tiny explicit `allowlist_exceptions` entry for safe cache subpaths).
    subtree_blocked: Vec<String>,
    /// Root/anchor directories whose own deletion is unconditionally blocked, though authorized
    /// children beneath them may be cleaned under compatible scopes.
    root_protected: Vec<String>,
    /// User content roots blocked from automated cleanup (`~/Desktop`, `~/Documents`, etc.).
    user_content_roots: Vec<String>,
    /// Directories where entries starting with `com.apple.` / `group.com.apple.` / `.globalpreferences`
    /// are unconditionally blocked.
    apple_prefix_guarded_dirs: Vec<String>,
    /// Mixed user/app state directories that cannot be opened directly under `CacheOrLog`/`TempDir`.
    mixed_state_anchors: Vec<String>,
    /// Narrow explicit allowlist exceptions for known regenerable caches inside otherwise
    /// protected Apple containers (e.g. Mail Downloads, Safari Caches).
    allowlist_exceptions: Vec<AllowlistException>,
    /// Concrete filesystem paths to pin as `(real_dev, ino)` subtree blocks at `SafetyGate::new`.
    pin_subtree_paths: Vec<PathBuf>,
    /// Concrete filesystem paths to pin as `(real_dev, ino)` root-only blocks at `SafetyGate::new`.
    pin_root_paths: Vec<PathBuf>,
}

#[derive(Debug, Clone)]
struct AllowlistException {
    key: String,
    allowed_delete_scopes: &'static [DeleteScope],
    allowed_root_scopes: &'static [AllowlistScope],
}

/// System-wide immutable subtrees (SSV, SIP `rootless.conf`, system DBs, system keychains).
#[cfg(target_os = "macos")]
const SYSTEM_SUBTREE_BLOCKED: &[&str] = &[
    "/System",
    "/bin",
    "/sbin",
    "/dev",
    "/cores",
    "/usr/bin",
    "/usr/include",
    "/usr/lib",
    "/usr/libexec",
    "/usr/sbin",
    "/usr/share",
    "/usr/standalone",
    "/private/etc",
    "/private/var/agentx",
    "/private/var/at",
    "/private/var/audit",
    "/private/var/backups",
    "/private/var/boot",
    "/private/var/containers",
    "/private/var/db",
    "/private/var/install",
    "/private/var/lib",
    "/private/var/ma",
    "/private/var/mail",
    "/private/var/MobileSoftwareUpdate",
    "/private/var/msgs",
    "/private/var/netboot",
    "/private/var/networkd",
    "/private/var/protected",
    "/private/var/root",
    "/private/var/rpc",
    "/private/var/run",
    "/private/var/select",
    "/private/var/sntpd",
    "/private/var/spool",
    "/private/var/vm",
    "/private/var/yp",
    "/Applications/Safari.app",
    "/Library/Apple",
    "/Library/Application Support/com.apple.TCC",
    "/Library/CoreAnalytics",
    "/Library/DriverExtensions",
    "/Library/Extensions",
    "/Library/Filesystems",
    "/Library/Frameworks",
    "/Library/GPUBundles",
    "/Library/KernelCollections",
    "/Library/Keychains",
    "/Library/MessageTracer",
    "/Library/OpenDirectory",
    "/Library/Preferences/SystemConfiguration",
    "/Library/PrivilegedHelperTools",
    "/Library/Security",
    "/Library/StagedDriverExtensions",
    "/Library/StagedExtensions",
    "/Library/SystemExtensions",
    "/Library/Updates",
    "/Library/User Template",
];

/// System-wide directories whose deletion as a root is forbidden (though scoped children may exist).
#[cfg(target_os = "macos")]
const SYSTEM_ROOT_PROTECTED: &[&str] = &[
    "/",
    "/Applications",
    "/Library",
    "/Library/Application Support",
    "/Library/Caches",
    "/Library/Developer",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/Logs",
    "/Library/Preferences",
    "/Users",
    "/Volumes",
    "/opt",
    "/pkg",
    "/private",
    "/private/tmp",
    "/private/var",
    "/private/var/folders",
    "/private/var/log",
    "/usr",
    "/usr/local",
];

/// User-home relative subtrees that MUST NEVER be deleted by `open-clean-up` under any mode.
#[cfg(target_os = "macos")]
const USER_SUBTREE_BLOCKED_REL: &[&str] = &[
    // Credentials, keys, tokens, wallets, executables
    "Library/Keychains",
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
    ".gcloud",
    ".config/gh",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".cargo/bin",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".local/bin",
    ".password-store",
    ".1password",
    "Library/Finance",
    "Library/FinanceBackup",
    "Library/Passes",
    // Core Apple & user databases inside ~/Library
    "Library/Mail",
    "Library/Messages",
    "Library/Photos",
    "Library/Safari",
    "Library/SafariSafeBrowsing",
    "Library/Calendars",
    "Library/Contacts",
    "Library/Reminders",
    "Library/Shortcuts",
    "Library/Stickers",
    "Library/Accounts",
    "Library/IdentityServices",
    "Library/HomeKit",
    "Library/homeenergyd",
    "Library/LockdownMode",
    "Library/SyncedPreferences",
    "Library/Cookies",
    "Library/HTTPStorages",
    "Library/WebKit",
    "Library/Biome",
    "Library/ContainerManager",
    "Library/Daemon Containers",
    "Library/Application Scripts",
    "Library/Autosave Information",
    "Library/Fonts",
    "Library/FontCollections",
    "Library/Dictionaries",
    "Library/Spelling",
    "Library/Keyboard",
    "Library/KeyboardServices",
    "Library/Accessibility",
    "Library/Suggestions",
    "Library/Metadata/CoreSpotlight",
    "Library/Application Support/com.apple.TCC",
    "Library/Application Support/AddressBook",
    "Library/Application Support/MobileSync",
    "Library/Application Support/CloudDocs",
    "Library/Application Support/Knowledge",
    "Library/Application Support/Dock",
    "Library/Application Support/CallHistoryDB",
    "Library/Application Support/CallHistoryTransactions",
    // Cloud sync roots (FileProvider / iCloud Drive / third-party cloud)
    "Library/CloudStorage",
    "Library/Mobile Documents",
    "Library/Private Documents",
    "Dropbox",
    "OneDrive",
    "Google Drive",
    // Photos Library bundle
    "Pictures/Photos Library.photoslibrary",
    // Shell dotfiles & VCS configs
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".gitconfig",
    ".gitignore_global",
    ".vimrc",
    ".tmux.conf",
    // open-clean-up's own config, state, and audit/restore journals
    ".config/open-clean-up",
    ".local/state/open-clean-up",
    "Library/Application Support/open-clean-up",
];

/// User-home relative root directories whose own inode must NEVER be deleted
/// (safe descendants may be cleaned only under matching allowlist/delete scopes).
#[cfg(target_os = "macos")]
const USER_ROOT_PROTECTED_REL: &[&str] = &[
    "",
    "Applications",
    "Library",
    "Library/Application Support",
    "Library/Caches",
    "Library/Containers",
    "Library/Developer",
    "Library/Developer/Xcode",
    "Library/Group Containers",
    "Library/GroupContainersAlias",
    "Library/LaunchAgents",
    "Library/Logs",
    "Library/Preferences",
    "Library/Saved Application State",
    ".Trash",
    ".cache",
    ".cargo",
    ".config",
    ".local",
    ".local/state",
    "go",
    "go/pkg",
];

/// User content roots blocked from automated cleanup tiers; only inspectable/deletable
/// per-item under `DeleteScope::UserExplicitFile` (and the root folder itself is never deletable).
const USER_CONTENT_ROOTS_REL: &[&str] = &[
    "Desktop",
    "Documents",
    "Downloads",
    "Pictures",
    "Movies",
    "Music",
    "Videos",
    "Public",
];

#[cfg(target_os = "linux")]
const SYSTEM_SUBTREE_BLOCKED: &[&str] = &[
    "/bin",
    "/boot",
    "/dev",
    "/etc",
    "/lib",
    "/lib32",
    "/lib64",
    "/libx32",
    "/proc",
    "/root",
    "/run",
    "/sbin",
    "/sys",
    "/usr/bin",
    "/usr/include",
    "/usr/lib",
    "/usr/lib32",
    "/usr/lib64",
    "/usr/libexec",
    "/usr/local/bin",
    "/usr/local/lib",
    "/usr/local/sbin",
    "/usr/sbin",
    "/usr/share",
    "/usr/src",
    "/var/backups",
    "/var/db",
    "/var/lib",
    "/var/local",
    "/var/lock",
    "/var/mail",
    "/var/opt",
    "/var/run",
    "/var/spool",
    "/snap",
];

#[cfg(target_os = "linux")]
const SYSTEM_ROOT_PROTECTED: &[&str] = &[
    "/",
    "/home",
    "/opt",
    "/srv",
    "/tmp",
    "/usr",
    "/usr/local",
    "/var",
    "/var/cache",
    "/var/log",
    "/var/tmp",
    "/mnt",
    "/media",
];

#[cfg(target_os = "linux")]
const USER_SUBTREE_BLOCKED_REL: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
    ".gcloud",
    ".config/gh",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".cargo/bin",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".local/bin",
    ".local/share/keyrings",
    ".password-store",
    ".1password",
    ".mozilla/firefox",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".zshrc",
    ".gitconfig",
    ".gitignore_global",
    ".vimrc",
    ".tmux.conf",
    ".config/open-clean-up",
    ".local/state/open-clean-up",
    "Dropbox",
    "OneDrive",
    "Google Drive",
];

#[cfg(target_os = "linux")]
const USER_ROOT_PROTECTED_REL: &[&str] = &[
    "",
    ".cache",
    ".cargo",
    ".config",
    ".local",
    ".local/share",
    ".local/share/Trash",
    ".local/share/Trash/files",
    ".local/state",
    ".var",
    ".var/app",
    "go",
    "go/pkg",
];

#[cfg(windows)]
const SYSTEM_SUBTREE_BLOCKED: &[&str] = &[
    r"C:\Windows\System32",
    r"C:\Windows\SysWOW64",
    r"C:\Windows\WinSxS",
    r"C:\Windows\Boot",
    r"C:\Windows\Fonts",
    r"C:\Windows\INF",
    r"C:\Windows\Installer",
    r"C:\Windows\Security",
    r"C:\Windows\SystemApps",
    r"C:\Windows\SystemResources",
    r"C:\Program Files\Windows Defender",
    r"C:\Program Files\WindowsApps",
    r"C:\ProgramData\Microsoft\Crypto",
    r"C:\ProgramData\Microsoft\Protect",
    r"C:\System Volume Information",
    r"C:\Recovery",
    r"C:\$Recycle.Bin",
    r"C:\PerfLogs",
];

#[cfg(windows)]
const SYSTEM_ROOT_PROTECTED: &[&str] = &[
    r"C:\",
    r"C:\Windows",
    r"C:\Windows\Temp",
    r"C:\Program Files",
    r"C:\Program Files (x86)",
    r"C:\ProgramData",
    r"C:\Users",
];

#[cfg(windows)]
const USER_SUBTREE_BLOCKED_REL: &[&str] = &[
    ".ssh",
    ".gnupg",
    ".aws",
    ".kube",
    ".azure",
    ".gcloud",
    ".docker/config.json",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".cargo/bin",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gitconfig",
    "AppData/Roaming/Microsoft/Credentials",
    "AppData/Roaming/Microsoft/Crypto",
    "AppData/Roaming/Microsoft/Protect",
    "AppData/Roaming/Microsoft/Vault",
    "AppData/Local/Microsoft/Credentials",
    "AppData/Local/Microsoft/Vault",
    "AppData/Roaming/open-clean-up",
    "AppData/Local/open-clean-up",
    "OneDrive",
    "Dropbox",
    "Google Drive",
    "NTUSER.DAT",
];

#[cfg(windows)]
const USER_ROOT_PROTECTED_REL: &[&str] = &[
    "",
    "AppData",
    "AppData/Local",
    "AppData/Local/Temp",
    "AppData/LocalLow",
    "AppData/Roaming",
    ".cache",
    ".cargo",
    ".config",
    ".nuget",
    "go",
    "go/pkg",
];

/// Directories that hold mixed user/app state and MUST NOT be anchored under bulk cache/temp scopes.
#[cfg(target_os = "macos")]
const MIXED_STATE_ANCHOR_RESTRICTED_SYSTEM: &[&str] = &[
    "/Library/Application Support",
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/Preferences",
];
#[cfg(not(target_os = "macos"))]
const MIXED_STATE_ANCHOR_RESTRICTED_SYSTEM: &[&str] = &[];

#[cfg(target_os = "macos")]
const MIXED_STATE_ANCHOR_RESTRICTED_USER_REL: &[&str] = &[
    "Library/Application Support",
    "Library/Containers",
    "Library/Group Containers",
    "Library/GroupContainersAlias",
    "Library/LaunchAgents",
    "Library/Preferences",
];
#[cfg(target_os = "linux")]
const MIXED_STATE_ANCHOR_RESTRICTED_USER_REL: &[&str] = &[".config", ".local/share"];
#[cfg(windows)]
const MIXED_STATE_ANCHOR_RESTRICTED_USER_REL: &[&str] = &["AppData/Roaming", "AppData/Local"];

/// Directories in which Apple-owned entries (`com.apple.*`, `group.com.apple.*`,
/// `.GlobalPreferences*`, `loginwindow*`) are hard-blocked.
#[cfg(target_os = "macos")]
const APPLE_PREFIX_GUARDED_SYSTEM: &[&str] = &[
    "/Library/LaunchAgents",
    "/Library/LaunchDaemons",
    "/Library/Preferences",
];
#[cfg(not(target_os = "macos"))]
const APPLE_PREFIX_GUARDED_SYSTEM: &[&str] = &[];

#[cfg(target_os = "macos")]
const APPLE_PREFIX_GUARDED_USER_REL: &[&str] = &[
    "Library/LaunchAgents",
    "Library/Preferences",
    "Library/Containers",
    "Library/Group Containers",
    "Library/GroupContainersAlias",
];
#[cfg(not(target_os = "macos"))]
const APPLE_PREFIX_GUARDED_USER_REL: &[&str] = &[];

impl HardDenylist {
    /// Build the immutable denylist anchored to `home`, optional Darwin temp/cache dirs,
    /// and append-only user `extra_protected` paths.
    pub fn build(
        home: &Path,
        darwin_temp_dir: Option<&Path>,
        darwin_cache_dir: Option<&Path>,
        extra_protected: &[PathBuf],
    ) -> Self {
        let mut subtree_blocked = Vec::new();
        let mut root_protected = Vec::new();
        let mut user_content_roots = Vec::new();
        let mut apple_prefix_guarded_dirs = Vec::new();
        let mut mixed_state_anchors = Vec::new();
        let mut pin_subtree_paths = Vec::new();
        let mut pin_root_paths = Vec::new();

        for &p in SYSTEM_SUBTREE_BLOCKED {
            let pb = PathBuf::from(p);
            subtree_blocked.push(normalize_policy_key(&pb));
            pin_subtree_paths.push(pb);
        }

        for &p in SYSTEM_ROOT_PROTECTED {
            let pb = PathBuf::from(p);
            root_protected.push(normalize_policy_key(&pb));
            pin_root_paths.push(pb);
        }

        for &rel in USER_SUBTREE_BLOCKED_REL {
            let pb = home.join(rel);
            subtree_blocked.push(normalize_policy_key(&pb));
            pin_subtree_paths.push(pb);
        }

        for &rel in USER_ROOT_PROTECTED_REL {
            let pb = if rel.is_empty() {
                home.to_path_buf()
            } else {
                home.join(rel)
            };
            root_protected.push(normalize_policy_key(&pb));
            pin_root_paths.push(pb);
        }

        if let Some(tmp) = darwin_temp_dir {
            root_protected.push(normalize_policy_key(tmp));
            pin_root_paths.push(tmp.to_path_buf());
        }
        if let Some(cache) = darwin_cache_dir {
            root_protected.push(normalize_policy_key(cache));
            pin_root_paths.push(cache.to_path_buf());
        }

        for &rel in USER_CONTENT_ROOTS_REL {
            let pb = home.join(rel);
            let key = normalize_policy_key(&pb);
            user_content_roots.push(key.clone());
            // The content root directory itself (e.g. `~/Desktop`) can NEVER be deleted even in UserExplicitFile.
            root_protected.push(key);
            pin_root_paths.push(pb);
        }

        for &p in APPLE_PREFIX_GUARDED_SYSTEM {
            apple_prefix_guarded_dirs.push(normalize_policy_key(Path::new(p)));
        }
        for &rel in APPLE_PREFIX_GUARDED_USER_REL {
            apple_prefix_guarded_dirs.push(normalize_policy_key(&home.join(rel)));
        }
        for &p in MIXED_STATE_ANCHOR_RESTRICTED_SYSTEM {
            mixed_state_anchors.push(normalize_policy_key(Path::new(p)));
        }
        for &rel in MIXED_STATE_ANCHOR_RESTRICTED_USER_REL {
            mixed_state_anchors.push(normalize_policy_key(&home.join(rel)));
        }

        // Append-only user protections — cannot remove or weaken anything above.
        for extra in extra_protected {
            subtree_blocked.push(normalize_policy_key(extra));
            pin_subtree_paths.push(extra.clone());
        }

        // Narrow explicit cache exceptions inside protected Apple containers.
        let allowlist_exceptions = vec![
            AllowlistException {
                key: normalize_policy_key(
                    &home.join("Library/Containers/com.apple.mail/Data/Library/Mail Downloads"),
                ),
                allowed_delete_scopes: &[DeleteScope::AutomatedJunk, DeleteScope::UserExplicitFile],
                allowed_root_scopes: &[AllowlistScope::CacheOrLog],
            },
            AllowlistException {
                key: normalize_policy_key(
                    &home.join(
                        "Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari",
                    ),
                ),
                allowed_delete_scopes: &[DeleteScope::BrowserCache, DeleteScope::AutomatedJunk],
                allowed_root_scopes: &[AllowlistScope::BrowserCache, AllowlistScope::CacheOrLog],
            },
        ];

        Self {
            subtree_blocked,
            root_protected,
            user_content_roots,
            apple_prefix_guarded_dirs,
            mixed_state_anchors,
            allowlist_exceptions,
            pin_subtree_paths,
            pin_root_paths,
        }
    }

    /// Paths whose existing `(real_dev, ino)` should be pinned as subtree-blocked in `SafetyGate`.
    pub fn pin_subtree_paths(&self) -> &[PathBuf] {
        &self.pin_subtree_paths
    }

    /// Paths whose existing `(real_dev, ino)` should be pinned as root-only protected in `SafetyGate`.
    pub fn pin_root_paths(&self) -> &[PathBuf] {
        &self.pin_root_paths
    }

    /// Validate whether `canonical` may be opened as a `VerifiedRootDir` anchor under `scope`.
    ///
    /// `RootProtected` directories (like `~/Library/Caches` or `/Applications`) MAY be opened as
    /// anchor roots so safe children beneath them can be scanned/deleted, whereas `SubtreeBlocked`
    /// directories (like `/System`, `~/Library/Keychains`, `~/.ssh`, `~/Library/CloudStorage`)
    /// MUST NEVER be opened as anchors.
    pub fn check_anchor_root(
        &self,
        canonical: &CanonicalPath,
        scope: AllowlistScope,
    ) -> Result<(), DenylistHit> {
        let key = canonical.policy_key();

        // 1. System/user immutable subtrees (including append-only user `extra_protected`)
        //    ALWAYS win and are NEVER valid anchor roots, even inside allowlist exceptions.
        for blocked in &self.subtree_blocked {
            if is_same_or_descendant(key, blocked) {
                return Err(DenylistHit::SubtreeBlocked(blocked.clone()));
            }
        }

        // 2. Narrow allowlist exceptions (e.g. Mail Downloads / Safari container cache) override
        //    `apple_prefix_guarded_dirs` once `subtree_blocked` has passed.
        if self.matches_root_exception(key, scope) {
            return Ok(());
        }

        // 3. `/Volumes/<vol>/.Trashes/<uid>` is permitted ONLY under `AllowlistScope::TrashRoot`.
        if scope == AllowlistScope::TrashRoot && is_volume_trash_path(key) {
            return Ok(());
        }

        // 4. `/Volumes` outside `TrashRoot` is blocked for automated anchors.
        if scope != AllowlistScope::UserAnalysisRoot && is_same_or_descendant(key, "/volumes") {
            return Err(DenylistHit::SubtreeBlocked("/volumes".to_string()));
        }

        // 5. Apple-owned entries inside guarded dirs (e.g. `~/Library/Containers/com.apple.*`)
        //    cannot be opened as anchors unless matched by an explicit allowlist exception above.
        if let Some(hit) = self.check_apple_prefix_guard(key) {
            return Err(hit);
        }

        // 6. Mixed user/app state directories (e.g. `~/Library/Application Support`, `~/Library/Preferences`)
        //    cannot be anchored directly under bulk cache/temp scopes.
        if matches!(scope, AllowlistScope::CacheOrLog | AllowlistScope::TempDir)
            && self.mixed_state_anchors.iter().any(|m| key == m)
        {
            return Err(DenylistHit::RootProtected(key.to_string()));
        }

        // 7. User content directories (`~/Desktop`, `~/Documents`, etc.) may ONLY be anchored
        //    under `AllowlistScope::UserAnalysisRoot`.
        if scope != AllowlistScope::UserAnalysisRoot {
            for content_root in &self.user_content_roots {
                if is_same_or_descendant(key, content_root) {
                    return Err(DenylistHit::UserContentAutomatedBlocked(
                        content_root.clone(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Validate whether `canonical` may be authorized as a deletion target under `(scope, tier)`.
    pub fn check_delete_target(
        &self,
        canonical: &CanonicalPath,
        scope: DeleteScope,
        tier: SafetyTier,
    ) -> Result<(), DenylistHit> {
        let key = canonical.policy_key();

        // 1. Protected root directories themselves can NEVER be deleted (even if an allowlist
        //    exception allows deleting strict descendants beneath them).
        for root in &self.root_protected {
            if key == root {
                return Err(DenylistHit::RootProtected(root.clone()));
            }
        }

        // 2. Immutable subtree blocks (SSV, SIP, Keychains, `.ssh`, Mail, Messages, CloudStorage,
        //    open-clean-up state/config, and append-only user `extra_protected`) ALWAYS win.
        for blocked in &self.subtree_blocked {
            if is_same_or_descendant(key, blocked) {
                return Err(DenylistHit::SubtreeBlocked(blocked.clone()));
            }
        }

        // 3. Narrow allowlist exceptions allow deleting STRICT descendants beneath the exception
        //    root (overriding only `apple_prefix_guarded_dirs`, never `subtree_blocked`).
        if self.matches_delete_exception(key, scope) {
            return Ok(());
        }

        // 4. Volume Trash bins (`/Volumes/<vol>/.Trashes/<uid>/...`) allowed only in `TrashBin`.
        if scope == DeleteScope::TrashBin && is_strict_volume_trash_child(key) {
            return Ok(());
        }

        // 5. `/Volumes` is blocked unless explicit user selection (`UserExplicitFile`) or Trash.
        if scope != DeleteScope::UserExplicitFile && is_same_or_descendant(key, "/volumes") {
            return Err(DenylistHit::SubtreeBlocked("/volumes".to_string()));
        }

        // 6. Apple-owned entries inside Preferences / Containers / Group Containers / LaunchAgents.
        if let Some(hit) = self.check_apple_prefix_guard(key) {
            return Err(hit);
        }

        // 7. User content roots (`~/Desktop`, `~/Documents`, `~/Downloads`, etc.) are strictly
        //    blocked from automated cleanup scopes and Safe/Moderate tiers.
        if scope != DeleteScope::UserExplicitFile || tier != SafetyTier::Risky {
            for content_root in &self.user_content_roots {
                if is_same_or_descendant(key, content_root) {
                    return Err(DenylistHit::UserContentAutomatedBlocked(
                        content_root.clone(),
                    ));
                }
            }
        }

        Ok(())
    }

    /// Validate whether `canonical` is a safe destination for restoring a previously trashed item.
    /// Blocks restoring into any `subtree_blocked` path (SSV, SIP, `.ssh`, Keychains, `extra_protected`,
    /// etc.), any `root_protected` directory itself, or any Apple-owned guarded entry outside
    /// narrow cache allowlist exceptions.
    pub fn check_restore_target(&self, canonical: &CanonicalPath) -> Result<(), DenylistHit> {
        let key = canonical.policy_key();

        for root in &self.root_protected {
            if key == root {
                return Err(DenylistHit::RootProtected(root.clone()));
            }
        }
        for blocked in &self.subtree_blocked {
            if is_same_or_descendant(key, blocked) {
                return Err(DenylistHit::SubtreeBlocked(blocked.clone()));
            }
        }
        if self
            .allowlist_exceptions
            .iter()
            .any(|ex| is_strict_descendant(key, &ex.key))
        {
            return Ok(());
        }
        if let Some(hit) = self.check_apple_prefix_guard(key) {
            return Err(hit);
        }
        Ok(())
    }

    /// Quick subtree check used by directory scanners to prune blocked subtrees before descent.
    pub fn is_subtree_blocked(&self, canonical: &CanonicalPath) -> bool {
        let key = canonical.policy_key();
        // Immutable & user `extra_protected` subtrees ALWAYS prune (even beneath an allowlist exception).
        self.subtree_blocked
            .iter()
            .any(|b| is_same_or_descendant(key, b))
    }

    /// Return `true` **only** when `canon` itself is not blocked AND no entry in
    /// `subtree_blocked` (including append-only user `extra_protected`), `root_protected`,
    /// `apple_prefix_guarded_dirs`, `allowlist_exceptions`, or `user_content_roots` equals
    /// or is a descendant of `canon`.
    ///
    /// When `true`, scanning strictly beneath `canon` cannot encounter any denylist-blocked
    /// descendant (callers still enforce `real_dev`, `mount_status`, BSD/ext flags, and pinned
    /// subtree inodes).
    pub fn subtree_has_no_blocked_descendants(&self, canon: &CanonicalPath) -> bool {
        let key = canon.policy_key();

        if is_same_or_descendant(key, "/volumes") {
            return false;
        }
        if self.check_apple_prefix_guard(key).is_some() {
            return false;
        }
        if self
            .subtree_blocked
            .iter()
            .any(|b| is_same_or_descendant(key, b) || is_same_or_descendant(b, key))
        {
            return false;
        }
        if self
            .root_protected
            .iter()
            .any(|r| is_same_or_descendant(r, key))
        {
            return false;
        }
        if self
            .apple_prefix_guarded_dirs
            .iter()
            .any(|g| is_same_or_descendant(g, key))
        {
            return false;
        }
        if self
            .allowlist_exceptions
            .iter()
            .any(|ex| is_same_or_descendant(&ex.key, key))
        {
            return false;
        }
        if self
            .user_content_roots
            .iter()
            .any(|u| is_same_or_descendant(key, u) || is_same_or_descendant(u, key))
        {
            return false;
        }

        true
    }

    fn matches_root_exception(&self, key: &str, scope: AllowlistScope) -> bool {
        self.allowlist_exceptions.iter().any(|ex| {
            ex.allowed_root_scopes.contains(&scope) && is_same_or_descendant(key, &ex.key)
        })
    }

    fn matches_delete_exception(&self, key: &str, scope: DeleteScope) -> bool {
        self.allowlist_exceptions.iter().any(|ex| {
            ex.allowed_delete_scopes.contains(&scope) && is_strict_descendant(key, &ex.key)
        })
    }

    fn check_apple_prefix_guard(&self, key: &str) -> Option<DenylistHit> {
        for guarded_dir in &self.apple_prefix_guarded_dirs {
            if is_strict_descendant(key, guarded_dir) {
                let rel = &key[guarded_dir.len() + 1..];
                let first_seg = rel.split('/').next().unwrap_or("");
                if is_protected_apple_entry_name(first_seg) {
                    return Some(DenylistHit::AppleOwnedEntryBlocked(format!(
                        "{guarded_dir}/{first_seg}"
                    )));
                }
                // Also guard `Preferences/ByHost/com.apple.*` and `Preferences/ByHost/.GlobalPreferences.*`.
                if first_seg == "byhost"
                    && let Some(second_seg) = rel.split('/').nth(1)
                    && is_protected_apple_entry_name(second_seg)
                {
                    return Some(DenylistHit::AppleOwnedEntryBlocked(format!(
                        "{guarded_dir}/byhost/{second_seg}"
                    )));
                }
            }
        }
        None
    }
}

fn is_protected_apple_entry_name(norm_seg: &str) -> bool {
    if norm_seg.starts_with("com.apple.")
        || norm_seg.starts_with("group.com.apple.")
        || norm_seg.starts_with("systemgroup.com.apple.")
        || norm_seg.starts_with(".globalpreferences")
        || norm_seg.starts_with("loginwindow")
    {
        return true;
    }
    // Also protect Apple Team-ID-prefixed containers (e.g. `74J34U3R6X.com.apple.iWork`,
    // `243LU875E5.groups.com.apple.podcasts`).
    if let Some((prefix, rest)) = norm_seg.split_once('.')
        && prefix.len() == 10
        && prefix.bytes().all(|b| b.is_ascii_alphanumeric())
        && (rest.starts_with("com.apple.") || rest.starts_with("groups.com.apple."))
    {
        return true;
    }
    false
}

/// Match `/volumes/<vol>/.trashes/<uid>` or descendants beneath it.
fn is_volume_trash_path(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("/volumes/") else {
        return false;
    };
    let mut segs = rest.split('/');
    let Some(vol) = segs.next() else { return false };
    if vol.is_empty() {
        return false;
    }
    let Some(trashes) = segs.next() else {
        return false;
    };
    if trashes != ".trashes" {
        return false;
    }
    let Some(uid_seg) = segs.next() else {
        return false;
    };
    !uid_seg.is_empty() && uid_seg.bytes().all(|b| b.is_ascii_digit())
}

/// Match strictly beneath `/volumes/<vol>/.trashes/<uid>/<item...>`.
fn is_strict_volume_trash_child(key: &str) -> bool {
    let Some(rest) = key.strip_prefix("/volumes/") else {
        return false;
    };
    let mut segs = rest.split('/');
    let (Some(vol), Some(trashes), Some(uid_seg), Some(item)) =
        (segs.next(), segs.next(), segs.next(), segs.next())
    else {
        return false;
    };
    !vol.is_empty()
        && trashes == ".trashes"
        && !uid_seg.is_empty()
        && uid_seg.bytes().all(|b| b.is_ascii_digit())
        && !item.is_empty()
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    fn test_denylist() -> HardDenylist {
        HardDenylist::build(
            Path::new("/Users/tester"),
            Some(Path::new("/private/var/folders/xx/yy/T")),
            Some(Path::new("/private/var/folders/xx/yy/C")),
            &[PathBuf::from("/Users/tester/Straße")],
        )
    }

    fn fake_canonical(p: &str) -> CanonicalPath {
        CanonicalPath::from_test_path(PathBuf::from(p))
    }

    #[test]
    fn blocks_critical_system_and_user_paths() {
        let dl = test_denylist();
        for p in [
            "/System/Library/CoreServices/Finder.app",
            "/System/Volumes/Data/Users/tester/.ssh/id_ed25519",
            "/Users/tester/LIBRARY/KEYCHAINS/login.keychain-db",
            "/Users/tester/Library/HTTPStorages/com.foo",
            "/Users/tester/Library/ContainerManager/meta",
            "/Users/tester/Library/CloudStorage/GoogleDrive/doc.pdf",
            "/Users/tester/Library/Mobile Documents/com~apple~CloudDocs/a.txt",
            "/Users/tester/.zshrc",
            "/Users/tester/.cargo/bin/cargo",
            "/Users/tester/.config/open-clean-up/config.toml",
            "/Users/tester/Library/Application Support/open-clean-up/audit/1.jsonl",
            "/Users/tester/STRASSE/secret.txt",
            "/Users/tester/Library/Preferences/com.apple.finder.plist",
            "/Users/tester/Library/Preferences/systemgroup.com.apple.icloud.searchpartyd.sharedsettings.plist",
            "/Users/tester/Library/Preferences/group.com.apple.mail.plist",
            "/Users/tester/Library/Group Containers/243LU875E5.groups.com.apple.podcasts",
            "/Users/tester/Library/Group Containers/74J34U3R6X.com.apple.iWork",
            "/Users/tester/Library/Containers/com.apple.Notes/Data/db",
            "/Applications/Safari.app",
        ] {
            assert!(
                dl.check_delete_target(
                    &fake_canonical(p),
                    DeleteScope::AutomatedJunk,
                    SafetyTier::Safe,
                )
                .is_err(),
                "expected {p} to be blocked"
            );
        }
    }

    #[test]
    fn permits_safe_caches_and_narrow_exceptions() {
        let dl = test_denylist();
        // Safe cache child allowed; cache root itself blocked.
        assert!(
            dl.check_delete_target(
                &fake_canonical("/Users/tester/Library/Caches/com.example.app"),
                DeleteScope::AutomatedJunk,
                SafetyTier::Safe,
            )
            .is_ok()
        );
        assert!(
            dl.check_delete_target(
                &fake_canonical("/Users/tester/Library/Caches"),
                DeleteScope::AutomatedJunk,
                SafetyTier::Safe,
            )
            .is_err()
        );

        // Narrow Mail Downloads & Safari cache exceptions allow children but not the container root.
        assert!(
            dl.check_delete_target(
                &fake_canonical(
                    "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/att.pdf"
                ),
                DeleteScope::AutomatedJunk,
                SafetyTier::Safe,
            )
            .is_ok()
        );
        assert!(
            dl.check_delete_target(
                &fake_canonical(
                    "/Users/tester/Library/Containers/com.apple.Safari/Data/Library/Caches/com.apple.Safari/Cache.db"
                ),
                DeleteScope::BrowserCache,
                SafetyTier::Moderate,
            )
            .is_ok()
        );
    }

    #[test]
    fn subtree_has_no_blocked_descendants_covers_edge_cases() {
        let extra = PathBuf::from("/Users/tester/Library/Caches/com.has.protected/keep");
        let extra_unicode = PathBuf::from("/Users/tester/Library/Caches/com.uni/caf\u{00e9}");
        let dl = HardDenylist::build(
            Path::new("/Users/tester"),
            Some(Path::new("/private/var/folders/xx/yy/T")),
            Some(Path::new("/private/var/folders/xx/yy/C")),
            &[extra, extra_unicode],
        );

        // Must return `false` for protected roots, ancestors of blocked paths, Apple-guarded dirs,
        // allowlist exceptions, user content dirs, `/Volumes`, and dirs containing `extra_protected`.
        for must_be_false in [
            "/",
            "/Users",
            "/Users/tester",
            "/Users/tester/Library",
            "/Users/tester/Library/Caches",
            "/Users/tester/Library/Containers",
            "/Users/tester/Library/Containers/com.apple.Notes",
            "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads",
            "/Users/tester/Library/Group Containers",
            "/Users/tester/Library/Preferences",
            "/Users/tester/Library/Application Support",
            "/Users/tester/Library/Keychains",
            "/Users/tester/Desktop",
            "/Users/tester/Desktop/subdir",
            "/Users/tester/.cargo",
            "/Users/tester/.config",
            "/Volumes/External/cache",
            "/Users/tester/Library/Caches/com.has.protected",
            "/Users/tester/Library/Caches/com.has.protected/keep",
            "/Users/tester/Library/Caches/com.has.protected/keep/deep",
            "/Users/tester/Library/Caches/com.uni",
            "/Users/tester/Library/Caches/com.uni/cafe\u{0301}",
        ] {
            assert!(
                !dl.subtree_has_no_blocked_descendants(&fake_canonical(must_be_false)),
                "expected subtree_has_no_blocked_descendants == false for {must_be_false}"
            );
        }

        // Must return `true` for clean third-party / dev cache subtrees with no blocked descendants.
        for must_be_true in [
            "/Users/tester/Library/Caches/com.example.foo",
            "/Users/tester/Library/Caches/com.has.protected2",
            "/Users/tester/.bun/install/cache",
            "/Users/tester/Library/Developer/Xcode/DerivedData",
            "/Users/tester/.cargo/registry/cache",
            "/Users/tester/Library/Caches/go-build",
        ] {
            assert!(
                dl.subtree_has_no_blocked_descendants(&fake_canonical(must_be_true)),
                "expected subtree_has_no_blocked_descendants == true for {must_be_true}"
            );
        }
    }

    #[test]
    fn extra_protected_overrides_allowlist_exceptions() {
        let protected_att = PathBuf::from(
            "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/keep",
        );
        let dl = HardDenylist::build(
            Path::new("/Users/tester"),
            None,
            None,
            std::slice::from_ref(&protected_att),
        );
        let kept_dir = fake_canonical(protected_att.to_str().unwrap());
        let kept_file = fake_canonical(
            "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/keep/tax.pdf",
        );
        let other_file = fake_canonical(
            "/Users/tester/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/temp.pdf",
        );

        assert!(dl.is_subtree_blocked(&kept_dir));
        assert!(dl.is_subtree_blocked(&kept_file));
        assert!(!dl.is_subtree_blocked(&other_file));
        assert!(dl.check_anchor_root(&kept_dir, AllowlistScope::CacheOrLog).is_err());
        assert!(
            dl.check_delete_target(&kept_file, DeleteScope::AutomatedJunk, SafetyTier::Safe)
                .is_err()
        );
        assert!(
            dl.check_delete_target(&other_file, DeleteScope::AutomatedJunk, SafetyTier::Safe)
                .is_ok()
        );
    }

    #[test]
    fn user_content_blocked_for_automated_but_allowed_for_explicit_risky() {
        let dl = test_denylist();
        let file = fake_canonical("/Users/tester/Downloads/big.iso");
        assert!(
            dl.check_delete_target(&file, DeleteScope::AutomatedJunk, SafetyTier::Safe)
                .is_err()
        );
        assert!(
            dl.check_delete_target(&file, DeleteScope::UserExplicitFile, SafetyTier::Risky)
                .is_ok()
        );
        // Deleting ~/Downloads itself is ALWAYS blocked.
        assert!(
            dl.check_delete_target(
                &fake_canonical("/Users/tester/Downloads"),
                DeleteScope::UserExplicitFile,
                SafetyTier::Risky,
            )
            .is_err()
        );
    }
}

#[cfg(all(test, target_os = "linux"))]
mod linux_tests {
    use super::*;

    #[test]
    fn blocks_critical_linux_paths_and_allows_safe_cache_child() {
        let dl = HardDenylist::build(Path::new("/home/tester"), None, None, &[]);
        for blocked in [
            "/etc/passwd",
            "/usr/bin/ls",
            "/home/tester/.ssh/id_ed25519",
            "/home/tester/.local/share/keyrings/login.keyring",
            "/home/tester/.config/open-clean-up/config.toml",
        ] {
            let cp = CanonicalPath::from_test_path(PathBuf::from(blocked));
            assert!(dl.is_subtree_blocked(&cp), "expected blocked: {blocked}");
            assert!(
                dl.check_delete_target(&cp, DeleteScope::AutomatedJunk, SafetyTier::Safe)
                    .is_err(),
                "expected delete rejected: {blocked}"
            );
        }
        assert!(
            dl.check_anchor_root(
                &CanonicalPath::from_test_path(PathBuf::from("/home/tester/.config")),
                AllowlistScope::CacheOrLog,
            )
            .is_err(),
            "mixed-state ~/.config must not open under CacheOrLog"
        );
        assert!(
            dl.check_delete_target(
                &CanonicalPath::from_test_path(PathBuf::from("/home/tester/.cache/thumbnails/a")),
                DeleteScope::AutomatedJunk,
                SafetyTier::Safe,
            )
            .is_ok()
        );
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;

    #[test]
    fn blocks_critical_windows_paths_and_mixed_state_anchors() {
        let dl = HardDenylist::build(Path::new(r"C:\Users\tester"), None, None, &[]);
        for blocked in [
            r"C:\Windows\System32\cmd.exe",
            r"C:\Users\tester\AppData\Roaming\Microsoft\Credentials\cred",
            r"C:\Users\tester\.ssh\id_ed25519",
            r"C:\Users\tester\AppData\Local\open-clean-up\config.toml",
        ] {
            let cp = CanonicalPath::from_test_path(PathBuf::from(blocked));
            assert!(dl.is_subtree_blocked(&cp), "expected blocked: {blocked}");
            assert!(
                dl.check_delete_target(&cp, DeleteScope::AutomatedJunk, SafetyTier::Safe)
                    .is_err(),
                "expected delete rejected: {blocked}"
            );
        }
        assert!(
            dl.check_anchor_root(
                &CanonicalPath::from_test_path(PathBuf::from(r"C:\Users\tester\AppData\Local")),
                AllowlistScope::CacheOrLog,
            )
            .is_err(),
            "mixed-state AppData\\Local must not open under CacheOrLog"
        );
        assert!(
            dl.check_delete_target(
                &CanonicalPath::from_test_path(PathBuf::from(
                    r"C:\Users\tester\AppData\Local\pip\Cache\wheel.whl"
                )),
                DeleteScope::AutomatedJunk,
                SafetyTier::Safe,
            )
            .is_ok()
        );
    }
}
