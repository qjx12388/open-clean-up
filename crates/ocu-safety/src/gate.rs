//! Core safety gate, capability-checked root directory handle, and `DeletionPermit` typestate.
//!
//! All 12 macOS filesystem safety invariants (`I1`–`I12`) are enforced here so that downstream
//! crates (`ocu-core`, `ocu-cli`) cannot accidentally pass an unverified `PathBuf` into any
//! deletion engine.

use crate::bundle::{has_signed_bundle_ancestor, is_app_bundle_root};
use crate::denylist::{DenylistHit, HardDenylist};
use crate::normalize::{append_normalized_component, is_same_or_descendant, normalize_policy_key};
#[cfg(target_os = "macos")]
use crate::normalize::canonicalize_macos_lexical_aliases;
use crate::processes::RunningProcessSnapshot;
use ocu_sys::SysError;
use ocu_sys::bulk::{BulkEntry, ObjType};
use ocu_sys::constants::{
    EF_IS_SYNC_ROOT, PROTECTED_BSD_FLAGS, SF_DATALESS, SF_FIRMLINK, SF_IMMUTABLE, SF_RESTRICTED,
    UF_DATAVAULT, UF_IMMUTABLE,
};
use ocu_sys::fs_ops::{
    DirHandle, DirHandleRef, RealStat, current_uid, fd_getpath, fstat_fd_realdev, fstatat_realdev,
    fstatfs_info, lstat_realdev, open_dir_nofollow_any, open_evtonly_nofollow, openat_dir_beneath,
    rename_excl, unlinkat_safe, user_home_dir, volume_case_sensitive,
};
use ocu_sys::iopolicy::disable_dataless_materialization;
use ocu_sys::process::has_open_fd_for_uid;
use ocu_sys::trash::trash_item;
use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use thiserror::Error;

/// Filesystem types unconditionally rejected as cleanable anchor roots (virtual, network, FSKit, FUSE).
const DISALLOWED_FS_TYPES: &[&str] = &[
    // macOS
    "devfs", "autofs", "nfs", "smbfs", "afpfs", "webdav", "devicefs", "fdesc", "fusefs", "macfuse",
    "osxfuse", "volfs", "synthfs", "nullfs", "lofs",
    // Linux
    "proc", "sysfs", "devtmpfs", "fuse", "fuseblk", "cifs", "smb3", "nfs4", "sshfs",
    "gvfsd-fuse", "overlay", "squashfs",
    // Windows
    "remote", "cdrom",
];

/// Canonical 5-level safety classification shared across `ocu-safety`, `ocu-core`, and `ocu-cli`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SafetyTier {
    /// Regenerable caches/logs of non-running apps; eligible for Smart Scan default selection.
    Safe,
    /// Slow-to-rebuild artifacts (e.g. Go modcache, Maven repo, DeviceSupport, browser caches).
    Moderate,
    /// High-impact or user-owned artifacts (Xcode Archives, project build dirs, app leftovers,
    /// large/old files, duplicates, app uninstall); unchecked by default, explicit opt-in.
    Risky,
    /// Informational / manual guidance only; NEVER eligible for automated deletion permits.
    Manual,
    /// Hard-blocked by immutable safety invariants (Tier 0); NEVER selectable or deletable.
    Blocked,
}

/// Deletion execution strategy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteMode {
    /// Default: move item to Trash via `NSFileManager::trashItemAtURL` (never falls back to unlink).
    Trash,
    /// Explicit `--permanent`: descriptor-anchored `unlinkat_safe`.
    Permanent,
}

/// Logical operation scope describing *why* an item is being authorized for deletion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeleteScope {
    /// Automated regenerable caches, temp files, logs, build caches.
    AutomatedJunk,
    /// Browser cache directories (only when the browser is not running).
    BrowserCache,
    /// Uninstalled app leftovers (Application Support / Preferences / Containers / LaunchAgents).
    AppLeftover,
    /// Whole-bundle uninstall of a user-selected third-party `.app` (only at exact `.app` root).
    UninstallApp,
    /// User-explicitly selected file from Large/Old Files, Disk Analyzer, or Duplicate Finder.
    UserExplicitFile,
    /// Emptying user or mounted-volume Trash bins.
    TrashBin,
}

/// Category of directory anchored by a [`VerifiedRootDir`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistScope {
    /// User or developer cache/log root (`~/Library/Caches`, `DerivedData`, `~/.npm/_cacache`).
    CacheOrLog,
    /// Per-user Darwin temp dir (`$TMPDIR`) or `/private/tmp`.
    TempDir,
    /// Browser cache root.
    BrowserCache,
    /// Root scanned for uninstalled app leftovers (`~/Library/Application Support`, `Preferences`, etc.).
    AppLeftoverRoot,
    /// `/Applications` or `~/Applications` for whole-bundle third-party `.app` uninstall.
    ApplicationsDir,
    /// User content / disk analysis root (`~`, `~/Downloads`, etc.) — permits ONLY `UserExplicitFile`.
    UserAnalysisRoot,
    /// Trash bin root (`~/.Trash` or `/Volumes/<vol>/.Trashes/<uid>`).
    TrashRoot,
}

/// File object kind decoupled from low-level OS bitmasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileKind {
    Regular,
    Directory,
    Symlink,
    Other,
}

impl FileKind {
    /// Convert a Darwin `st_mode` bitfield into a [`FileKind`].
    #[inline]
    pub fn from_mode(mode: u16) -> Self {
        match mode & 0o170_000 {
            0o100_000 => Self::Regular,
            0o040_000 => Self::Directory,
            0o120_000 => Self::Symlink,
            _ => Self::Other,
        }
    }
}

impl From<ObjType> for FileKind {
    #[inline]
    fn from(value: ObjType) -> Self {
        match value {
            ObjType::Regular => Self::Regular,
            ObjType::Directory => Self::Directory,
            ObjType::Symlink => Self::Symlink,
            _ => Self::Other,
        }
    }
}

/// Structural errors when initializing [`SafetyGate`], opening a [`VerifiedRootDir`], or restoring.
#[derive(Debug, Error)]
pub enum SafetyError {
    #[error("macOS syscall error: {0}")]
    Sys(#[from] SysError),
    #[error("invalid relative path: {0}")]
    InvalidRelativePath(String),
    #[error("non-local mount rejected for {path:?} (fs={fs_type})")]
    NonLocalMount { path: PathBuf, fs_type: String },
    #[error("read-only mount rejected for {path:?}")]
    ReadOnlyMount { path: PathBuf },
    #[error("disallowed virtual/network filesystem {fs_type:?} for {path:?}")]
    DisallowedFilesystem { path: PathBuf, fs_type: String },
    #[error("Sealed System Volume (SSV) path rejected: {path:?}")]
    SealedSystemVolume { path: PathBuf },
    #[error("protected BSD flags ({flags:#x}) on root {path:?}")]
    ProtectedRootFlags { path: PathBuf, flags: u32 },
    #[error("dataless cloud directory rejected as root: {path:?}")]
    DatalessRoot { path: PathBuf },
    #[error("denylisted anchor root {path:?}: {reason}")]
    DenylistedRoot { path: PathBuf, reason: String },
    #[error("pinned protected inode rejected as anchor root: {path:?}")]
    PinnedProtectedRoot { path: PathBuf },
    #[error("signed bundle path cannot be anchored as a cleanable root: {path:?}")]
    InsideSignedBundle { path: PathBuf },
    #[error("failed to enforce process-wide dataless materialization policy (I1): {0}")]
    DatalessPolicyInitFailed(String),
    #[error("restore destination already exists (refusing overwrite under RENAME_EXCL): {0:?}")]
    RestoreTargetExists(PathBuf),
    #[error("restore blocked by safety policy: {0}")]
    RestoreBlocked(String),
    #[error("cannot determine user HOME directory")]
    HomeNotFound,
}

/// Specific invariant violation explaining why a candidate was refused a [`DeletionPermit`].
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", content = "detail", rename_all = "snake_case")]
pub enum BlockedReason {
    #[error("dataless materialization policy (I1) is not active")]
    DatalessPolicyNotEnforced,
    #[error("safety tier {0:?} is not eligible for deletion")]
    TierNotDeletable(SafetyTier),
    #[error("delete scope {delete_scope:?} is incompatible with anchor root scope {root_scope:?}")]
    ScopeMismatch {
        root_scope: AllowlistScope,
        delete_scope: DeleteScope,
    },
    #[error("target resides on the Sealed System Volume (I2)")]
    SealedSystemVolume,
    #[error("target crosses mount boundary (expected real_dev={expected_dev:#x}, actual={actual_dev:#x}) (I3)")]
    CrossMountBoundary { expected_dev: i32, actual_dev: i32 },
    #[error("target is a dataless iCloud/FileProvider stub (SF_DATALESS) (I7)")]
    DatalessCloudFile,
    #[error("target is a cloud sync root (EF_IS_SYNC_ROOT) (I7)")]
    CloudSyncRoot,
    #[error("target carries protected BSD flags ({0:#x}) (I8)")]
    ProtectedBsdFlags(u32),
    #[error("target is a symbolic link (refused by default authorize; never followed) (I6)")]
    SymlinkTarget,
    #[error("target has special non-regular file kind {0:?}")]
    SpecialFileKind(FileKind),
    #[error("target lies inside a signed macOS bundle (I9)")]
    InsideSignedBundle,
    #[error("UninstallApp scope requires an exact top-level .app bundle directory (I9)")]
    NotAppBundleRoot,
    #[error("target matches immutable hard denylist: {0} (I4)")]
    DenylistedPath(String),
    #[error("target matches pinned protected (real_dev, ino) (I4)")]
    PinnedProtectedInode,
    #[error("owning application or process is currently running: {0} (I10)")]
    RunningApplication(String),
    #[error("file is currently open by a running process (busy) (I10)")]
    FileBusyOpenFd,
    #[error("unexpected hardlink (nlink={nlink}) refused to prevent hardlink traps (I11)")]
    UnexpectedHardlink { nlink: u32 },
    #[error("duplicate pair shares identical (real_dev, ino) hardlink (I11)")]
    SameInodeHardlink,
    #[error("Trash mode ownership mismatch (expected uid={expected_uid}, actual uid={actual_uid})")]
    TrashOwnershipMismatch { expected_uid: u32, actual_uid: u32 },
    #[error("TOCTOU symlink or escape detected during pre-delete verification: {0} (I6)")]
    ToctouSymlinkOrEscape(String),
    #[error("TOCTOU metadata mismatch (dev/ino/gen/kind changed since scan) (I6)")]
    ToctouInodeMismatch,
    #[error("entry vanished before deletion")]
    EntryVanished,
    #[error("I/O error during safety verification or deletion: {0}")]
    IoFailed(String),
}

impl From<DenylistHit> for BlockedReason {
    fn from(hit: DenylistHit) -> Self {
        match hit {
            DenylistHit::SubtreeBlocked(p) => Self::DenylistedPath(format!("subtree:{p}")),
            DenylistHit::RootProtected(p) => Self::DenylistedPath(format!("root:{p}")),
            DenylistHit::UserContentAutomatedBlocked(p) => {
                Self::DenylistedPath(format!("user_content:{p}"))
            }
            DenylistHit::AppleOwnedEntryBlocked(p) => {
                Self::DenylistedPath(format!("apple_owned:{p}"))
            }
        }
    }
}

/// Strictly validated relative path beneath a [`VerifiedRootDir`].
///
/// Guarantees:
/// - Non-empty (cannot address the root directory itself).
/// - Valid UTF-8 with zero interior NUL bytes.
/// - No leading or trailing `/`, no redundant `//`, no `.`, and no `..` components.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct RelativeNoDotDot {
    inner: PathBuf,
}

impl RelativeNoDotDot {
    /// Validate and construct a [`RelativeNoDotDot`] from a relative path.
    pub fn new(path: impl AsRef<Path>) -> Result<Self, SafetyError> {
        let os = path.as_ref().as_os_str();
        let s = os.to_str().ok_or_else(|| {
            SafetyError::InvalidRelativePath(format!("non-UTF-8 relative path: {:?}", os))
        })?;
        if s.is_empty() {
            return Err(SafetyError::InvalidRelativePath(
                "empty relative path (cannot target anchor root itself)".to_string(),
            ));
        }
        if s.contains('\0') {
            return Err(SafetyError::InvalidRelativePath(
                "interior NUL byte disallowed".to_string(),
            ));
        }
        if s.starts_with('/') || s.ends_with('/') {
            return Err(SafetyError::InvalidRelativePath(format!(
                "leading/trailing slash disallowed: {:?}",
                os
            )));
        }
        #[cfg(unix)]
        if s.contains('\\') {
            return Err(SafetyError::InvalidRelativePath(format!(
                "backslash disallowed: {:?}",
                os
            )));
        }
        #[cfg(windows)]
        if s.ends_with('\\') || s.contains(':') {
            return Err(SafetyError::InvalidRelativePath(format!(
                "trailing backslash or drive/stream colon disallowed in relative path: {:?}",
                os
            )));
        }
        let segments: Vec<&str> = if cfg!(windows) {
            s.split(['/', '\\']).collect()
        } else {
            s.split('/').collect()
        };
        for seg in &segments {
            if seg.is_empty() || *seg == "." || *seg == ".." {
                return Err(SafetyError::InvalidRelativePath(format!(
                    "disallowed path segment {:?} in {:?}",
                    seg, s
                )));
            }
        }
        let normalized = if cfg!(windows) {
            segments.join("/")
        } else {
            s.to_string()
        };
        Ok(Self {
            inner: PathBuf::from(normalized),
        })
    }

    /// Construct from a single filename component (must not contain `/`, `\`, `.`, `..`, or NUL).
    pub fn single(name: impl AsRef<OsStr>) -> Result<Self, SafetyError> {
        let os = name.as_ref();
        let s = os.to_str().ok_or_else(|| {
            SafetyError::InvalidRelativePath(format!("non-UTF-8 component: {:?}", os))
        })?;
        if s.contains('/') || s.contains('\\') {
            return Err(SafetyError::InvalidRelativePath(format!(
                "single component contains path separator: {:?}",
                os
            )));
        }
        Self::new(Path::new(s))
    }

    /// Append one validated single component to form a deeper [`RelativeNoDotDot`].
    pub fn join_single(&self, name: impl AsRef<OsStr>) -> Result<Self, SafetyError> {
        let child = Self::single(name)?;
        let combined = format!(
            "{}/{}",
            self.inner.to_string_lossy(),
            child.inner.to_string_lossy()
        );
        Ok(Self {
            inner: PathBuf::from(combined),
        })
    }

    #[inline]
    pub fn as_path(&self) -> &Path {
        &self.inner
    }

    /// Return the relative parent path if depth >= 2, or `None` for a direct child of the root.
    pub fn parent(&self) -> Option<&Path> {
        self.inner.parent().filter(|p| !p.as_os_str().is_empty())
    }

    /// Return the final component name (guaranteed present by construction).
    pub fn file_name(&self) -> &OsStr {
        self.inner
            .file_name()
            .expect("RelativeNoDotDot always has a final normal component")
    }
}

impl TryFrom<String> for RelativeNoDotDot {
    type Error = SafetyError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(Path::new(&value))
    }
}

impl From<RelativeNoDotDot> for String {
    fn from(value: RelativeNoDotDot) -> Self {
        value.inner.to_string_lossy().into_owned()
    }
}

/// Kernel-canonicalized filesystem path carrying its normalized NFC + case-folded policy key.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CanonicalPath {
    path: PathBuf,
    policy_key: String,
}

impl CanonicalPath {
    /// Resolve canonical path from an already-open directory handle.
    pub fn from_open_fd(fd: DirHandleRef<'_>) -> Result<Self, SafetyError> {
        let path = fd_getpath(fd)?;
        let policy_key = normalize_policy_key(&path);
        Ok(Self { path, policy_key })
    }

    /// Open a directory refusing symlinks anywhere and resolve via OS handle path lookup.
    pub fn from_dir_path(path: &Path) -> Result<Self, SafetyError> {
        let fd = open_dir_nofollow_any(path)?;
        Self::from_open_fd(fd.as_handle())
    }

    /// Open any existing path without following a terminal symlink and resolve its canonical path.
    pub fn from_existing_path_nofollow(path: &Path) -> Result<Self, SafetyError> {
        let fd = open_evtonly_nofollow(path)?;
        Self::from_open_fd(fd.as_handle())
    }

    /// Join a validated [`RelativeNoDotDot`] onto an already-canonicalized parent path in
    /// `O(len(rel))` time without re-normalizing the parent prefix.
    pub fn join_relative(&self, rel: &RelativeNoDotDot) -> Self {
        let path = self.path.join(rel.as_path());
        let rel_str = rel
            .as_path()
            .to_str()
            .expect("RelativeNoDotDot guarantees valid UTF-8");
        let policy_key = append_canonical_rel(&self.policy_key, rel_str);
        Self { path, policy_key }
    }

    /// Join a single validated component onto an already-canonicalized parent path in
    /// `O(len(name))` time without re-normalizing the parent prefix.
    pub fn join_single(&self, name: &OsStr) -> Result<Self, SafetyError> {
        let single = RelativeNoDotDot::single(name)?;
        Ok(self.join_relative(&single))
    }

    #[inline]
    pub fn as_path(&self) -> &Path {
        &self.path
    }

    #[inline]
    pub fn policy_key(&self) -> &str {
        &self.policy_key
    }

    #[inline]
    pub fn into_path_buf(self) -> PathBuf {
        self.path
    }

    #[cfg(all(test, target_os = "macos"))]
    pub(crate) fn from_test_path(path: PathBuf) -> Self {
        let policy_key = normalize_policy_key(&path);
        Self { path, policy_key }
    }
}

/// Injectable environment roots for [`SafetyGate`], enabling isolated APFS tests alongside
/// production live-host operation.
#[derive(Debug, Clone)]
pub struct PolicyRoots {
    home: PathBuf,
    darwin_temp_dir: Option<PathBuf>,
    darwin_cache_dir: Option<PathBuf>,
    ssv_real_dev: Option<i32>,
    extra_protected: Vec<PathBuf>,
}

impl PolicyRoots {
    /// Discover roots from the live macOS host (`HOME`, `DARWIN_USER_TEMP_DIR`/`TMPDIR`,
    /// `DARWIN_USER_CACHE_DIR`, and `real_dev` of `/`).
    pub fn from_live_host(extra_protected: Vec<PathBuf>) -> Result<Self, SafetyError> {
        let home_path = user_home_dir().ok_or(SafetyError::HomeNotFound)?;
        let home = canonicalize_startup_dir(&home_path)?;

        #[cfg(target_os = "macos")]
        let (darwin_temp_dir, darwin_cache_dir, ssv_real_dev) = (
            query_getconf_dir("DARWIN_USER_TEMP_DIR")
                .or_else(|| std::env::var_os("TMPDIR").map(PathBuf::from))
                .map(|p| normalize_var_symlink_prefix(&p)),
            query_getconf_dir("DARWIN_USER_CACHE_DIR").map(|p| normalize_var_symlink_prefix(&p)),
            lstat_realdev(Path::new("/")).ok().map(|st| st.real_dev),
        );

        #[cfg(target_os = "linux")]
        let (darwin_temp_dir, darwin_cache_dir, ssv_real_dev) = (
            std::env::var_os("TMPDIR")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| Some(PathBuf::from("/tmp"))),
            std::env::var_os("XDG_CACHE_HOME")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| Some(home.join(".cache"))),
            None,
        );

        #[cfg(windows)]
        let (darwin_temp_dir, darwin_cache_dir, ssv_real_dev) = (
            std::env::var_os("TEMP")
                .or_else(|| std::env::var_os("TMP"))
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| Some(home.join("AppData/Local/Temp"))),
            std::env::var_os("LOCALAPPDATA")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| Some(home.join("AppData/Local"))),
            None,
        );

        let extra_canonical = extra_protected
            .into_iter()
            .map(|p| normalize_var_symlink_prefix(&p))
            .collect();

        Ok(Self {
            home,
            darwin_temp_dir,
            darwin_cache_dir,
            ssv_real_dev,
            extra_protected: extra_canonical,
        })
    }

    /// Construct isolated roots anchored to a test sandbox directory (zero mutations
    /// to real user/system paths; inherits live `/` SSV `real_dev` on macOS).
    pub fn for_sandbox(
        sandbox_home: impl AsRef<Path>,
        extra_protected: Vec<PathBuf>,
    ) -> Result<Self, SafetyError> {
        let home = canonicalize_startup_dir(sandbox_home.as_ref())?;
        #[cfg(target_os = "macos")]
        let ssv_real_dev = lstat_realdev(Path::new("/")).ok().map(|st| st.real_dev);
        #[cfg(not(target_os = "macos"))]
        let ssv_real_dev = None;
        let extra_canonical = extra_protected
            .into_iter()
            .map(|p| normalize_var_symlink_prefix(&p))
            .collect();

        Ok(Self {
            home,
            darwin_temp_dir: None,
            darwin_cache_dir: None,
            ssv_real_dev,
            extra_protected: extra_canonical,
        })
    }

    pub fn with_darwin_temp_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.darwin_temp_dir = Some(normalize_var_symlink_prefix(dir.as_ref()));
        self
    }

    pub fn with_darwin_cache_dir(mut self, dir: impl AsRef<Path>) -> Self {
        self.darwin_cache_dir = Some(normalize_var_symlink_prefix(dir.as_ref()));
        self
    }

    pub fn with_ssv_real_dev(mut self, real_dev: Option<i32>) -> Self {
        self.ssv_real_dev = real_dev;
        self
    }

    #[inline]
    pub fn home(&self) -> &Path {
        &self.home
    }

    #[inline]
    pub fn darwin_temp_dir(&self) -> Option<&Path> {
        self.darwin_temp_dir.as_deref()
    }

    #[inline]
    pub fn darwin_cache_dir(&self) -> Option<&Path> {
        self.darwin_cache_dir.as_deref()
    }

    #[inline]
    pub fn ssv_real_dev(&self) -> Option<i32> {
        self.ssv_real_dev
    }

    #[inline]
    pub fn extra_protected(&self) -> &[PathBuf] {
        &self.extra_protected
    }
}

/// Capability-checked open directory handle serving as the anchor for scanning and deletion.
///
/// Guaranteed on construction to:
/// - Contain zero symlinks along its path (`O_NOFOLLOW_ANY`).
/// - Reside on a local, writable, non-virtual, non-SSV mount.
/// - Not be a dataless, restricted, datavault, immutable, or denylisted subtree directory.
/// - Not lie inside any signed macOS bundle.
#[derive(Debug)]
pub struct VerifiedRootDir {
    fd: DirHandle,
    canonical: CanonicalPath,
    st_dev: i32,
    real_dev: i32,
    ino: u64,
    owner_uid: u32,
    case_sensitive: bool,
    scope: AllowlistScope,
}

impl VerifiedRootDir {
    /// Open and verify `path` as an anchor directory under `scope`.
    pub fn open(
        path: &Path,
        scope: AllowlistScope,
        gate: &SafetyGate,
    ) -> Result<Self, SafetyError> {
        // 1. Open refusing any symlink along the path.
        let fd = open_dir_nofollow_any(path)?;

        // 2. Validate mount properties (`I2`).
        let mnt = fstatfs_info(fd.as_handle())?;
        if !mnt.is_local {
            return Err(SafetyError::NonLocalMount {
                path: path.to_path_buf(),
                fs_type: mnt.fs_type,
            });
        }
        if mnt.is_rdonly {
            return Err(SafetyError::ReadOnlyMount {
                path: path.to_path_buf(),
            });
        }
        let fs_lower = mnt.fs_type.to_ascii_lowercase();
        if DISALLOWED_FS_TYPES.iter().any(|&bad| bad == fs_lower) {
            return Err(SafetyError::DisallowedFilesystem {
                path: path.to_path_buf(),
                fs_type: mnt.fs_type,
            });
        }

        // 3. Validate true physical device and flags.
        let st = fstat_fd_realdev(fd.as_handle())?;
        if gate.is_ssv_dev(st.real_dev) {
            return Err(SafetyError::SealedSystemVolume {
                path: path.to_path_buf(),
            });
        }
        if st.is_dataless() {
            return Err(SafetyError::DatalessRoot {
                path: path.to_path_buf(),
            });
        }
        const ROOT_DISALLOWED_FLAGS: u32 =
            SF_RESTRICTED | SF_FIRMLINK | SF_IMMUTABLE | UF_IMMUTABLE | UF_DATAVAULT;
        if (st.flags & ROOT_DISALLOWED_FLAGS) != 0 {
            return Err(SafetyError::ProtectedRootFlags {
                path: path.to_path_buf(),
                flags: st.flags,
            });
        }

        // 4. Canonicalize via OS handle path and validate against denylist, bundle rules, & inode pins.
        let canonical = CanonicalPath::from_open_fd(fd.as_handle())?;
        if has_signed_bundle_ancestor(canonical.as_path())
            || is_app_bundle_root(canonical.as_path())
        {
            return Err(SafetyError::InsideSignedBundle {
                path: canonical.into_path_buf(),
            });
        }
        if gate.is_pinned_subtree_inode(st.real_dev, st.ino) {
            return Err(SafetyError::PinnedProtectedRoot {
                path: canonical.into_path_buf(),
            });
        }
        if let Err(hit) = gate.denylist.check_anchor_root(&canonical, scope) {
            return Err(SafetyError::DenylistedRoot {
                path: canonical.into_path_buf(),
                reason: format!("{hit:?}"),
            });
        }

        let case_sensitive = volume_case_sensitive(fd.as_handle()).unwrap_or(false);

        Ok(Self {
            fd,
            canonical,
            st_dev: st.synth_dev,
            real_dev: st.real_dev,
            ino: st.ino,
            owner_uid: st.uid,
            case_sensitive,
            scope,
        })
    }

    #[inline]
    pub fn as_fd(&self) -> DirHandleRef<'_> {
        self.fd.as_handle()
    }

    #[inline]
    pub fn canonical(&self) -> &CanonicalPath {
        &self.canonical
    }

    #[inline]
    pub fn st_dev(&self) -> i32 {
        self.st_dev
    }

    #[inline]
    pub fn real_dev(&self) -> i32 {
        self.real_dev
    }

    #[inline]
    pub fn ino(&self) -> u64 {
        self.ino
    }

    #[inline]
    pub fn owner_uid(&self) -> u32 {
        self.owner_uid
    }

    #[inline]
    pub fn case_sensitive(&self) -> bool {
        self.case_sensitive
    }

    #[inline]
    pub fn scope(&self) -> AllowlistScope {
        self.scope
    }
}

/// Scanned filesystem candidate recorded during traversal for authorization and TOCTOU verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanEntry {
    pub rel_path: RelativeNoDotDot,
    pub st_dev: i32,
    pub real_dev: i32,
    pub ino: u64,
    pub gen_count: u32,
    pub kind: FileKind,
    pub owner_uid: u32,
    pub flags: u32,
    pub ext_flags: u64,
    pub nlink: u32,
    pub size_bytes: u64,
    pub alloc_bytes: u64,
    pub mtime_secs: i64,
    pub owner_bundle: Option<String>,
    pub owner_app_name: Option<String>,
}

impl ScanEntry {
    /// Build a [`ScanEntry`] directly from a `getattrlistbulk` [`BulkEntry`].
    pub fn from_bulk(
        rel_path: RelativeNoDotDot,
        bulk: &BulkEntry<'_>,
        owner_bundle: Option<String>,
        owner_app_name: Option<String>,
    ) -> Self {
        Self {
            rel_path,
            st_dev: bulk.dev,
            real_dev: bulk.real_dev,
            ino: bulk.file_id,
            gen_count: bulk.gen_count,
            kind: FileKind::from(bulk.obj_type),
            owner_uid: bulk.owner_uid,
            flags: bulk.flags,
            ext_flags: bulk.ext_flags,
            nlink: bulk.link_count,
            size_bytes: bulk.total_size,
            alloc_bytes: bulk.alloc_size,
            mtime_secs: bulk.mtime_secs,
            owner_bundle,
            owner_app_name,
        }
    }

    /// Build a [`ScanEntry`] from a [`RealStat`] (e.g. from `fstatat_realdev`).
    pub fn from_real_stat(
        rel_path: RelativeNoDotDot,
        st: &RealStat,
        ext_flags: u64,
        owner_bundle: Option<String>,
        owner_app_name: Option<String>,
    ) -> Self {
        Self {
            rel_path,
            st_dev: st.synth_dev,
            real_dev: st.real_dev,
            ino: st.ino,
            gen_count: st.gen_count,
            kind: FileKind::from_mode(st.mode),
            owner_uid: st.uid,
            flags: st.flags,
            ext_flags,
            nlink: st.nlink as u32,
            size_bytes: st.size,
            alloc_bytes: st.alloc_bytes,
            mtime_secs: st.mtime_secs,
            owner_bundle,
            owner_app_name,
        }
    }
}

/// Capability token proving a target passed all 12 safety invariants (`I1`–`I12`).
///
/// All fields are strictly private so a `DeletionPermit` can ONLY be minted by
/// [`SafetyGate::authorize`] (or [`SafetyGate::authorize_symlink_self`]). Deletion engines MUST
/// accept `&DeletionPermit` rather than raw paths.
#[derive(Debug)]
pub struct DeletionPermit<'a> {
    root: &'a VerifiedRootDir,
    entry: ScanEntry,
    target_canonical: CanonicalPath,
    mode: DeleteMode,
    tier: SafetyTier,
    scope: DeleteScope,
    allow_nlink_gt1: bool,
    reject_busy: bool,
    symlink_self_only: bool,
}

impl<'a> DeletionPermit<'a> {
    #[inline]
    pub fn root(&self) -> &'a VerifiedRootDir {
        self.root
    }

    #[inline]
    pub fn entry(&self) -> &ScanEntry {
        &self.entry
    }

    #[inline]
    pub fn target_canonical(&self) -> &CanonicalPath {
        &self.target_canonical
    }

    #[inline]
    pub fn mode(&self) -> DeleteMode {
        self.mode
    }

    #[inline]
    pub fn tier(&self) -> SafetyTier {
        self.tier
    }

    #[inline]
    pub fn scope(&self) -> DeleteScope {
        self.scope
    }

    #[inline]
    pub fn allow_nlink_gt1(&self) -> bool {
        self.allow_nlink_gt1
    }

    #[inline]
    pub fn reject_busy(&self) -> bool {
        self.reject_busy
    }

    #[inline]
    pub fn is_symlink_self_only(&self) -> bool {
        self.symlink_self_only
    }
}

/// Descriptor-anchored, TOCTOU-revalidated parent directory handle returned immediately prior
/// to deletion by [`SafetyGate::verify_and_open_parent`].
#[derive(Debug)]
pub struct VerifiedParent {
    parent_fd: DirHandle,
    parent_canonical: CanonicalPath,
    parent_synth_dev: i32,
    entry_name: OsString,
    verified_stat: RealStat,
    target_canonical: CanonicalPath,
}

impl VerifiedParent {
    #[inline]
    pub fn parent_fd(&self) -> DirHandleRef<'_> {
        self.parent_fd.as_handle()
    }

    #[inline]
    pub fn parent_canonical(&self) -> &CanonicalPath {
        &self.parent_canonical
    }

    #[inline]
    pub fn parent_synth_dev(&self) -> i32 {
        self.parent_synth_dev
    }

    #[inline]
    pub fn entry_name(&self) -> &OsStr {
        &self.entry_name
    }

    #[inline]
    pub fn verified_stat(&self) -> &RealStat {
        &self.verified_stat
    }

    #[inline]
    pub fn target_canonical(&self) -> &CanonicalPath {
        &self.target_canonical
    }
}

/// Central macOS safety policy engine enforcing Invariants `I1`–`I12`.
#[derive(Debug, Clone)]
pub struct SafetyGate {
    roots: PolicyRoots,
    denylist: HardDenylist,
    pinned_subtree_inodes: FxHashSet<(i32, u64)>,
    pinned_root_inodes: FxHashSet<(i32, u64)>,
    running_processes: RunningProcessSnapshot,
    dataless_policy_enforced: bool,
}

impl SafetyGate {
    /// Initialize a [`SafetyGate`] for `roots`:
    /// 1. Enforces process-wide `IOPOL_MATERIALIZE_DATALESS_FILES_OFF` (`I1`).
    /// 2. Builds the compiled-in immutable [`HardDenylist`] + append-only `extra_protected`.
    /// 3. Pins existing critical system/user directories by `(real_dev, ino)` (`I4`).
    /// 4. Captures a live [`RunningProcessSnapshot`] (`I10`).
    pub fn new(roots: PolicyRoots) -> Result<Self, SafetyError> {
        let processes = RunningProcessSnapshot::capture().unwrap_or_default();
        Self::with_processes(roots, processes)
    }

    /// Initialize a [`SafetyGate`] with an injected [`RunningProcessSnapshot`] (useful for
    /// deterministic tests or pre-enriched bundle-ID snapshots from `ocu-core`).
    pub fn with_processes(
        roots: PolicyRoots,
        running_processes: RunningProcessSnapshot,
    ) -> Result<Self, SafetyError> {
        // Invariant I1: unconditionally prevent dataless iCloud/FileProvider downloads.
        disable_dataless_materialization()
            .map_err(|e| SafetyError::DatalessPolicyInitFailed(e.to_string()))?;

        let denylist = HardDenylist::build(
            roots.home(),
            roots.darwin_temp_dir(),
            roots.darwin_cache_dir(),
            roots.extra_protected(),
        );

        let pinned_subtree_inodes = pin_existing_inodes(denylist.pin_subtree_paths());
        let pinned_root_inodes = pin_existing_inodes(denylist.pin_root_paths());

        Ok(Self {
            roots,
            denylist,
            pinned_subtree_inodes,
            pinned_root_inodes,
            running_processes,
            dataless_policy_enforced: true,
        })
    }

    /// Refresh or replace the running-process snapshot (e.g. after `ocu-core` enriches binary
    /// plist `CFBundleIdentifier`s).
    pub fn set_running_processes(&mut self, snapshot: RunningProcessSnapshot) {
        self.running_processes = snapshot;
    }

    #[inline]
    pub fn roots(&self) -> &PolicyRoots {
        &self.roots
    }

    #[inline]
    pub fn denylist(&self) -> &HardDenylist {
        &self.denylist
    }

    #[inline]
    pub fn running_processes(&self) -> &RunningProcessSnapshot {
        &self.running_processes
    }

    #[inline]
    pub fn is_dataless_policy_enforced(&self) -> bool {
        self.dataless_policy_enforced
    }

    #[inline]
    pub fn is_ssv_dev(&self, real_dev: i32) -> bool {
        self.roots.ssv_real_dev == Some(real_dev)
    }

    #[inline]
    pub fn is_pinned_subtree_inode(&self, real_dev: i32, ino: u64) -> bool {
        self.pinned_subtree_inodes.contains(&(real_dev, ino))
    }

    #[inline]
    pub fn is_pinned_root_inode(&self, real_dev: i32, ino: u64) -> bool {
        self.pinned_root_inodes.contains(&(real_dev, ino))
    }

    /// Fast scanner pruning helper: returns `true` if `canonical` or `(real_dev, ino)` represents
    /// a blocked subtree that traversal must NOT descend into.
    pub fn should_prune_dir(
        &self,
        canonical: &CanonicalPath,
        real_dev: i32,
        ino: u64,
        flags: u32,
        ext_flags: u64,
    ) -> bool {
        self.is_ssv_dev(real_dev)
            || (flags & (SF_DATALESS | SF_FIRMLINK | SF_RESTRICTED | UF_DATAVAULT)) != 0
            || (ext_flags & EF_IS_SYNC_ROOT) != 0
            || self.is_pinned_subtree_inode(real_dev, ino)
            || has_signed_bundle_ancestor(canonical.as_path())
            || self.denylist.is_subtree_blocked(canonical)
    }

    /// Fast-path predicate returning `true` **only** when `canon` itself is not blocked (nor a
    /// signed bundle / inside one) AND no entry in `subtree_blocked` (including append-only user
    /// `extra_protected`), `root_protected`, `apple_prefix_guarded_dirs`, `allowlist_exceptions`,
    /// or `user_content_roots` equals or lies beneath `canon`.
    ///
    /// When `true`, scanners descending strictly beneath `canon` may skip per-subdirectory
    /// denylist path scans (while still enforcing `real_dev`, `mount_status`, BSD/ext flags, and
    /// pinned subtree inodes).
    #[inline]
    pub fn subtree_has_no_blocked_descendants(&self, canon: &CanonicalPath) -> bool {
        !has_signed_bundle_ancestor(canon.as_path())
            && !is_app_bundle_root(canon.as_path())
            && self.denylist.subtree_has_no_blocked_descendants(canon)
    }

    /// Authorize a scanned candidate beneath `root`, minting a [`DeletionPermit`] if and only if
    /// all 12 safety invariants (`I1`–`I12`) hold.
    ///
    /// Note: Symbolic link targets (`FileKind::Symlink`) are rejected here by default; use
    /// [`Self::authorize_symlink_self`] only when intentionally removing a dangling/cache symlink
    /// itself without following it.
    pub fn authorize<'a>(
        &self,
        root: &'a VerifiedRootDir,
        entry: ScanEntry,
        mode: DeleteMode,
        tier: SafetyTier,
        scope: DeleteScope,
        allow_nlink_gt1: bool,
    ) -> Result<DeletionPermit<'a>, BlockedReason> {
        self.authorize_inner(root, entry, mode, tier, scope, allow_nlink_gt1, false)
    }

    /// Explicitly authorize removing a symbolic link entry *itself* (e.g. a dangling symlink inside
    /// a cache directory). Never follows the symlink; requires `DeleteScope::AutomatedJunk` or
    /// `DeleteScope::TrashBin` and verifies `S_IFLNK` immediately before `unlinkat`.
    pub fn authorize_symlink_self<'a>(
        &self,
        root: &'a VerifiedRootDir,
        entry: ScanEntry,
        mode: DeleteMode,
        tier: SafetyTier,
        scope: DeleteScope,
    ) -> Result<DeletionPermit<'a>, BlockedReason> {
        if entry.kind != FileKind::Symlink {
            return Err(BlockedReason::SpecialFileKind(entry.kind));
        }
        if !matches!(
            scope,
            DeleteScope::AutomatedJunk | DeleteScope::BrowserCache | DeleteScope::TrashBin
        ) {
            return Err(BlockedReason::SymlinkTarget);
        }
        self.authorize_inner(root, entry, mode, tier, scope, false, true)
    }

    #[allow(clippy::too_many_arguments)]
    fn authorize_inner<'a>(
        &self,
        root: &'a VerifiedRootDir,
        entry: ScanEntry,
        mode: DeleteMode,
        tier: SafetyTier,
        scope: DeleteScope,
        allow_nlink_gt1: bool,
        symlink_self_only: bool,
    ) -> Result<DeletionPermit<'a>, BlockedReason> {
        // I1: process-wide dataless protection must be active.
        if !self.dataless_policy_enforced {
            return Err(BlockedReason::DatalessPolicyNotEnforced);
        }

        // Tier check: Manual and Blocked tiers are NEVER deletable.
        if matches!(tier, SafetyTier::Manual | SafetyTier::Blocked) {
            return Err(BlockedReason::TierNotDeletable(tier));
        }

        // I5: allowlist root scope must match delete scope.
        if !is_scope_compatible(root.scope(), scope) {
            return Err(BlockedReason::ScopeMismatch {
                root_scope: root.scope(),
                delete_scope: scope,
            });
        }

        // I2 & I3: SSV & single-mount boundary checks.
        if self.is_ssv_dev(entry.real_dev) {
            return Err(BlockedReason::SealedSystemVolume);
        }
        if entry.real_dev != root.real_dev() || entry.st_dev != root.st_dev() {
            return Err(BlockedReason::CrossMountBoundary {
                expected_dev: root.real_dev(),
                actual_dev: entry.real_dev,
            });
        }

        // I7: dataless stubs & cloud sync roots are unconditionally untouchable.
        if (entry.flags & SF_DATALESS) != 0 {
            return Err(BlockedReason::DatalessCloudFile);
        }
        if (entry.ext_flags & EF_IS_SYNC_ROOT) != 0 {
            return Err(BlockedReason::CloudSyncRoot);
        }

        // I8: protected BSD flags (`SF_RESTRICTED`, `SF_NOUNLINK`, `SF_FIRMLINK`, `SF_IMMUTABLE`,
        // `UF_IMMUTABLE`, `UF_DATAVAULT`).
        if (entry.flags & PROTECTED_BSD_FLAGS) != 0 {
            return Err(BlockedReason::ProtectedBsdFlags(entry.flags));
        }

        // File kind & symlink check (`I6`).
        match entry.kind {
            FileKind::Regular | FileKind::Directory => {}
            FileKind::Symlink => {
                if !symlink_self_only {
                    return Err(BlockedReason::SymlinkTarget);
                }
            }
            FileKind::Other => return Err(BlockedReason::SpecialFileKind(entry.kind)),
        }

        // Compute canonical full path beneath the verified root.
        let target_canonical = root.canonical().join_relative(&entry.rel_path);

        // I9: signed bundle integrity check.
        if has_signed_bundle_ancestor(target_canonical.as_path()) {
            return Err(BlockedReason::InsideSignedBundle);
        }
        if scope == DeleteScope::UninstallApp
            && (!is_app_bundle_root(target_canonical.as_path())
                || entry.kind != FileKind::Directory)
        {
            return Err(BlockedReason::NotAppBundleRoot);
        }

        // I4: immutable hard denylist (normalized NFC + full Unicode casefold) & pinned inodes.
        self.denylist
            .check_delete_target(&target_canonical, scope, tier)?;
        if self.is_pinned_subtree_inode(entry.real_dev, entry.ino)
            || self.is_pinned_root_inode(entry.real_dev, entry.ino)
        {
            return Err(BlockedReason::PinnedProtectedInode);
        }

        // I10: running application & process guard.
        let bundle_path_opt = if scope == DeleteScope::UninstallApp {
            Some(target_canonical.as_path())
        } else {
            None
        };
        if let Some(matched) = self.running_processes.matched_running_app(
            entry.owner_bundle.as_deref(),
            entry.owner_app_name.as_deref(),
            bundle_path_opt,
        ) {
            return Err(BlockedReason::RunningApplication(matched));
        }

        // I11: hardlink trap guard (`nlink > 1` on non-directories rejected unless explicitly permitted).
        if matches!(entry.kind, FileKind::Regular | FileKind::Symlink)
            && entry.nlink > 1
            && !allow_nlink_gt1
        {
            return Err(BlockedReason::UnexpectedHardlink { nlink: entry.nlink });
        }

        // Trash ownership safety check (direct child check here; deeper parents also re-checked
        // in `verify_and_open_parent`).
        if mode == DeleteMode::Trash {
            let parent_uid = if entry.rel_path.parent().is_none() {
                Some(root.owner_uid())
            } else {
                None
            };
            check_trash_ownership(
                root,
                scope,
                entry.owner_uid,
                parent_uid,
                root.canonical().policy_key(),
            )?;
        }

        Ok(DeletionPermit {
            root,
            entry,
            target_canonical,
            mode,
            tier,
            scope,
            allow_nlink_gt1,
            reject_busy: true,
            symlink_self_only,
        })
    }

    /// Validate that two duplicate-finder candidates do NOT point to the same underlying inode
    /// (`I11`), are regular files, and are neither dataless nor protected.
    pub fn check_duplicate_pair(a: &ScanEntry, b: &ScanEntry) -> Result<(), BlockedReason> {
        if a.kind != FileKind::Regular {
            return Err(BlockedReason::SpecialFileKind(a.kind));
        }
        if b.kind != FileKind::Regular {
            return Err(BlockedReason::SpecialFileKind(b.kind));
        }
        if (a.flags & SF_DATALESS) != 0 || (b.flags & SF_DATALESS) != 0 {
            return Err(BlockedReason::DatalessCloudFile);
        }
        if (a.flags & PROTECTED_BSD_FLAGS) != 0 {
            return Err(BlockedReason::ProtectedBsdFlags(a.flags));
        }
        if (b.flags & PROTECTED_BSD_FLAGS) != 0 {
            return Err(BlockedReason::ProtectedBsdFlags(b.flags));
        }
        if a.real_dev == b.real_dev && a.ino == b.ino {
            return Err(BlockedReason::SameInodeHardlink);
        }
        Ok(())
    }

    /// Open the immediate parent directory of `permit` safely beneath `permit.root` using
    /// `O_NOFOLLOW_ANY | O_RESOLVE_BENEATH` (or component-by-component `O_NOFOLLOW`), and
    /// re-verify `(real_dev, ino, gen_count, kind)`, `F_GETPATH`, flags, pinned inodes, and
    /// denylist immediately before deletion (`I6`).
    pub fn verify_and_open_parent(
        &self,
        permit: &DeletionPermit<'_>,
    ) -> Result<VerifiedParent, BlockedReason> {
        let root_fd = permit.root.as_fd();
        let rel_parent = permit.entry.rel_path.parent().unwrap_or(Path::new("."));

        let parent_fd = openat_dir_beneath(root_fd, rel_parent).map_err(map_open_toctou_err)?;

        // Verify parent directory's physical device, pinned inodes, and canonical path.
        let parent_stat =
            fstat_fd_realdev(parent_fd.as_handle()).map_err(|e| BlockedReason::IoFailed(e.to_string()))?;
        if self.is_ssv_dev(parent_stat.real_dev) {
            return Err(BlockedReason::SealedSystemVolume);
        }
        if parent_stat.real_dev != permit.root.real_dev() {
            return Err(BlockedReason::CrossMountBoundary {
                expected_dev: permit.root.real_dev(),
                actual_dev: parent_stat.real_dev,
            });
        }
        if self.is_pinned_subtree_inode(parent_stat.real_dev, parent_stat.ino) {
            return Err(BlockedReason::PinnedProtectedInode);
        }

        let parent_canonical = CanonicalPath::from_open_fd(parent_fd.as_handle())
            .map_err(|e| BlockedReason::ToctouSymlinkOrEscape(e.to_string()))?;

        // Ensure `parent_canonical` still lives strictly inside (or equals) `permit.root.canonical`.
        if !is_same_or_descendant(
            parent_canonical.policy_key(),
            permit.root.canonical().policy_key(),
        ) {
            return Err(BlockedReason::ToctouSymlinkOrEscape(format!(
                "parent {:?} escaped root {:?}",
                parent_canonical.as_path(),
                permit.root.canonical().as_path()
            )));
        }

        if self.denylist.is_subtree_blocked(&parent_canonical) {
            return Err(BlockedReason::DenylistedPath(
                parent_canonical.policy_key().to_string(),
            ));
        }

        // Re-stat the target entry without following symlinks.
        let entry_name = permit.entry.rel_path.file_name();
        let cur = fstatat_realdev(parent_fd.as_handle(), entry_name).map_err(|e| {
            if e.is_not_found() {
                BlockedReason::EntryVanished
            } else {
                BlockedReason::IoFailed(e.to_string())
            }
        })?;

        // Re-verify exact inode identity & kind (catches concurrent swap races!).
        let cur_kind = FileKind::from_mode(cur.mode);
        if cur.real_dev != permit.entry.real_dev
            || cur.ino != permit.entry.ino
            || cur.gen_count != permit.entry.gen_count
            || cur_kind != permit.entry.kind
        {
            return Err(BlockedReason::ToctouInodeMismatch);
        }

        if cur.is_dataless() {
            return Err(BlockedReason::DatalessCloudFile);
        }
        if cur.has_protected_flags() {
            return Err(BlockedReason::ProtectedBsdFlags(cur.flags));
        }
        if self.is_pinned_subtree_inode(cur.real_dev, cur.ino)
            || self.is_pinned_root_inode(cur.real_dev, cur.ino)
        {
            return Err(BlockedReason::PinnedProtectedInode);
        }
        if !cur.is_dir() && cur.nlink > 1 && !permit.allow_nlink_gt1 {
            return Err(BlockedReason::UnexpectedHardlink {
                nlink: cur.nlink as u32,
            });
        }
        if permit.symlink_self_only && !cur.is_symlink() {
            return Err(BlockedReason::ToctouInodeMismatch);
        }

        if permit.mode == DeleteMode::Trash {
            check_trash_ownership(
                permit.root,
                permit.scope,
                cur.uid,
                Some(parent_stat.uid),
                parent_canonical.policy_key(),
            )?;
        }

        // Final re-check of reconstructed canonical path against bundle rules & denylist.
        let target_canonical = parent_canonical
            .join_single(entry_name)
            .map_err(|e| BlockedReason::ToctouSymlinkOrEscape(e.to_string()))?;
        if has_signed_bundle_ancestor(target_canonical.as_path()) {
            return Err(BlockedReason::InsideSignedBundle);
        }
        self.denylist
            .check_delete_target(&target_canonical, permit.scope, permit.tier)?;

        Ok(VerifiedParent {
            parent_fd,
            parent_canonical,
            parent_synth_dev: parent_stat.synth_dev,
            entry_name: entry_name.to_os_string(),
            verified_stat: cur,
            target_canonical,
        })
    }

    /// Check whether any same-UID process currently holds an open file descriptor to the
    /// verified target (`I10` fallback/preflight complementing kernel `AT_NODELETEBUSY`).
    /// Fails closed on `libproc` errors so busy files are never silently deleted.
    pub fn check_not_busy(&self, vp: &VerifiedParent) -> Result<(), BlockedReason> {
        if vp.verified_stat.is_file() {
            match has_open_fd_for_uid(vp.parent_synth_dev, vp.verified_stat.ino) {
                Ok(true) => return Err(BlockedReason::FileBusyOpenFd),
                Ok(false) => {}
                Err(e) => return Err(BlockedReason::IoFailed(e.to_string())),
            }
        }
        Ok(())
    }

    /// Execute a permanent single-entry deletion for `permit` after TOCTOU re-verification,
    /// using descriptor-anchored `unlinkat_safe` with `AT_SYMLINK_NOFOLLOW_ANY | AT_RESOLVE_BENEATH`
    /// and `AT_NODELETEBUSY` / `AT_UNIQUE` (`I6`, `I10`, `I11`).
    pub fn execute_permanent_unlink(
        &self,
        permit: &DeletionPermit<'_>,
    ) -> Result<CanonicalPath, BlockedReason> {
        if permit.mode != DeleteMode::Permanent {
            return Err(BlockedReason::IoFailed(
                "execute_permanent_unlink called on non-Permanent permit".to_string(),
            ));
        }
        let vp = self.verify_and_open_parent(permit)?;
        if permit.reject_busy && !ocu_sys::MacOsCaps::detect().at_nodeletebusy {
            self.check_not_busy(&vp)?;
        }

        let is_dir = vp.verified_stat.is_dir();
        let require_unique = !permit.allow_nlink_gt1 && !is_dir;
        unlinkat_safe(
            vp.parent_fd(),
            vp.entry_name(),
            is_dir,
            require_unique,
            permit.reject_busy,
        )
        .map_err(|e| {
            if e.is_busy() {
                BlockedReason::FileBusyOpenFd
            } else if e.is_symlink_or_escape() {
                BlockedReason::ToctouSymlinkOrEscape(e.to_string())
            } else if e.is_not_found() {
                BlockedReason::EntryVanished
            } else {
                BlockedReason::IoFailed(e.to_string())
            }
        })?;

        Ok(vp.target_canonical)
    }

    /// Execute a Trash move for `permit` after TOCTOU re-verification.
    ///
    /// **Invariant I12**: NEVER falls back to permanent `unlink` if `NSFileManager::trashItemAtURL`
    /// fails. Returns `(original_canonical, resulting_trash_path)` on success.
    pub fn execute_trash(
        &self,
        permit: &DeletionPermit<'_>,
    ) -> Result<(CanonicalPath, PathBuf), BlockedReason> {
        if permit.mode != DeleteMode::Trash {
            return Err(BlockedReason::IoFailed(
                "execute_trash called on non-Trash permit".to_string(),
            ));
        }
        let vp = self.verify_and_open_parent(permit)?;
        if permit.reject_busy {
            self.check_not_busy(&vp)?;
        }

        let trashed_path =
            trash_item(vp.target_canonical().as_path()).map_err(|e| BlockedReason::IoFailed(e.to_string()))?;

        Ok((vp.target_canonical, trashed_path))
    }

    /// Restore a previously trashed item back to `original_dest` atomically using Darwin
    /// `renameatx_np(..., RENAME_EXCL)` (`I12`), guaranteeing an existing file at `original_dest`
    /// is NEVER overwritten and verifying `original_dest`'s parent is a local writable non-SSV dir.
    pub fn restore_exclusive(
        &self,
        trashed_path: &Path,
        original_dest: &Path,
    ) -> Result<(), SafetyError> {
        let dest_parent = original_dest.parent().ok_or_else(|| {
            SafetyError::RestoreBlocked(format!(
                "restore destination has no parent: {:?}",
                original_dest
            ))
        })?;
        let dest_name = original_dest.file_name().ok_or_else(|| {
            SafetyError::RestoreBlocked(format!(
                "restore destination has no file name: {:?}",
                original_dest
            ))
        })?;
        let _ = RelativeNoDotDot::single(dest_name)?;

        // Verify destination parent contains no symlinks and is local, writable, allowed FS, non-SSV,
        // non-dataless, free of protected root flags, and not a pinned protected subtree.
        let parent_fd = open_dir_nofollow_any(dest_parent)?;
        let mnt = fstatfs_info(parent_fd.as_handle())?;
        if !mnt.is_local || mnt.is_rdonly {
            return Err(SafetyError::RestoreBlocked(format!(
                "restore destination mount is not local writable: {:?}",
                dest_parent
            )));
        }
        let fs_lower = mnt.fs_type.to_ascii_lowercase();
        if DISALLOWED_FS_TYPES.iter().any(|&bad| bad == fs_lower) {
            return Err(SafetyError::DisallowedFilesystem {
                path: original_dest.to_path_buf(),
                fs_type: mnt.fs_type,
            });
        }
        let pst = fstat_fd_realdev(parent_fd.as_handle())?;
        if self.is_ssv_dev(pst.real_dev) {
            return Err(SafetyError::SealedSystemVolume {
                path: original_dest.to_path_buf(),
            });
        }
        if pst.is_dataless() {
            return Err(SafetyError::DatalessRoot {
                path: dest_parent.to_path_buf(),
            });
        }
        const RESTORE_PARENT_DISALLOWED_FLAGS: u32 =
            SF_RESTRICTED | SF_FIRMLINK | SF_IMMUTABLE | UF_IMMUTABLE | UF_DATAVAULT;
        if (pst.flags & RESTORE_PARENT_DISALLOWED_FLAGS) != 0 {
            return Err(SafetyError::ProtectedRootFlags {
                path: dest_parent.to_path_buf(),
                flags: pst.flags,
            });
        }
        if self.is_pinned_subtree_inode(pst.real_dev, pst.ino) {
            return Err(SafetyError::RestoreBlocked(format!(
                "restore destination parent is a pinned protected directory: {:?}",
                dest_parent
            )));
        }

        let parent_canon = CanonicalPath::from_open_fd(parent_fd.as_handle())?;
        let final_dest = parent_canon.join_single(dest_name)?;
        if has_signed_bundle_ancestor(final_dest.as_path()) {
            return Err(SafetyError::InsideSignedBundle {
                path: final_dest.into_path_buf(),
            });
        }
        if let Err(hit) = self.denylist.check_restore_target(&final_dest) {
            return Err(SafetyError::RestoreBlocked(format!(
                "restore destination blocked by denylist ({hit:?}): {:?}",
                final_dest.as_path()
            )));
        }

        // Verify source exists without following symlinks and is not on SSV.
        let src_stat = lstat_realdev(trashed_path)?;
        if self.is_ssv_dev(src_stat.real_dev) {
            return Err(SafetyError::SealedSystemVolume {
                path: trashed_path.to_path_buf(),
            });
        }

        // Perform atomic non-overwriting rename.
        rename_excl(trashed_path, final_dest.as_path()).map_err(|e| {
            if e.is_exists() {
                SafetyError::RestoreTargetExists(final_dest.into_path_buf())
            } else {
                SafetyError::Sys(e)
            }
        })
    }
}

fn is_scope_compatible(root_scope: AllowlistScope, delete_scope: DeleteScope) -> bool {
    match root_scope {
        AllowlistScope::UserAnalysisRoot => delete_scope == DeleteScope::UserExplicitFile,
        AllowlistScope::ApplicationsDir => delete_scope == DeleteScope::UninstallApp,
        AllowlistScope::TrashRoot => delete_scope == DeleteScope::TrashBin,
        AllowlistScope::AppLeftoverRoot => {
            matches!(
                delete_scope,
                DeleteScope::AppLeftover | DeleteScope::BrowserCache
            )
        }
        AllowlistScope::CacheOrLog | AllowlistScope::TempDir | AllowlistScope::BrowserCache => {
            matches!(
                delete_scope,
                DeleteScope::AutomatedJunk
                    | DeleteScope::BrowserCache
                    | DeleteScope::UserExplicitFile
            )
        }
    }
}

fn check_trash_ownership(
    root: &VerifiedRootDir,
    scope: DeleteScope,
    entry_uid: u32,
    parent_uid: Option<u32>,
    parent_policy_key: &str,
) -> Result<(), BlockedReason> {
    let euid = current_uid();
    if entry_uid != euid {
        return Err(BlockedReason::TrashOwnershipMismatch {
            expected_uid: euid,
            actual_uid: entry_uid,
        });
    }
    if let Some(puid) = parent_uid
        && puid != euid
    {
        // Under `sudo` (`euid == 0`), NEVER trash a non-root user's files into `/var/root/.Trash`.
        if euid == 0 {
            return Err(BlockedReason::TrashOwnershipMismatch {
                expected_uid: euid,
                actual_uid: puid,
            });
        }
        // For regular non-root users, permit Trash from root-owned `/Applications` (whole-app
        // uninstall of user-owned `.app`) or sticky `/private/tmp` (user-owned temp files).
        let allowed_shared_parent = (root.scope() == AllowlistScope::ApplicationsDir
            && scope == DeleteScope::UninstallApp)
            || (root.scope() == AllowlistScope::TempDir
                && matches!(parent_policy_key, "/private/tmp" | "/tmp" | "/var/tmp"));
        if !allowed_shared_parent {
            return Err(BlockedReason::TrashOwnershipMismatch {
                expected_uid: euid,
                actual_uid: puid,
            });
        }
    }
    Ok(())
}

fn map_open_toctou_err(err: SysError) -> BlockedReason {
    if err.is_not_found() {
        BlockedReason::EntryVanished
    } else {
        BlockedReason::ToctouSymlinkOrEscape(err.to_string())
    }
}

fn pin_existing_inodes(paths: &[PathBuf]) -> FxHashSet<(i32, u64)> {
    let mut set = FxHashSet::default();
    for p in paths {
        if let Ok(st) = lstat_realdev(p) {
            set.insert((st.real_dev, st.ino));
        }
    }
    set
}

fn canonicalize_startup_dir(path: &Path) -> Result<PathBuf, SafetyError> {
    let normalized = normalize_var_symlink_prefix(path);
    if let Ok(fd) = open_dir_nofollow_any(&normalized) {
        return Ok(fd_getpath(fd.as_handle())?);
    }
    let canon = std::fs::canonicalize(path).map_err(|source| {
        SafetyError::Sys(SysError::Io {
            op: "canonicalize(startup_dir)",
            source,
        })
    })?;
    #[cfg(windows)]
    let canon = {
        let s = canon.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            PathBuf::from(format!(r"\\{rest}"))
        } else if let Some(rest) = s.strip_prefix(r"\\?\") {
            PathBuf::from(rest)
        } else {
            canon
        }
    };
    let fd = open_dir_nofollow_any(&canon)?;
    Ok(fd_getpath(fd.as_handle())?)
}

fn normalize_var_symlink_prefix(path: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        let s = path.to_string_lossy();
        for alias in ["/var", "/tmp", "/etc"] {
            if s == alias {
                return PathBuf::from(format!("/private{alias}"));
            }
            if let Some(rest) = s.strip_prefix(alias).and_then(|r| r.strip_prefix('/')) {
                return PathBuf::from(format!("/private{alias}/{rest}"));
            }
        }
    }
    path.to_path_buf()
}

#[cfg(target_os = "macos")]
fn query_getconf_dir(name: &str) -> Option<PathBuf> {
    let out = std::process::Command::new("/usr/bin/getconf")
        .arg(name)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout).trim().to_string();
    if s.is_empty() {
        None
    } else {
        Some(PathBuf::from(s))
    }
}

/// Incrementally append normalized components of `rel` onto an already-canonicalized
/// `parent_key`, running macOS lexical alias collapsing only on macOS when `parent_key` is `/` or
/// beneath `/system/volumes/data`.
fn append_canonical_rel(parent_key: &str, rel: &str) -> String {
    #[cfg(target_os = "macos")]
    let needs_alias_check =
        parent_key == "/" || is_same_or_descendant(parent_key, "/system/volumes/data");

    let mut key = String::with_capacity(parent_key.len() + 1 + rel.len());
    if parent_key != "/" {
        key.push_str(parent_key);
    }
    for seg in rel.split('/') {
        key.push('/');
        append_normalized_component(seg, &mut key);
    }

    #[cfg(target_os = "macos")]
    if needs_alias_check {
        return canonicalize_macos_lexical_aliases(&key);
    }
    key
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(target_os = "macos")]
    fn canonical_join_single_matches_full_normalize_policy_key() {
        let cases: &[(&str, &str)] = &[
            ("/", "Users"),
            ("/", "var"),
            ("/", "TMP"),
            ("/", "etc"),
            ("/System/Volumes/Data", "Users"),
            ("/System/Volumes/Data", "Library"),
            ("/Users/Alice/Library/Caches", "com.example.App"),
            ("/Users/Alice/Library/Caches", "UPPERCASE_DIR"),
            ("/Users/Alice/Library/Caches", "Straße"),
            ("/Users/Alice/Library/Caches", "STRA\u{1E9E}E"),
            ("/Users/Alice/Library/Caches", "caf\u{00e9}"),
            ("/Users/Alice/Library/Caches", "cafe\u{0301}"),
        ];

        for &(parent_str, child_str) in cases {
            let parent = CanonicalPath::from_test_path(PathBuf::from(parent_str));
            let joined = parent
                .join_single(OsStr::new(child_str))
                .expect("join_single");
            let full_path = Path::new(parent_str).join(child_str);
            assert_eq!(
                joined.policy_key(),
                normalize_policy_key(&full_path),
                "mismatch for parent={parent_str:?} child={child_str:?}"
            );
        }

        // Verify NFC and NFD children produce identical policy keys via `join_single`.
        let parent = CanonicalPath::from_test_path(PathBuf::from("/Users/Alice/Library/Caches"));
        let nfc = parent.join_single(OsStr::new("caf\u{00e9}")).unwrap();
        let nfd = parent.join_single(OsStr::new("cafe\u{0301}")).unwrap();
        assert_eq!(nfc.policy_key(), nfd.policy_key());

        // Verify `Straße` and `STRASSE` fold identically via `join_single`.
        let sz = parent.join_single(OsStr::new("Straße")).unwrap();
        let ss = parent.join_single(OsStr::new("STRASSE")).unwrap();
        assert_eq!(sz.policy_key(), ss.policy_key());
    }

    #[test]
    fn safety_gate_subtree_clean_blocks_app_bundles() {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let home = base.join("home");
        let app_dir = home.join("Library/Caches/com.example.foo/Inner.app");
        std::fs::create_dir_all(&app_dir).unwrap();

        let roots = PolicyRoots::for_sandbox(&home, vec![]).unwrap();
        let gate = SafetyGate::with_processes(roots, RunningProcessSnapshot::empty()).unwrap();

        let clean_cache = CanonicalPath::from_dir_path(&home.join("Library/Caches/com.example.foo")).unwrap();
        let bundle_canon = CanonicalPath::from_dir_path(&app_dir).unwrap();
        assert!(gate.subtree_has_no_blocked_descendants(&clean_cache));
        assert!(!gate.subtree_has_no_blocked_descendants(&bundle_canon));
    }
}
