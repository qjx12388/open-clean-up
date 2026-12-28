//! Cross-platform filesystem/volume constants plus macOS Darwin SDK constants verified
//! against `$(xcrun --show-sdk-path)/usr/include/` on macOS 27.3.1 (arm64).

// --- Cross-platform POSIX file type bitmasks (st_mode) ---
pub const S_IFMT: u16 = 0o170_000;
pub const S_IFDIR: u16 = 0o040_000;
pub const S_IFREG: u16 = 0o100_000;
pub const S_IFLNK: u16 = 0o120_000;

// --- sys/resource.h: I/O policy for dataless (iCloud/FileProvider) files ---
#[cfg(unix)]
pub const IOPOL_TYPE_VFS_MATERIALIZE_DATALESS_FILES: libc::c_int = 3;
#[cfg(unix)]
pub const IOPOL_SCOPE_PROCESS: libc::c_int = 0;
#[cfg(unix)]
pub const IOPOL_MATERIALIZE_DATALESS_FILES_DEFAULT: libc::c_int = 0;
#[cfg(unix)]
pub const IOPOL_MATERIALIZE_DATALESS_FILES_OFF: libc::c_int = 1;

// --- sys/fcntl.h: open(2) / openat(2) flags (Darwin values) ---
#[cfg(target_os = "macos")]
pub const O_RDONLY: libc::c_int = 0x0000;
#[cfg(target_os = "macos")]
pub const O_NONBLOCK: libc::c_int = 0x0000_0004;
#[cfg(target_os = "macos")]
pub const O_NOFOLLOW: libc::c_int = 0x0000_0100;
#[cfg(target_os = "macos")]
pub const O_RESOLVE_BENEATH: libc::c_int = 0x0000_1000;
#[cfg(target_os = "macos")]
pub const O_UNIQUE: libc::c_int = 0x0000_2000;
#[cfg(target_os = "macos")]
pub const O_EVTONLY: libc::c_int = 0x0000_8000;
#[cfg(target_os = "macos")]
pub const O_DIRECTORY: libc::c_int = 0x0010_0000;
#[cfg(target_os = "macos")]
pub const O_SYMLINK: libc::c_int = 0x0020_0000;
#[cfg(target_os = "macos")]
pub const O_CLOEXEC: libc::c_int = 0x0100_0000;
#[cfg(target_os = "macos")]
pub const O_NOFOLLOW_ANY: libc::c_int = 0x2000_0000;

// --- sys/fcntl.h: *at(2) flags (Darwin values) ---
#[cfg(target_os = "macos")]
pub const AT_FDCWD: libc::c_int = -2;
#[cfg(target_os = "macos")]
pub const AT_EACCESS: libc::c_int = 0x0010;
#[cfg(target_os = "macos")]
pub const AT_SYMLINK_NOFOLLOW: libc::c_int = 0x0020;
#[cfg(target_os = "macos")]
pub const AT_REMOVEDIR: libc::c_int = 0x0080;
#[cfg(target_os = "macos")]
pub const AT_REALDEV: libc::c_int = 0x0200;
#[cfg(target_os = "macos")]
pub const AT_SYMLINK_NOFOLLOW_ANY: libc::c_int = 0x0800;
#[cfg(target_os = "macos")]
pub const AT_RESOLVE_BENEATH: libc::c_int = 0x2000;
#[cfg(target_os = "macos")]
pub const AT_NODELETEBUSY: libc::c_int = 0x4000;
#[cfg(target_os = "macos")]
pub const AT_UNIQUE: libc::c_int = 0x8000;

// --- sys/fcntl.h: fcntl(2) commands (Darwin values) ---
#[cfg(target_os = "macos")]
pub const F_NOCACHE: libc::c_int = 48;
#[cfg(target_os = "macos")]
pub const F_GETPATH: libc::c_int = 50;
#[cfg(target_os = "macos")]
pub const F_GETPATH_NOFIRMLINK: libc::c_int = 102;

// --- sys/stdio.h: renameatx_np(2) flags (Darwin values) ---
#[cfg(target_os = "macos")]
pub const RENAME_SECLUDE: libc::c_uint = 0x0000_0001;
#[cfg(target_os = "macos")]
pub const RENAME_SWAP: libc::c_uint = 0x0000_0002;
#[cfg(target_os = "macos")]
pub const RENAME_EXCL: libc::c_uint = 0x0000_0004;
#[cfg(target_os = "macos")]
pub const RENAME_NOFOLLOW_ANY: libc::c_uint = 0x0000_0010;
#[cfg(target_os = "macos")]
pub const RENAME_RESOLVE_BENEATH: libc::c_uint = 0x0000_0020;

// --- sys/stat.h: BSD user & superuser file flags (st_flags / ATTR_CMN_FLAGS) ---
pub const UF_IMMUTABLE: u32 = 0x0000_0002;
pub const UF_APPEND: u32 = 0x0000_0004;
pub const UF_OPAQUE: u32 = 0x0000_0008;
pub const UF_COMPRESSED: u32 = 0x0000_0020;
pub const UF_TRACKED: u32 = 0x0000_0040;
pub const UF_DATAVAULT: u32 = 0x0000_0080;
pub const UF_HIDDEN: u32 = 0x0000_8000;
pub const SF_ARCHIVED: u32 = 0x0001_0000;
pub const SF_IMMUTABLE: u32 = 0x0002_0000;
pub const SF_APPEND: u32 = 0x0004_0000;
pub const SF_RESTRICTED: u32 = 0x0008_0000;
pub const SF_NOUNLINK: u32 = 0x0010_0000;
pub const SF_FIRMLINK: u32 = 0x0080_0000;
pub const SF_DATALESS: u32 = 0x4000_0000;

/// Combined mask of protected BSD flags that must never be mutated or deleted.
pub const PROTECTED_BSD_FLAGS: u32 =
    SF_RESTRICTED | SF_NOUNLINK | SF_FIRMLINK | SF_IMMUTABLE | UF_IMMUTABLE | UF_DATAVAULT;

// --- sys/stat.h: Extended flags returned by ATTR_CMNEXT_EXT_FLAGS ---
pub const EF_MAY_SHARE_BLOCKS: u64 = 0x0000_0001;
pub const EF_NO_XATTRS: u64 = 0x0000_0002;
pub const EF_IS_SYNC_ROOT: u64 = 0x0000_0004;
pub const EF_IS_PURGEABLE: u64 = 0x0000_0008;
pub const EF_IS_SPARSE: u64 = 0x0000_0010;
pub const EF_IS_SYNTHETIC: u64 = 0x0000_0020;
pub const EF_SHARES_ALL_BLOCKS: u64 = 0x0000_0040;

// --- sys/attr.h: attrlist / getattrlist(2) / getattrlistbulk(2) ---
pub const ATTR_BIT_MAP_COUNT: u16 = 5;

pub const ATTR_CMN_NAME: u32 = 0x0000_0001;
pub const ATTR_CMN_DEVID: u32 = 0x0000_0002;
pub const ATTR_CMN_OBJTYPE: u32 = 0x0000_0008;
pub const ATTR_CMN_MODTIME: u32 = 0x0000_0400;
pub const ATTR_CMN_OWNERID: u32 = 0x0000_8000;
pub const ATTR_CMN_FLAGS: u32 = 0x0004_0000;
pub const ATTR_CMN_GEN_COUNT: u32 = 0x0008_0000;
pub const ATTR_CMN_FILEID: u32 = 0x0200_0000;
pub const ATTR_CMN_ERROR: u32 = 0x2000_0000;
pub const ATTR_CMN_RETURNED_ATTRS: u32 = 0x8000_0000;

pub const ATTR_VOL_CAPABILITIES: u32 = 0x0002_0000;
pub const ATTR_VOL_INFO: u32 = 0x8000_0000;

pub const ATTR_DIR_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_DIR_ENTRYCOUNT: u32 = 0x0000_0002;
pub const ATTR_DIR_MOUNTSTATUS: u32 = 0x0000_0004;
pub const ATTR_DIR_ALLOCSIZE: u32 = 0x0000_0008;
pub const ATTR_DIR_DATALENGTH: u32 = 0x0000_0020;

pub const DIR_MNTSTATUS_MNTPOINT: u32 = 0x0000_0001;
pub const DIR_MNTSTATUS_TRIGGER: u32 = 0x0000_0002;

pub const ATTR_FILE_LINKCOUNT: u32 = 0x0000_0001;
pub const ATTR_FILE_TOTALSIZE: u32 = 0x0000_0002;
pub const ATTR_FILE_ALLOCSIZE: u32 = 0x0000_0004;

// Extended common attributes (placed in `attrlist.forkattr` with `FSOPT_ATTR_CMN_EXTENDED`)
pub const ATTR_CMNEXT_RELPATH: u32 = 0x0000_0004;
pub const ATTR_CMNEXT_PRIVATESIZE: u32 = 0x0000_0008;
pub const ATTR_CMNEXT_LINKID: u32 = 0x0000_0010;
pub const ATTR_CMNEXT_NOFIRMLINKPATH: u32 = 0x0000_0020;
pub const ATTR_CMNEXT_REALDEVID: u32 = 0x0000_0040;
pub const ATTR_CMNEXT_REALFSID: u32 = 0x0000_0080;
pub const ATTR_CMNEXT_CLONEID: u32 = 0x0000_0100;
pub const ATTR_CMNEXT_EXT_FLAGS: u32 = 0x0000_0200;
pub const ATTR_CMNEXT_RECURSIVE_GENCOUNT: u32 = 0x0000_0400;
pub const ATTR_CMNEXT_ATTRIBUTION_TAG: u32 = 0x0000_0800;
pub const ATTR_CMNEXT_CLONE_REFCNT: u32 = 0x0000_1000;

// --- sys/attr.h: FSOPT_* option flags ---
pub const FSOPT_NOFOLLOW: u64 = 0x0000_0001;
pub const FSOPT_PACK_INVAL_ATTRS: u64 = 0x0000_0008;
pub const FSOPT_ATTR_CMN_EXTENDED: u64 = 0x0000_0020;
pub const FSOPT_NOFOLLOW_ANY: u64 = 0x0000_0800;

// --- sys/attr.h: Volume capabilities ---
pub const VOL_CAPABILITIES_FORMAT: usize = 0;
pub const VOL_CAP_FMT_CASE_SENSITIVE: u32 = 0x0000_0100;
pub const VOL_CAP_FMT_CASE_PRESERVING: u32 = 0x0000_0200;

// --- sys/mount.h: Mount flags ---
pub const MNT_RDONLY: u32 = 0x0000_0001;
pub const MNT_LOCAL: u32 = 0x0000_1000;
pub const MNT_ROOTFS: u32 = 0x0000_4000;
pub const MNT_DONTBROWSE: u32 = 0x0010_0000;
pub const MNT_SNAPSHOT: u32 = 0x4000_0000;

// --- sys/vnode.h: enum vtype (ATTR_CMN_OBJTYPE) ---
pub const VNON: u32 = 0;
pub const VREG: u32 = 1;
pub const VDIR: u32 = 2;
pub const VBLK: u32 = 3;
pub const VCHR: u32 = 4;
pub const VLNK: u32 = 5;
pub const VSOCK: u32 = 6;
pub const VFIFO: u32 = 7;
pub const VBAD: u32 = 8;
pub const VSTR: u32 = 9;
pub const VCPLX: u32 = 10;

// --- sys/proc_info.h / libproc.h ---
pub const PROC_UID_ONLY: u32 = 4;
#[cfg(target_os = "macos")]
pub const PROC_PIDLISTFDS: libc::c_int = 1;
pub const PROX_FDTYPE_VNODE: u32 = 1;
#[cfg(target_os = "macos")]
pub const PROC_PIDFDVNODEINFO: libc::c_int = 1;
pub const PROC_PIDPATHINFO_MAXSIZE: usize = 4 * 1024;
