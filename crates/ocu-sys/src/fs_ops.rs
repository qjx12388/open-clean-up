use crate::constants::{
    AT_FDCWD, AT_NODELETEBUSY, AT_REALDEV, AT_REMOVEDIR, AT_RESOLVE_BENEATH, AT_SYMLINK_NOFOLLOW,
    AT_SYMLINK_NOFOLLOW_ANY, AT_UNIQUE, ATTR_BIT_MAP_COUNT, ATTR_CMN_GEN_COUNT,
    ATTR_CMN_RETURNED_ATTRS, ATTR_CMNEXT_REALDEVID, ATTR_VOL_CAPABILITIES, ATTR_VOL_INFO,
    F_GETPATH, F_GETPATH_NOFIRMLINK, F_NOCACHE, FSOPT_ATTR_CMN_EXTENDED, FSOPT_NOFOLLOW, MNT_LOCAL,
    MNT_RDONLY, O_CLOEXEC, O_DIRECTORY, O_EVTONLY, O_NOFOLLOW, O_NOFOLLOW_ANY, O_NONBLOCK,
    O_RDONLY, O_RESOLVE_BENEATH, PROTECTED_BSD_FLAGS, RENAME_EXCL, SF_DATALESS, SF_FIRMLINK,
    SF_RESTRICTED, VOL_CAP_FMT_CASE_SENSITIVE, VOL_CAPABILITIES_FORMAT,
};
use crate::{MacOsCaps, SysError};
use std::ffi::{CStr, CString, OsStr, OsString};
use std::fs::File;
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Component, Path, PathBuf};

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub(crate) struct AttrList {
    pub bitmapcount: u16,
    pub reserved: u16,
    pub commonattr: u32,
    pub volattr: u32,
    pub dirattr: u32,
    pub fileattr: u32,
    pub forkattr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct AttributeSet {
    pub commonattr: u32,
    pub volattr: u32,
    pub dirattr: u32,
    pub fileattr: u32,
    pub forkattr: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default, Debug)]
pub(crate) struct AttrReference {
    pub attr_dataoffset: i32,
    pub attr_length: u32,
}

unsafe extern "C" {
    fn fgetattrlist(
        fd: libc::c_int,
        attr_list: *mut libc::c_void,
        attr_buf: *mut libc::c_void,
        attr_buf_size: libc::size_t,
        options: libc::c_uint,
    ) -> libc::c_int;

    fn getattrlist(
        path: *const libc::c_char,
        attr_list: *mut libc::c_void,
        attr_buf: *mut libc::c_void,
        attr_buf_size: libc::size_t,
        options: libc::c_uint,
    ) -> libc::c_int;

    fn getattrlistat(
        dirfd: libc::c_int,
        path: *const libc::c_char,
        attr_list: *mut libc::c_void,
        attr_buf: *mut libc::c_void,
        attr_buf_size: libc::size_t,
        options: libc::c_ulong,
    ) -> libc::c_int;

    fn renameatx_np(
        fromfd: libc::c_int,
        from: *const libc::c_char,
        tofd: libc::c_int,
        to: *const libc::c_char,
        flags: libc::c_uint,
    ) -> libc::c_int;
}

/// Stat metadata populated with Darwin's true physical `real_dev` (distinguishing SSV from Data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RealStat {
    /// True physical volume device (`AT_REALDEV` / `ATTR_CMNEXT_REALDEVID`).
    pub real_dev: i32,
    /// Standard synthetic `st_dev` reported by POSIX `stat`.
    pub synth_dev: i32,
    pub ino: u64,
    pub mode: u16,
    pub nlink: u16,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    /// Allocated physical bytes (`st_blocks * 512`).
    pub alloc_bytes: u64,
    pub mtime_secs: i64,
    pub mtime_nsecs: i64,
    pub flags: u32,
    pub gen_count: u32,
}

impl RealStat {
    #[inline]
    pub fn file_type_bits(&self) -> u16 {
        self.mode & libc::S_IFMT
    }

    #[inline]
    pub fn is_dir(&self) -> bool {
        self.file_type_bits() == libc::S_IFDIR
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.file_type_bits() == libc::S_IFREG
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.file_type_bits() == libc::S_IFLNK
    }

    #[inline]
    pub fn is_dataless(&self) -> bool {
        (self.flags & SF_DATALESS) != 0
    }

    #[inline]
    pub fn is_restricted(&self) -> bool {
        (self.flags & SF_RESTRICTED) != 0
    }

    #[inline]
    pub fn is_firmlink(&self) -> bool {
        (self.flags & SF_FIRMLINK) != 0
    }

    #[inline]
    pub fn has_protected_flags(&self) -> bool {
        (self.flags & PROTECTED_BSD_FLAGS) != 0
    }

    fn from_libc_stat(st: &libc::stat, real_dev: i32, synth_dev: i32, gen_count: u32) -> Self {
        Self {
            real_dev,
            synth_dev,
            ino: st.st_ino,
            mode: st.st_mode,
            nlink: st.st_nlink,
            uid: st.st_uid,
            gid: st.st_gid,
            size: st.st_size.max(0) as u64,
            alloc_bytes: (st.st_blocks.max(0) as u64).saturating_mul(512),
            mtime_secs: st.st_mtime,
            mtime_nsecs: st.st_mtime_nsec,
            flags: st.st_flags,
            gen_count,
        }
    }
}

/// Mount metadata from `fstatfs(2)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MountInfo {
    pub fs_type: String,
    pub mnt_flags: u32,
    pub is_local: bool,
    pub is_rdonly: bool,
    pub bavail_bytes: u64,
    pub total_bytes: u64,
    pub mnt_on_name: PathBuf,
    pub mnt_from_name: String,
}

pub(crate) fn os_str_to_cstring(s: &OsStr) -> Result<CString, SysError> {
    CString::new(s.as_bytes()).map_err(|_| SysError::NulByte)
}

pub(crate) fn path_to_cstring(p: &Path) -> Result<CString, SysError> {
    os_str_to_cstring(p.as_os_str())
}

fn validate_single_component(name: &OsStr) -> Result<CString, SysError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.contains(&b'/') {
        return Err(SysError::InvalidPath(format!(
            "expected single path component, got {:?}",
            name
        )));
    }
    os_str_to_cstring(name)
}

/// Open an absolute or relative directory refusing symlinks anywhere in the path.
/// Uses `O_NOFOLLOW_ANY` on macOS 15+, falling back to component-by-component `O_NOFOLLOW` walk.
pub fn open_dir_nofollow_any(path: &Path) -> Result<OwnedFd, SysError> {
    let caps = MacOsCaps::detect();
    if caps.nofollow_any {
        let c_path = path_to_cstring(path)?;
        // SAFETY: `c_path` is a valid NUL-terminated string; open does not take variadic mode for O_RDONLY.
        let fd = unsafe {
            libc::open(
                c_path.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NOFOLLOW_ANY,
            )
        };
        if fd >= 0 {
            // SAFETY: `fd` is a freshly opened owned file descriptor.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(SysError::Io {
                op: "open(O_NOFOLLOW_ANY)",
                source: err,
            });
        }
    }

    // Fallback: component-by-component openat(O_NOFOLLOW | O_DIRECTORY).
    let mut cur: Option<OwnedFd> = None;
    for comp in path.components() {
        match comp {
            Component::RootDir => {
                // SAFETY: static C string literal.
                let fd = unsafe { libc::open(c"/".as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
                if fd < 0 {
                    return Err(SysError::last_os("open(/)"));
                }
                // SAFETY: freshly opened fd.
                cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
            }
            Component::CurDir => {
                if cur.is_none() {
                    // SAFETY: static C string literal.
                    let fd =
                        unsafe { libc::open(c".".as_ptr(), O_RDONLY | O_DIRECTORY | O_CLOEXEC) };
                    if fd < 0 {
                        return Err(SysError::last_os("open(.)"));
                    }
                    // SAFETY: freshly opened fd.
                    cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
                }
            }
            Component::ParentDir | Component::Prefix(_) => {
                return Err(SysError::InvalidPath(format!(
                    "disallowed path component in {:?}",
                    path
                )));
            }
            Component::Normal(seg) => {
                let c_seg = validate_single_component(seg)?;
                let base_fd = cur.as_ref().map_or(AT_FDCWD, |f| f.as_raw_fd());
                // SAFETY: `c_seg` is a validated NUL-terminated single component.
                let fd = unsafe {
                    libc::openat(
                        base_fd,
                        c_seg.as_ptr(),
                        O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
                    )
                };
                if fd < 0 {
                    return Err(SysError::last_os("openat(dir_component)"));
                }
                // SAFETY: freshly opened fd.
                cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
            }
        }
    }

    cur.ok_or_else(|| SysError::InvalidPath("empty directory path".to_string()))
}

/// Open a relative directory strictly beneath `root_fd`, refusing symlinks and `..` traversal.
/// Uses single-syscall `O_RESOLVE_BENEATH | O_NOFOLLOW_ANY` on macOS 15+, falling back to
/// component-by-component `openat(O_NOFOLLOW | O_DIRECTORY)` on older macOS.
pub fn openat_dir_beneath(root_fd: BorrowedFd<'_>, rel: &Path) -> Result<OwnedFd, SysError> {
    if rel.is_absolute() {
        return Err(SysError::InvalidPath(format!(
            "relative path required, got {:?}",
            rel
        )));
    }

    // Pre-validate components in Rust so `..` never slips past any fallback path.
    let mut segments: Vec<&OsStr> = Vec::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => segments.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(SysError::InvalidPath(format!(
                    "traversal component disallowed in {:?}",
                    rel
                )));
            }
        }
    }

    if segments.is_empty() {
        let fd = unsafe {
            libc::openat(
                root_fd.as_raw_fd(),
                c".".as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(SysError::last_os("openat(.)"));
        }
        // SAFETY: freshly opened fd.
        return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
    }

    let caps = MacOsCaps::detect();
    if caps.resolve_beneath && caps.nofollow_any {
        let c_rel = path_to_cstring(rel)?;
        // SAFETY: `root_fd` is valid and `c_rel` is NUL-terminated.
        let fd = unsafe {
            libc::openat(
                root_fd.as_raw_fd(),
                c_rel.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW | O_NOFOLLOW_ANY | O_RESOLVE_BENEATH,
            )
        };
        if fd >= 0 {
            // SAFETY: freshly opened fd.
            return Ok(unsafe { OwnedFd::from_raw_fd(fd) });
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(SysError::Io {
                op: "openat(O_RESOLVE_BENEATH)",
                source: err,
            });
        }
    }

    // Component-by-component fallback with strict O_NOFOLLOW | O_DIRECTORY.
    let mut cur: Option<OwnedFd> = None;
    for seg in segments {
        let c_seg = validate_single_component(seg)?;
        let base = cur.as_ref().map_or(root_fd.as_raw_fd(), |f| f.as_raw_fd());
        // SAFETY: `base` is a valid open directory fd and `c_seg` is a single validated component.
        let fd = unsafe {
            libc::openat(
                base,
                c_seg.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
            )
        };
        if fd < 0 {
            return Err(SysError::last_os("openat(beneath_component)"));
        }
        // SAFETY: freshly opened fd.
        cur = Some(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    cur.ok_or_else(|| SysError::InvalidPath("empty relative path".to_string()))
}

/// Open a single-component regular file read-only relative to `dirfd` without following symlinks,
/// with `O_NONBLOCK` (so a TOCTOU swap to a FIFO cannot hang) and `F_NOCACHE` (so large reads
/// don't evict the macOS buffer cache). Verifies the opened descriptor is a regular file.
pub fn openat_file_nocache_nofollow(dirfd: BorrowedFd<'_>, name: &OsStr) -> Result<File, SysError> {
    let c_name = validate_single_component(name)?;
    let caps = MacOsCaps::detect();
    let base_flags = O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK;
    let flags = if caps.resolve_beneath {
        base_flags | O_RESOLVE_BENEATH
    } else {
        base_flags
    };

    // SAFETY: `dirfd` is valid and `c_name` is a validated single NUL-terminated component.
    let mut fd = unsafe { libc::openat(dirfd.as_raw_fd(), c_name.as_ptr(), flags) };
    if fd < 0
        && caps.resolve_beneath
        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINVAL)
    {
        // SAFETY: retry without O_RESOLVE_BENEATH if unsupported on this mount/kernel.
        fd = unsafe { libc::openat(dirfd.as_raw_fd(), c_name.as_ptr(), base_flags) };
    }
    if fd < 0 {
        return Err(SysError::last_os("openat(file_nocache)"));
    }

    // Wrap immediately so any error path closes the descriptor cleanly.
    // SAFETY: `fd` is an exclusively owned freshly opened descriptor.
    let file = unsafe { File::from_raw_fd(fd) };

    // Verify we actually opened a regular file (rejects FIFOs/devices/dirs swapped via TOCTOU).
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `file` owns a valid fd and `st` is writable.
    if unsafe { libc::fstat(file.as_raw_fd(), &mut st) } != 0 {
        return Err(SysError::last_os("fstat(file_nocache)"));
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG {
        return Err(SysError::InvalidPath(
            "expected regular file in openat_file_nocache_nofollow".to_string(),
        ));
    }

    // Best-effort F_NOCACHE (some virtual filesystems return ENOTSUP; non-fatal).
    // SAFETY: `file` holds a valid open descriptor.
    let _ = unsafe { libc::fcntl(file.as_raw_fd(), F_NOCACHE, 1 as libc::c_int) };

    Ok(file)
}

/// `fstatat` with `AT_SYMLINK_NOFOLLOW | AT_REALDEV` so `real_dev` reflects the physical volume
/// and `synth_dev` reflects the standard POSIX/libproc `st_dev`.
pub fn fstatat_realdev(dirfd: BorrowedFd<'_>, name: &OsStr) -> Result<RealStat, SysError> {
    fstatat_realdev_raw(dirfd.as_raw_fd(), name)
}

/// Path-based `fstatat(AT_FDCWD, path, AT_SYMLINK_NOFOLLOW | AT_REALDEV)` without following
/// a terminal symlink. Populates both true physical `real_dev` and POSIX `synth_dev`.
pub fn lstat_realdev(path: &Path) -> Result<RealStat, SysError> {
    fstatat_realdev_raw(AT_FDCWD, path.as_os_str())
}

fn fstatat_realdev_raw(dirfd: libc::c_int, name: &OsStr) -> Result<RealStat, SysError> {
    let c_name = os_str_to_cstring(name)?;
    let mut st_synth: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dirfd` is valid (or AT_FDCWD), `c_name` is NUL-terminated, `st_synth` is writable.
    if unsafe { libc::fstatat(dirfd, c_name.as_ptr(), &mut st_synth, AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(SysError::last_os("fstatat(AT_SYMLINK_NOFOLLOW)"));
    }
    let synth_dev = st_synth.st_dev;

    // Fetch Darwin's `ATTR_CMN_GEN_COUNT` + `ATTR_CMNEXT_REALDEVID` via `getattrlistat`
    // so `RealStat::gen_count` matches `BulkEntry::gen_count` (POSIX `stat.st_gen` is 0 for
    // unprivileged users on APFS, whereas `ATTR_CMN_GEN_COUNT` is the true change counter).
    let (attr_real_dev, attr_gen_count) = getattrlistat_realdev_and_gencount(dirfd, &c_name);
    let gen_count = attr_gen_count.unwrap_or(st_synth.st_gen);

    if let Some(real_dev) = attr_real_dev {
        return Ok(RealStat::from_libc_stat(
            &st_synth, real_dev, synth_dev, gen_count,
        ));
    }

    let caps = MacOsCaps::detect();
    if caps.at_realdev {
        let mut st_real: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dirfd` is valid (or AT_FDCWD), `c_name` is NUL-terminated, `st_real` is writable.
        let rc = unsafe {
            libc::fstatat(
                dirfd,
                c_name.as_ptr(),
                &mut st_real,
                AT_SYMLINK_NOFOLLOW | AT_REALDEV,
            )
        };
        if rc == 0 {
            return Ok(RealStat::from_libc_stat(
                &st_real,
                st_real.st_dev,
                synth_dev,
                gen_count,
            ));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINVAL) {
            return Err(SysError::Io {
                op: "fstatat(AT_REALDEV)",
                source: err,
            });
        }
    }

    Ok(RealStat::from_libc_stat(
        &st_synth, synth_dev, synth_dev, gen_count,
    ))
}

/// Open any existing path (file or directory, never following terminal symlink) with `O_EVTONLY`,
/// suitable for metadata inspection (`fd_getpath`, `fstat_fd_realdev`) without requiring read
/// permission or preventing volume unmount.
pub fn open_evtonly_nofollow(path: &Path) -> Result<OwnedFd, SysError> {
    let c_path = path_to_cstring(path)?;
    // SAFETY: `c_path` is a valid NUL-terminated path.
    let fd = unsafe { libc::open(c_path.as_ptr(), O_EVTONLY | O_NOFOLLOW | O_CLOEXEC) };
    if fd < 0 {
        return Err(SysError::last_os("open(O_EVTONLY)"));
    }
    // SAFETY: freshly opened fd.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

/// Return the current process effective UID (`geteuid(2)`).
pub fn current_uid() -> u32 {
    // SAFETY: `geteuid()` is always safe and infallible.
    unsafe { libc::geteuid() }
}

/// Query stat + true physical `real_dev` + `ATTR_CMN_GEN_COUNT` for an already-open fd.
/// Combines `fstat(2)` with `fgetattrlist(ATTR_CMN_GEN_COUNT | ATTR_CMNEXT_REALDEVID)` so
/// both `real_dev` and `gen_count` match `getattrlistbulk(2)` on APFS.
pub fn fstat_fd_realdev(fd: BorrowedFd<'_>) -> Result<RealStat, SysError> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is valid and `st` is writable.
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(SysError::last_os("fstat"));
    }
    let synth_dev = st.st_dev;
    let (attr_real_dev, attr_gen_count) = fgetattrlist_realdev_and_gencount(fd);
    let real_dev = attr_real_dev.unwrap_or(synth_dev);
    let gen_count = attr_gen_count.unwrap_or(st.st_gen);
    Ok(RealStat::from_libc_stat(&st, real_dev, synth_dev, gen_count))
}

fn parse_realdev_gencount_buf(buf: &[u8]) -> (Option<i32>, Option<u32>) {
    if buf.len() < 4 + std::mem::size_of::<AttributeSet>() {
        return (None, None);
    }
    let rec_len = u32::from_ne_bytes(buf[0..4].try_into().unwrap()) as usize;
    let limit = rec_len.min(buf.len());
    let mut cur = 4usize;
    if cur + std::mem::size_of::<AttributeSet>() > limit {
        return (None, None);
    }
    // SAFETY: bounds checked above; `read_unaligned` handles 4-byte alignment.
    let returned = unsafe { buf.as_ptr().add(cur).cast::<AttributeSet>().read_unaligned() };
    cur += std::mem::size_of::<AttributeSet>();

    let gen_count = if (returned.commonattr & ATTR_CMN_GEN_COUNT) != 0 && cur + 4 <= limit {
        let v = u32::from_ne_bytes(buf[cur..cur + 4].try_into().unwrap());
        cur += 4;
        Some(v)
    } else {
        None
    };

    let real_dev = if (returned.forkattr & ATTR_CMNEXT_REALDEVID) != 0 && cur + 4 <= limit {
        let v = i32::from_ne_bytes(buf[cur..cur + 4].try_into().unwrap());
        Some(v)
    } else {
        None
    };

    (real_dev, gen_count)
}

fn fgetattrlist_realdev_and_gencount(fd: BorrowedFd<'_>) -> (Option<i32>, Option<u32>) {
    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_GEN_COUNT,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_REALDEVID,
    };
    #[repr(C, align(4))]
    struct Buf([u8; 64]);
    let mut buf = Buf([0u8; 64]);
    // SAFETY: `attr_list` and `buf` are properly sized and 4-byte aligned for `fgetattrlist`.
    let rc = unsafe {
        fgetattrlist(
            fd.as_raw_fd(),
            (&mut attr_list as *mut AttrList).cast::<libc::c_void>(),
            buf.0.as_mut_ptr().cast::<libc::c_void>(),
            buf.0.len(),
            FSOPT_ATTR_CMN_EXTENDED as libc::c_uint,
        )
    };
    if rc == 0 {
        parse_realdev_gencount_buf(&buf.0)
    } else {
        (None, None)
    }
}

fn getattrlistat_realdev_and_gencount(
    dirfd: libc::c_int,
    c_name: &CStr,
) -> (Option<i32>, Option<u32>) {
    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS | ATTR_CMN_GEN_COUNT,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_REALDEVID,
    };
    #[repr(C, align(4))]
    struct Buf([u8; 64]);
    let mut buf = Buf([0u8; 64]);
    let opts = (FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED) as libc::c_ulong;
    // SAFETY: `dirfd`, `c_name`, `attr_list`, and `buf` satisfy `getattrlistat(2)`.
    let rc = unsafe {
        getattrlistat(
            dirfd,
            c_name.as_ptr(),
            (&mut attr_list as *mut AttrList).cast::<libc::c_void>(),
            buf.0.as_mut_ptr().cast::<libc::c_void>(),
            buf.0.len(),
            opts,
        )
    };
    if rc == 0 {
        parse_realdev_gencount_buf(&buf.0)
    } else {
        (None, None)
    }
}

/// Resolve the canonical on-disk path for an open fd via `fcntl(fd, F_GETPATH)`.
/// Collapses `/System/Volumes/Data/<firmlink>/...` to `/<firmlink>/...`, resolves `/var` -> `/private/var`,
/// and returns true on-disk casing.
pub fn fd_getpath(fd: BorrowedFd<'_>) -> Result<PathBuf, SysError> {
    fd_getpath_cmd(fd, F_GETPATH, "fcntl(F_GETPATH)")
}

/// Resolve the non-firmlinked physical path via `fcntl(fd, F_GETPATH_NOFIRMLINK)`.
pub fn fd_getpath_nofirmlink(fd: BorrowedFd<'_>) -> Result<PathBuf, SysError> {
    fd_getpath_cmd(fd, F_GETPATH_NOFIRMLINK, "fcntl(F_GETPATH_NOFIRMLINK)")
}

fn fd_getpath_cmd(
    fd: BorrowedFd<'_>,
    cmd: libc::c_int,
    op: &'static str,
) -> Result<PathBuf, SysError> {
    let mut buf = [0u8; libc::PATH_MAX as usize];
    // SAFETY: `buf` has size `PATH_MAX` as required by Darwin `F_GETPATH` / `F_GETPATH_NOFIRMLINK`.
    if unsafe { libc::fcntl(fd.as_raw_fd(), cmd, buf.as_mut_ptr()) } != 0 {
        return Err(SysError::last_os(op));
    }
    let nul = buf
        .iter()
        .position(|&b| b == 0)
        .ok_or(SysError::BufferTooSmall)?;
    Ok(PathBuf::from(OsString::from_vec(buf[..nul].to_vec())))
}

/// Read mount metadata for an open fd via `fstatfs(2)`.
pub fn fstatfs_info(fd: BorrowedFd<'_>) -> Result<MountInfo, SysError> {
    let mut sfs: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is valid and `sfs` is valid writable memory.
    if unsafe { libc::fstatfs(fd.as_raw_fd(), &mut sfs) } != 0 {
        return Err(SysError::last_os("fstatfs"));
    }

    let fs_type = c_char_array_to_string(&sfs.f_fstypename);
    let mnt_on_bytes = c_char_array_to_bytes(&sfs.f_mntonname);
    let mnt_on_name = PathBuf::from(OsString::from_vec(mnt_on_bytes));
    let mnt_from_name = c_char_array_to_string(&sfs.f_mntfromname);
    let mnt_flags = sfs.f_flags;
    let bavail_bytes = (sfs.f_bavail).saturating_mul(sfs.f_bsize as u64);
    let total_bytes = (sfs.f_blocks).saturating_mul(sfs.f_bsize as u64);

    Ok(MountInfo {
        fs_type,
        mnt_flags,
        is_local: (mnt_flags & MNT_LOCAL) != 0,
        is_rdonly: (mnt_flags & MNT_RDONLY) != 0,
        bavail_bytes,
        total_bytes,
        mnt_on_name,
        mnt_from_name,
    })
}

fn c_char_array_to_bytes(arr: &[libc::c_char]) -> Vec<u8> {
    let mut out = Vec::with_capacity(arr.len());
    for &c in arr {
        if c == 0 {
            break;
        }
        out.push(c as u8);
    }
    out
}

fn c_char_array_to_string(arr: &[libc::c_char]) -> String {
    String::from_utf8_lossy(&c_char_array_to_bytes(arr)).into_owned()
}

/// Query whether the volume backing `fd` is case-sensitive (`VOL_CAP_FMT_CASE_SENSITIVE`).
pub fn volume_case_sensitive(fd: BorrowedFd<'_>) -> Result<bool, SysError> {
    let mount = fstatfs_info(fd)?;
    let c_mnt = path_to_cstring(&mount.mnt_on_name)?;
    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: 0,
        volattr: ATTR_VOL_INFO | ATTR_VOL_CAPABILITIES,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };

    #[repr(C, align(4))]
    struct VolCapBuf {
        len: u32,
        capabilities: [u32; 4],
        valid: [u32; 4],
    }

    let mut buf = VolCapBuf {
        len: 0,
        capabilities: [0; 4],
        valid: [0; 4],
    };

    // SAFETY: `c_mnt` is valid NUL-terminated path; `attr_list` and `buf` match `getattrlist(2)`.
    let rc = unsafe {
        getattrlist(
            c_mnt.as_ptr(),
            (&mut attr_list as *mut AttrList).cast::<libc::c_void>(),
            (&mut buf as *mut VolCapBuf).cast::<libc::c_void>(),
            std::mem::size_of::<VolCapBuf>(),
            0,
        )
    };
    if rc != 0 {
        return Err(SysError::last_os("getattrlist(ATTR_VOL_CAPABILITIES)"));
    }

    let valid = (buf.valid[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_CASE_SENSITIVE) != 0;
    let sensitive = (buf.capabilities[VOL_CAPABILITIES_FORMAT] & VOL_CAP_FMT_CASE_SENSITIVE) != 0;
    Ok(valid && sensitive)
}

/// Safe descriptor-anchored `unlinkat(2)` enforcing single-component names and Darwin's
/// `AT_SYMLINK_NOFOLLOW_ANY | AT_RESOLVE_BENEATH` + optional `AT_NODELETEBUSY`, `AT_UNIQUE`,
/// and `AT_REMOVEDIR`.
///
/// **Fail-closed contract**: On `EINVAL`, this function NEVER strips `AT_NODELETEBUSY` or
/// `AT_UNIQUE` when requested; it may only omit `AT_SYMLINK_NOFOLLOW_ANY | AT_RESOLVE_BENEATH`
/// (which are already guaranteed by `dirfd` anchoring + single-component validation).
///
/// **macOS < 15 note**: When `!MacOsCaps::detect().at_nodeletebusy` or `!caps.at_unique`, the
/// kernel does not support those flags; callers MUST enforce `has_open_fd_for_uid` and
/// `nlink == 1` themselves before invoking `unlinkat_safe`.
pub fn unlinkat_safe(
    dirfd: BorrowedFd<'_>,
    name: &OsStr,
    is_dir: bool,
    require_unique: bool,
    reject_busy: bool,
) -> Result<(), SysError> {
    let c_name = validate_single_component(name)?;
    let caps = MacOsCaps::detect();

    // Mandatory safety flags that must NEVER be silently dropped on EINVAL.
    let mut mandatory_flags = if is_dir { AT_REMOVEDIR } else { 0 };
    if reject_busy && caps.at_nodeletebusy {
        mandatory_flags |= AT_NODELETEBUSY;
    }
    if require_unique && !is_dir && caps.at_unique {
        mandatory_flags |= AT_UNIQUE;
    }

    // Path-scoping defense-in-depth flags (already satisfied structurally by single-component + dirfd).
    let mut full_flags = mandatory_flags;
    if caps.at_symlink_nofollow_any {
        full_flags |= AT_SYMLINK_NOFOLLOW_ANY;
    }
    if caps.at_resolve_beneath {
        full_flags |= AT_RESOLVE_BENEATH;
    }

    // SAFETY: `dirfd` is a valid directory fd and `c_name` is a single validated component.
    let rc = unsafe { libc::unlinkat(dirfd.as_raw_fd(), c_name.as_ptr(), full_flags) };
    if rc == 0 {
        return Ok(());
    }
    let err = std::io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EINVAL) && full_flags != mandatory_flags {
        // Retry without the redundant path-scoping flags while strictly preserving
        // `AT_NODELETEBUSY`, `AT_UNIQUE`, and `AT_REMOVEDIR`.
        // SAFETY: `c_name` is a validated single component anchored to `dirfd`.
        let rc2 = unsafe { libc::unlinkat(dirfd.as_raw_fd(), c_name.as_ptr(), mandatory_flags) };
        if rc2 == 0 {
            return Ok(());
        }
        return Err(SysError::last_os("unlinkat(mandatory_flags)"));
    }
    Err(SysError::Io {
        op: "unlinkat",
        source: err,
    })
}

/// Add owner-write permission (and owner-rwx for directories) to a single entry via `fchmodat`
/// with `AT_SYMLINK_NOFOLLOW`. Intended strictly for allowlisted read-only caches (e.g. Go modcache).
///
/// Refuses symbolic links, mismatched file types (`st.is_dir() != is_dir`), non-regular/non-dir
/// objects, and entries carrying any protected BSD flag (`PROTECTED_BSD_FLAGS`).
pub fn fchmodat_user_write(
    dirfd: BorrowedFd<'_>,
    name: &OsStr,
    is_dir: bool,
) -> Result<(), SysError> {
    let c_name = validate_single_component(name)?;
    let st = fstatat_realdev(dirfd, name)?;
    if st.is_symlink() {
        return Err(SysError::InvalidPath(
            "refusing fchmodat on symbolic link".to_string(),
        ));
    }
    if st.has_protected_flags() {
        return Err(SysError::InvalidPath(format!(
            "refusing fchmodat on entry with protected BSD flags ({:#x})",
            st.flags
        )));
    }
    if is_dir && !st.is_dir() {
        return Err(SysError::InvalidPath(
            "refusing dir fchmodat on non-directory".to_string(),
        ));
    }
    if !is_dir && !st.is_file() {
        return Err(SysError::InvalidPath(
            "refusing file fchmodat on non-regular file".to_string(),
        ));
    }
    let add_bits: u16 = if is_dir { 0o700 } else { 0o200 };
    let new_mode = (st.mode & 0o7777) | add_bits;
    // SAFETY: `dirfd` is valid, `c_name` is a single component, and AT_SYMLINK_NOFOLLOW prevents following symlinks.
    let rc = unsafe {
        libc::fchmodat(
            dirfd.as_raw_fd(),
            c_name.as_ptr(),
            new_mode as libc::mode_t,
            AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(SysError::last_os("fchmodat"));
    }
    Ok(())
}

/// Exclusive atomic rename via Darwin `renameatx_np(..., RENAME_EXCL)` that fails with `EEXIST`
/// instead of overwriting an existing destination (Safety Invariant I12 for `restore`).
pub fn rename_excl(from: &Path, to: &Path) -> Result<(), SysError> {
    let c_from = path_to_cstring(from)?;
    let c_to = path_to_cstring(to)?;
    // SAFETY: `c_from` and `c_to` are valid NUL-terminated paths; `RENAME_EXCL` prevents clobbering.
    let rc = unsafe {
        renameatx_np(
            AT_FDCWD,
            c_from.as_ptr(),
            AT_FDCWD,
            c_to.as_ptr(),
            RENAME_EXCL,
        )
    };
    if rc != 0 {
        return Err(SysError::last_os("renameatx_np(RENAME_EXCL)"));
    }
    Ok(())
}

/// Return Apple Silicon performance-core count (`hw.perflevel0.physicalcpu`),
/// falling back to `std::thread::available_parallelism()`.
pub fn p_core_count() -> usize {
    const NAME: &CStr = c"hw.perflevel0.physicalcpu";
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
        return val as usize;
    }
    std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
}
