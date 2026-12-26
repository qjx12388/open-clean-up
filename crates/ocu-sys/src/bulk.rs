use crate::SysError;
use crate::constants::{
    ATTR_BIT_MAP_COUNT, ATTR_CMN_DEVID, ATTR_CMN_ERROR, ATTR_CMN_FILEID, ATTR_CMN_FLAGS,
    ATTR_CMN_GEN_COUNT, ATTR_CMN_MODTIME, ATTR_CMN_NAME, ATTR_CMN_OBJTYPE, ATTR_CMN_OWNERID,
    ATTR_CMN_RETURNED_ATTRS, ATTR_CMNEXT_CLONEID, ATTR_CMNEXT_EXT_FLAGS, ATTR_CMNEXT_PRIVATESIZE,
    ATTR_CMNEXT_REALDEVID, ATTR_DIR_ENTRYCOUNT, ATTR_DIR_LINKCOUNT, ATTR_DIR_MOUNTSTATUS,
    ATTR_FILE_ALLOCSIZE, ATTR_FILE_LINKCOUNT, ATTR_FILE_TOTALSIZE, DIR_MNTSTATUS_MNTPOINT,
    DIR_MNTSTATUS_TRIGGER, EF_IS_PURGEABLE, EF_IS_SPARSE, EF_IS_SYNC_ROOT, EF_IS_SYNTHETIC,
    EF_MAY_SHARE_BLOCKS, EF_NO_XATTRS, EF_SHARES_ALL_BLOCKS, FSOPT_ATTR_CMN_EXTENDED,
    FSOPT_NOFOLLOW, PROTECTED_BSD_FLAGS, SF_DATALESS, SF_FIRMLINK, SF_RESTRICTED, UF_COMPRESSED,
    VBLK, VCHR, VDIR, VFIFO, VLNK, VREG, VSOCK,
};
use crate::fs_ops::{AttrList, AttrReference, AttributeSet, os_str_to_cstring};
use std::ffi::OsStr;
use std::os::fd::{AsRawFd, BorrowedFd};
use std::os::unix::ffi::OsStrExt;

/// Reusable 64 KiB 8-byte-aligned buffer for `getattrlistbulk(2)`.
pub const BULK_BUF_SIZE: usize = 65_536;

#[repr(C, align(8))]
pub struct BulkAttrBuffer {
    bytes: [u8; BULK_BUF_SIZE],
}

impl BulkAttrBuffer {
    /// Allocate a boxed 64 KiB 8-byte-aligned buffer on the heap (safe for worker threads).
    pub fn new_boxed() -> Box<Self> {
        // SAFETY: `BulkAttrBuffer` is a plain `[u8; BULK_BUF_SIZE]` array where all-zero is valid.
        unsafe {
            let layout = std::alloc::Layout::new::<Self>();
            let ptr = std::alloc::alloc_zeroed(layout).cast::<Self>();
            if ptr.is_null() {
                std::alloc::handle_alloc_error(layout);
            }
            Box::from_raw(ptr)
        }
    }

    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    #[inline]
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }
}

/// Vnode object type decoded from `ATTR_CMN_OBJTYPE` (`enum vtype`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjType {
    Regular,
    Directory,
    Symlink,
    Block,
    Char,
    Socket,
    Fifo,
    Other(u32),
}

impl ObjType {
    #[inline]
    fn from_raw(raw: u32) -> Self {
        match raw {
            VREG => Self::Regular,
            VDIR => Self::Directory,
            VLNK => Self::Symlink,
            VBLK => Self::Block,
            VCHR => Self::Char,
            VSOCK => Self::Socket,
            VFIFO => Self::Fifo,
            other => Self::Other(other),
        }
    }
}

/// Zero-copy directory entry decoded directly from a `getattrlistbulk(2)` buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkEntry<'a> {
    pub name: &'a OsStr,
    /// Standard (potentially synthetic) device ID (`ATTR_CMN_DEVID`).
    pub dev: i32,
    /// True physical volume device ID (`ATTR_CMNEXT_REALDEVID`), falling back to `dev`.
    pub real_dev: i32,
    pub obj_type: ObjType,
    pub mtime_secs: i64,
    pub mtime_nsecs: i64,
    pub owner_uid: u32,
    pub flags: u32,
    pub gen_count: u32,
    pub file_id: u64,
    /// Direct child count for directories (`ATTR_DIR_ENTRYCOUNT`), excluding `.` and `..`.
    pub entry_count: Option<u32>,
    pub mount_status: u32,
    pub link_count: u32,
    /// Logical byte length across all forks (`ATTR_FILE_TOTALSIZE`).
    pub total_size: u64,
    /// Physical allocated bytes on disk (`ATTR_FILE_ALLOCSIZE`, matches `st_blocks * 512`).
    pub alloc_size: u64,
    /// APFS clone data stream identifier (`ATTR_CMNEXT_CLONEID`).
    pub clone_id: u64,
    /// APFS extended flags (`ATTR_CMNEXT_EXT_FLAGS`, `EF_*`).
    pub ext_flags: u64,
    /// Per-entry error code reported via `ATTR_CMN_ERROR`, if any.
    pub entry_error: Option<i32>,
}

impl<'a> BulkEntry<'a> {
    #[inline]
    pub fn is_dir(&self) -> bool {
        self.obj_type == ObjType::Directory
    }

    #[inline]
    pub fn is_file(&self) -> bool {
        self.obj_type == ObjType::Regular
    }

    #[inline]
    pub fn is_symlink(&self) -> bool {
        self.obj_type == ObjType::Symlink
    }

    #[inline]
    pub fn is_dataless(&self) -> bool {
        (self.flags & SF_DATALESS) != 0
    }

    #[inline]
    pub fn is_firmlink(&self) -> bool {
        (self.flags & SF_FIRMLINK) != 0
    }

    #[inline]
    pub fn is_restricted(&self) -> bool {
        (self.flags & SF_RESTRICTED) != 0
    }

    #[inline]
    pub fn is_compressed(&self) -> bool {
        (self.flags & UF_COMPRESSED) != 0
    }

    #[inline]
    pub fn has_protected_flags(&self) -> bool {
        (self.flags & PROTECTED_BSD_FLAGS) != 0
    }

    #[inline]
    pub fn is_mount_point(&self) -> bool {
        (self.mount_status & DIR_MNTSTATUS_MNTPOINT) != 0
    }

    #[inline]
    pub fn is_automount_trigger(&self) -> bool {
        (self.mount_status & DIR_MNTSTATUS_TRIGGER) != 0
    }

    #[inline]
    pub fn is_sync_root(&self) -> bool {
        (self.ext_flags & EF_IS_SYNC_ROOT) != 0
    }

    #[inline]
    pub fn is_synthetic(&self) -> bool {
        (self.ext_flags & EF_IS_SYNTHETIC) != 0
    }

    #[inline]
    pub fn is_purgeable(&self) -> bool {
        (self.ext_flags & EF_IS_PURGEABLE) != 0
    }

    #[inline]
    pub fn is_sparse(&self) -> bool {
        (self.ext_flags & EF_IS_SPARSE) != 0
    }

    #[inline]
    pub fn has_no_xattrs(&self) -> bool {
        (self.ext_flags & EF_NO_XATTRS) != 0
    }

    #[inline]
    pub fn may_share_blocks(&self) -> bool {
        (self.ext_flags & EF_MAY_SHARE_BLOCKS) != 0
    }

    #[inline]
    pub fn shares_all_blocks(&self) -> bool {
        (self.ext_flags & EF_SHARES_ALL_BLOCKS) != 0
    }

    #[inline]
    pub fn is_empty_dir(&self) -> bool {
        self.is_dir() && self.entry_count == Some(0)
    }
}

unsafe extern "C" {
    fn getattrlistbulk(
        dirfd: libc::c_int,
        attr_list: *mut libc::c_void,
        attr_buf: *mut libc::c_void,
        attr_buf_size: libc::size_t,
        options: u64,
    ) -> libc::c_int;

    fn getattrlistat(
        dirfd: libc::c_int,
        path: *const libc::c_char,
        attr_list: *mut libc::c_void,
        attr_buf: *mut libc::c_void,
        attr_buf_size: libc::size_t,
        options: libc::c_ulong,
    ) -> libc::c_int;
}

const BULK_COMMON_ATTRS: u32 = ATTR_CMN_RETURNED_ATTRS
    | ATTR_CMN_NAME
    | ATTR_CMN_DEVID
    | ATTR_CMN_OBJTYPE
    | ATTR_CMN_MODTIME
    | ATTR_CMN_OWNERID
    | ATTR_CMN_FLAGS
    | ATTR_CMN_GEN_COUNT
    | ATTR_CMN_FILEID
    | ATTR_CMN_ERROR;

const BULK_DIR_ATTRS: u32 = ATTR_DIR_LINKCOUNT | ATTR_DIR_ENTRYCOUNT | ATTR_DIR_MOUNTSTATUS;

const BULK_FILE_ATTRS: u32 = ATTR_FILE_LINKCOUNT | ATTR_FILE_TOTALSIZE | ATTR_FILE_ALLOCSIZE;

// Empirically verified ~0% overhead on APFS Data volume; NEVER request ATTR_CMNEXT_PRIVATESIZE in bulk!
const BULK_CMNEXT_ATTRS: u32 = ATTR_CMNEXT_REALDEVID | ATTR_CMNEXT_CLONEID | ATTR_CMNEXT_EXT_FLAGS;

/// Read the next batch of directory entries from `dirfd` using `getattrlistbulk(2)`,
/// invoking `visit` for each decoded zero-copy `BulkEntry`.
///
/// Returns `Ok(0)` at end-of-directory; call repeatedly in a loop until `Ok(0)`.
pub fn read_dir_bulk<F>(
    dirfd: BorrowedFd<'_>,
    buf: &mut BulkAttrBuffer,
    mut visit: F,
) -> Result<usize, SysError>
where
    F: FnMut(BulkEntry<'_>),
{
    read_dir_bulk_while(dirfd, buf, |entry| {
        visit(entry);
        std::ops::ControlFlow::Continue(())
    })
}

/// Like [`read_dir_bulk`], but allows stopping mid-batch via [`std::ops::ControlFlow::Break`].
///
/// Returns the number of entries visited in this batch (`0` on EOF or immediate break).
pub fn read_dir_bulk_while<F>(
    dirfd: BorrowedFd<'_>,
    buf: &mut BulkAttrBuffer,
    mut visit: F,
) -> Result<usize, SysError>
where
    F: FnMut(BulkEntry<'_>) -> std::ops::ControlFlow<()>,
{
    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: BULK_COMMON_ATTRS,
        volattr: 0,
        dirattr: BULK_DIR_ATTRS,
        fileattr: BULK_FILE_ATTRS,
        forkattr: BULK_CMNEXT_ATTRS,
    };

    let options = FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED;
    // SAFETY: `dirfd` is a valid open directory descriptor, `attr_list` is valid,
    // and `buf` is 8-byte aligned with exact length `BULK_BUF_SIZE`.
    let count = unsafe {
        getattrlistbulk(
            dirfd.as_raw_fd(),
            (&mut attr_list as *mut AttrList).cast::<libc::c_void>(),
            buf.bytes.as_mut_ptr().cast::<libc::c_void>(),
            BULK_BUF_SIZE,
            options,
        )
    };

    if count < 0 {
        return Err(SysError::last_os("getattrlistbulk"));
    }
    if count == 0 {
        return Ok(0);
    }

    let raw = &buf.bytes;
    let count = count as usize;

    let mut rec_start: usize = 0;
    let mut visited = 0usize;
    for _ in 0..count {
        let rec_len = read_u32(raw, rec_start, raw.len())? as usize;
        if rec_len < 4 + std::mem::size_of::<AttributeSet>() {
            return Err(SysError::MalformedBulkRecord("record length smaller than header"));
        }
        let rec_end = rec_start
            .checked_add(rec_len)
            .ok_or(SysError::MalformedBulkRecord("record length overflow"))?;
        if rec_end > raw.len() {
            return Err(SysError::MalformedBulkRecord("record extends past buffer"));
        }

        let entry = parse_bulk_record(raw, rec_start, rec_end)?;
        visited += 1;
        if visit(entry).is_break() {
            break;
        }
        rec_start = rec_end;
    }

    Ok(visited)
}

fn parse_bulk_record<'a>(
    raw: &'a [u8],
    rec_start: usize,
    rec_end: usize,
) -> Result<BulkEntry<'a>, SysError> {
    let mut cur = rec_start + 4;

    // 1. ATTR_CMN_RETURNED_ATTRS is always first.
    let returned = read_struct::<AttributeSet>(raw, &mut cur, rec_end)?;

    // 2. ATTR_CMN_ERROR is always second (BEFORE ATTR_CMN_NAME) per getattrlistbulk(2).
    let entry_error = if (returned.commonattr & ATTR_CMN_ERROR) != 0 {
        let code = read_u32_advance(raw, &mut cur, rec_end)?;
        if code != 0 { Some(code as i32) } else { None }
    } else {
        None
    };

    // 3. Common attributes in ascending bit order.
    let name: &'a OsStr = if (returned.commonattr & ATTR_CMN_NAME) != 0 {
        let ref_pos = cur;
        let attr_ref = read_struct::<AttrReference>(raw, &mut cur, rec_end)?;
        extract_attr_name(raw, ref_pos, attr_ref, rec_end)?
    } else {
        OsStr::from_bytes(b"")
    };

    // Per getattrlistbulk(2): if ATTR_CMN_ERROR is non-zero, remaining attrs are omitted.
    if entry_error.is_some() {
        return Ok(BulkEntry {
            name,
            dev: 0,
            real_dev: 0,
            obj_type: ObjType::Other(0),
            mtime_secs: 0,
            mtime_nsecs: 0,
            owner_uid: 0,
            flags: 0,
            gen_count: 0,
            file_id: 0,
            entry_count: None,
            mount_status: 0,
            link_count: 0,
            total_size: 0,
            alloc_size: 0,
            clone_id: 0,
            ext_flags: 0,
            entry_error,
        });
    }

    let dev = if (returned.commonattr & ATTR_CMN_DEVID) != 0 {
        read_i32_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    let obj_type = if (returned.commonattr & ATTR_CMN_OBJTYPE) != 0 {
        ObjType::from_raw(read_u32_advance(raw, &mut cur, rec_end)?)
    } else {
        ObjType::Other(0)
    };

    let (mtime_secs, mtime_nsecs) = if (returned.commonattr & ATTR_CMN_MODTIME) != 0 {
        let ts = read_struct::<libc::timespec>(raw, &mut cur, rec_end)?;
        (ts.tv_sec, ts.tv_nsec)
    } else {
        (0, 0)
    };

    let owner_uid = if (returned.commonattr & ATTR_CMN_OWNERID) != 0 {
        read_u32_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    let flags = if (returned.commonattr & ATTR_CMN_FLAGS) != 0 {
        read_u32_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    let gen_count = if (returned.commonattr & ATTR_CMN_GEN_COUNT) != 0 {
        read_u32_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    let file_id = if (returned.commonattr & ATTR_CMN_FILEID) != 0 {
        read_u64_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    // 4. Directory attributes (present for VDIR).
    let mut link_count: u32 = 0;
    let mut entry_count: Option<u32> = None;
    let mut mount_status: u32 = 0;

    if (returned.dirattr & ATTR_DIR_LINKCOUNT) != 0 {
        link_count = read_u32_advance(raw, &mut cur, rec_end)?;
    }
    if (returned.dirattr & ATTR_DIR_ENTRYCOUNT) != 0 {
        entry_count = Some(read_u32_advance(raw, &mut cur, rec_end)?);
    }
    if (returned.dirattr & ATTR_DIR_MOUNTSTATUS) != 0 {
        mount_status = read_u32_advance(raw, &mut cur, rec_end)?;
    }

    // 5. File attributes (present for non-VDIR).
    let mut total_size: u64 = 0;
    let mut alloc_size: u64 = 0;

    if (returned.fileattr & ATTR_FILE_LINKCOUNT) != 0 {
        link_count = read_u32_advance(raw, &mut cur, rec_end)?;
    }
    if (returned.fileattr & ATTR_FILE_TOTALSIZE) != 0 {
        total_size = read_i64_advance(raw, &mut cur, rec_end)?.max(0) as u64;
    }
    if (returned.fileattr & ATTR_FILE_ALLOCSIZE) != 0 {
        alloc_size = read_i64_advance(raw, &mut cur, rec_end)?.max(0) as u64;
    }

    // 6. Extended common attributes (returned in `forkattr` via `FSOPT_ATTR_CMN_EXTENDED`).
    let real_dev = if (returned.forkattr & ATTR_CMNEXT_REALDEVID) != 0 {
        read_i32_advance(raw, &mut cur, rec_end)?
    } else {
        dev
    };

    let clone_id = if (returned.forkattr & ATTR_CMNEXT_CLONEID) != 0 {
        read_u64_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    let ext_flags = if (returned.forkattr & ATTR_CMNEXT_EXT_FLAGS) != 0 {
        read_u64_advance(raw, &mut cur, rec_end)?
    } else {
        0
    };

    Ok(BulkEntry {
        name,
        dev,
        real_dev,
        obj_type,
        mtime_secs,
        mtime_nsecs,
        owner_uid,
        flags,
        gen_count,
        file_id,
        entry_count,
        mount_status,
        link_count,
        total_size,
        alloc_size,
        clone_id,
        ext_flags,
        entry_error: None,
    })
}

fn extract_attr_name(
    raw: &[u8],
    ref_pos: usize,
    attr_ref: AttrReference,
    rec_end: usize,
) -> Result<&OsStr, SysError> {
    if attr_ref.attr_dataoffset < 0 {
        return Err(SysError::MalformedBulkRecord("negative attr_dataoffset"));
    }
    let start = ref_pos
        .checked_add(attr_ref.attr_dataoffset as usize)
        .ok_or(SysError::MalformedBulkRecord("name offset overflow"))?;
    let end = start
        .checked_add(attr_ref.attr_length as usize)
        .ok_or(SysError::MalformedBulkRecord("name length overflow"))?;
    if end > rec_end {
        return Err(SysError::MalformedBulkRecord("name extends past record"));
    }
    let mut slice = &raw[start..end];
    while let Some(&0) = slice.last() {
        slice = &slice[..slice.len() - 1];
    }
    Ok(OsStr::from_bytes(slice))
}

/// Lazily query `ATTR_CMNEXT_PRIVATESIZE` for a single entry relative to `dirfd`.
/// Only invoke on files where `BulkEntry::may_share_blocks()` is true or when accurate
/// snapshot-adjusted accounting is explicitly requested.
pub fn getattrlistat_private_size(dirfd: BorrowedFd<'_>, name: &OsStr) -> Result<u64, SysError> {
    let c_name = os_str_to_cstring(name)?;
    let mut attr_list = AttrList {
        bitmapcount: ATTR_BIT_MAP_COUNT,
        reserved: 0,
        commonattr: ATTR_CMN_RETURNED_ATTRS,
        volattr: 0,
        dirattr: 0,
        fileattr: 0,
        forkattr: ATTR_CMNEXT_PRIVATESIZE,
    };

    #[repr(C, align(4))]
    struct PrivSizeBuf {
        len: u32,
        returned: AttributeSet,
        // Packed on 4-byte boundary in Darwin getattrlist wire format!
        private_size_bytes: [u8; 8],
        _pad: [u8; 16],
    }

    let mut buf = PrivSizeBuf {
        len: 0,
        returned: AttributeSet::default(),
        private_size_bytes: [0; 8],
        _pad: [0; 16],
    };

    let options = (FSOPT_NOFOLLOW | FSOPT_ATTR_CMN_EXTENDED) as libc::c_ulong;
    // SAFETY: `dirfd`, `c_name`, `attr_list`, and `buf` satisfy `getattrlistat(2)` contracts.
    let rc = unsafe {
        getattrlistat(
            dirfd.as_raw_fd(),
            c_name.as_ptr(),
            (&mut attr_list as *mut AttrList).cast::<libc::c_void>(),
            (&mut buf as *mut PrivSizeBuf).cast::<libc::c_void>(),
            std::mem::size_of::<PrivSizeBuf>(),
            options,
        )
    };
    if rc != 0 {
        return Err(SysError::last_os("getattrlistat(ATTR_CMNEXT_PRIVATESIZE)"));
    }

    if (buf.returned.forkattr & ATTR_CMNEXT_PRIVATESIZE) == 0 {
        return Err(SysError::Unsupported(
            "ATTR_CMNEXT_PRIVATESIZE not returned by filesystem",
        ));
    }

    let min_len = 4 + std::mem::size_of::<AttributeSet>() + 8;
    if (buf.len as usize) < min_len {
        return Err(SysError::MalformedBulkRecord(
            "getattrlistat private size record truncated",
        ));
    }

    let priv_size = i64::from_ne_bytes(buf.private_size_bytes);
    Ok(priv_size.max(0) as u64)
}

#[inline]
fn read_u32(raw: &[u8], off: usize, limit: usize) -> Result<u32, SysError> {
    let end = off
        .checked_add(4)
        .ok_or(SysError::MalformedBulkRecord("offset overflow"))?;
    if end > limit {
        return Err(SysError::MalformedBulkRecord("truncated u32"));
    }
    let bytes: [u8; 4] = raw[off..end].try_into().unwrap();
    Ok(u32::from_ne_bytes(bytes))
}

#[inline]
fn read_u32_advance(raw: &[u8], cur: &mut usize, limit: usize) -> Result<u32, SysError> {
    let v = read_u32(raw, *cur, limit)?;
    *cur += 4;
    Ok(v)
}

#[inline]
fn read_i32_advance(raw: &[u8], cur: &mut usize, limit: usize) -> Result<i32, SysError> {
    Ok(read_u32_advance(raw, cur, limit)? as i32)
}

#[inline]
fn read_u64_advance(raw: &[u8], cur: &mut usize, limit: usize) -> Result<u64, SysError> {
    let end = cur
        .checked_add(8)
        .ok_or(SysError::MalformedBulkRecord("offset overflow"))?;
    if end > limit {
        return Err(SysError::MalformedBulkRecord("truncated u64"));
    }
    let bytes: [u8; 8] = raw[*cur..end].try_into().unwrap();
    *cur = end;
    Ok(u64::from_ne_bytes(bytes))
}

#[inline]
fn read_i64_advance(raw: &[u8], cur: &mut usize, limit: usize) -> Result<i64, SysError> {
    Ok(read_u64_advance(raw, cur, limit)? as i64)
}

#[inline]
fn read_struct<T: Copy>(raw: &[u8], cur: &mut usize, limit: usize) -> Result<T, SysError> {
    let sz = std::mem::size_of::<T>();
    let end = cur
        .checked_add(sz)
        .ok_or(SysError::MalformedBulkRecord("offset overflow"))?;
    if end > limit {
        return Err(SysError::MalformedBulkRecord("truncated struct field"));
    }
    // SAFETY: `end <= limit <= raw.len()`, `T: Copy`, and `read_unaligned` handles 4-byte-packed
    // Darwin attribute buffers cleanly without UB.
    let val = unsafe { raw.as_ptr().add(*cur).cast::<T>().read_unaligned() };
    *cur = end;
    Ok(val)
}
