//! Cross-platform bulk directory enumeration types and dispatcher.

use crate::constants::{
    DIR_MNTSTATUS_MNTPOINT, DIR_MNTSTATUS_TRIGGER, EF_IS_PURGEABLE, EF_IS_SPARSE, EF_IS_SYNC_ROOT,
    EF_IS_SYNTHETIC, EF_MAY_SHARE_BLOCKS, EF_NO_XATTRS, EF_SHARES_ALL_BLOCKS, PROTECTED_BSD_FLAGS,
    SF_DATALESS, SF_FIRMLINK, SF_RESTRICTED, UF_COMPRESSED, VBLK, VCHR, VDIR, VFIFO, VLNK, VREG,
    VSOCK,
};
use std::ffi::OsStr;

/// Reusable 64 KiB 8-byte-aligned buffer for `getattrlistbulk(2)` (and loop state on non-macOS).
pub const BULK_BUF_SIZE: usize = 65_536;

#[repr(C, align(8))]
pub struct BulkAttrBuffer {
    pub(crate) bytes: [u8; BULK_BUF_SIZE],
    #[cfg(not(target_os = "macos"))]
    pub(crate) exhausted: bool,
}

impl BulkAttrBuffer {
    /// Allocate a boxed 64 KiB 8-byte-aligned buffer on the heap (safe for worker threads).
    pub fn new_boxed() -> Box<Self> {
        // SAFETY: `bytes` is zero-initialized plain array; `exhausted` is `false` (0).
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

/// Vnode / filesystem object type decoded across all platforms.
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
    #[allow(dead_code)]
    pub(crate) fn from_raw(raw: u32) -> Self {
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

/// Zero-copy (on macOS) directory entry decoded across macOS, Linux, and Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BulkEntry<'a> {
    pub name: &'a OsStr,
    pub dev: i32,
    pub real_dev: i32,
    pub obj_type: ObjType,
    pub mtime_secs: i64,
    pub mtime_nsecs: i64,
    pub owner_uid: u32,
    pub flags: u32,
    pub gen_count: u32,
    pub file_id: u64,
    pub entry_count: Option<u32>,
    pub mount_status: u32,
    pub link_count: u32,
    pub total_size: u64,
    pub alloc_size: u64,
    pub clone_id: u64,
    pub ext_flags: u64,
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

#[cfg(target_os = "macos")]
pub use crate::bulk_macos::{getattrlistat_private_size, read_dir_bulk, read_dir_bulk_while};

#[cfg(target_os = "linux")]
pub use crate::bulk_linux::{getattrlistat_private_size, read_dir_bulk_while};

#[cfg(windows)]
pub use crate::bulk_windows::{getattrlistat_private_size, read_dir_bulk_while};

#[cfg(not(target_os = "macos"))]
pub fn read_dir_bulk<F>(
    dirfd: crate::fs_ops::DirHandleRef<'_>,
    buf: &mut BulkAttrBuffer,
    mut visit: F,
) -> Result<usize, crate::SysError>
where
    F: FnMut(BulkEntry<'_>),
{
    read_dir_bulk_while(dirfd, buf, |entry| {
        visit(entry);
        std::ops::ControlFlow::Continue(())
    })
}
