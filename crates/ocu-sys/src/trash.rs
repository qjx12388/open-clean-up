use crate::SysError;
use objc2::rc::{Retained, autoreleasepool};
use objc2::runtime::AnyObject;
use objc2_foundation::{
    NSFileManager, NSNumber, NSString, NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey,
};
use std::path::{Path, PathBuf};

/// Move `canonical_path` to the user/volume Trash via Cocoa `NSFileManager::trashItemAtURL`.
///
/// Returns the resulting destination URL inside Trash (for our Audit & Restore Journal).
/// NEVER falls back to `unlink` on failure (Safety Invariant I12).
pub fn trash_item(canonical_path: &Path) -> Result<PathBuf, SysError> {
    autoreleasepool(|_| {
        let url = path_to_nsurl(canonical_path)?;
        let fm = NSFileManager::defaultManager();
        let mut resulting_url: Option<Retained<NSURL>> = None;

        let res = fm.trashItemAtURL_resultingItemURL_error(&url, Some(&mut resulting_url));
        if let Err(err) = res {
            return Err(SysError::Foundation(err.localizedDescription().to_string()));
        }

        if let Some(trashed) = resulting_url
            && let Some(ns_path) = trashed.path()
        {
            return Ok(PathBuf::from(ns_path.to_string()));
        }

        Err(SysError::Foundation(
            "trashItemAtURL succeeded without returning resultingItemURL".to_string(),
        ))
    })
}

/// Query macOS's Finder-consistent "available capacity for important usage" (includes APFS
/// purgeable space) via `NSURLVolumeAvailableCapacityForImportantUsageKey`.
pub fn volume_available_important_bytes(path: &Path) -> Result<u64, SysError> {
    autoreleasepool(|_| {
        let url = path_to_nsurl(path)?;
        let mut value: Option<Retained<AnyObject>> = None;
        // SAFETY: `NSURLVolumeAvailableCapacityForImportantUsageKey` is a Foundation constant key.
        let res = unsafe {
            url.getResourceValue_forKey_error(
                &mut value,
                NSURLVolumeAvailableCapacityForImportantUsageKey,
            )
        };
        if let Err(err) = res {
            return Err(SysError::Foundation(err.localizedDescription().to_string()));
        }
        let obj = value.ok_or_else(|| {
            SysError::Foundation(
                "NSURLVolumeAvailableCapacityForImportantUsageKey returned nil".to_string(),
            )
        })?;
        let num = obj.downcast::<NSNumber>().map_err(|_| {
            SysError::Foundation(
                "NSURLVolumeAvailableCapacityForImportantUsageKey was not NSNumber".to_string(),
            )
        })?;
        Ok(num.longLongValue().max(0) as u64)
    })
}

fn path_to_nsurl(path: &Path) -> Result<Retained<NSURL>, SysError> {
    let s = path.to_str().ok_or_else(|| {
        SysError::InvalidPath(format!("non-UTF-8 path unsupported by NSURL: {:?}", path))
    })?;
    let ns_str = NSString::from_str(s);
    Ok(NSURL::fileURLWithPath(&ns_str))
}
