#![forbid(unsafe_code)]

//! macOS filesystem safety invariants (`I1`–`I12`), immutable hard denylist, Unicode/APFS
//! canonicalization, running-process guard, and type-enforced [`DeletionPermit`] authorization.
//!
//! This crate contains **zero `unsafe` code** (`#![forbid(unsafe_code)]`); all Darwin syscall
//! FFI lives exclusively in `ocu-sys`.

pub mod bundle;
pub mod denylist;
pub mod gate;
pub mod normalize;
pub mod processes;

pub use bundle::{
    PROTECTED_BUNDLE_SUFFIXES, app_bundle_stem, enclosing_app_bundle, has_signed_bundle_ancestor,
    is_app_bundle_root,
};
pub use denylist::{DenylistHit, HardDenylist};
pub use gate::{
    AllowlistScope, BlockedReason, CanonicalPath, DeleteMode, DeleteScope, DeletionPermit,
    FileKind, PolicyRoots, RelativeNoDotDot, SafetyError, SafetyGate, SafetyTier, ScanEntry,
    VerifiedParent, VerifiedRootDir,
};
pub use normalize::{
    is_same_or_descendant, is_strict_descendant, normalize_component, normalize_policy_key,
};
pub use processes::RunningProcessSnapshot;
