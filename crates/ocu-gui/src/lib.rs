#![forbid(unsafe_code)]

//! Native macOS GPUI desktop interface state model and background worker layer for `open-clean-up`.
//!
//! All macOS filesystem safety invariants (`I1`–`I12`) and capability-checked `DeletionPermit`
//! authorization remain strictly enforced inside `ocu-safety` and `ocu-core`.

pub mod state;
pub mod workers;
