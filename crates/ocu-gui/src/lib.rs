#![forbid(unsafe_code)]

//! Native macOS GPUI desktop interface for `open-clean-up`.
//!
//! All macOS filesystem safety invariants (`I1`–`I12`) and capability-checked `DeletionPermit`
//! authorization remain strictly enforced inside `ocu-safety` and `ocu-core`.

pub mod app;
pub mod bubble_layout;
pub mod i18n;
pub mod state;
pub mod theme;
pub mod views;
pub mod workers;
