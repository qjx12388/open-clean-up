#![forbid(unsafe_code)]

//! Core APFS scanner, cleanup rules, app uninstaller, disk analyzer, duplicate finder,
//! audit journal, maintenance doctor, and safe deletion executor for `open-clean-up`.
//!
//! Contains **zero `unsafe` code** (`#![forbid(unsafe_code)]`); all Darwin FFI lives in `ocu-sys`
//! and all safety invariants live in `ocu-safety`.

pub mod analyzer;
pub mod apps;
pub mod audit;
pub mod config;
pub mod dupes;
pub mod executor;
pub mod maintenance;
pub mod monitor;
pub mod rules;
#[cfg(target_os = "linux")]
mod rules_linux;
#[cfg(windows)]
mod rules_windows;
#[cfg(target_os = "linux")]
mod apps_linux;
#[cfg(windows)]
mod apps_windows;
pub mod scanner;

use ocu_safety::{BlockedReason, SafetyError};
use ocu_sys::SysError;
use thiserror::Error;

/// Unified error type across all `ocu-core` modules.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("OS syscall error: {0}")]
    Sys(#[from] SysError),
    #[error("safety error: {0}")]
    Safety(#[from] SafetyError),
    #[error("operation blocked by safety gate: {0}")]
    Blocked(#[from] BlockedReason),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("TOML configuration error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("plist parsing error: {0}")]
    Plist(#[from] plist::Error),
    #[error("operation cancelled")]
    Cancelled,
    #[error("configuration error: {0}")]
    Config(String),
    #[error("audit journal error: {0}")]
    Audit(String),
    #[error("external command error: {0}")]
    Command(String),
}
