//! Running application and process detection (Safety Invariant I10).
//!
//! Captures live process executable paths via `ocu_sys::process::list_running_process_paths()`
//! (`libproc`), maps executables back to their outermost `.app` bundle roots, best-effort
//! extracts XML `CFBundleIdentifier`s, and allows `ocu-core` (which has full `plist` support)
//! to enrich with binary plist bundle IDs.

use crate::bundle::{app_bundle_stem, enclosing_app_bundle};
use crate::normalize::{normalize_component, normalize_policy_key};
use ocu_sys::SysError;
use rustc_hash::FxHashSet;
use std::path::{Path, PathBuf};

/// Snapshot of currently running applications and CLI/daemon executables.
#[derive(Debug, Clone, Default)]
pub struct RunningProcessSnapshot {
    processes: Vec<(i32, PathBuf)>,
    bundle_paths_raw: Vec<PathBuf>,
    running_bundle_keys: FxHashSet<String>,
    running_bundle_names: FxHashSet<String>,
    running_exec_names: FxHashSet<String>,
    running_bundle_ids: FxHashSet<String>,
}

impl RunningProcessSnapshot {
    /// Capture live running processes on the host via `libproc`.
    pub fn capture() -> Result<Self, SysError> {
        let procs = ocu_sys::process::list_running_process_paths()?;
        Ok(Self::from_paths(procs, true))
    }

    /// Construct an empty snapshot (useful for deterministic unit tests).
    pub fn empty() -> Self {
        Self::default()
    }

    /// Construct a snapshot from an explicit list of `(pid, executable_path)` pairs.
    /// Set `inspect_xml_plists` to `false` in pure synthetic unit tests where paths don't exist.
    pub fn from_paths(processes: Vec<(i32, PathBuf)>, inspect_xml_plists: bool) -> Self {
        let mut snap = Self {
            processes: Vec::with_capacity(processes.len()),
            ..Self::default()
        };

        for (pid, exec_path) in processes {
            if let Some(exec_name) = exec_path.file_name() {
                let norm = normalize_component(&exec_name.to_string_lossy());
                if !norm.is_empty() {
                    snap.running_exec_names.insert(norm);
                }
            }

            if let Some(bundle_root) = enclosing_app_bundle(&exec_path) {
                let bundle_key = normalize_policy_key(&bundle_root);
                if snap.running_bundle_keys.insert(bundle_key) {
                    if let Some(stem) = app_bundle_stem(&bundle_root) {
                        let norm_stem = normalize_component(&stem);
                        if !norm_stem.is_empty() {
                            snap.running_bundle_names.insert(norm_stem);
                        }
                    }
                    if inspect_xml_plists
                        && let Some(bid) = try_read_xml_bundle_id(&bundle_root)
                    {
                        snap.running_bundle_ids.insert(normalize_component(&bid));
                    }
                    snap.bundle_paths_raw.push(bundle_root);
                }
            }

            snap.processes.push((pid, exec_path));
        }

        snap
    }

    /// Register an additional running `CFBundleIdentifier` (e.g. parsed from binary `Info.plist`
    /// by `ocu-core` using the `plist` crate).
    pub fn register_bundle_id(&mut self, bundle_id: impl AsRef<str>) {
        let norm = normalize_component(bundle_id.as_ref().trim());
        if !norm.is_empty() {
            self.running_bundle_ids.insert(norm);
        }
    }

    /// Register multiple running `CFBundleIdentifier`s in bulk.
    pub fn register_bundle_ids<I, S>(&mut self, ids: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        for id in ids {
            self.register_bundle_id(id);
        }
    }

    /// Return the raw `(pid, executable_path)` snapshot.
    pub fn processes(&self) -> &[(i32, PathBuf)] {
        &self.processes
    }

    /// Return the unique outermost `.app` bundle paths of currently running apps.
    /// Callers with binary plist parsing (`ocu-core`) can iterate these to call `register_bundle_id`.
    pub fn running_bundle_paths(&self) -> &[PathBuf] {
        &self.bundle_paths_raw
    }

    /// Check if a specific `.app` bundle path is currently running.
    pub fn is_bundle_path_running(&self, bundle_path: &Path) -> bool {
        let key = normalize_policy_key(bundle_path);
        self.running_bundle_keys.contains(&key)
    }

    /// Check if a CLI/daemon executable basename (e.g. `"docker"`, `"orbstack"`, `"cargo"`,
    /// `"xcodebuild"`, `"node"`, `"firefox"`) or `.app` bundle stem (e.g. `"Google Chrome"`,
    /// `"Safari"`, `"Arc"`) is currently running.
    pub fn is_process_name_running(&self, name: &str) -> bool {
        let norm = normalize_component(name.trim());
        if norm.is_empty() {
            return false;
        }
        if self.running_exec_names.contains(&norm) || self.running_bundle_names.contains(&norm) {
            return true;
        }
        #[cfg(windows)]
        {
            if let Some(stem) = norm.strip_suffix(".exe") {
                if self.running_exec_names.contains(stem) {
                    return true;
                }
            } else {
                let with_exe = format!("{norm}.exe");
                if self.running_exec_names.contains(&with_exe) {
                    return true;
                }
            }
        }
        false
    }

    /// Check if a bundle identifier (e.g. `"com.google.Chrome"`) is known to be running.
    pub fn is_bundle_id_running(&self, bundle_id: &str) -> bool {
        let norm = normalize_component(bundle_id.trim());
        if norm.is_empty() {
            return false;
        }
        self.running_bundle_ids.contains(&norm)
    }

    /// Unified running-application check matching any provided `bundle_id`, `app_name`, or
    /// `bundle_path`. Returns the matched identifier string if active.
    pub fn matched_running_app(
        &self,
        bundle_id: Option<&str>,
        app_name: Option<&str>,
        bundle_path: Option<&Path>,
    ) -> Option<String> {
        if let Some(bp) = bundle_path
            && self.is_bundle_path_running(bp)
        {
            return Some(bp.display().to_string());
        }
        if let Some(bid) = bundle_id
            && self.is_bundle_id_running(bid)
        {
            return Some(bid.to_string());
        }
        if let Some(name) = app_name
            && self.is_process_name_running(name)
        {
            return Some(name.to_string());
        }
        None
    }
}

/// Zero-dependency best-effort extraction of `CFBundleIdentifier` from XML `Contents/Info.plist`.
/// Binary plists (`bplist00`) return `None` cleanly and can be enriched by `ocu-core`.
fn try_read_xml_bundle_id(bundle_root: &Path) -> Option<String> {
    let info_plist = bundle_root.join("Contents/Info.plist");
    let meta = std::fs::symlink_metadata(&info_plist).ok()?;
    if !meta.is_file() || meta.len() > 1_048_576 {
        return None;
    }
    let bytes = std::fs::read(&info_plist).ok()?;
    if bytes.starts_with(b"bplist") {
        return None;
    }
    let text = std::str::from_utf8(&bytes).ok()?;
    let key_tag = "<key>CFBundleIdentifier</key>";
    let idx = text.find(key_tag)?;
    let after_key = &text[idx + key_tag.len()..];
    let str_open = after_key.find("<string>")?;
    let val_start = &after_key[str_open + "<string>".len()..];
    let str_close = val_start.find("</string>")?;
    let val = val_start[..str_close].trim();
    if val.is_empty() {
        None
    } else {
        Some(val.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_running_apps_helpers_and_cli_tools() {
        let mut snap = RunningProcessSnapshot::from_paths(
            vec![
                (
                    100,
                    PathBuf::from(
                        "/Applications/Google Chrome.app/Contents/Frameworks/Google Chrome Framework.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper",
                    ),
                ),
                (200, PathBuf::from("/usr/local/bin/docker")),
                (300, PathBuf::from("/Applications/Arc.app/Contents/MacOS/Arc")),
            ],
            false,
        );
        snap.register_bundle_id("com.google.Chrome");

        assert!(snap.is_bundle_path_running(Path::new("/Applications/Google Chrome.app")));
        assert!(snap.is_bundle_path_running(Path::new("/applications/google chrome.app")));
        assert!(snap.is_process_name_running("Google Chrome"));
        assert!(snap.is_process_name_running("docker"));
        assert!(snap.is_process_name_running("Arc"));
        assert!(snap.is_bundle_id_running("COM.GOOGLE.CHROME"));
        assert!(!snap.is_process_name_running("Firefox"));
        assert!(!snap.is_bundle_id_running("org.mozilla.firefox"));
    }
}
