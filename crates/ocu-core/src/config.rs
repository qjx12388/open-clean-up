//! User configuration loading for `open-clean-up`.
//!
//! Configuration lives at `$XDG_CONFIG_HOME/open-clean-up/config.toml` or
//! `~/.config/open-clean-up/config.toml`.
//!
//! **Safety guarantee**: `protect_paths` is strictly **append-only** — it only adds entries to
//! `PolicyRoots::extra_protected` and can NEVER weaken or clear `ocu_safety::HardDenylist`.

use crate::CoreError;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Default minimum size threshold (MiB) for Large & Old Files discovery.
pub const DEFAULT_MIN_LARGE_MB: u64 = 100;

/// Default age threshold (days) for Large & Old Files discovery.
pub const DEFAULT_OLD_DAYS: u64 = 90;

const fn default_min_large_mb() -> u64 {
    DEFAULT_MIN_LARGE_MB
}

const fn default_old_days() -> u64 {
    DEFAULT_OLD_DAYS
}

/// Persistent user configuration parsed from `config.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppConfig {
    /// Additional user paths to protect from scanning and deletion.
    /// Append-only: added on top of `ocu_safety::HardDenylist`, never replaces or weakens it.
    #[serde(default)]
    pub protect_paths: Vec<PathBuf>,

    /// Cleanup rule IDs to permanently exclude from rule scans.
    #[serde(default)]
    pub exclude_rules: Vec<String>,

    /// Default minimum file size (in MiB) for large/old file queries.
    #[serde(default = "default_min_large_mb")]
    pub default_min_large_mb: u64,

    /// Default minimum age (in days) for large/old file queries.
    #[serde(default = "default_old_days")]
    pub default_old_days: u64,

    /// Optional override for the append-only audit & restore journal directory.
    #[serde(default)]
    pub audit_dir: Option<PathBuf>,

    /// Optional UI display language override (`"en"`, `"zh-CN"`, `"ja"`, `"ko"`, `"es"`).
    #[serde(default)]
    pub language: Option<String>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            protect_paths: Vec::new(),
            exclude_rules: Vec::new(),
            default_min_large_mb: DEFAULT_MIN_LARGE_MB,
            default_old_days: DEFAULT_OLD_DAYS,
            audit_dir: None,
            language: None,
        }
    }
}

/// Resolve the default configuration file path:
/// `$XDG_CONFIG_HOME/open-clean-up/config.toml`, falling back to
/// `$HOME/.config/open-clean-up/config.toml`.
pub fn config_path() -> Option<PathBuf> {
    if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME")
        && !xdg.is_empty()
    {
        return Some(PathBuf::from(xdg).join("open-clean-up").join("config.toml"));
    }
    #[cfg(windows)]
    if let Some(appdata) = std::env::var_os("APPDATA")
        && !appdata.is_empty()
    {
        return Some(PathBuf::from(appdata).join("open-clean-up").join("config.toml"));
    }
    let home = ocu_sys::fs_ops::user_home_dir()?;
    Some(
        home.join(".config")
            .join("open-clean-up")
            .join("config.toml"),
    )
}

/// Default directory for the append-only deletion audit & restore JSONL journals.
pub fn default_audit_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("open-clean-up")
            .join("audit")
    }
    #[cfg(target_os = "linux")]
    {
        home.join(".local")
            .join("state")
            .join("open-clean-up")
            .join("audit")
    }
    #[cfg(windows)]
    {
        home.join("AppData")
            .join("Local")
            .join("open-clean-up")
            .join("audit")
    }
}

/// Expand a leading `~` or `~/...` against `home`.
pub fn expand_tilde_with_home(path: &Path, home: Option<&Path>) -> PathBuf {
    let Some(home_dir) = home else {
        return path.to_path_buf();
    };
    let Some(s) = path.to_str() else {
        return path.to_path_buf();
    };
    if s == "~" {
        return home_dir.to_path_buf();
    }
    if let Some(rest) = s.strip_prefix("~/") {
        return home_dir.join(rest);
    }
    path.to_path_buf()
}

impl AppConfig {
    /// Load configuration from the default config path.
    /// If the file does not exist (or `HOME` is unset), returns [`AppConfig::default`].
    pub fn load_default() -> Result<Self, CoreError> {
        let Some(path) = config_path() else {
            return Ok(Self::default());
        };
        match std::fs::read_to_string(&path) {
            Ok(raw) => Self::parse_str(&raw),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(err) => Err(err.into()),
        }
    }

    /// Load configuration from an explicit TOML file path.
    pub fn load_from(path: &Path) -> Result<Self, CoreError> {
        let raw = std::fs::read_to_string(path)?;
        Self::parse_str(&raw)
    }

    /// Parse configuration directly from a TOML string and expand leading `~` paths.
    pub fn parse_str(raw: &str) -> Result<Self, CoreError> {
        let mut cfg: Self = toml::from_str(raw)?;
        let home = ocu_sys::fs_ops::user_home_dir();
        cfg.normalize_paths(home.as_deref());
        Ok(cfg)
    }

    /// Normalize/expand `~` prefixes in `protect_paths` and `audit_dir` using `home`.
    pub fn normalize_paths(&mut self, home: Option<&Path>) {
        for p in &mut self.protect_paths {
            *p = expand_tilde_with_home(p, home);
        }
        if let Some(dir) = &mut self.audit_dir {
            *dir = expand_tilde_with_home(dir, home);
        }
        // Trim whitespace from excluded rule IDs and drop empty entries.
        self.exclude_rules.retain_mut(|id| {
            let trimmed = id.trim();
            if trimmed.len() != id.len() {
                *id = trimmed.to_string();
            }
            !id.is_empty()
        });
    }

    /// Combine config `protect_paths` with additional CLI `--protect` paths.
    ///
    /// These paths are passed into `PolicyRoots::from_live_host` / `PolicyRoots::for_sandbox`
    /// where they are strictly appended to `HardDenylist`.
    pub fn effective_extra_protected(&self, cli_extra: &[PathBuf], home: Option<&Path>) -> Vec<PathBuf> {
        let mut out = Vec::with_capacity(self.protect_paths.len() + cli_extra.len());
        for p in &self.protect_paths {
            let expanded = expand_tilde_with_home(p, home);
            if !out.contains(&expanded) {
                out.push(expanded);
            }
        }
        for p in cli_extra {
            let expanded = expand_tilde_with_home(p, home);
            if !out.contains(&expanded) {
                out.push(expanded);
            }
        }
        out
    }

    /// Return `true` if `rule_id` is listed in `exclude_rules` (ASCII case-insensitive).
    pub fn is_rule_excluded(&self, rule_id: &str) -> bool {
        self.exclude_rules
            .iter()
            .any(|excluded| excluded.eq_ignore_ascii_case(rule_id))
    }

    /// Resolve the effective audit journal directory for `home`.
    pub fn resolved_audit_dir(&self, home: &Path) -> PathBuf {
        self.audit_dir
            .as_deref()
            .map(|p| expand_tilde_with_home(p, Some(home)))
            .unwrap_or_else(|| default_audit_dir(home))
    }

    /// Persist the UI display `language` code into the default `config.toml` while preserving
    /// all existing configuration keys (including append-only `protect_paths`).
    pub fn save_language_preference(language: &str) -> Result<(), CoreError> {
        let Some(path) = config_path() else {
            return Ok(());
        };
        Self::save_language_preference_to(&path, language)
    }

    /// Persist `language` into `path` via read-modify-validate-atomic-rename so existing keys
    /// such as `protect_paths` and `exclude_rules` are never dropped or corrupted.
    pub fn save_language_preference_to(path: &Path, language: &str) -> Result<(), CoreError> {
        let trimmed = language.trim();
        if trimmed.is_empty() {
            return Err(CoreError::Config(
                "language preference must not be empty".to_string(),
            ));
        }

        let mut table = match std::fs::read_to_string(path) {
            Ok(raw) => toml::from_str::<toml::Table>(&raw)?,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => toml::Table::new(),
            Err(err) => return Err(err.into()),
        };

        table.insert(
            "language".to_string(),
            toml::Value::String(trimmed.to_string()),
        );

        let serialized = toml::to_string_pretty(&table)
            .map_err(|err| CoreError::Config(format!("failed to serialize config.toml: {err}")))?;

        // Re-validate before writing so we never persist an unparseable config.
        let _ = Self::parse_str(&serialized)?;

        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)?;
        }

        let file_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config.toml");
        let tmp_path = path.with_file_name(format!(".{file_name}.tmp.{}", std::process::id()));
        if let Err(err) = std::fs::write(&tmp_path, serialized.as_bytes()) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        if let Err(err) = std::fs::rename(&tmp_path, path) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(err.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_language_deserializes_to_none() {
        let cfg = AppConfig::parse_str("default_min_large_mb = 250\n").unwrap();
        assert_eq!(cfg.language, None);
        assert_eq!(cfg.default_min_large_mb, 250);
    }

    #[test]
    fn save_language_creates_new_config_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("open-clean-up").join("config.toml");
        AppConfig::save_language_preference_to(&path, "ja").unwrap();
        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.language.as_deref(), Some("ja"));
        assert!(loaded.protect_paths.is_empty());
    }

    #[test]
    fn save_language_preserves_existing_keys_verbatim() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        let raw = r#"protect_paths = ["/Users/demo/Important", "/Volumes/Backup"]
exclude_rules = ["brew-cache", "npm-cache"]
default_min_large_mb = 250
default_old_days = 120
audit_dir = "/Users/demo/Audit"
"#;
        std::fs::write(&path, raw).unwrap();

        AppConfig::save_language_preference_to(&path, "zh-CN").unwrap();
        let loaded = AppConfig::load_from(&path).unwrap();
        assert_eq!(loaded.language.as_deref(), Some("zh-CN"));
        assert_eq!(
            loaded.protect_paths,
            vec![
                PathBuf::from("/Users/demo/Important"),
                PathBuf::from("/Volumes/Backup")
            ]
        );
        assert_eq!(loaded.exclude_rules, vec!["brew-cache", "npm-cache"]);
        assert_eq!(loaded.default_min_large_mb, 250);
        assert_eq!(loaded.default_old_days, 120);
        assert_eq!(loaded.audit_dir, Some(PathBuf::from("/Users/demo/Audit")));
    }

    #[test]
    fn save_language_rejects_empty_string() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        assert!(AppConfig::save_language_preference_to(&path, "   ").is_err());
        assert!(!path.exists());
    }
}
