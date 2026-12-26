//! Formatting helpers, tier badges, path shortening, and interactive confirmation gate.

use ocu_core::apps::FootprintKind;
use ocu_safety::SafetyTier;
use std::io::{self, BufRead, IsTerminal, Write};
use std::path::Path;

/// Format bytes as compact human-readable binary units (`B`, `KiB`, `MiB`, `GiB`, `TiB`).
pub fn format_bytes(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes} B")
    } else if b < MIB {
        format!("{:.1} KiB", b / KIB)
    } else if b < GIB {
        format!("{:.1} MiB", b / MIB)
    } else if b < TIB {
        format!("{:.2} GiB", b / GIB)
    } else {
        format!("{:.2} TiB", b / TIB)
    }
}

/// Format a duration in seconds as a concise human-readable age (e.g. `45s`, `3h`, `12d`).
pub fn format_age(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3_600 {
        format!("{}m", secs / 60)
    } else if secs < 86_400 {
        format!("{}h", secs / 3_600)
    } else {
        format!("{}d", secs / 86_400)
    }
}

/// Format a UNIX timestamp (seconds) as relative age (`12d ago`) or `unknown`.
pub fn format_unix_age(ts_secs: i64) -> String {
    if ts_secs <= 0 {
        return "unknown".to_string();
    }
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    if now <= ts_secs {
        "just now".to_string()
    } else {
        format!("{} ago", format_age((now - ts_secs) as u64))
    }
}

/// Shorten `$HOME/...` prefixes to `~/...` for display readability.
pub fn display_path(path: &Path, home: Option<&Path>) -> String {
    if let Some(h) = home
        && let Ok(rel) = path.strip_prefix(h)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    path.display().to_string()
}

/// Compact 4-tier badge label matching the TUI & CLI convention.
pub const fn tier_badge(tier: SafetyTier) -> &'static str {
    match tier {
        SafetyTier::Safe => "SAFE",
        SafetyTier::Moderate => "MOD",
        SafetyTier::Risky => "RISKY",
        SafetyTier::Manual => "INFO",
        SafetyTier::Blocked => "BLOCK",
    }
}

/// Human-readable label for a [`FootprintKind`].
pub const fn footprint_kind_label(kind: FootprintKind) -> &'static str {
    match kind {
        FootprintKind::AppBundle => "App Bundle",
        FootprintKind::ApplicationSupport => "Application Support",
        FootprintKind::Caches => "Caches",
        FootprintKind::Preferences => "Preferences",
        FootprintKind::PreferencesByHost => "Preferences/ByHost",
        FootprintKind::SavedApplicationState => "Saved State",
        FootprintKind::Containers => "Containers",
        FootprintKind::GroupContainers => "Group Containers",
        FootprintKind::ApplicationScripts => "Application Scripts",
        FootprintKind::HttpStorages => "HTTPStorages",
        FootprintKind::WebKit => "WebKit",
        FootprintKind::Cookies => "Cookies",
        FootprintKind::Logs => "Logs",
        FootprintKind::LaunchAgents => "LaunchAgents",
        FootprintKind::LaunchDaemons => "LaunchDaemons",
        FootprintKind::PrivilegedHelperTools => "PrivilegedHelperTools",
        FootprintKind::Receipts => "Receipts",
    }
}

/// Truncate a string safely on UTF-8 char boundaries for aligned table/TUI rendering.
pub fn truncate_middle(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars || max_chars <= 3 {
        return s.to_string();
    }
    let keep = max_chars - 1;
    let head_len = keep / 2;
    let tail_len = keep - head_len;
    let head: String = s.chars().take(head_len).collect();
    let tail: String = s.chars().skip(count - tail_len).collect();
    format!("{head}…{tail}")
}

/// Build an ASCII proportional bar (e.g. `████████░░░░`) for non-TUI Space Lens output.
pub fn render_ascii_bar(fraction: f64, width: usize) -> String {
    let clamped = fraction.clamp(0.0, 1.0);
    let filled = (clamped * width as f64).round() as usize;
    let empty = width.saturating_sub(filled);
    format!("{}{}", "█".repeat(filled), "░".repeat(empty))
}

/// Confirmation outcome before executing mutating CLI operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfirmOutcome {
    Confirmed,
    Declined,
    RefusedNonTty,
}

/// Enforce the CLI confirmation gate when `--apply` is requested.
///
/// - When `yes == true`, proceeds immediately.
/// - When stdin is NOT a TTY and `yes == false`, returns [`ConfirmOutcome::RefusedNonTty`]
///   without mutating anything.
/// - When stdin IS a TTY, prints `prompt` to stderr (keeping stdout clean for JSON) and reads
///   a single line; only exact `"y"` or `"yes"` (trimmed, case-insensitive) confirms.
pub fn prompt_confirmation(yes: bool, prompt: &str) -> io::Result<ConfirmOutcome> {
    if yes {
        return Ok(ConfirmOutcome::Confirmed);
    }
    if !io::stdin().is_terminal() {
        return Ok(ConfirmOutcome::RefusedNonTty);
    }
    let mut stderr = io::stderr().lock();
    write!(stderr, "{prompt} [y/N]: ")?;
    stderr.flush()?;
    drop(stderr);

    let mut line = String::new();
    let mut stdin = io::stdin().lock();
    stdin.read_line(&mut line)?;
    let answer = line.trim().to_ascii_lowercase();
    if answer == "y" || answer == "yes" {
        Ok(ConfirmOutcome::Confirmed)
    } else {
        Ok(ConfirmOutcome::Declined)
    }
}
