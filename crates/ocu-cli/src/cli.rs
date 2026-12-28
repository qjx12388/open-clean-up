//! `clap` command-line definitions and human-readable size/duration parsers.

use clap::{Args, Parser, Subcommand, ValueEnum};
use ocu_core::rules::RuleCategory;
use ocu_safety::SafetyTier;
use std::path::PathBuf;

/// Fast, safety-first macOS disk cleanup CLI and TUI (`open-clean-up`).
#[derive(Debug, Parser)]
#[command(
    name = "open-clean-up",
    version,
    about = "Safety-first APFS macOS disk cleanup, app uninstaller, and disk analyzer",
    long_about = "Fast, safety-first macOS disk cleanup CLI and interactive TUI.\n\
                  All mutating commands run as read-only DRY-RUN previews unless --apply is passed.\n\
                  Deletions move items to Trash by default; --permanent is strictly opt-in.\n\
                  Run with no subcommand on a TTY to launch the interactive ratatui TUI."
)]
pub struct Cli {
    /// Emit machine-readable JSON on stdout (disables ANSI formatting and banners).
    #[arg(long, global = true)]
    pub json: bool,

    #[command(subcommand)]
    pub command: Option<Command>,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Read-only preview of cleanable macOS junk, developer caches, browser caches, and Trash.
    Scan(ScanArgs),

    /// Preview or apply cleanup rules (DRY-RUN by default; requires --apply to mutate).
    Clean(CleanArgs),

    /// Preview or uninstall an installed application and its non-shared leftovers (DRY-RUN by default).
    Uninstall(UninstallArgs),

    /// Find (and optionally remove) orphaned Library leftovers from uninstalled apps (Risky tier).
    Orphans(OrphansArgs),

    /// Analyze disk usage with Space Lens (interactive TUI on TTY unless --json is passed).
    Analyze(AnalyzeArgs),

    /// Find Top-K largest (and optionally oldest) regular files using bounded memory.
    Large(LargeArgs),

    /// Find byte-identical duplicate files (read-only; always keeps at least 1 copy).
    Dupes(DupesArgs),

    /// List append-only audit transactions or safely restore a transaction via RENAME_EXCL.
    Restore(RestoreArgs),

    /// Inspect or thin local APFS Time Machine snapshots (read-only list by default).
    Snapshots(SnapshotsArgs),

    /// Preview or run modern macOS troubleshooting actions (flush-dns, reset-quicklook).
    Maintenance(MaintenanceArgs),

    /// Monitor live abnormal processes, DiagnosticReports crashes, and Unified Log error bursts.
    Monitor(MonitorArgs),

    /// Run strictly read-only host, kernel capability, SIP/FDA, and APFS diagnostics.
    Doctor,
}

#[derive(Debug, Args)]
pub struct MonitorArgs {
    /// CPU percent warning threshold for flagging live processes.
    #[arg(long, default_value_t = 80.0)]
    pub cpu_threshold: f32,

    /// Optional RSS memory warning threshold in MiB (defaults to auto based on host RAM).
    #[arg(long)]
    pub mem_threshold_mb: Option<u64>,

    /// Lookback window in minutes for macOS Unified Log error/fault bursts.
    #[arg(long, default_value_t = 10)]
    pub log_minutes: u32,

    /// Lookback window in days for ~/Library and /Library DiagnosticReports.
    #[arg(long, default_value_t = 7)]
    pub diag_days: u64,

    /// Skip querying `/usr/bin/log show` (faster process + DiagnosticReports-only check).
    #[arg(long)]
    pub no_unified_log: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ScanTierArg {
    Safe,
    Moderate,
    Risky,
    All,
}

impl ScanTierArg {
    pub fn max_safety_tier(self) -> SafetyTier {
        match self {
            Self::Safe => SafetyTier::Safe,
            Self::Moderate => SafetyTier::Moderate,
            Self::Risky | Self::All => SafetyTier::Risky,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CleanTierArg {
    Safe,
    Moderate,
    Risky,
}

impl CleanTierArg {
    pub fn to_safety_tier(self) -> SafetyTier {
        match self {
            Self::Safe => SafetyTier::Safe,
            Self::Moderate => SafetyTier::Moderate,
            Self::Risky => SafetyTier::Risky,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CategoryArg {
    Junk,
    Dev,
    Browsers,
    Trash,
}

impl CategoryArg {
    pub fn to_rule_category(self) -> RuleCategory {
        match self {
            Self::Junk => RuleCategory::SystemUserJunk,
            Self::Dev => RuleCategory::Developer,
            Self::Browsers => RuleCategory::Browsers,
            Self::Trash => RuleCategory::Trash,
        }
    }
}

#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Maximum safety tier to include (default: all).
    #[arg(long, value_enum, default_value_t = ScanTierArg::All)]
    pub tier: ScanTierArg,

    /// Filter to specific category (repeatable).
    #[arg(long, value_enum)]
    pub category: Vec<CategoryArg>,

    /// Include read-only Manual / informational items (never auto-deletable).
    #[arg(long)]
    pub include_manual: bool,

    /// Include rules that require root privileges (e.g. /Library/Caches).
    #[arg(long)]
    pub include_root: bool,
}

#[derive(Debug, Args)]
pub struct CleanArgs {
    /// Maximum safety tier to clean (default: safe).
    #[arg(long, value_enum)]
    pub tier: Option<CleanTierArg>,

    /// Filter to specific category (repeatable).
    #[arg(long, value_enum)]
    pub category: Vec<CategoryArg>,

    /// Filter to specific rule ID (repeatable).
    #[arg(long)]
    pub rule: Vec<String>,

    /// Actually perform deletions (default is strictly read-only dry-run).
    #[arg(long)]
    pub apply: bool,

    /// Permanently unlink instead of moving to Trash (strictly opt-in; irreversible).
    #[arg(long)]
    pub permanent: bool,

    /// Skip interactive confirmation prompt when --apply is set (required on non-TTY).
    #[arg(long, short = 'y')]
    pub yes: bool,

    /// Include rules requiring root privileges (only effective when running as root).
    #[arg(long)]
    pub include_root: bool,
}

#[derive(Debug, Args)]
pub struct UninstallArgs {
    /// Application name, bundle identifier, or .app bundle path.
    pub target: String,

    /// Reset app data/caches/preferences while keeping the .app bundle itself.
    #[arg(long)]
    pub reset: bool,

    /// Actually remove authorized items (default is strictly read-only dry-run).
    #[arg(long)]
    pub apply: bool,

    /// Permanently unlink instead of moving to Trash (strictly opt-in; irreversible).
    #[arg(long)]
    pub permanent: bool,

    /// Skip interactive confirmation prompt when --apply is set (required on non-TTY).
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct OrphansArgs {
    /// Actually remove authorized orphaned entries (default is strictly read-only dry-run).
    #[arg(long)]
    pub apply: bool,

    /// Permanently unlink instead of moving to Trash (strictly opt-in; irreversible).
    #[arg(long)]
    pub permanent: bool,

    /// Skip interactive confirmation prompt when --apply is set (required on non-TTY).
    #[arg(long, short = 'y')]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    /// Directory to analyze (defaults to $HOME; note macOS may prompt for TCC-protected folders
    /// such as Desktop/Documents/Downloads when scanning all of ~).
    pub path: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct LargeArgs {
    /// Directory to search (defaults to $HOME; pass a subdirectory like ~/Downloads to narrow scope).
    pub path: Option<PathBuf>,

    /// Minimum allocated file size (e.g. 512K, 100M, 1.5G). Defaults to config default_min_large_mb.
    #[arg(long, value_parser = parse_human_size)]
    pub min_size: Option<u64>,

    /// Only include files older than this duration (e.g. 90d, 48h, 2w, or 0d for any age).
    /// Defaults to config default_old_days.
    #[arg(long, value_parser = parse_duration_days)]
    pub older_than: Option<u64>,

    /// Maximum number of files to return.
    #[arg(long, default_value_t = 100)]
    pub limit: usize,
}

#[derive(Debug, Args)]
pub struct DupesArgs {
    /// Directory to search for duplicate files (defaults to $HOME).
    pub path: Option<PathBuf>,

    /// Minimum logical file size to consider (e.g. 1M, 512K, 10MB).
    #[arg(long, value_parser = parse_human_size, default_value = "1M")]
    pub min_size: u64,
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Transaction ID to restore (omit or pass --list to view past transactions).
    pub tx_id: Option<String>,

    /// List recorded audit transactions (newest first).
    #[arg(long)]
    pub list: bool,

    /// Preview what would be restored without moving any files.
    #[arg(long)]
    pub dry_run: bool,
}

#[derive(Debug, Args)]
pub struct SnapshotsArgs {
    #[command(subcommand)]
    pub action: Option<SnapshotSubcommand>,
}

#[derive(Debug, Subcommand)]
pub enum SnapshotSubcommand {
    /// List local APFS Time Machine snapshots on /System/Volumes/Data (read-only).
    List,

    /// Preview or run `tmutil thinlocalsnapshots` (dry-run unless --apply is passed).
    Thin {
        /// Target space to thin (e.g. 5G, 10G, 500M).
        #[arg(long, value_parser = parse_human_size, default_value = "10G")]
        bytes: u64,

        /// Thinning urgency level (1 = lowest, 4 = highest).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=4), default_value_t = 2)]
        urgency: u8,

        /// Actually invoke `tmutil thinlocalsnapshots` (default is dry-run preview).
        #[arg(long)]
        apply: bool,
    },
}

#[derive(Debug, Args)]
pub struct MaintenanceArgs {
    /// Maintenance action to preview or execute (omit to preview all safe modern actions).
    #[arg(value_enum)]
    pub action: Option<MaintenanceActionArg>,

    /// Actually execute the maintenance command (default is dry-run preview).
    #[arg(long)]
    pub apply: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MaintenanceActionArg {
    FlushDns,
    ResetQuicklook,
}

/// Parse a human-readable byte size string into exact bytes using integer math (no float rounding).
///
/// Accepts bare bytes (`4096`), binary units (`512K`/`KiB`, `10M`/`MiB`, `1.5G`/`GiB`, `2T`/`TiB`),
/// and decimal SI units (`10KB`, `10MB`, `1.5GB`, `2TB`).
pub fn parse_human_size(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("size cannot be empty".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("size cannot be negative: {raw:?}"));
    }

    let split_idx = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split_idx);
    if num_part.is_empty() || num_part == "." {
        return Err(format!("invalid size number: {raw:?}"));
    }

    let unit = unit_part.trim().to_ascii_lowercase();
    let multiplier: u128 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "ki" | "kib" => 1024,
        "m" | "mi" | "mib" => 1024 * 1024,
        "g" | "gi" | "gib" => 1024 * 1024 * 1024,
        "t" | "ti" | "tib" => 1024_u128.pow(4),
        "kb" => 1_000,
        "mb" => 1_000_000,
        "gb" => 1_000_000_000,
        "tb" => 1_000_000_000_000,
        _ => return Err(format!("unsupported size unit {unit_part:?} in {raw:?}")),
    };

    let mut parts = num_part.split('.');
    let int_str = parts.next().unwrap_or("");
    let frac_str = parts.next();
    if parts.next().is_some() {
        return Err(format!("invalid decimal size: {raw:?}"));
    }

    let int_val: u128 = if int_str.is_empty() {
        0
    } else {
        int_str
            .parse()
            .map_err(|_| format!("invalid integer in size: {raw:?}"))?
    };

    let int_bytes = int_val
        .checked_mul(multiplier)
        .ok_or_else(|| format!("size overflows u64: {raw:?}"))?;

    let frac_bytes = if let Some(frac) = frac_str {
        if frac.is_empty() {
            0
        } else if !frac.bytes().all(|b| b.is_ascii_digit()) {
            return Err(format!("invalid fractional part in size: {raw:?}"));
        } else {
            // Limit precision to 9 fractional digits to avoid u128 overflow.
            let truncated = &frac[..frac.len().min(9)];
            let frac_num: u128 = truncated
                .parse()
                .map_err(|_| format!("invalid fraction in size: {raw:?}"))?;
            let denom: u128 = 10_u128.pow(truncated.len() as u32);
            frac_num
                .checked_mul(multiplier)
                .map(|v| v / denom)
                .ok_or_else(|| format!("size overflows u64: {raw:?}"))?
        }
    } else {
        0
    };

    let total = int_bytes
        .checked_add(frac_bytes)
        .ok_or_else(|| format!("size overflows u64: {raw:?}"))?;
    u64::try_from(total).map_err(|_| format!("size exceeds maximum u64 bytes: {raw:?}"))
}

/// Parse a human-readable duration string (e.g. `90d`, `24h`, `2w`, `30m`, `60s`) into seconds.
pub fn parse_duration_secs(raw: &str) -> Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("duration cannot be empty".to_string());
    }
    if s.starts_with('-') {
        return Err(format!("duration cannot be negative: {raw:?}"));
    }

    let split_idx = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    let (num_part, unit_part) = s.split_at(split_idx);
    if num_part.is_empty() {
        return Err(format!("invalid duration number: {raw:?}"));
    }
    let val: u64 = num_part
        .parse()
        .map_err(|_| format!("invalid duration integer: {raw:?}"))?;

    let unit = unit_part.trim().to_ascii_lowercase();
    let mult: u64 = match unit.as_str() {
        "s" | "sec" | "secs" => 1,
        "m" | "min" | "mins" => 60,
        "h" | "hr" | "hrs" => 3_600,
        "" | "d" | "day" | "days" => 86_400,
        "w" | "wk" | "wks" | "week" | "weeks" => 7 * 86_400,
        _ => return Err(format!("unsupported duration unit {unit_part:?} in {raw:?}")),
    };

    val.checked_mul(mult)
        .ok_or_else(|| format!("duration overflows u64: {raw:?}"))
}

/// Parse a human-readable duration string into whole days for [`ocu_core::analyzer::LargeFileQuery`].
/// `0` / `0d` / `0h` returns `0` (no age filter). Sub-day positive durations round up to 1 day.
pub fn parse_duration_days(raw: &str) -> Result<u64, String> {
    let secs = parse_duration_secs(raw)?;
    if secs == 0 {
        Ok(0)
    } else {
        Ok(secs.div_ceil(86_400))
    }
}
