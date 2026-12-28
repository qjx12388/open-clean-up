#![forbid(unsafe_code)]

use clap::{CommandFactory, Parser};
use ocu_cli::cli::{Cli, Command};
use ocu_cli::commands;
use ocu_cli::tui::{self, InitialTab};
use ocu_core::apps::enrich_running_processes;
use ocu_core::config::{AppConfig, config_path};
use ocu_safety::{PolicyRoots, RunningProcessSnapshot, SafetyGate};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use tracing::Level;

fn main() -> ExitCode {
    // Mandatory Startup Sequence (Invariant I1):
    // 1. Disable dataless iCloud/FileProvider materialization BEFORE ANY filesystem or config op.
    if let Err(err) = ocu_sys::iopolicy::disable_dataless_materialization() {
        eprintln!(
            "FATAL: failed to enforce dataless-file protection (setiopolicy_np IOPOL_MATERIALIZE_DATALESS_FILES_OFF): {err}"
        );
        return ExitCode::FAILURE;
    }

    // 2. Raise RLIMIT_NOFILE for parallel APFS scanning (record any warning until tracing is up).
    let nofile_outcome = ocu_sys::iopolicy::raise_nofile_limit(4096);

    let cli = Cli::parse();
    let is_tty_tui = cli.command.is_none()
        || (matches!(cli.command, Some(Command::Analyze(_)))
            && !cli.json
            && std::io::stdout().is_terminal()
            && std::io::stdin().is_terminal());

    // Keep stdout completely clean for `--json` and suppress stderr chatter while raw TUI owns screen.
    if !is_tty_tui {
        let _ = tracing_subscriber::fmt()
            .with_max_level(Level::WARN)
            .with_writer(std::io::stderr)
            .without_time()
            .try_init();
    }

    match nofile_outcome {
        Ok(actual) if actual < 4096 => {
            tracing::warn!("RLIMIT_NOFILE capped at {actual} (requested 4096)");
        }
        Err(ref err) => {
            tracing::warn!("failed to raise RLIMIT_NOFILE to 4096: {err}");
        }
        Ok(_) => {}
    }

    // 3. Load AppConfig — fail loudly on malformed config so protect_paths is never silently dropped!
    let config = match AppConfig::load_default() {
        Ok(cfg) => cfg,
        Err(err) => {
            let path_display = config_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<config.toml>".to_string());
            eprintln!(
                "ERROR: failed to load configuration at {path_display}: {err}\n\
                 Refusing to continue so `protect_paths` rules are never silently dropped.\n\
                 Fix the TOML syntax (or remove the file if unused) and retry."
            );
            return ExitCode::FAILURE;
        }
    };

    // 4. Build PolicyRoots + enriched RunningProcessSnapshot + SafetyGate.
    let home_env = std::env::var_os("HOME").map(PathBuf::from);
    let extra_protected = config.effective_extra_protected(&[], home_env.as_deref());
    let roots = match PolicyRoots::from_live_host(extra_protected) {
        Ok(r) => r,
        Err(err) => {
            eprintln!("ERROR: failed to initialize macOS policy roots: {err}");
            return ExitCode::FAILURE;
        }
    };

    let mut procs = match RunningProcessSnapshot::capture() {
        Ok(p) => p,
        Err(err) => {
            tracing::warn!("failed to capture running process snapshot: {err}");
            RunningProcessSnapshot::empty()
        }
    };
    // Enrich binary-plist CFBundleIdentifiers for all currently running .app bundles.
    enrich_running_processes(&mut procs, &[]);

    let mut gate = match SafetyGate::with_processes(roots, procs) {
        Ok(g) => g,
        Err(err) => {
            eprintln!("ERROR: failed to initialize SafetyGate: {err}");
            return ExitCode::FAILURE;
        }
    };

    let result = match cli.command {
        None => {
            if std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                tui::run_tui(gate, config, InitialTab::SmartCleanup).map(|()| 0)
            } else {
                let mut cmd = Cli::command();
                if let Err(e) = cmd.print_help() {
                    Err(format!("failed to print help: {e}"))
                } else {
                    println!();
                    Ok(0)
                }
            }
        }
        Some(Command::Scan(args)) => commands::cmd_scan(&args, &gate, &config, cli.json),
        Some(Command::Clean(args)) => commands::cmd_clean(&args, &gate, &config, cli.json),
        Some(Command::Uninstall(args)) => {
            commands::cmd_uninstall(&args, &mut gate, &config, cli.json)
        }
        Some(Command::Orphans(args)) => commands::cmd_orphans(&args, &mut gate, &config, cli.json),
        Some(Command::Analyze(args)) => {
            if !cli.json && std::io::stdout().is_terminal() && std::io::stdin().is_terminal() {
                match commands::resolve_analysis_path(args.path.as_deref(), gate.roots().home()) {
                    Ok(path) => tui::run_tui(gate, config, InitialTab::Analyzer(path)).map(|()| 0),
                    Err(e) => Err(e),
                }
            } else {
                commands::cmd_analyze_non_interactive(&args, &gate, cli.json)
            }
        }
        Some(Command::Large(args)) => commands::cmd_large(&args, &gate, &config, cli.json),
        Some(Command::Dupes(args)) => commands::cmd_dupes(&args, &gate, cli.json),
        Some(Command::Restore(args)) => commands::cmd_restore(&args, &gate, &config, cli.json),
        Some(Command::Snapshots(args)) => commands::cmd_snapshots(&args, cli.json),
        Some(Command::Maintenance(args)) => commands::cmd_maintenance(&args, cli.json),
        Some(Command::Monitor(args)) => commands::cmd_monitor(&args, &gate, cli.json),
        Some(Command::Doctor) => commands::cmd_doctor(&gate, &config, cli.json),
    };

    match result {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(msg) => {
            eprintln!("ERROR: {msg}");
            ExitCode::FAILURE
        }
    }
}
