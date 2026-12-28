#![forbid(unsafe_code)]

use gpui::{
    App, Application, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size,
};
#[cfg(target_os = "macos")]
use gpui::point;
use ocu_core::config::{AppConfig, config_path};
use ocu_core::executor::ExecutionMode;
use ocu_gui::app::{
    CleanUpApp, HideApp, HideOthers, OpenGitHub, OpenIssues, Quit, ShowAllApps, ShowMainWindow,
    build_menus, register_key_bindings,
};
use ocu_gui::i18n::Locale;
use ocu_gui::workers::init_live_safety_gate;
use ocu_safety::SafetyGate;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::{Arc, RwLock};
use tracing::Level;

const REPO_URL: &str = "https://github.com/qjx12388/open-clean-up";
const ISSUES_URL: &str = "https://github.com/qjx12388/open-clean-up/issues";

fn resolve_locale(config: &AppConfig) -> Locale {
    config
        .language
        .as_deref()
        .and_then(Locale::from_code)
        .unwrap_or_else(Locale::detect_system)
}

fn open_main_window(
    home: PathBuf,
    fallback_config: AppConfig,
    gate: Arc<RwLock<SafetyGate>>,
    cx: &mut App,
) {
    let config = AppConfig::load_default().unwrap_or(fallback_config);
    let locale = resolve_locale(&config);
    cx.set_menus(build_menus(locale, ExecutionMode::Trash));

    let bounds = Bounds::centered(None, size(px(1140.), px(740.)), cx);
    #[cfg(target_os = "macos")]
    let titlebar = Some(TitlebarOptions {
        title: Some("Open Clean Up".into()),
        appears_transparent: true,
        traffic_light_position: Some(point(px(14.), px(14.))),
    });
    #[cfg(not(target_os = "macos"))]
    let titlebar = Some(TitlebarOptions {
        title: Some("Open Clean Up".into()),
        appears_transparent: false,
        traffic_light_position: None,
    });
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(bounds)),
        window_min_size: Some(size(px(880.), px(560.))),
        titlebar,
        ..Default::default()
    };

    if let Err(err) = cx.open_window(options, move |window, cx| {
        cx.new(|cx| CleanUpApp::new(home, config, gate, locale, window, cx))
    }) {
        eprintln!("open-clean-up-gui: ERROR — failed to open main window: {err}");
        cx.quit();
        return;
    }

    cx.activate(true);
}

fn main() -> ExitCode {
    // Mandatory Startup Sequence (Invariant I1):
    // 1. Disable dataless iCloud/FileProvider materialization BEFORE ANY filesystem or config op.
    if let Err(err) = ocu_sys::iopolicy::disable_dataless_materialization() {
        eprintln!(
            "open-clean-up-gui: FATAL — failed to enforce dataless file protection (setiopolicy_np IOPOL_MATERIALIZE_DATALESS_FILES_OFF): {err}"
        );
        return ExitCode::FAILURE;
    }

    // 2. Raise RLIMIT_NOFILE for parallel APFS scanning.
    let nofile_outcome = ocu_sys::iopolicy::raise_nofile_limit(4096);

    let _ = tracing_subscriber::fmt()
        .with_max_level(Level::WARN)
        .with_writer(std::io::stderr)
        .without_time()
        .try_init();

    match nofile_outcome {
        Ok(actual) if actual < 4096 => {
            tracing::warn!("RLIMIT_NOFILE capped at {actual} (requested 4096)");
        }
        Err(ref err) => {
            tracing::warn!("failed to raise RLIMIT_NOFILE to 4096: {err}");
        }
        Ok(_) => {}
    }

    // 3. Load AppConfig — fail loudly on malformed TOML so protect_paths is never silently dropped.
    let config = match AppConfig::load_default() {
        Ok(cfg) => cfg,
        Err(err) => {
            let path_display = config_path()
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "<config.toml>".to_string());
            eprintln!(
                "open-clean-up-gui: ERROR — failed to load configuration at {path_display}: {err}\n\
                 Refusing to start so `protect_paths` rules are never silently dropped."
            );
            return ExitCode::FAILURE;
        }
    };

    // 4. Initialize PolicyRoots + SafetyGate.
    let (home, gate) = match init_live_safety_gate(&config) {
        Ok(pair) => pair,
        Err(err) => {
            eprintln!("open-clean-up-gui: ERROR — failed to initialize SafetyGate: {err}");
            return ExitCode::FAILURE;
        }
    };

    let app = Application::new();
    let reopen_home = home.clone();
    let reopen_cfg = config.clone();
    let reopen_gate = Arc::clone(&gate);
    app.on_reopen(move |cx: &mut App| {
        if cx.windows().is_empty() {
            open_main_window(
                reopen_home.clone(),
                reopen_cfg.clone(),
                Arc::clone(&reopen_gate),
                cx,
            );
        } else {
            cx.activate(true);
        }
    });

    app.run(move |cx: &mut App| {
        cx.on_action(|_: &Quit, cx| cx.quit());
        cx.on_action(|_: &HideApp, cx| cx.hide());
        cx.on_action(|_: &HideOthers, cx| cx.hide_other_apps());
        cx.on_action(|_: &ShowAllApps, cx| cx.unhide_other_apps());
        cx.on_action(|_: &OpenGitHub, cx| cx.open_url(REPO_URL));
        cx.on_action(|_: &OpenIssues, cx| cx.open_url(ISSUES_URL));

        let show_home = home.clone();
        let show_cfg = config.clone();
        let show_gate = Arc::clone(&gate);
        cx.on_action(move |_: &ShowMainWindow, cx| {
            if cx.windows().is_empty() {
                open_main_window(show_home.clone(), show_cfg.clone(), Arc::clone(&show_gate), cx);
            } else {
                cx.activate(true);
            }
        });

        register_key_bindings(cx);
        open_main_window(home, config, gate, cx);
    });

    ExitCode::SUCCESS
}
