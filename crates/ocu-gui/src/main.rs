#![forbid(unsafe_code)]

use gpui::{
    App, Application, Bounds, Menu, MenuItem, SystemMenuType, TitlebarOptions, WindowBounds,
    WindowOptions, point, prelude::*, px, size,
};
use ocu_core::config::{AppConfig, config_path};
use ocu_gui::app::{
    CleanUpApp, MinimizeWindow, Quit, ToggleFullScreen, ZoomWindow, register_key_bindings,
};
use ocu_gui::workers::init_live_safety_gate;
use std::process::ExitCode;
use tracing::Level;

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

    Application::new().run(move |cx: &mut App| {
        cx.on_action(|_: &Quit, cx| cx.quit());
        register_key_bindings(cx);
        cx.set_menus(vec![
            Menu {
                name: "Open Clean Up".into(),
                items: vec![
                    MenuItem::os_submenu("Services", SystemMenuType::Services),
                    MenuItem::separator(),
                    MenuItem::action("Quit Open Clean Up", Quit),
                ],
            },
            Menu {
                name: "Window".into(),
                items: vec![
                    MenuItem::action("Minimize", MinimizeWindow),
                    MenuItem::action("Zoom", ZoomWindow),
                    MenuItem::separator(),
                    MenuItem::action("Toggle Full Screen", ToggleFullScreen),
                ],
            },
        ]);

        let bounds = Bounds::centered(None, size(px(1140.), px(740.)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(880.), px(560.))),
            titlebar: Some(TitlebarOptions {
                title: Some("Open Clean Up".into()),
                appears_transparent: true,
                traffic_light_position: Some(point(px(14.), px(14.))),
            }),
            ..Default::default()
        };

        let home_clone = home.clone();
        let config_clone = config.clone();
        let gate_clone = std::sync::Arc::clone(&gate);
        if let Err(err) = cx.open_window(options, move |window, cx| {
            cx.new(|cx| CleanUpApp::new(home_clone, config_clone, gate_clone, window, cx))
        }) {
            eprintln!("open-clean-up-gui: ERROR — failed to open main window: {err}");
            cx.quit();
            return;
        }

        cx.activate(true);
    });

    ExitCode::SUCCESS
}
