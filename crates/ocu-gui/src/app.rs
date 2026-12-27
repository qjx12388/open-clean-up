//! Root GPUI entity (`CleanUpApp`), cosmic sidebar shell, Mac Storage mini-card,
//! Cancel-default confirmation modal, keyboard shortcuts, and idle-quiet channel poller.

use crate::state::{
    ClutterSubTab, GuiAction, GuiState, NavSection, PendingConfirmation, RefreshHint,
    display_path, format_bytes, format_count, format_plural,
};
use crate::theme::{
    self, ACCENT_BLUE, BG_BACKDROP, BG_CARD_HOVER, BG_INPUT, BG_SIDEBAR_BOT, BG_SIDEBAR_TOP,
    BG_SURFACE_BOT, BG_SURFACE_TOP, BORDER_STRONG, BORDER_SUBTLE, ButtonVariant,
    GRAD_PERFORMANCE, GRAD_RESTORE_SAFETY, GRAD_SMART_CARE, GRAD_SPACE_LENS, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_MOD_SOFT, TIER_RISKY, TIER_RISKY_SOFT, TIER_SAFE,
    TIER_SAFE_SOFT, c, ca,
};
use crate::views;
use crate::workers::{self, WorkerMessage};
use crossbeam_channel::{Receiver, Sender, unbounded};
use gpui::{
    App, Context, FocusHandle, KeyDownEvent, MouseButton, Render, Window, actions, div,
    prelude::*, px,
};
use ocu_core::config::AppConfig;
use ocu_core::executor::ExecutionMode;
use ocu_safety::SafetyGate;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;

actions!(
    ocu_gui,
    [
        Quit,
        MinimizeWindow,
        ZoomWindow,
        ToggleFullScreen,
        Nav1,
        Nav2,
        Nav3,
        Nav4,
        Nav5,
        Nav6,
        Nav7,
        RefreshCurrent,
        CancelActive
    ]
);

/// Filter chip state for the Performance view's LaunchAgents list (kept on the view shell so
/// `state.rs` stays unchanged).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LaunchAgentFilter {
    All,
    User,
    System,
}

impl LaunchAgentFilter {
    pub const ALL: &'static [Self] = &[Self::All, Self::User, Self::System];

    pub const fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::User => "User",
            Self::System => "System",
        }
    }
}

/// Root GPUI view entity owning `GuiState`, the shared `SafetyGate`, and background worker channel.
pub struct CleanUpApp {
    pub state: GuiState,
    gate: Arc<RwLock<SafetyGate>>,
    tx: Sender<WorkerMessage>,
    rx: Receiver<WorkerMessage>,
    cancel_token: Option<Arc<AtomicBool>>,
    pub focus_handle: FocusHandle,
    pub app_search_focus: FocusHandle,
    pub app_search_focused: bool,
    pub launch_agent_filter: LaunchAgentFilter,
}

impl CleanUpApp {
    /// Construct the root app shell, start the 50 ms idle-quiet channel poller, and kick off
    /// fast read-only `Doctor`, `Transactions`, and `LaunchAgents` loads so the sidebar storage
    /// gauge and health indicators light up immediately without blocking the Smart Care hero.
    pub fn new(
        home: PathBuf,
        config: AppConfig,
        gate: Arc<RwLock<SafetyGate>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (tx, rx) = unbounded();
        let focus_handle = cx.focus_handle();
        let app_search_focus = cx.focus_handle();
        window.focus(&focus_handle);

        let mut app = Self {
            state: GuiState::new(home, config),
            gate,
            tx,
            rx,
            cancel_token: None,
            focus_handle,
            app_search_focus,
            app_search_focused: false,
            launch_agent_filter: LaunchAgentFilter::All,
        };

        app.start_poller(cx);
        app.trigger_run_doctor(cx);
        app.trigger_load_transactions(cx);
        app.trigger_load_launch_agents(cx);
        app
    }

    fn start_poller(&self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(50)).await;
                let alive = this.update(cx, |app, cx| {
                    let mut changed = false;
                    let mut hints = Vec::new();
                    while let Ok(msg) = app.rx.try_recv() {
                        changed = true;
                        if let Some(hint) = app.state.apply_worker_message(msg) {
                            hints.push(hint);
                        }
                    }
                    for hint in hints {
                        app.handle_refresh_hint(hint, cx);
                    }
                    if changed {
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();
    }

    fn handle_refresh_hint(&mut self, hint: RefreshHint, cx: &mut Context<Self>) {
        match hint {
            RefreshHint::Cleanup => {
                self.trigger_smart_scan(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::Applications => {
                self.trigger_load_apps_and_orphans(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::SpaceLens => {
                self.trigger_analyze_disk(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::LargeFiles => {
                self.trigger_large_files_scan(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::Duplicates => {
                self.trigger_dupes_scan(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::Transactions => self.trigger_load_transactions(cx),
            RefreshHint::Doctor => self.trigger_run_doctor(cx),
            RefreshHint::LaunchAgents => self.trigger_load_launch_agents(cx),
        }
    }

    pub fn navigate(&mut self, section: NavSection, window: &mut Window, cx: &mut Context<Self>) {
        self.app_search_focused = false;
        window.focus(&self.focus_handle);
        self.state.active_section = section;
        match section {
            NavSection::Cleanup if self.state.smart_report.is_none() && !self.state.busy => {
                self.trigger_smart_scan(cx);
            }
            NavSection::Performance
                if self.state.launch_agents.is_empty() && !self.state.busy =>
            {
                self.trigger_load_launch_agents(cx);
            }
            NavSection::Applications if self.state.installed_apps.is_empty() && !self.state.busy => {
                self.trigger_load_apps_and_orphans(cx);
            }
            NavSection::SpaceLens if self.state.disk_tree.is_none() && !self.state.busy => {
                self.trigger_analyze_disk(cx);
            }
            NavSection::RestoreSafety => {
                if self.state.doctor_report.is_none() {
                    self.trigger_run_doctor(cx);
                }
                self.trigger_load_transactions(cx);
            }
            _ => {}
        }
        cx.notify();
    }

    pub fn cancel_active_operation(&mut self, cx: &mut Context<Self>) {
        if self.state.confirm_modal.is_some() {
            self.state.cancel_confirmation();
            cx.notify();
            return;
        }
        if let Some(tok) = &self.cancel_token {
            tok.store(true, Ordering::Relaxed);
        }
        if self.state.busy || self.state.smart_care_pending > 0 {
            self.state.cancel_busy();
            self.state.status_message = "Active scan cancelled.".to_string();
        }
        cx.notify();
    }

    /// Coordinated unified Smart Care scan across Cleanup, Applications/Orphans,
    /// Doctor host health, and LaunchAgents using a single shared cancellation token.
    pub fn trigger_smart_care_scan(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        self.state.begin_smart_care(4);
        workers::spawn_smart_scan(
            Arc::clone(&self.gate),
            self.state.config.clone(),
            Arc::clone(&cancel),
            self.tx.clone(),
        );
        workers::spawn_load_apps_and_orphans(
            Arc::clone(&self.gate),
            cancel,
            self.tx.clone(),
        );
        workers::spawn_run_doctor(
            Arc::clone(&self.gate),
            self.state.config.clone(),
            self.tx.clone(),
        );
        workers::spawn_load_launch_agents(self.state.home.clone(), self.tx.clone());
        cx.notify();
    }

    pub fn trigger_smart_scan(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        self.state.begin_busy("Scanning caches & dev artifacts…");
        workers::spawn_smart_scan(
            Arc::clone(&self.gate),
            self.state.config.clone(),
            cancel,
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_load_launch_agents(&mut self, cx: &mut Context<Self>) {
        workers::spawn_load_launch_agents(self.state.home.clone(), self.tx.clone());
        cx.notify();
    }

    pub fn trigger_load_apps_and_orphans(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        self.state.begin_busy("Indexing installed apps & orphans…");
        workers::spawn_load_apps_and_orphans(Arc::clone(&self.gate), cancel, self.tx.clone());
        cx.notify();
    }

    pub fn select_app(&mut self, idx: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(app) = self.state.installed_apps.get(idx).cloned() else {
            return;
        };
        self.app_search_focused = false;
        window.focus(&self.focus_handle);
        self.state.selected_app = Some(idx);
        self.state.active_footprint = None;
        if app.is_system_or_restricted {
            self.state.footprint_loading = false;
            self.state.clear_error();
            self.state.status_message = format!(
                "{} is protected by macOS/SIP (Uninstall & Reset disabled).",
                app.display_name
            );
            cx.notify();
            return;
        }
        self.state.footprint_loading = true;
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        self.state
            .begin_busy(format!("Loading footprint for {}…", app.display_name));
        workers::spawn_load_footprint(
            Arc::clone(&self.gate),
            app,
            self.state.installed_apps.clone(),
            false,
            cancel,
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_analyze_disk(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        let root = self.state.space_root.clone();
        self.state.begin_busy(format!(
            "Analyzing {}…",
            display_path(&root, Some(&self.state.home))
        ));
        workers::spawn_analyze_disk(Arc::clone(&self.gate), root, cancel, self.tx.clone());
        cx.notify();
    }

    pub fn trigger_large_files_scan(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        let root = self.state.large_root.clone();
        self.state.begin_busy(format!(
            "Scanning large files in {}…",
            display_path(&root, Some(&self.state.home))
        ));
        workers::spawn_large_files_scan(
            Arc::clone(&self.gate),
            root,
            self.state.large_min_mb,
            self.state.large_older_days,
            cancel,
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_dupes_scan(&mut self, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        let root = self.state.dupes_root.clone();
        self.state.begin_busy(format!(
            "Scanning duplicates in {}…",
            display_path(&root, Some(&self.state.home))
        ));
        workers::spawn_dupes_scan(
            Arc::clone(&self.gate),
            root,
            self.state.dupes_min_mb,
            cancel,
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_load_transactions(&mut self, cx: &mut Context<Self>) {
        workers::spawn_load_transactions(
            self.state.config.clone(),
            self.state.home.clone(),
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_load_tx_records(&mut self, tx_id: String, cx: &mut Context<Self>) {
        self.state.selected_tx = Some(tx_id.clone());
        workers::spawn_load_tx_records(
            self.state.config.clone(),
            self.state.home.clone(),
            tx_id,
            self.tx.clone(),
        );
        cx.notify();
    }

    pub fn trigger_run_doctor(&mut self, cx: &mut Context<Self>) {
        workers::spawn_run_doctor(
            Arc::clone(&self.gate),
            self.state.config.clone(),
            self.tx.clone(),
        );
        cx.notify();
    }

    fn refresh_current_section(&mut self, cx: &mut Context<Self>) {
        if self.state.busy {
            return;
        }
        match self.state.active_section {
            NavSection::SmartCare => self.trigger_smart_care_scan(cx),
            NavSection::Cleanup => self.trigger_smart_scan(cx),
            NavSection::Performance => {
                self.trigger_load_launch_agents(cx);
                self.trigger_run_doctor(cx);
            }
            NavSection::Applications => self.trigger_load_apps_and_orphans(cx),
            NavSection::MyClutter => match self.state.clutter_sub_tab {
                ClutterSubTab::LargeFiles => self.trigger_large_files_scan(cx),
                ClutterSubTab::Duplicates => self.trigger_dupes_scan(cx),
            },
            NavSection::SpaceLens => self.trigger_analyze_disk(cx),
            NavSection::RestoreSafety => {
                self.trigger_run_doctor(cx);
                self.trigger_load_transactions(cx);
            }
        }
    }

    fn execute_confirmed(&mut self, pending: PendingConfirmation, cx: &mut Context<Self>) {
        let cancel = workers::replace_cancel_token(&mut self.cancel_token);
        let gate = Arc::clone(&self.gate);
        let cfg = self.state.config.clone();
        let home = self.state.home.clone();
        let tx = self.tx.clone();

        match pending.action {
            GuiAction::CleanSmart(indices) => {
                let Some(report) = &self.state.smart_report else {
                    return;
                };
                let candidates = indices
                    .into_iter()
                    .filter_map(|i| report.candidates.get(i).cloned())
                    .collect();
                self.state.begin_busy("Executing Smart Cleanup…");
                workers::spawn_execute_smart_cleanup(
                    gate,
                    cfg,
                    home,
                    candidates,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::UninstallApp {
                app_index: _,
                reset_only,
            } => {
                let Some(footprint) = self.state.active_footprint.clone() else {
                    return;
                };
                self.state.begin_busy(if reset_only {
                    "Resetting application…"
                } else {
                    "Uninstalling application…"
                });
                workers::spawn_execute_uninstall_app(
                    gate,
                    cfg,
                    home,
                    footprint,
                    reset_only,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::CleanOrphans(indices) => {
                let orphans = indices
                    .into_iter()
                    .filter_map(|i| self.state.orphans.get(i).cloned())
                    .collect();
                self.state.begin_busy("Removing orphaned leftovers…");
                workers::spawn_execute_clean_orphans(
                    gate,
                    cfg,
                    home,
                    orphans,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::TrashSpaceLensDir(node_id) => {
                let Some(tree) = &self.state.disk_tree else {
                    return;
                };
                let Some(node) = tree.node(node_id) else {
                    return;
                };
                let path = tree.full_path(node_id);
                let alloc = node.alloc_bytes;
                self.state.begin_busy("Removing Space Lens directory…");
                workers::spawn_execute_explicit_paths(
                    gate,
                    cfg,
                    home,
                    vec![(path, alloc)],
                    "space-lens".to_string(),
                    "Space Lens Remove".to_string(),
                    NavSection::SpaceLens,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::TrashLargeFiles(indices) => {
                let paths = indices
                    .into_iter()
                    .filter_map(|i| {
                        self.state
                            .large_files
                            .get(i)
                            .map(|f| (f.path.clone(), f.alloc_bytes))
                    })
                    .collect();
                self.state.begin_busy("Removing selected large files…");
                workers::spawn_execute_explicit_paths(
                    gate,
                    cfg,
                    home,
                    paths,
                    "large-files".to_string(),
                    "Remove Large Files".to_string(),
                    NavSection::MyClutter,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::TrashDuplicates(pairs) => {
                let Some(groups) = self
                    .state
                    .dupes_report
                    .as_ref()
                    .map(|r| r.groups.clone())
                else {
                    return;
                };
                self.state.begin_busy("Removing duplicate copies…");
                workers::spawn_execute_trash_duplicates(
                    gate,
                    cfg,
                    home,
                    groups,
                    pairs,
                    pending.mode,
                    cancel,
                    tx,
                );
            }
            GuiAction::RestoreTransaction(tx_id) => {
                self.state.begin_busy(format!("Restoring {tx_id}…"));
                workers::spawn_restore_transaction(gate, cfg, home, tx_id, false, tx);
            }
            GuiAction::RunMaintenance(action) => {
                self.state.begin_busy("Running maintenance command…");
                workers::spawn_run_maintenance(action, true, tx);
            }
            GuiAction::ToggleLaunchAgent {
                label,
                plist_path,
                enable,
            } => {
                let verb = if enable { "Enabling" } else { "Disabling" };
                self.state
                    .begin_busy(format!("{verb} LaunchAgent {label}…"));
                workers::spawn_toggle_launch_agent(home, label, plist_path, enable, tx);
            }
        }
        cx.notify();
    }

    fn handle_search_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.app_search_focused
            || event.keystroke.modifiers.platform
            || event.keystroke.modifiers.control
        {
            return;
        }
        match event.keystroke.key.as_str() {
            "escape" | "enter" => {
                self.app_search_focused = false;
                window.focus(&self.focus_handle);
                cx.notify();
            }
            "backspace" => {
                self.state.app_search.pop();
                cx.notify();
            }
            _ => {
                if let Some(ch) = &event.keystroke.key_char
                    && !ch.is_empty()
                    && !ch.chars().any(char::is_control)
                {
                    self.state.app_search.push_str(ch);
                    cx.notify();
                }
            }
        }
    }

    fn nav_badge_count(&self, section: NavSection) -> Option<usize> {
        let count = match section {
            NavSection::SmartCare => self
                .state
                .smart_report
                .as_ref()
                .map(|r| {
                    r.candidates
                        .iter()
                        .filter(|c| c.tier == ocu_safety::SafetyTier::Safe)
                        .count()
                })
                .unwrap_or(0),
            NavSection::Cleanup => self.state.filtered_smart_candidate_indices().len(),
            NavSection::Performance => self.state.launch_agents.len(),
            NavSection::Applications => self.state.installed_apps.len() + self.state.orphans.len(),
            NavSection::MyClutter => {
                let dup_groups = self
                    .state
                    .dupes_report
                    .as_ref()
                    .map(|r| r.groups.len())
                    .unwrap_or(0);
                self.state.large_files.len() + dup_groups
            }
            NavSection::SpaceLens => self
                .state
                .disk_tree
                .as_ref()
                .map(|t| t.children_sorted(self.state.current_dir_id).len())
                .unwrap_or(0),
            NavSection::RestoreSafety => self.state.transactions.len(),
        };
        (count > 0).then_some(count)
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut nav_list = div().flex_1().min_h_0().flex().flex_col().gap_1().px_2p5();
        for (i, &section) in NavSection::ALL.iter().enumerate() {
            if section == NavSection::RestoreSafety {
                nav_list = nav_list.child(
                    div()
                        .mx_2()
                        .my_1p5()
                        .h(px(1.))
                        .bg(ca(BORDER_SUBTLE)),
                );
            }

            let active = self.state.active_section == section;
            let (grad_start, grad_end) = theme::module_gradient(section);
            let sym = theme::module_symbol(section);
            let badge = self.nav_badge_count(section);

            let mut row = div()
                .id(("nav", i))
                .px_2p5()
                .py_1p5()
                .rounded_lg()
                .border_1()
                .cursor_pointer()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .on_click(cx.listener(move |this, _, window, cx| {
                    this.navigate(section, window, cx);
                }));

            if active {
                row = row
                    .bg(theme::gradient_bg_alpha(120., grad_start, grad_end, 0.24, 0.14))
                    .border_color(c(grad_start).opacity(0.45));
            } else {
                row = row
                    .border_color(ca(0))
                    .hover(|s| s.bg(c(BG_CARD_HOVER).opacity(0.75)));
            }

            row = row
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2p5()
                        .min_w_0()
                        .flex_1()
                        .child(theme::module_icon(sym, grad_start, grad_end, 22.))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(if active {
                                    gpui::FontWeight::SEMIBOLD
                                } else {
                                    gpui::FontWeight::MEDIUM
                                })
                                .text_color(if active {
                                    c(TEXT_PRIMARY)
                                } else {
                                    c(TEXT_SECONDARY)
                                })
                                .truncate()
                                .child(section.label()),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_1p5()
                        .flex_none()
                        .when_some(badge, |el, n| {
                            el.child(
                                div()
                                    .px_1p5()
                                    .py(px(1.))
                                    .rounded_full()
                                    .bg(if active {
                                        gpui::white().opacity(0.18)
                                    } else {
                                        c(BG_INPUT)
                                    })
                                    .border_1()
                                    .border_color(ca(BORDER_SUBTLE))
                                    .text_xs()
                                    .text_color(if active {
                                        gpui::white()
                                    } else {
                                        c(TEXT_MUTED)
                                    })
                                    .child(n.to_string()),
                            )
                        })
                        .child(
                            div()
                                .text_xs()
                                .text_color(if active {
                                    gpui::white().opacity(0.65)
                                } else {
                                    c(TEXT_MUTED).opacity(0.7)
                                })
                                .child(format!("⌘{}", i + 1)),
                        ),
                );

            nav_list = nav_list.child(row);
        }

        // Bottom Mac Storage Assistant Mini-Card
        let mode_pill = match self.state.delete_mode {
            ExecutionMode::Trash => theme::pill_badge("Mode: Trash", c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
            ExecutionMode::Permanent => {
                theme::pill_badge("Mode: Permanent", c(TIER_RISKY), ca(TIER_RISKY_SOFT))
            }
            ExecutionMode::DryRun => theme::pill_badge("Mode: Dry Run", c(TIER_MOD), ca(TIER_MOD_SOFT)),
        };

        let disk_stats = self.state.disk_usage_stats();
        let (sip_dot_color, sip_text) = match self.state.doctor_report.as_ref().and_then(|d| d.sip_enabled) {
            Some(true) => (c(TIER_SAFE), "SIP On"),
            Some(false) => (c(TIER_RISKY), "SIP Off"),
            None => (c(TEXT_MUTED), "SIP …"),
        };
        let (fda_dot_color, fda_text) = match self.state.doctor_report.as_ref() {
            Some(d) if d.fda_granted => (c(TIER_SAFE), "FDA On"),
            Some(_) => (c(TIER_MOD), "FDA Ltd"),
            None => (c(TEXT_MUTED), "FDA …"),
        };

        let storage_card = div()
            .id("sidebar-storage-card")
            .mx_2p5()
            .mb_2p5()
            .p_3()
            .rounded_xl()
            .bg(c(BG_INPUT).opacity(0.88))
            .border_1()
            .border_color(ca(BORDER_SUBTLE))
            .cursor_pointer()
            .hover(|s| s.border_color(ca(BORDER_STRONG)))
            .on_click(cx.listener(|this, _, window, cx| {
                this.navigate(NavSection::RestoreSafety, window, cx);
            }))
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(c(TEXT_PRIMARY))
                            .child("Macintosh HD"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(c(TEXT_SECONDARY))
                            .child(match disk_stats {
                                Some((_, free, _, _)) => format!("{} free", format_bytes(free)),
                                None => "Probing…".to_string(),
                            }),
                    ),
            )
            .child(match disk_stats {
                Some((_, _, _, used_ratio)) => {
                    let (start, end) = if used_ratio >= 0.88 {
                        (TIER_RISKY, 0xf97316)
                    } else if used_ratio >= 0.72 {
                        (0xf59e0b, 0xf97316)
                    } else {
                        GRAD_SPACE_LENS
                    };
                    theme::gradient_bar(used_ratio, start, end, 6.)
                }
                None => theme::storage_bar(0.0, c(ACCENT_BLUE), 6.),
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(sip_dot_color))
                            .child(div().text_xs().text_color(c(TEXT_MUTED)).child(sip_text)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .child(div().w(px(6.)).h(px(6.)).rounded_full().bg(fda_dot_color))
                            .child(div().text_xs().text_color(c(TEXT_MUTED)).child(fda_text)),
                    ),
            );

        div()
            .w(px(236.))
            .flex_none()
            .h_full()
            .bg(theme::gradient_bg(180., BG_SIDEBAR_TOP, BG_SIDEBAR_BOT))
            .border_r_1()
            .border_color(ca(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .child(
                // Reserve clean vertical headroom for transparent macOS traffic lights
                div()
                    .pt(px(38.))
                    .px_3p5()
                    .pb_3p5()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .on_mouse_down(MouseButton::Left, |event, window, _| {
                        if event.click_count == 2 {
                            window.titlebar_double_click();
                        }
                    })
                    .child(theme::smart_care_orb(
                        32.,
                        self.state.busy,
                        GRAD_SMART_CARE.0,
                        GRAD_SMART_CARE.1,
                        "",
                        "",
                    ))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child("Open Clean Up"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_MUTED))
                                    .child(format!("v{}  •  APFS Safe", env!("CARGO_PKG_VERSION"))),
                            ),
                    ),
            )
            .child(nav_list)
            .child(
                div()
                    .pt_2()
                    .flex()
                    .flex_col()
                    .child(storage_card)
                    .child(
                        div()
                            .px_3()
                            .py_2p5()
                            .border_t_1()
                            .border_color(ca(BORDER_SUBTLE))
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(div().flex().child(mode_pill))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_MUTED))
                                    .child("⌘R refresh  •  Esc cancel"),
                            ),
                    ),
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let section = self.state.active_section;
        let (grad_start, grad_end) = theme::module_gradient(section);
        let sym = theme::module_symbol(section);

        let progress_widget = if self.state.busy {
            let detail = match &self.state.last_progress {
                Some(p) if p.alloc_bytes > 0 => format!(
                    "{}  {} entries • {}",
                    self.state.busy_label,
                    format_count(p.entries_scanned),
                    format_bytes(p.alloc_bytes)
                ),
                Some(p) => format!(
                    "{}  {} entries",
                    self.state.busy_label,
                    format_count(p.entries_scanned)
                ),
                None => self.state.busy_label.clone(),
            };
            div()
                .flex_none()
                .flex()
                .items_center()
                .gap_2p5()
                .child(
                    div()
                        .max_w(px(460.))
                        .text_xs()
                        .text_color(c(TIER_MOD))
                        .truncate()
                        .child(detail),
                )
                .child(
                    theme::button("top-cancel", "Cancel", ButtonVariant::Secondary)
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.cancel_active_operation(cx);
                        })),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        };

        div()
            .h(px(60.))
            .flex_none()
            .px_5()
            .border_b_1()
            .border_color(ca(BORDER_SUBTLE))
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .on_mouse_down(MouseButton::Left, |event, window, _| {
                if event.click_count == 2 {
                    window.titlebar_double_click();
                }
            })
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2p5()
                    .min_w_0()
                    .child(theme::module_icon(sym, grad_start, grad_end, 28.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .min_w_0()
                            .child(
                                div()
                                    .text_base()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(section.label()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_MUTED))
                                    .truncate()
                                    .child(section.description()),
                            ),
                    ),
            )
            .child(progress_widget)
    }

    fn render_confirm_modal(
        &self,
        modal: &PendingConfirmation,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let is_perm = modal.is_permanent();
        let (badge_fg, badge_bg) = match modal.action {
            GuiAction::RestoreTransaction(_) => (c(ACCENT_BLUE), ca(0x3b82f626)),
            GuiAction::RunMaintenance(_) => (c(TIER_MOD), ca(TIER_MOD_SOFT)),
            GuiAction::ToggleLaunchAgent { .. } => (c(GRAD_PERFORMANCE.0), ca(0x6366f126)),
            _ if is_perm => (c(TIER_RISKY), ca(TIER_RISKY_SOFT)),
            _ => (c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
        };

        let confirm_label = match modal.action {
            GuiAction::RestoreTransaction(_) => "Restore Transaction",
            GuiAction::RunMaintenance(_) => "Run Command",
            GuiAction::ToggleLaunchAgent { enable: true, .. } => "Enable",
            GuiAction::ToggleLaunchAgent { enable: false, .. } => "Disable",
            _ if is_perm => "Delete Permanently",
            _ => "Move to Trash",
        };
        let confirm_variant = match modal.action {
            GuiAction::ToggleLaunchAgent { enable: false, .. } => ButtonVariant::Danger,
            _ if is_perm => ButtonVariant::Danger,
            _ => ButtonVariant::Primary,
        };

        let mut card = theme::glass_card()
            .w(px(500.))
            .border_color(if is_perm {
                c(TIER_RISKY).opacity(0.65)
            } else {
                ca(BORDER_STRONG)
            })
            .p_5()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .text_base()
                            .font_weight(gpui::FontWeight::BOLD)
                            .text_color(c(TEXT_PRIMARY))
                            .child(modal.title.clone()),
                    )
                    .child(theme::pill_badge(modal.mode_badge(), badge_fg, badge_bg)),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(modal.summary.clone()),
            )
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_4()
                    .p_2p5()
                    .rounded_md()
                    .bg(c(BG_INPUT))
                    .border_1()
                    .border_color(ca(BORDER_SUBTLE))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c(TEXT_PRIMARY))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(format!("Items: {}", format_count(modal.item_count as u64))),
                    )
                    .when(modal.total_alloc_bytes > 0, |el| {
                        el.child(
                            div()
                                .text_xs()
                                .text_color(c(TEXT_PRIMARY))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .child(format!(
                                    "Size: {} (APFS)",
                                    format_bytes(modal.total_alloc_bytes)
                                )),
                        )
                    }),
            );

        if !modal.preview_paths.is_empty() {
            let mut preview = div()
                .p_2p5()
                .rounded_md()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(ca(BORDER_SUBTLE))
                .flex()
                .flex_col()
                .gap_1();
            for p in &modal.preview_paths {
                preview = preview.child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(p.display().to_string()),
                );
            }
            if modal.item_count > modal.preview_paths.len() {
                preview = preview.child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(format!(
                            "… and {} more",
                            format_plural(
                                (modal.item_count - modal.preview_paths.len()) as u64,
                                "item",
                                "items"
                            )
                        )),
                );
            }
            card = card.child(preview);
        }

        if is_perm {
            card = card.child(
                div()
                    .px_3()
                    .py_1p5()
                    .rounded_md()
                    .bg(ca(TIER_RISKY_SOFT))
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TIER_RISKY))
                    .child("Permanent Delete bypasses Trash and cannot be undone."),
            );
        }
        if modal.has_snapshots {
            card = card.child(
                div()
                    .px_3()
                    .py_1p5()
                    .rounded_md()
                    .bg(ca(TIER_MOD_SOFT))
                    .text_xs()
                    .text_color(c(TIER_MOD))
                    .child("Local APFS snapshots exist; space may remain Purgeable until thinned."),
            );
        }

        // Cancel is strictly FIRST and default!
        card = card.child(
            div()
                .pt_2()
                .flex()
                .items_center()
                .justify_end()
                .gap_2p5()
                .child(
                    theme::button("modal-cancel", "Cancel (Esc)", ButtonVariant::Secondary)
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.cancel_confirmation();
                            cx.notify();
                        })),
                )
                .child(
                    theme::button("modal-confirm", confirm_label, confirm_variant).on_click(
                        cx.listener(|this, _, _, cx| {
                            if let Some(pending) = this.state.take_confirmed_action() {
                                this.execute_confirmed(pending, cx);
                            }
                            cx.notify();
                        }),
                    ),
                ),
        );

        div()
            .id("confirm-backdrop")
            .absolute()
            .inset_0()
            .bg(ca(BG_BACKDROP))
            .flex()
            .items_center()
            .justify_center()
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.cancel_confirmation();
                cx.notify();
            }))
            .child(
                div()
                    .id("confirm-card-stop")
                    .on_click(|_, _, cx| cx.stop_propagation())
                    .child(card),
            )
    }
}

impl Render for CleanUpApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let content = match self.state.active_section {
            NavSection::SmartCare => views::smart_care::render(self, cx).into_any_element(),
            NavSection::Cleanup => views::cleanup::render(self, cx).into_any_element(),
            NavSection::Performance => views::performance::render(self, cx).into_any_element(),
            NavSection::Applications => views::applications::render(self, cx).into_any_element(),
            NavSection::MyClutter => views::my_clutter::render(self, cx).into_any_element(),
            NavSection::SpaceLens => views::space_lens::render(self, cx).into_any_element(),
            NavSection::RestoreSafety => views::restore_safety::render(self, cx).into_any_element(),
        };

        let error_banner = self.state.error_banner.clone();
        let modal = self.state.confirm_modal.clone();

        let status_footer = div()
            .h(px(30.))
            .flex_none()
            .px_5()
            .border_t_1()
            .border_color(ca(BORDER_SUBTLE))
            .bg(c(BG_SIDEBAR_BOT))
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .truncate()
                    .child(self.state.status_message.clone()),
            )
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(c(GRAD_RESTORE_SAFETY.0))
                    .child("Safe APFS Mode • I1–I12 Active"),
            );

        div()
            .key_context("CleanUpApp")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|_, _: &Quit, _, cx: &mut Context<Self>| {
                cx.quit();
            }))
            .on_action(cx.listener(|_, _: &MinimizeWindow, window, _| {
                window.minimize_window();
            }))
            .on_action(cx.listener(|_, _: &ZoomWindow, window, _| {
                window.zoom_window();
            }))
            .on_action(cx.listener(|_, _: &ToggleFullScreen, window, _| {
                window.toggle_fullscreen();
            }))
            .on_action(cx.listener(|this, _: &Nav1, window, cx| {
                this.navigate(NavSection::SmartCare, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav2, window, cx| {
                this.navigate(NavSection::Cleanup, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav3, window, cx| {
                this.navigate(NavSection::Performance, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav4, window, cx| {
                this.navigate(NavSection::Applications, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav5, window, cx| {
                this.navigate(NavSection::MyClutter, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav6, window, cx| {
                this.navigate(NavSection::SpaceLens, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav7, window, cx| {
                this.navigate(NavSection::RestoreSafety, window, cx);
            }))
            .on_action(cx.listener(|this, _: &RefreshCurrent, _, cx| {
                this.refresh_current_section(cx);
            }))
            .on_action(cx.listener(|this, _: &CancelActive, window, cx| {
                if this.state.confirm_modal.is_none() && this.app_search_focused {
                    this.app_search_focused = false;
                    window.focus(&this.focus_handle);
                    cx.notify();
                    return;
                }
                this.cancel_active_operation(cx);
            }))
            .on_key_down(cx.listener(|this, event: &KeyDownEvent, window, cx| {
                this.handle_search_key_down(event, window, cx);
            }))
            .relative()
            .size_full()
            .flex()
            .bg(theme::gradient_bg(160., BG_SURFACE_TOP, BG_SURFACE_BOT))
            .text_color(c(TEXT_PRIMARY))
            .child(self.render_sidebar(cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.render_toolbar(cx))
                    .when_some(error_banner, |el, msg| {
                        el.child(
                            div()
                                .flex_none()
                                .mx_5()
                                .mt_3()
                                .px_3()
                                .py_2()
                                .rounded_md()
                                .bg(ca(TIER_RISKY_SOFT))
                                .border_1()
                                .border_color(c(TIER_RISKY).opacity(0.45))
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_3()
                                .child(
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .text_xs()
                                        .text_color(c(TIER_RISKY))
                                        .truncate()
                                        .child(msg),
                                )
                                .child(
                                    theme::button("err-dismiss", "Dismiss", ButtonVariant::Secondary)
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            this.state.clear_error();
                                            cx.notify();
                                        })),
                                ),
                        )
                    })
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .p_4()
                            .flex()
                            .flex_col()
                            .child(content),
                    )
                    .child(status_footer),
            )
            .when_some(modal, |el, m| el.child(self.render_confirm_modal(&m, cx)))
    }
}

/// Bind native macOS keyboard shortcuts (`⌘1`–`⌘7`, `⌘R`, `Esc`, `⌘M`, `⌃⌘F`, `⌘Q`) on the GPUI `App`.
pub fn register_key_bindings(cx: &mut App) {
    cx.bind_keys([
        gpui::KeyBinding::new("cmd-q", Quit, None),
        gpui::KeyBinding::new("cmd-m", MinimizeWindow, None),
        gpui::KeyBinding::new("ctrl-cmd-f", ToggleFullScreen, None),
        gpui::KeyBinding::new("cmd-1", Nav1, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-2", Nav2, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-3", Nav3, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-4", Nav4, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-5", Nav5, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-6", Nav6, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-7", Nav7, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-r", RefreshCurrent, Some("CleanUpApp")),
        gpui::KeyBinding::new("escape", CancelActive, Some("CleanUpApp")),
    ]);
}
