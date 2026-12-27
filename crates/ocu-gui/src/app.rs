//! Root GPUI entity (`CleanUpApp`), transparent titlebar shell, sidebar, confirmation modal,
//! keyboard shortcuts, and 0%-idle-CPU background channel poller.

use crate::state::{
    GuiAction, GuiState, NavSection, PendingConfirmation, RefreshHint, display_path, format_bytes,
    format_count, format_plural,
};
use crate::theme::{
    self, ACCENT_BLUE, BG_BACKDROP, BG_CARD_HOVER, BG_INPUT, BG_SIDEBAR, BG_SURFACE,
    BORDER_STRONG, BORDER_SUBTLE, ButtonVariant, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
    TIER_MOD, TIER_MOD_SOFT, TIER_RISKY, TIER_RISKY_SOFT, TIER_SAFE, TIER_SAFE_SOFT, c, ca,
};
use crate::views;
use crate::workers::{self, WorkerMessage};
use crossbeam_channel::{Receiver, Sender, unbounded};
use gpui::{
    App, Context, FocusHandle, KeyDownEvent, Render, Window, actions, div, prelude::*, px,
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
        Nav1,
        Nav2,
        Nav3,
        Nav4,
        Nav5,
        Nav6,
        RefreshCurrent,
        CancelActive
    ]
);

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
}

impl CleanUpApp {
    /// Construct the root app shell, start the 50 ms idle-quiet channel poller, and kick off
    /// initial strictly read-only `Doctor`, `Transactions`, and `Smart Scan` loads.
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
        };

        app.start_poller(cx);
        app.trigger_run_doctor(cx);
        app.trigger_load_transactions(cx);
        app.trigger_smart_scan(cx);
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
            RefreshHint::SmartCleanup => {
                self.trigger_smart_scan(cx);
                self.trigger_load_transactions(cx);
            }
            RefreshHint::AppsAndOrphans => {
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
        }
    }

    pub fn navigate(&mut self, section: NavSection, window: &mut Window, cx: &mut Context<Self>) {
        self.app_search_focused = false;
        window.focus(&self.focus_handle);
        self.state.active_section = section;
        match section {
            NavSection::AppsOrphans if self.state.installed_apps.is_empty() && !self.state.busy => {
                self.trigger_load_apps_and_orphans(cx);
            }
            NavSection::SpaceLens if self.state.disk_tree.is_none() && !self.state.busy => {
                self.trigger_analyze_disk(cx);
            }
            NavSection::RestoreDoctor => {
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
            self.state.status_message = "Cancelling active operation…".to_string();
            cx.notify();
        }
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
            NavSection::SmartCleanup => self.trigger_smart_scan(cx),
            NavSection::AppsOrphans => self.trigger_load_apps_and_orphans(cx),
            NavSection::SpaceLens => self.trigger_analyze_disk(cx),
            NavSection::LargeFiles => self.trigger_large_files_scan(cx),
            NavSection::Duplicates => self.trigger_dupes_scan(cx),
            NavSection::RestoreDoctor => {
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
                    NavSection::LargeFiles,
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
        }
        cx.notify();
    }

    fn handle_search_key_down(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.app_search_focused || event.keystroke.modifiers.platform || event.keystroke.modifiers.control {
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
            NavSection::SmartCleanup => self.state.filtered_smart_candidate_indices().len(),
            NavSection::AppsOrphans => self.state.installed_apps.len() + self.state.orphans.len(),
            NavSection::SpaceLens => self
                .state
                .disk_tree
                .as_ref()
                .map(|t| t.children_sorted(self.state.current_dir_id).len())
                .unwrap_or(0),
            NavSection::LargeFiles => self.state.large_files.len(),
            NavSection::Duplicates => self
                .state
                .dupes_report
                .as_ref()
                .map(|r| r.groups.len())
                .unwrap_or(0),
            NavSection::RestoreDoctor => self.state.transactions.len(),
        };
        (count > 0).then_some(count)
    }

    fn render_sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let mut nav_list = div().flex_1().flex().flex_col().gap_1().px_2p5();
        for (i, &section) in NavSection::ALL.iter().enumerate() {
            let active = self.state.active_section == section;
            let badge = self.nav_badge_count(section);
            nav_list = nav_list.child(
                div()
                    .id(("nav", i))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .cursor_pointer()
                    .bg(if active { c(ACCENT_BLUE) } else { ca(0) })
                    .hover(|s| {
                        if active {
                            s
                        } else {
                            s.bg(c(BG_CARD_HOVER))
                        }
                    })
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.navigate(section, window, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if active {
                                        gpui::white().opacity(0.75)
                                    } else {
                                        c(TEXT_MUTED)
                                    })
                                    .child(format!("⌘{}", i + 1)),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(if active {
                                        gpui::FontWeight::SEMIBOLD
                                    } else {
                                        gpui::FontWeight::MEDIUM
                                    })
                                    .text_color(if active {
                                        gpui::white()
                                    } else {
                                        c(TEXT_SECONDARY)
                                    })
                                    .truncate()
                                    .child(section.label()),
                            ),
                    )
                    .when_some(badge, |el, n| {
                        el.child(
                            div()
                                .flex_none()
                                .px_1p5()
                                .py(px(1.))
                                .rounded_full()
                                .bg(if active {
                                    gpui::white().opacity(0.22)
                                } else {
                                    c(BG_INPUT)
                                })
                                .text_xs()
                                .text_color(if active {
                                    gpui::white()
                                } else {
                                    c(TEXT_MUTED)
                                })
                                .child(n.to_string()),
                        )
                    }),
            );
        }

        let mode_pill = match self.state.delete_mode {
            ExecutionMode::Trash => theme::pill_badge("Mode: Trash", c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
            ExecutionMode::Permanent => {
                theme::pill_badge("Mode: Permanent", c(TIER_RISKY), ca(TIER_RISKY_SOFT))
            }
            ExecutionMode::DryRun => theme::pill_badge("Mode: Dry Run", c(TIER_MOD), ca(TIER_MOD_SOFT)),
        };

        div()
            .w(px(220.))
            .flex_none()
            .h_full()
            .bg(c(BG_SIDEBAR))
            .border_r_1()
            .border_color(c(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .child(
                // Reserve clean vertical headroom for transparent macOS traffic lights
                div()
                    .pt(px(40.))
                    .px_4()
                    .pb_4()
                    .flex()
                    .flex_col()
                    .gap_0p5()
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
                            .child(format!("v{}  •  Safety-First APFS", env!("CARGO_PKG_VERSION"))),
                    ),
            )
            .child(nav_list)
            .child(
                div()
                    .p_3()
                    .border_t_1()
                    .border_color(c(BORDER_SUBTLE))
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
            )
    }

    fn render_toolbar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let section = self.state.active_section;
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
                        .max_w(px(360.))
                        .text_xs()
                        .text_color(c(TIER_MOD))
                        .truncate()
                        .child(detail),
                )
                .child(
                    theme::button("top-cancel", "Cancel", ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.cancel_active_operation(cx);
                        }),
                    ),
                )
                .into_any_element()
        } else {
            div().into_any_element()
        };

        div()
            .h(px(58.))
            .flex_none()
            .px_5()
            .border_b_1()
            .border_color(c(BORDER_SUBTLE))
            .flex()
            .items_center()
            .justify_between()
            .gap_4()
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
            _ if is_perm => (c(TIER_RISKY), ca(TIER_RISKY_SOFT)),
            _ => (c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
        };

        let confirm_label = match modal.action {
            GuiAction::RestoreTransaction(_) => "Restore Transaction",
            GuiAction::RunMaintenance(_) => "Run Command",
            _ if is_perm => "Delete Permanently",
            _ => "Move to Trash",
        };
        let confirm_variant = if is_perm {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };

        let mut card = theme::card()
            .w(px(500.))
            .border_color(if is_perm {
                c(TIER_RISKY).opacity(0.65)
            } else {
                c(BORDER_STRONG)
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
                .border_color(c(BORDER_SUBTLE))
                .flex()
                .flex_col()
                .gap_1();
            for p in &modal.preview_paths {
                preview = preview.child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .truncate()
                        .child(p.display().to_string()),
                );
            }
            if modal.item_count > modal.preview_paths.len() {
                preview = preview.child(
                    div()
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
            NavSection::SmartCleanup => views::smart_cleanup::render(self, cx).into_any_element(),
            NavSection::AppsOrphans => views::apps_orphans::render(self, cx).into_any_element(),
            NavSection::SpaceLens => views::space_lens::render(self, cx).into_any_element(),
            NavSection::LargeFiles => views::large_dupes::render_large_files(self, cx).into_any_element(),
            NavSection::Duplicates => views::large_dupes::render_duplicates(self, cx).into_any_element(),
            NavSection::RestoreDoctor => views::restore_doctor::render(self, cx).into_any_element(),
        };

        let error_banner = self.state.error_banner.clone();
        let modal = self.state.confirm_modal.clone();

        let status_footer = div()
            .h(px(30.))
            .flex_none()
            .px_5()
            .border_t_1()
            .border_color(c(BORDER_SUBTLE))
            .bg(c(BG_SIDEBAR))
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
                    .text_color(c(TEXT_MUTED))
                    .child("Safe APFS Mode • I1–I12 Active"),
            );

        div()
            .key_context("CleanUpApp")
            .track_focus(&self.focus_handle)
            .on_action(cx.listener(|_, _: &Quit, _, cx: &mut Context<Self>| {
                cx.quit();
            }))
            .on_action(cx.listener(|this, _: &Nav1, window, cx| {
                this.navigate(NavSection::SmartCleanup, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav2, window, cx| {
                this.navigate(NavSection::AppsOrphans, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav3, window, cx| {
                this.navigate(NavSection::SpaceLens, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav4, window, cx| {
                this.navigate(NavSection::LargeFiles, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav5, window, cx| {
                this.navigate(NavSection::Duplicates, window, cx);
            }))
            .on_action(cx.listener(|this, _: &Nav6, window, cx| {
                this.navigate(NavSection::RestoreDoctor, window, cx);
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
            .bg(c(BG_SURFACE))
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
                            .p_5()
                            .flex()
                            .flex_col()
                            .child(content),
                    )
                    .child(status_footer),
            )
            .when_some(modal, |el, m| el.child(self.render_confirm_modal(&m, cx)))
    }
}

/// Bind native macOS keyboard shortcuts (`⌘1`–`⌘6`, `⌘R`, `Esc`, `⌘Q`) on the GPUI `App`.
pub fn register_key_bindings(cx: &mut App) {
    cx.bind_keys([
        gpui::KeyBinding::new("cmd-q", Quit, None),
        gpui::KeyBinding::new("cmd-1", Nav1, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-2", Nav2, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-3", Nav3, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-4", Nav4, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-5", Nav5, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-6", Nav6, Some("CleanUpApp")),
        gpui::KeyBinding::new("cmd-r", RefreshCurrent, Some("CleanUpApp")),
        gpui::KeyBinding::new("escape", CancelActive, Some("CleanUpApp")),
    ]);
}
