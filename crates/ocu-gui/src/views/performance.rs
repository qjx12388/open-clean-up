//! View 3: Performance — Abnormal Process & Error Log Monitor + LaunchAgents & Maintenance.

use crate::app::{CleanUpApp, LaunchAgentFilter, LogMonitorFilter, ProcMonitorFilter};
use crate::state::{NavSection, PerformanceSubTab, display_path, format_bytes, format_count};
use crate::theme::{
    self, BG_CARD, BG_CARD_HOVER, BG_INPUT, BORDER_SUBTLE, ButtonVariant, GRAD_CLEANUP,
    GRAD_PERFORMANCE, GRAD_SPACE_LENS, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_INFO,
    TIER_INFO_SOFT, TIER_MOD, TIER_MOD_SOFT, TIER_RISKY, TIER_RISKY_SOFT, TIER_SAFE,
    TIER_SAFE_SOFT, c, ca,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_core::maintenance::{LaunchAgentScope, MaintenanceAction};
use ocu_core::monitor::{AlertSeverity, LogEventKind, ProcessAnomalyKind, RecommendationId};

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let is_monitor = state.perf_sub_tab == PerformanceSubTab::Monitor;
    let alert_count = state.monitor_alert_count();
    let agent_count = state.launch_agents.len();

    let (crit_n, warn_n) = state
        .monitor_report
        .as_ref()
        .map(|r| (r.critical_count, r.warning_count))
        .unwrap_or((0, 0));

    let seg_tabs = div()
        .flex()
        .items_center()
        .bg(c(BG_INPUT))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .rounded_md()
        .p(px(2.))
        .gap(px(2.))
        .child(sub_tab_btn(
            "perf-sub-monitor",
            format!("{} ({alert_count})", t.mon_tab_activity),
            is_monitor,
            cx.listener(|this, _, _, cx| {
                this.state.perf_sub_tab = PerformanceSubTab::Monitor;
                if this.state.monitor_report.is_none() && !this.state.monitor_loading {
                    this.trigger_monitor_scan(cx);
                }
                cx.notify();
            }),
        ))
        .child(sub_tab_btn(
            "perf-sub-agents",
            format!("{} ({agent_count})", t.mon_tab_agents),
            !is_monitor,
            cx.listener(|this, _, _, cx| {
                this.state.perf_sub_tab = PerformanceSubTab::LaunchAgents;
                cx.notify();
            }),
        ));

    let mut right_bar = div().flex().items_center().gap_1p5();
    if is_monitor {
        if crit_n > 0 {
            right_bar = right_bar.child(theme::pill_badge(
                format!("{crit_n} {}", t.mon_sev_crit),
                c(TIER_RISKY),
                ca(TIER_RISKY_SOFT),
            ));
        }
        if warn_n > 0 {
            right_bar = right_bar.child(theme::pill_badge(
                format!("{warn_n} {}", t.mon_sev_warn),
                c(TIER_MOD),
                ca(TIER_MOD_SOFT),
            ));
        }
        let live_on = state.monitor_auto_refresh;
        right_bar = right_bar
            .child(
                theme::filter_chip(
                    "mon-live-toggle",
                    if live_on { t.mon_live_on } else { t.mon_live_off },
                    live_on,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.state.monitor_auto_refresh = !this.state.monitor_auto_refresh;
                    cx.notify();
                })),
            )
            .child(if state.monitor_loading {
                theme::button("mon-refreshing", t.common_refreshing, ButtonVariant::Disabled)
            } else {
                theme::button("mon-refresh", t.common_refresh, ButtonVariant::Secondary).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.trigger_monitor_scan(cx);
                    }),
                )
            });
    }

    let top_bar = div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .child(seg_tabs)
        .child(right_bar);

    let body = if is_monitor {
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(render_processes_panel(app, cx)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(render_error_logs_panel(app, cx)),
            )
            .into_any_element()
    } else {
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(render_launch_agents_panel(app, cx)),
            )
            .child(
                div()
                    .w(px(330.))
                    .flex_none()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(render_maintenance_panel(app, cx)),
            )
            .into_any_element()
    };

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(top_bar)
        .child(body)
}

fn sub_tab_btn(
    id: &'static str,
    label: String,
    active: bool,
    on_click: impl Fn(&gpui::ClickEvent, &mut gpui::Window, &mut gpui::App) + 'static,
) -> impl IntoElement {
    div()
        .id(id)
        .px_3()
        .py(px(5.))
        .rounded(px(4.))
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .cursor_pointer()
        .bg(if active {
            theme::gradient_bg(120., GRAD_PERFORMANCE.0, GRAD_PERFORMANCE.1)
        } else {
            ca(0).into()
        })
        .text_color(if active {
            gpui::white()
        } else {
            c(TEXT_SECONDARY)
        })
        .hover(|s| {
            if active {
                s
            } else {
                s.bg(c(BG_CARD_HOVER)).text_color(c(TEXT_PRIMARY))
            }
        })
        .on_click(on_click)
        .child(label)
}

fn severity_badge(sev: AlertSeverity, locale: crate::i18n::Locale) -> impl IntoElement {
    let (fg, bg) = match sev {
        AlertSeverity::Critical => (c(TIER_RISKY), ca(TIER_RISKY_SOFT)),
        AlertSeverity::Warning => (c(TIER_MOD), ca(TIER_MOD_SOFT)),
        AlertSeverity::Info => (c(TIER_INFO), ca(TIER_INFO_SOFT)),
    };
    theme::pill_badge(locale.severity_label(sev), fg, bg)
}

fn render_processes_panel(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let active_filter = app.proc_monitor_filter;

    let mut filter_chips = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, &flt) in ProcMonitorFilter::ALL.iter().enumerate() {
        let lbl = match flt {
            ProcMonitorFilter::All => t.mon_flt_all,
            ProcMonitorFilter::Critical => t.mon_flt_crit,
            ProcMonitorFilter::Resource => t.mon_flt_res,
            ProcMonitorFilter::HangError => t.mon_flt_hang,
        };
        filter_chips = filter_chips.child(
            theme::filter_chip(("mon-pflt", i), lbl, active_filter == flt).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.proc_monitor_filter = flt;
                    cx.notify();
                },
            )),
        );
    }

    let list_el = if state.monitor_report.is_none() && state.monitor_loading {
        theme::empty_state(t.mon_empty_loading_t, t.mon_empty_loading_s, None).into_any_element()
    } else if let Some(report) = &state.monitor_report {
        let filtered: Vec<(usize, &_)> = report
            .abnormal_processes
            .iter()
            .enumerate()
            .filter(|(_, p)| match active_filter {
                ProcMonitorFilter::All => true,
                ProcMonitorFilter::Critical => p.severity == AlertSeverity::Critical,
                ProcMonitorFilter::Resource => {
                    matches!(p.anomaly, ProcessAnomalyKind::HighCpu | ProcessAnomalyKind::HighMemory)
                }
                ProcMonitorFilter::HangError => matches!(
                    p.anomaly,
                    ProcessAnomalyKind::Zombie
                        | ProcessAnomalyKind::UninterruptibleHang
                        | ProcessAnomalyKind::ErrorStorm
                ),
            })
            .collect();

        if filtered.is_empty() {
            theme::empty_state(t.mon_empty_procs_t, t.mon_empty_procs_s, None).into_any_element()
        } else {
            let mut scroll = div()
                .id("mon-procs-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2();

            for (idx, proc_item) in filtered {
                let title = proc_item
                    .app_name
                    .as_deref()
                    .unwrap_or(&proc_item.name)
                    .to_string();
                let metrics = format!(
                    "PID {}  •  CPU {:.1}%  •  {}  •  {}",
                    proc_item.pid,
                    proc_item.cpu_percent,
                    format_bytes(proc_item.rss_bytes),
                    proc_item.state
                );
                let rec_title = locale.recommendation_title(proc_item.recommendation.id);
                let rec_steps = locale.recommendation_steps(proc_item.recommendation.id);
                let reveal_path = proc_item.executable_path.clone();

                let mut actions = div().flex().items_center().gap_1p5().flex_none();
                if let Some(path) = reveal_path {
                    actions = actions.child(
                        theme::button(("mp-rev", idx), t.common_reveal, ButtonVariant::Secondary)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Err(err) = workers::reveal_in_finder(&path) {
                                    this.state.error_banner = Some(err);
                                    cx.notify();
                                }
                            })),
                    );
                }
                if proc_item.is_system_protected {
                    actions = actions.child(theme::pill_badge(
                        t.mon_badge_protected,
                        c(TIER_INFO),
                        ca(TIER_INFO_SOFT),
                    ));
                } else if proc_item.anomaly != ProcessAnomalyKind::Zombie {
                    if !state.busy {
                        actions = actions
                            .child(
                                theme::button(("mp-quit", idx), t.mon_btn_quit, ButtonVariant::Secondary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Err(err) =
                                            this.state.stage_terminate_process_confirmation(idx, false)
                                        {
                                            this.state.error_banner = Some(err.to_string());
                                        }
                                        cx.notify();
                                    })),
                            )
                            .child(
                                theme::button(
                                    ("mp-force", idx),
                                    t.mon_btn_force_quit,
                                    ButtonVariant::Danger,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    if let Err(err) =
                                        this.state.stage_terminate_process_confirmation(idx, true)
                                    {
                                        this.state.error_banner = Some(err.to_string());
                                    }
                                    cx.notify();
                                })),
                            );
                    } else {
                        actions = actions
                            .child(theme::button(
                                ("mp-quit", idx),
                                t.mon_btn_quit,
                                ButtonVariant::Disabled,
                            ))
                            .child(theme::button(
                                ("mp-force", idx),
                                t.mon_btn_force_quit,
                                ButtonVariant::Disabled,
                            ));
                    }
                }

                scroll = scroll.child(
                    div()
                        .id(("mp-row", idx))
                        .w_full()
                        .p_3()
                        .rounded_lg()
                        .bg(c(BG_CARD))
                        .border_1()
                        .border_color(ca(BORDER_SUBTLE))
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1p5()
                                        .min_w_0()
                                        .flex_1()
                                        .child(severity_badge(proc_item.severity, locale))
                                        .child(theme::pill_badge(
                                            locale.anomaly_label(proc_item.anomaly),
                                            c(GRAD_PERFORMANCE.1),
                                            c(GRAD_PERFORMANCE.1).opacity(0.16),
                                        )),
                                )
                                .child(actions),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(title),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .text_color(c(TEXT_MUTED))
                                .child(metrics),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(locale.fmt_mon_process_summary(proc_item)),
                        )
                        .child(recommendation_box(
                            t.mon_solution_lbl,
                            rec_title,
                            rec_steps,
                            proc_item.recommendation.command_hint.as_deref(),
                        )),
                );
            }
            scroll.into_any_element()
        }
    } else {
        theme::empty_state(t.mon_empty_procs_t, t.mon_empty_procs_s, None).into_any_element()
    };

    let meta = state
        .monitor_report
        .as_ref()
        .map(|r| {
            locale.fmt_perf_monitor_meta(
                r.total_processes_scanned,
                r.diag_reports_scanned,
                r.unified_log_events_scanned,
                r.unified_log_window_mins,
            )
        })
        .unwrap_or_default();

    theme::glass_card()
        .flex_1()
        .min_h_0()
        .p_3p5()
        .flex()
        .flex_col()
        .gap_2p5()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .child(t.mon_procs_title),
                )
                .when(!meta.is_empty(), |el| {
                    el.child(div().text_xs().text_color(c(TEXT_MUTED)).child(meta))
                }),
        )
        .child(filter_chips)
        .child(list_el)
}

fn render_error_logs_panel(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let active_filter = app.log_monitor_filter;

    let mut filter_chips = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, &flt) in LogMonitorFilter::ALL.iter().enumerate() {
        let lbl = match flt {
            LogMonitorFilter::All => t.mon_flt_all,
            LogMonitorFilter::CrashHang => t.mon_flt_crash,
            LogMonitorFilter::Resource => t.mon_flt_res,
            LogMonitorFilter::Burst => t.mon_flt_burst,
        };
        filter_chips = filter_chips.child(
            theme::filter_chip(("mon-lflt", i), lbl, active_filter == flt).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.log_monitor_filter = flt;
                    cx.notify();
                },
            )),
        );
    }

    let list_el = if state.monitor_report.is_none() && state.monitor_loading {
        theme::empty_state(t.mon_empty_loading_t, t.mon_empty_loading_s, None).into_any_element()
    } else if let Some(report) = &state.monitor_report {
        let filtered: Vec<(usize, &_)> = report
            .error_logs
            .iter()
            .enumerate()
            .filter(|(_, e)| match active_filter {
                LogMonitorFilter::All => true,
                LogMonitorFilter::CrashHang => {
                    matches!(e.kind, LogEventKind::Crash | LogEventKind::HangOrSpin)
                }
                LogMonitorFilter::Resource => matches!(
                    e.kind,
                    LogEventKind::CpuResource
                        | LogEventKind::DiskWrites
                        | LogEventKind::Wakeups
                        | LogEventKind::MemoryJetsam
                ),
                LogMonitorFilter::Burst => e.kind == LogEventKind::UnifiedError,
            })
            .collect();

        if filtered.is_empty() {
            theme::empty_state(t.mon_empty_logs_t, t.mon_empty_logs_s, None).into_any_element()
        } else {
            let mut scroll = div()
                .id("mon-logs-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2();

            for (idx, entry) in filtered {
                let title = entry
                    .app_name
                    .as_deref()
                    .unwrap_or(&entry.process_name)
                    .to_string();
                let rec_id = entry.recommendation.id;
                let rec_title = locale.recommendation_title(rec_id);
                let rec_steps = locale.recommendation_steps(rec_id);
                let mut actions = div().flex().items_center().gap_1p5().flex_none();

                if let Some(rp) = entry.report_path.clone() {
                    actions = actions.child(
                        theme::button(("ml-rev", idx), t.mon_btn_reveal_log, ButtonVariant::Secondary)
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Err(err) = workers::reveal_in_finder(&rp) {
                                    this.state.error_banner = Some(err);
                                    cx.notify();
                                }
                            })),
                    );
                }

                let quick_nav = match rec_id {
                    RecommendationId::ClearAppCachesOrReset
                    | RecommendationId::ThinSnapshotsOrFreeDiskSpace => {
                        Some((t.mon_btn_open_cleanup, NavSection::Cleanup, false))
                    }
                    RecommendationId::CheckCrashLogsAndUpdateApp
                    | RecommendationId::RestartOrResetHighMemory => {
                        Some((t.mon_btn_open_apps, NavSection::Applications, false))
                    }
                    RecommendationId::DisableFaultyLaunchAgent => {
                        Some((t.mon_btn_open_agents, NavSection::Performance, true))
                    }
                    _ => None,
                };
                if let Some((btn_lbl, target_nav, switch_agents)) = quick_nav {
                    actions = actions.child(
                        theme::button(("ml-nav", idx), btn_lbl, ButtonVariant::Secondary).on_click(
                            cx.listener(move |this, _, window, cx| {
                                if switch_agents {
                                    this.state.perf_sub_tab = PerformanceSubTab::LaunchAgents;
                                    cx.notify();
                                } else {
                                    this.navigate(target_nav, window, cx);
                                }
                            }),
                        ),
                    );
                }

                let meta = if entry.timestamp.is_empty() {
                    entry.source.clone()
                } else {
                    format!("{}  •  {}", entry.source, entry.timestamp)
                };

                scroll = scroll.child(
                    div()
                        .id(("ml-row", idx))
                        .w_full()
                        .p_3()
                        .rounded_lg()
                        .bg(c(BG_CARD))
                        .border_1()
                        .border_color(ca(BORDER_SUBTLE))
                        .flex()
                        .flex_col()
                        .gap_1p5()
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .gap_2()
                                .child(
                                    div()
                                        .flex()
                                        .flex_wrap()
                                        .items_center()
                                        .gap_1p5()
                                        .min_w_0()
                                        .flex_1()
                                        .child(severity_badge(entry.severity, locale))
                                        .child(theme::pill_badge(
                                            locale.log_kind_label(entry.kind),
                                            c(GRAD_SPACE_LENS.0),
                                            c(GRAD_SPACE_LENS.0).opacity(0.16),
                                        ))
                                        .child(theme::pill_badge(
                                            locale.fmt_mon_events_badge(entry.count, entry.fault_count),
                                            c(TEXT_SECONDARY),
                                            c(BG_INPUT),
                                        )),
                                )
                                .child(actions),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(title),
                        )
                        .child(div().w_full().text_xs().text_color(c(TEXT_MUTED)).child(meta))
                        .child(
                            div()
                                .w_full()
                                .px_2()
                                .py_1()
                                .rounded_md()
                                .bg(c(BG_INPUT))
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(entry.message.clone()),
                        )
                        .child(recommendation_box(
                            t.mon_solution_lbl,
                            rec_title,
                            rec_steps,
                            entry.recommendation.command_hint.as_deref(),
                        )),
                );
            }
            scroll.into_any_element()
        }
    } else {
        theme::empty_state(t.mon_empty_logs_t, t.mon_empty_logs_s, None).into_any_element()
    };

    theme::glass_card()
        .flex_1()
        .min_h_0()
        .p_3p5()
        .flex()
        .flex_col()
        .gap_2p5()
        .child(
            div()
                .text_sm()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(c(TEXT_PRIMARY))
                .child(t.mon_logs_title),
        )
        .child(filter_chips)
        .child(list_el)
}

fn recommendation_box(
    prefix: &'static str,
    title: &'static str,
    steps: &'static str,
    command_hint: Option<&str>,
) -> gpui::Div {
    div()
        .w_full()
        .p_2()
        .rounded_md()
        .bg(ca(TIER_SAFE_SOFT))
        .border_1()
        .border_color(c(TIER_SAFE).opacity(0.32))
        .flex()
        .flex_col()
        .gap_0p5()
        .child(
            div()
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(c(TIER_SAFE))
                .child(format!("{prefix} {title}")),
        )
        .child(
            div()
                .w_full()
                .text_xs()
                .text_color(c(TEXT_SECONDARY))
                .child(steps),
        )
        .when_some(command_hint, |el, cmd| {
            el.child(
                div()
                    .w_full()
                    .mt_0p5()
                    .px_1p5()
                    .py(px(2.))
                    .rounded(px(4.))
                    .bg(c(BG_INPUT))
                    .text_xs()
                    .text_color(c(TEXT_MUTED))
                    .child(cmd.to_string()),
            )
        })
}

fn render_launch_agents_panel(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let active_filter = app.launch_agent_filter;

    let filtered: Vec<(usize, &_)> = state
        .launch_agents
        .iter()
        .enumerate()
        .filter(|(_, item)| match active_filter {
            LaunchAgentFilter::All => true,
            LaunchAgentFilter::User => item.scope == LaunchAgentScope::User && !item.is_apple,
            LaunchAgentFilter::System => item.is_apple || item.scope == LaunchAgentScope::Global,
        })
        .collect();

    let mut filter_chips = div().flex().items_center().gap_1p5();
    for (i, &flt) in LaunchAgentFilter::ALL.iter().enumerate() {
        filter_chips = filter_chips.child(
            theme::filter_chip(("la-flt", i), locale.launch_agent_filter(flt), active_filter == flt)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.launch_agent_filter = flt;
                    cx.notify();
                })),
        );
    }

    let refresh_btn = if state.busy {
        theme::button("la-refreshing", t.common_refreshing, ButtonVariant::Disabled)
    } else {
        theme::button("la-refresh", t.common_refresh, ButtonVariant::Secondary).on_click(cx.listener(
            |this, _, _, cx| {
                this.trigger_load_launch_agents(cx);
            },
        ))
    };

    let header = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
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
                        .child(t.perf_agents_title),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(locale.fmt_launch_agents_sub(filtered.len(), state.launch_agents.len())),
                ),
        )
        .child(refresh_btn);

    let list_el = if state.launch_agents.is_empty() {
        theme::empty_state(t.perf_empty_none_t, t.perf_empty_none_s, None).into_any_element()
    } else if filtered.is_empty() {
        theme::empty_state(t.perf_empty_flt_t, t.perf_empty_flt_s, None).into_any_element()
    } else {
        let mut scroll = div()
            .id("la-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1p5();

        for (idx, item) in filtered {
            let can_toggle = item.scope == LaunchAgentScope::User && !item.is_apple;
            let scope_badge = match item.scope {
                LaunchAgentScope::User => theme::pill_badge(
                    t.perf_badge_user,
                    c(GRAD_PERFORMANCE.1),
                    c(GRAD_PERFORMANCE.1).opacity(0.16),
                ),
                LaunchAgentScope::Global => {
                    theme::pill_badge(t.perf_badge_global, c(TIER_INFO), ca(TIER_INFO_SOFT))
                }
            };
            let state_badge = if item.disabled {
                theme::pill_badge(t.perf_badge_disabled, c(TEXT_MUTED), ca(TIER_INFO_SOFT))
            } else {
                theme::pill_badge(t.perf_badge_enabled, c(TIER_SAFE), ca(TIER_SAFE_SOFT))
            };
            let reveal_path = item.plist_path.clone();

            let toggle_btn = if can_toggle && !state.busy {
                let (label, variant) = if item.disabled {
                    (t.common_enable, ButtonVariant::Primary)
                } else {
                    (t.common_disable, ButtonVariant::Secondary)
                };
                theme::button(("la-toggle", idx), label, variant).on_click(cx.listener(
                    move |this, _, _, cx| {
                        if let Err(err) = this.state.stage_toggle_launch_agent_confirmation(idx) {
                            this.state.error_banner = Some(err.to_string());
                        }
                        cx.notify();
                    },
                ))
            } else {
                let label = if item.disabled {
                    t.common_enable
                } else {
                    t.common_disable
                };
                theme::button(("la-toggle", idx), label, ButtonVariant::Disabled)
            };

            let sub_text = item
                .program
                .as_deref()
                .map(|p| p.to_string())
                .unwrap_or_else(|| display_path(&item.plist_path, Some(&state.home)));

            scroll = scroll.child(
                div()
                    .id(("la-row", idx))
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(ca(BORDER_SUBTLE))
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2p5()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap_1p5()
                                    .child(scope_badge)
                                    .when(item.is_apple, |el| {
                                        el.child(theme::pill_badge(
                                            t.perf_badge_apple,
                                            c(TIER_INFO),
                                            ca(TIER_INFO_SOFT),
                                        ))
                                    })
                                    .child(state_badge)
                                    .when(item.run_at_load, |el| {
                                        el.child(theme::pill_badge(
                                            t.perf_badge_run_at_load,
                                            c(TIER_MOD),
                                            ca(TIER_MOD_SOFT),
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(item.label.clone()),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .text_xs()
                                    .text_color(c(TEXT_MUTED))
                                    .child(sub_text),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_1p5()
                            .flex_none()
                            .when(reveal_path.is_absolute(), |el| {
                                el.child(
                                    theme::button(
                                        ("la-rev", idx),
                                        t.common_reveal,
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(
                                        move |this, _, _, cx| {
                                            if let Err(err) = workers::reveal_in_finder(&reveal_path)
                                            {
                                                this.state.error_banner = Some(err);
                                                cx.notify();
                                            }
                                        },
                                    )),
                                )
                            })
                            .child(toggle_btn),
                    ),
            );
        }

        scroll.into_any_element()
    };

    theme::glass_card()
        .flex_1()
        .min_h_0()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(header)
        .child(filter_chips)
        .child(list_el)
}

fn render_maintenance_panel(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let busy = state.busy;
    let snapshot_count = state
        .doctor_report
        .as_ref()
        .map(|d| d.local_snapshots.len())
        .or_else(|| state.smart_report.as_ref().map(|r| r.local_snapshots.len()))
        .unwrap_or(0);

    struct MaintTaskSpec {
        id: &'static str,
        sym: &'static str,
        grad: (u32, u32),
        action: MaintenanceAction,
        count_pill: Option<String>,
    }

    let tasks: Vec<MaintTaskSpec> = MaintenanceAction::available_for_platform()
        .iter()
        .copied()
        .map(|action| match action {
            MaintenanceAction::ThinSnapshots { .. } => MaintTaskSpec {
                id: "maint-thin",
                sym: "◎",
                grad: GRAD_SPACE_LENS,
                action,
                count_pill: Some(format_count(snapshot_count as u64)),
            },
            MaintenanceAction::FlushDns => MaintTaskSpec {
                id: "maint-dns",
                sym: "⚡",
                grad: GRAD_PERFORMANCE,
                action,
                count_pill: None,
            },
            MaintenanceAction::ResetQuickLook => MaintTaskSpec {
                id: "maint-ql",
                sym: "◈",
                grad: GRAD_CLEANUP,
                action,
                count_pill: None,
            },
        })
        .collect();

    let mut card = theme::glass_card()
        .id("perf-maint-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .p_3()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .child(t.perf_maint_title),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(t.perf_maint_sub),
                ),
        );

    for MaintTaskSpec {
        id,
        sym,
        grad,
        action,
        count_pill,
    } in tasks
    {
        let btn = if busy {
            theme::button(id, t.common_run_ellipsis, ButtonVariant::Disabled)
        } else {
            theme::button(id, t.common_run_ellipsis, ButtonVariant::Secondary).on_click(cx.listener(
                move |this, _, _, cx| {
                    if let Err(err) = this.state.stage_maintenance_confirmation(action) {
                        this.state.error_banner = Some(err.to_string());
                    }
                    cx.notify();
                },
            ))
        };

        card = card.child(
            div()
                .p_2p5()
                .rounded_lg()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(ca(BORDER_SUBTLE))
                .flex()
                .flex_col()
                .gap_1()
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
                                .gap_2()
                                .min_w_0()
                                .child(theme::module_icon(sym, grad.0, grad.1, 22.))
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(c(TEXT_PRIMARY))
                                        .child(locale.maintenance_title(action)),
                                )
                                .when_some(count_pill, |el, n| {
                                    el.child(theme::pill_badge(
                                        n,
                                        c(GRAD_SPACE_LENS.0),
                                        c(GRAD_SPACE_LENS.0).opacity(0.16),
                                    ))
                                }),
                        )
                        .child(btn),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(locale.maintenance_desc(action)),
                )
                .child(
                    div()
                        .w_full()
                        .px_2()
                        .py_1()
                        .rounded_md()
                        .bg(c(BG_CARD))
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(action.preview_command()),
                ),
        );
    }

    card = card.child(
        div()
            .mt_auto()
            .p_2p5()
            .rounded_lg()
            .bg(c(BG_INPUT))
            .border_1()
            .border_color(ca(BORDER_SUBTLE))
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TEXT_SECONDARY))
                    .child(t.perf_why_title),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(c(TEXT_MUTED))
                    .child(t.perf_why_body),
            ),
    );

    div().flex_1().min_h_0().flex().flex_col().child(card)
}
