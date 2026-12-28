//! View 1: Smart Care unified hero scanner and 5-tile interactive dashboard grid.

use crate::app::CleanUpApp;
use crate::state::{AppsSubTab, NavSection, PerformanceSubTab, format_bytes};
use crate::theme::{
    self, BORDER_SUBTLE, ButtonVariant, GRAD_APPLICATIONS, GRAD_CLEANUP, GRAD_MY_CLUTTER,
    GRAD_PERFORMANCE, GRAD_RESTORE_SAFETY, GRAD_SMART_CARE, GRAD_SPACE_LENS, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_MOD_SOFT, TIER_RISKY, TIER_RISKY_SOFT, TIER_SAFE,
    TIER_SAFE_SOFT, c, ca,
};
use gpui::{Context, div, prelude::*};
use ocu_core::executor::ExecutionMode;
use ocu_core::maintenance::LaunchAgentScope;
use ocu_safety::SafetyTier;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let busy = state.busy;
    let trash_mode = state.delete_mode == ExecutionMode::Trash;

    let (safe_count, safe_bytes) = state
        .smart_report
        .as_ref()
        .map(|r| {
            r.candidates
                .iter()
                .filter(|c| c.tier == SafetyTier::Safe && !(trash_mode && c.permanent_only))
                .fold((0usize, 0u64), |(n, b), c| (n + 1, b.saturating_add(c.alloc_bytes)))
        })
        .unwrap_or((0, 0));

    let total_cand_count = state
        .smart_report
        .as_ref()
        .map(|r| r.candidates.len())
        .unwrap_or(0);

    let apps_count = state.installed_apps.len();
    let orphans_count = state.orphans.len();
    let orphans_bytes: u64 = state
        .orphans
        .iter()
        .fold(0u64, |acc, o| acc.saturating_add(o.alloc_bytes));

    let user_non_apple_agents = state
        .launch_agents
        .iter()
        .filter(|a| a.scope == LaunchAgentScope::User && !a.is_apple)
        .count();
    let snapshot_count = state
        .doctor_report
        .as_ref()
        .map(|d| d.local_snapshots.len())
        .or_else(|| state.smart_report.as_ref().map(|r| r.local_snapshots.len()))
        .unwrap_or(0);

    let large_count = state.large_files.len();
    let large_bytes: u64 = state
        .large_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.alloc_bytes));
    let (dup_groups, dup_bytes) = state
        .dupes_report
        .as_ref()
        .map(|r| (r.groups.len(), r.total_reclaimable_bytes))
        .unwrap_or((0, 0));

    let disk_stats = state.disk_usage_stats();
    let (sip_ok, fda_ok) = state
        .doctor_report
        .as_ref()
        .map(|d| (d.sip_enabled, d.fda_granted))
        .unwrap_or((None, false));

    let orb_title = if busy {
        "…"
    } else if state.smart_care_has_run || state.smart_report.is_some() {
        t.sc_orb_ready
    } else {
        t.sc_orb_scan
    };
    let orb_sub = if busy {
        t.sc_orb_scanning
    } else if safe_bytes > 0 {
        t.sc_orb_safe_junk
    } else {
        t.sc_orb_apfs_safe
    };

    let hero_headline = if busy {
        t.sc_hero_scanning
    } else if state.smart_care_has_run || state.smart_report.is_some() {
        if safe_bytes > 0 {
            t.sc_hero_ready_junk
        } else {
            t.sc_hero_ready_clean
        }
    } else {
        t.sc_hero_idle
    };

    let hero_sub = if busy {
        locale.fmt_smart_care_busy_sub(&state.busy_label)
    } else if state.smart_care_has_run || state.smart_report.is_some() {
        locale.fmt_smart_care_hero_sub_done(
            &format_bytes(safe_bytes),
            safe_count as u64,
            total_cand_count as u64,
        )
    } else {
        t.sc_hero_idle_sub.to_string()
    };

    let scan_cta = if busy {
        theme::gradient_button(
            "sc-scan-btn",
            t.common_scanning,
            GRAD_SMART_CARE.0,
            GRAD_SMART_CARE.1,
            false,
        )
    } else {
        let label = if state.smart_care_has_run || state.smart_report.is_some() {
            t.common_scan_again
        } else {
            t.common_scan
        };
        theme::gradient_button(
            "sc-scan-btn",
            label,
            GRAD_SMART_CARE.0,
            GRAD_SMART_CARE.1,
            true,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_smart_care_scan(cx);
        }))
    };

    let hero = theme::glass_card()
        .w_full()
        .min_w_0()
        .bg(theme::gradient_bg_alpha(
            135.,
            GRAD_SMART_CARE.0,
            GRAD_SMART_CARE.1,
            0.18,
            0.12,
        ))
        .border_color(c(GRAD_SMART_CARE.0).opacity(0.32))
        .p_5()
        .flex()
        .items_center()
        .gap_6()
        .child(theme::smart_care_orb(
            124.,
            busy,
            GRAD_SMART_CARE.0,
            GRAD_SMART_CARE.1,
            orb_title,
            orb_sub,
        ))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(theme::pill_badge(
                            t.sc_pill_smart_care,
                            c(GRAD_SMART_CARE.0),
                            c(GRAD_SMART_CARE.0).opacity(0.16),
                        ))
                        .child(theme::pill_badge(
                            t.sc_pill_verified,
                            c(TIER_SAFE),
                            ca(TIER_SAFE_SOFT),
                        )),
                )
                .child(
                    div()
                        .text_xl()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .child(hero_headline),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(hero_sub),
                )
                .child(
                    div()
                        .pt_1()
                        .flex()
                        .items_center()
                        .gap_2p5()
                        .child(scan_cta),
                ),
        );

    // 5-tile interactive dashboard grid (3 top + 2 bottom)
    let tile_cleanup = dash_tile(
        "sc-tile-cleanup",
        locale.nav_label(NavSection::Cleanup),
        "◎",
        GRAD_CLEANUP,
        if state.smart_report.is_some() {
            format_bytes(safe_bytes)
        } else {
            "—".to_string()
        },
        if state.smart_report.is_some() {
            locale.fmt_tile_cleanup_sub(safe_count as u64)
        } else {
            t.sc_tile_cleanup_idle.to_string()
        },
        t.common_review,
    )
    .on_click(cx.listener(|this, _, window, cx| {
        this.navigate(NavSection::Cleanup, window, cx);
    }));

    let tile_apps = dash_tile(
        "sc-tile-apps",
        locale.nav_label(NavSection::Applications),
        "❖",
        GRAD_APPLICATIONS,
        if apps_count > 0 || orphans_count > 0 {
            if orphans_count > 0 {
                locale.fmt_orphans(orphans_count as u64)
            } else {
                locale.fmt_apps(apps_count as u64)
            }
        } else {
            "—".to_string()
        },
        if orphans_count > 0 {
            locale.fmt_tile_apps_sub(apps_count as u64, Some(&format_bytes(orphans_bytes)))
        } else if apps_count > 0 {
            locale.fmt_tile_apps_sub(apps_count as u64, None)
        } else {
            t.sc_tile_apps_idle.to_string()
        },
        t.common_review,
    )
    .on_click(cx.listener(move |this, _, window, cx| {
        this.state.apps_sub_tab = if orphans_count > 0 {
            AppsSubTab::Orphans
        } else {
            AppsSubTab::InstalledApps
        };
        this.navigate(NavSection::Applications, window, cx);
    }));

    let (perf_crit, perf_warn, perf_procs, perf_logs) = state
        .monitor_report
        .as_ref()
        .map(|r| {
            (
                r.critical_count,
                r.warning_count,
                r.abnormal_processes.len(),
                r.error_logs.len(),
            )
        })
        .unwrap_or((0, 0, 0, 0));
    let has_perf_alerts = perf_crit > 0 || perf_warn > 0 || perf_procs > 0;
    let tile_perf = dash_tile(
        "sc-tile-perf",
        locale.nav_label(NavSection::Performance),
        "⚡",
        GRAD_PERFORMANCE,
        if has_perf_alerts {
            locale.fmt_sc_tile_perf_alerts(perf_crit, perf_warn)
        } else {
            locale.fmt_user_agents(user_non_apple_agents as u64)
        },
        if has_perf_alerts {
            locale.fmt_sc_tile_perf_alerts_sub(perf_procs, perf_logs, user_non_apple_agents)
        } else {
            locale.fmt_tile_perf_sub(state.launch_agents.len() as u64, snapshot_count as u64)
        },
        t.common_review,
    )
    .on_click(cx.listener(move |this, _, window, cx| {
        this.state.perf_sub_tab = if has_perf_alerts {
            PerformanceSubTab::Monitor
        } else {
            PerformanceSubTab::LaunchAgents
        };
        this.navigate(NavSection::Performance, window, cx);
    }));

    let clutter_scanned = !state.large_files.is_empty() || state.dupes_report.is_some();
    let tile_clutter = dash_tile(
        "sc-tile-clutter",
        locale.nav_label(NavSection::MyClutter),
        "◈",
        GRAD_MY_CLUTTER,
        if clutter_scanned {
            format_bytes(large_bytes.saturating_add(dup_bytes))
        } else {
            t.sc_tile_clutter_cta_idle.to_string()
        },
        if clutter_scanned {
            locale.fmt_tile_clutter_sub(large_count as u64, dup_groups as u64)
        } else {
            t.sc_tile_clutter_idle.to_string()
        },
        t.common_review,
    )
    .on_click(cx.listener(|this, _, window, cx| {
        this.navigate(NavSection::MyClutter, window, cx);
    }));

    let mut health_tile = theme::glass_card()
        .id("sc-tile-health")
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .p_3p5()
        .cursor_pointer()
        .hover(|s| s.border_color(c(GRAD_RESTORE_SAFETY.0).opacity(0.55)))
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
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(theme::module_icon(
                            "✓",
                            GRAD_RESTORE_SAFETY.0,
                            GRAD_RESTORE_SAFETY.1,
                            24.,
                        ))
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(t.sc_tile_health_title),
                        ),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(c(GRAD_RESTORE_SAFETY.0))
                        .child(t.common_details),
                ),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_1p5()
                .child(match sip_ok {
                    Some(true) => theme::pill_badge(t.sip_on, c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
                    Some(false) => theme::pill_badge(t.sip_off, c(TIER_RISKY), ca(TIER_RISKY_SOFT)),
                    None => theme::pill_badge(t.sip_unknown, c(TEXT_MUTED), c(TEXT_MUTED).opacity(0.18)),
                })
                .child(if fda_ok {
                    theme::pill_badge(t.sc_fda_granted, c(TIER_SAFE), ca(TIER_SAFE_SOFT))
                } else {
                    theme::pill_badge(t.sc_fda_limited, c(TIER_MOD), ca(TIER_MOD_SOFT))
                })
                .child(theme::pill_badge("I1–I12", c(GRAD_SPACE_LENS.0), c(GRAD_SPACE_LENS.0).opacity(0.16))),
        );

    health_tile = health_tile.child(match disk_stats {
        Some((_, free, total, used_ratio)) => div()
            .flex()
            .flex_col()
            .gap_1()
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(locale.fmt_free_of(&format_bytes(free), &format_bytes(total))),
            )
            .child(theme::gradient_bar(
                used_ratio,
                GRAD_RESTORE_SAFETY.0,
                GRAD_SPACE_LENS.0,
                6.,
            )),
        None => div()
            .w_full()
            .text_xs()
            .text_color(c(TEXT_MUTED))
            .child(t.sc_probing_volume),
    });

    let top_row = div()
        .w_full()
        .min_w_0()
        .flex()
        .gap_3()
        .child(tile_cleanup)
        .child(tile_apps)
        .child(tile_perf);

    let bottom_row = div()
        .w_full()
        .min_w_0()
        .flex()
        .gap_3()
        .child(tile_clutter)
        .child(health_tile);

    // Bottom quick-action bar
    let can_quick_clean = !busy && safe_count > 0;
    let quick_clean_label = if safe_bytes > 0 {
        locale.fmt_smart_care_clean_cta(Some(&format_bytes(safe_bytes)))
    } else {
        locale.fmt_smart_care_clean_cta(None)
    };

    let quick_clean_btn = if can_quick_clean {
        theme::gradient_button(
            "sc-quick-clean",
            quick_clean_label,
            GRAD_CLEANUP.0,
            GRAD_CLEANUP.1,
            true,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.state.set_smart_max_tier(SafetyTier::Safe);
            this.state
                .set_smart_category(crate::state::SmartCategoryFilter::All);
            this.state.clear_smart_selection();
            this.state.select_all_safe_smart();
            if let Err(err) = this.state.stage_smart_cleanup_confirmation() {
                this.state.error_banner = Some(err.to_string());
            }
            cx.notify();
        }))
    } else {
        theme::gradient_button(
            "sc-quick-clean",
            quick_clean_label,
            GRAD_CLEANUP.0,
            GRAD_CLEANUP.1,
            false,
        )
    };

    let action_bar = theme::card()
        .w_full()
        .min_w_0()
        .border_color(ca(BORDER_SUBTLE))
        .px_4()
        .py_2p5()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_xs()
                .text_color(c(TEXT_SECONDARY))
                .truncate()
                .child(if safe_count > 0 {
                    locale.fmt_smart_care_action_ready(safe_count as u64)
                } else {
                    t.sc_action_idle.to_string()
                }),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .flex_none()
                .child(
                    theme::button("sc-bar-lens", t.sc_open_space_lens, ButtonVariant::Secondary)
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.navigate(NavSection::SpaceLens, window, cx);
                        })),
                )
                .child(quick_clean_btn),
        );

    div()
        .id("smart-care-scroll")
        .flex_1()
        .w_full()
        .min_w_0()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_3()
        .child(hero)
        .child(top_row)
        .child(bottom_row)
        .child(div().w_full().min_w_0().mt_auto().child(action_bar))
}

fn dash_tile(
    id: &'static str,
    title: &'static str,
    glyph: &'static str,
    grad: (u32, u32),
    metric: String,
    subtitle: String,
    cta: &'static str,
) -> gpui::Stateful<gpui::Div> {
    theme::glass_card()
        .id(id)
        .flex_1()
        .min_w_0()
        .overflow_hidden()
        .p_3p5()
        .cursor_pointer()
        .hover(|s| s.border_color(c(grad.0).opacity(0.55)))
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .w_full()
                .min_w_0()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(theme::module_icon(glyph, grad.0, grad.1, 22.))
                        .child(
                            div()
                                .min_w_0()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .truncate()
                                .child(title),
                        ),
                )
                .child(
                    div()
                        .flex_none()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(c(grad.0))
                        .whitespace_nowrap()
                        .child(format!("{cta} →")),
                ),
        )
        .child(
            div()
                .w_full()
                .text_lg()
                .font_weight(gpui::FontWeight::BOLD)
                .text_color(c(TEXT_PRIMARY))
                .child(metric),
        )
        .child(
            div()
                .w_full()
                .text_xs()
                .text_color(c(TEXT_MUTED))
                .child(subtitle),
        )
}
