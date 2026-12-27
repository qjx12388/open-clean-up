//! View 3: Performance — LaunchAgents login/background items & modern macOS maintenance tasks.

use crate::app::{CleanUpApp, LaunchAgentFilter};
use crate::state::{display_path, format_count};
use crate::theme::{
    self, BG_CARD, BG_CARD_HOVER, BG_INPUT, BORDER_SUBTLE, ButtonVariant, GRAD_CLEANUP,
    GRAD_PERFORMANCE, GRAD_SPACE_LENS, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_INFO,
    TIER_INFO_SOFT, TIER_MOD, TIER_MOD_SOFT, TIER_SAFE, TIER_SAFE_SOFT, c, ca,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_core::maintenance::{LaunchAgentScope, MaintenanceAction};

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let left = render_launch_agents_panel(app, cx);
    let right = render_maintenance_panel(app, cx);

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .gap_3()
        .child(div().flex_1().min_w_0().min_h_0().flex().flex_col().child(left))
        .child(div().w(px(330.)).flex_none().min_h_0().flex().flex_col().child(right))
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
                            .child(
                                theme::button(("la-rev", idx), t.common_reveal, ButtonVariant::Secondary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        if let Err(err) = workers::reveal_in_finder(&reveal_path) {
                                            this.state.error_banner = Some(err);
                                            cx.notify();
                                        }
                                    })),
                            )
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

    let tasks = [
        MaintTaskSpec {
            id: "maint-thin",
            sym: "◎",
            grad: GRAD_SPACE_LENS,
            action: MaintenanceAction::ThinSnapshots {
                bytes: 10 * 1024 * 1024 * 1024,
                urgency: 2,
            },
            count_pill: Some(format_count(snapshot_count as u64)),
        },
        MaintTaskSpec {
            id: "maint-dns",
            sym: "⚡",
            grad: GRAD_PERFORMANCE,
            action: MaintenanceAction::FlushDns,
            count_pill: None,
        },
        MaintTaskSpec {
            id: "maint-ql",
            sym: "◈",
            grad: GRAD_CLEANUP,
            action: MaintenanceAction::ResetQuickLook,
            count_pill: None,
        },
    ];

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
