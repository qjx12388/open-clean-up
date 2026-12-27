//! View 2: Cleanup with jewel-tinted category summary cards, tier filters, candidate list, and inspector.

use crate::app::CleanUpApp;
use crate::state::{
    SmartCategoryFilter, display_path, format_age, format_bytes, format_count,
};
use crate::theme::{
    self, BG_CARD, BG_CARD_HOVER, BG_CARD_SELECTED, BG_INPUT, BORDER_STRONG, BORDER_SUBTLE,
    ButtonVariant, GRAD_APPLICATIONS, GRAD_CLEANUP, GRAD_MY_CLUTTER, GRAD_SPACE_LENS, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, TIER_INFO, TIER_INFO_SOFT, TIER_MOD, TIER_MOD_SOFT, TIER_RISKY,
    TIER_RISKY_SOFT, TIER_SAFE, c, ca,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_core::executor::ExecutionMode;
use ocu_safety::SafetyTier;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let selected_bytes = state.selected_smart_alloc_bytes();
    let visible_bytes = state.visible_smart_alloc_bytes();
    let selected_count = state.selected_smart_indices().len();
    let perm_only_count = state.smart_selected_permanent_only_count();
    let busy = state.busy;

    let (strict_free, important_free) = state
        .doctor_report
        .as_ref()
        .map(|d| (d.strict_free_bytes, d.important_available_bytes))
        .unwrap_or((None, None));
    let snapshot_count = state
        .smart_report
        .as_ref()
        .map(|r| r.local_snapshots.len())
        .or_else(|| state.doctor_report.as_ref().map(|d| d.local_snapshots.len()))
        .unwrap_or(0);

    // 4 clickable jewel-tinted Category Summary Cards
    let summaries = state.smart_category_summaries();
    let cat_meta = [
        (GRAD_CLEANUP, "◎"),
        (GRAD_SPACE_LENS, "❖"),
        (GRAD_MY_CLUTTER, "◈"),
        (GRAD_APPLICATIONS, "◉"),
    ];
    let mut cat_cards = div().flex().gap_2();
    for (i, &(cat, count, bytes)) in summaries.iter().enumerate() {
        let (grad, sym) = cat_meta[i];
        let active = state.smart_category == cat;
        cat_cards = cat_cards.child(
            theme::card()
                .id(("cat-card", i))
                .flex_1()
                .min_w_0()
                .px_2p5()
                .py_1p5()
                .cursor_pointer()
                .bg(if active {
                    theme::gradient_bg_alpha(135., grad.0, grad.1, 0.24, 0.14)
                } else {
                    c(BG_CARD).into()
                })
                .border_color(if active {
                    c(grad.0).opacity(0.6)
                } else {
                    ca(BORDER_SUBTLE)
                })
                .hover(|s| s.border_color(c(grad.0).opacity(0.5)))
                .on_click(cx.listener(move |this, _, _, cx| {
                    if this.state.smart_category == cat {
                        this.state.set_smart_category(SmartCategoryFilter::All);
                    } else {
                        this.state.set_smart_category(cat);
                    }
                    cx.notify();
                }))
                .flex()
                .items_center()
                .gap_2p5()
                .child(theme::module_icon(sym, grad.0, grad.1, 24.))
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .min_w_0()
                        .child(
                            div()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(locale.smart_category(cat)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(format!("{} • {}", format_bytes(bytes), count)),
                        ),
                ),
        );
    }

    // Compact hero strip with emerald selection-ratio bar
    let selection_ratio = if visible_bytes > 0 {
        (selected_bytes as f32 / visible_bytes as f32).clamp(0.0, 1.0)
    } else {
        0.0
    };

    let mut hero = theme::glass_card()
        .px_3()
        .py_2()
        .flex()
        .flex_col()
        .gap_1()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_4()
                .child(
                    div()
                        .flex()
                        .items_baseline()
                        .gap_3()
                        .child(
                            div()
                                .text_xl()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(format_bytes(visible_bytes)),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c(TIER_SAFE))
                                .child(locale.fmt_selected_bytes(
                                    selected_count,
                                    &format_bytes(selected_bytes),
                                    false,
                                )),
                        ),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap_4()
                        .child(
                            div()
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(format!(
                                    "{}: {}",
                                    t.cleanup_strict_free,
                                    strict_free
                                        .map(format_bytes)
                                        .unwrap_or_else(|| "—".to_string())
                                )),
                        )
                        .child(
                            div()
                                .text_xs()
                                .text_color(c(TEXT_MUTED))
                                .child(format!(
                                    "{}: {}",
                                    t.cleanup_finder_avail,
                                    important_free
                                        .map(format_bytes)
                                        .unwrap_or_else(|| "—".to_string())
                                )),
                        ),
                ),
        )
        .child(theme::gradient_bar(
            selection_ratio,
            GRAD_CLEANUP.0,
            GRAD_CLEANUP.1,
            6.,
        ));

    if snapshot_count > 0 {
        hero = hero.child(
            div()
                .px_2p5()
                .py_1()
                .rounded_md()
                .bg(ca(TIER_MOD_SOFT))
                .border_1()
                .border_color(c(TIER_MOD).opacity(0.4))
                .text_xs()
                .text_color(c(TIER_MOD))
                .child(locale.fmt_snapshot_banner(snapshot_count)),
        );
    }

    // Filter row: All chip + Max Tier selector
    let tier_options = [
        (SafetyTier::Safe, t.cleanup_tier_safe),
        (SafetyTier::Moderate, t.cleanup_tier_mod),
        (SafetyTier::Risky, t.cleanup_tier_risky),
    ];
    let mut tier_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(t.cleanup_max_tier));
    for (i, &(tier, label)) in tier_options.iter().enumerate() {
        let active = state.smart_max_tier == tier;
        tier_row = tier_row.child(
            theme::filter_chip(("tier", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.set_smart_max_tier(tier);
                    cx.notify();
                },
            )),
        );
    }

    let filters_bar = div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            theme::filter_chip(
                "cat-all",
                t.cleanup_all_categories,
                state.smart_category == SmartCategoryFilter::All,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.state.set_smart_category(SmartCategoryFilter::All);
                cx.notify();
            })),
        )
        .child(tier_row);

    // Main split: scrollable list + right inspector
    let visible_indices = state.filtered_smart_candidate_indices();
    let manual_indices = state.filtered_smart_manual_indices();

    let list_panel = if let Some(report) = &state.smart_report {
        if visible_indices.is_empty() && manual_indices.is_empty() {
            theme::empty_state(
                t.cleanup_empty_filtered_t,
                t.cleanup_empty_filtered_s,
                None,
            )
            .into_any_element()
        } else {
            let mut scroll = div()
                .id("smart-list-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1();

            for &idx in &visible_indices {
                let c_item = &report.candidates[idx];
                let checked = state.smart_selected.contains(&idx);
                let focused = state.smart_focused == Some(idx);
                let perm_skip = state.delete_mode == ExecutionMode::Trash && c_item.permanent_only;

                let row = div()
                    .id(("smart-cand", idx))
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(if focused {
                        c(BG_CARD_SELECTED)
                    } else {
                        c(BG_CARD)
                    })
                    .border_1()
                    .border_color(if focused {
                        c(GRAD_CLEANUP.0).opacity(0.6)
                    } else {
                        ca(BORDER_SUBTLE)
                    })
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2p5()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.smart_focused = Some(idx);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .min_w_0()
                            .flex_1()
                            .child(
                                div()
                                    .id(("smart-chk", idx))
                                    .flex_none()
                                    .p_1()
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.state.toggle_smart_candidate(idx);
                                        cx.stop_propagation();
                                        cx.notify();
                                    }))
                                    .child(theme::checkbox(checked, false)),
                            )
                            .child(theme::tier_pill_i18n(c_item.tier, locale))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .flex_1()
                                    .child(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap_2()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                                    .text_color(c(TEXT_PRIMARY))
                                                    .truncate()
                                                    .child(
                                                        locale
                                                            .rule_name(
                                                                &c_item.rule_id,
                                                                &c_item.rule_name,
                                                            )
                                                            .to_string(),
                                                    ),
                                            )
                                            .when(perm_skip, |el| {
                                                el.child(theme::pill_badge(
                                                    t.cleanup_perm_only_badge,
                                                    c(TIER_MOD),
                                                    ca(TIER_MOD_SOFT),
                                                ))
                                            }),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c(TEXT_MUTED))
                                            .truncate()
                                            .child(format!(
                                                "{}  •  {}",
                                                display_path(&c_item.path, Some(&state.home)),
                                                locale.fmt_files(c_item.file_count)
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .text_color(c(TEXT_PRIMARY))
                            .child(format_bytes(c_item.alloc_bytes)),
                    );

                scroll = scroll.child(row);
            }

            if !manual_indices.is_empty() {
                scroll = scroll.child(
                    div()
                        .mt_3()
                        .mb_1()
                        .px_1()
                        .text_xs()
                        .font_weight(gpui::FontWeight::SEMIBOLD)
                        .text_color(c(TEXT_SECONDARY))
                        .child(t.cleanup_manual_heading),
                );
                for &m_idx in &manual_indices {
                    let m = &report.manual_items[m_idx];
                    scroll = scroll.child(
                        theme::card()
                            .px_3()
                            .py_2()
                            .flex()
                            .items_center()
                            .justify_between()
                            .gap_2p5()
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap_2p5()
                                    .min_w_0()
                                    .flex_1()
                                    .child(theme::tier_pill_i18n(SafetyTier::Manual, locale))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .min_w_0()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .font_weight(gpui::FontWeight::MEDIUM)
                                                    .text_color(c(TEXT_SECONDARY))
                                                    .truncate()
                                                    .child(
                                                        locale
                                                            .rule_name(&m.rule_id, &m.rule_name)
                                                            .to_string(),
                                                    ),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(c(TEXT_MUTED))
                                                    .truncate()
                                                    .child(
                                                        m.command_hint
                                                            .clone()
                                                            .unwrap_or_else(|| m.description.clone()),
                                                    ),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(format_bytes(m.alloc_bytes)),
                            ),
                    );
                }
            }
            scroll.into_any_element()
        }
    } else if busy {
        theme::empty_state(
            t.cleanup_empty_scanning_t,
            t.cleanup_empty_scanning_s,
            None,
        )
        .into_any_element()
    } else {
        theme::empty_state(
            t.cleanup_empty_idle_t,
            t.cleanup_empty_idle_s,
            Some(
                theme::gradient_button(
                    "smart-empty-scan",
                    t.cleanup_run_scan,
                    GRAD_CLEANUP.0,
                    GRAD_CLEANUP.1,
                    true,
                )
                .on_click(cx.listener(|this, _, _, cx| {
                    this.trigger_smart_scan(cx);
                }))
                .into_any_element(),
            ),
        )
        .into_any_element()
    };

    let inspector = render_inspector(app, cx);

    let split = div()
        .flex_1()
        .min_h_0()
        .flex()
        .gap_3()
        .child(div().flex_1().min_w_0().min_h_0().flex().flex_col().child(list_panel))
        .child(div().w(px(292.)).flex_none().min_h_0().flex().flex_col().child(inspector));

    // Bottom action bar
    let trash_active = state.delete_mode == ExecutionMode::Trash;
    let mode_toggle = div()
        .flex()
        .items_center()
        .bg(c(BG_INPUT))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .rounded_md()
        .p(px(2.))
        .gap(px(2.))
        .child(
            div()
                .id("mode-trash")
                .px_2p5()
                .py(px(4.))
                .rounded(px(4.))
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .cursor_pointer()
                .bg(if trash_active { c(TIER_SAFE) } else { ca(0) })
                .text_color(if trash_active {
                    gpui::white()
                } else {
                    c(TEXT_SECONDARY)
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_delete_mode_and_sync_menu(ExecutionMode::Trash, cx);
                }))
                .child(t.cleanup_mode_trash_btn),
        )
        .child(
            div()
                .id("mode-perm")
                .px_2p5()
                .py(px(4.))
                .rounded(px(4.))
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .cursor_pointer()
                .bg(if !trash_active { c(TIER_RISKY) } else { ca(0) })
                .text_color(if !trash_active {
                    gpui::white()
                } else {
                    c(TEXT_SECONDARY)
                })
                .on_click(cx.listener(|this, _, _, cx| {
                    this.set_delete_mode_and_sync_menu(ExecutionMode::Permanent, cx);
                }))
                .child(t.cleanup_mode_perm_btn),
        );

    let can_clean = !busy && selected_count > 0;
    let clean_label = if perm_only_count > 0 && trash_active {
        locale.fmt_clean_btn(
            selected_count,
            Some(selected_count.saturating_sub(perm_only_count)),
        )
    } else {
        locale.fmt_clean_btn(selected_count, None)
    };

    let clean_btn = if can_clean {
        let (s, e) = if trash_active {
            GRAD_CLEANUP
        } else {
            (TIER_RISKY, 0xe11d48)
        };
        theme::gradient_button("smart-clean-btn", clean_label, s, e, true).on_click(cx.listener(
            |this, _, _, cx| {
                if let Err(err) = this.state.stage_smart_cleanup_confirmation() {
                    this.state.error_banner = Some(err.to_string());
                }
                cx.notify();
            },
        ))
    } else {
        theme::gradient_button(
            "smart-clean-btn",
            clean_label,
            GRAD_CLEANUP.0,
            GRAD_CLEANUP.1,
            false,
        )
    };

    let scan_btn = if busy {
        theme::button("smart-scanning-btn", t.common_scanning, ButtonVariant::Disabled)
    } else {
        theme::button("smart-scan-btn", t.common_scan, ButtonVariant::Secondary).on_click(cx.listener(
            |this, _, _, cx| {
                this.trigger_smart_scan(cx);
            },
        ))
    };

    let action_bar = theme::card()
        .px_3()
        .py_2()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(scan_btn)
                .child(
                    theme::button(
                        "smart-select-safe",
                        t.cleanup_select_all_safe,
                        ButtonVariant::Secondary,
                    )
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.state.select_all_safe_smart();
                            cx.notify();
                        })),
                )
                .child(
                    theme::button("smart-clear", t.common_clear, ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.clear_smart_selection();
                            cx.notify();
                        }),
                    ),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2p5()
                .child(mode_toggle)
                .child(clean_btn),
        );

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_2()
        .child(cat_cards)
        .child(hero)
        .child(filters_bar)
        .child(split)
        .child(action_bar)
}

fn render_inspector(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let mut card = theme::glass_card()
        .id("smart-inspector")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .p_2p5()
        .flex()
        .flex_col()
        .gap_1();

    if let Some(cand) = state.focused_smart_candidate() {
        let reveal_path = cand.path.clone();
        card = card
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(theme::tier_pill_i18n(cand.tier, locale))
                    .child(
                        div()
                            .text_xs()
                            .text_color(c(TEXT_MUTED))
                            .child(locale.rule_category(cand.category)),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(c(TEXT_PRIMARY))
                    .child(locale.rule_name(&cand.rule_id, &cand.rule_name).to_string()),
            )
            .child(
                div()
                    .w_full()
                    .p_1p5()
                    .rounded_md()
                    .bg(c(BG_INPUT))
                    .border_1()
                    .border_color(ca(BORDER_SUBTLE))
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(cand.path.display().to_string()),
            )
            .child(inspector_kv(t.cleanup_kv_rule_id, cand.rule_id.clone()))
            .child(inspector_kv(t.cleanup_kv_apfs_alloc, format_bytes(cand.alloc_bytes)))
            .child(inspector_kv(t.cleanup_kv_logical, format_bytes(cand.logical_bytes)))
            .child(inspector_kv(t.cleanup_kv_files, format_count(cand.file_count)));

        if let Some(age) = cand.age_secs {
            card = card.child(inspector_kv(t.cleanup_kv_age, format_age(age)));
        }
        if cand.permanent_only {
            card = card.child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(ca(TIER_MOD_SOFT))
                    .border_1()
                    .border_color(c(TIER_MOD).opacity(0.4))
                    .text_xs()
                    .text_color(c(TIER_MOD))
                    .child(t.cleanup_perm_only_note),
            );
        }
        if cand.fda_required {
            card = card.child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(ca(TIER_INFO_SOFT))
                    .text_xs()
                    .text_color(c(TIER_INFO))
                    .child(t.cleanup_fda_note),
            );
        }
        if let Some(warn) = &cand.running_app_warning {
            card = card.child(
                div()
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(ca(TIER_RISKY_SOFT))
                    .text_xs()
                    .text_color(c(TIER_RISKY))
                    .child(format!("{}: {warn}", t.cleanup_running_warn)),
            );
        }
        if let Some(hint) = &cand.manual_hint {
            card = card.child(inspector_kv(t.cleanup_kv_note, hint.clone()));
        }

        card = card.child(
            div().mt_0p5().child(
                theme::button("smart-reveal", t.common_reveal_finder, ButtonVariant::Secondary)
                    .w_full()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(err) = workers::reveal_in_finder(&reveal_path) {
                            this.state.error_banner = Some(err);
                            cx.notify();
                        }
                    })),
            ),
        );
    } else {
        card = card
            .child(
                div()
                    .text_sm()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TEXT_PRIMARY))
                    .child(t.cleanup_inspector_title),
            )
            .child(
                div()
                    .w_full()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(t.cleanup_inspector_hint),
            );
    }

    if let Some(report) = &state.smart_report {
        card = card
            .child(div().h(px(1.)).bg(ca(BORDER_STRONG)).my_0p5())
            .child(inspector_kv(
                t.cleanup_kv_skipped_run,
                report.skipped_running.len().to_string(),
            ))
            .child(inspector_kv(
                t.cleanup_kv_skipped_perm,
                report.skipped_permission_denied.len().to_string(),
            ))
            .child(inspector_kv(
                t.cleanup_kv_elapsed,
                format!("{} ms", report.elapsed_ms),
            ));
    }

    // Wrap stateful Div cleanly back into concrete Div for caller convenience
    div().flex_1().min_h_0().flex().flex_col().child(card)
}

fn inspector_kv(key: &str, value: String) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(key.to_string()))
        .child(
            div()
                .min_w_0()
                .text_xs()
                .font_weight(gpui::FontWeight::MEDIUM)
                .text_color(c(TEXT_PRIMARY))
                .truncate()
                .child(value),
        )
}
