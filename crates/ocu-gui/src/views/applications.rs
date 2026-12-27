//! View 4: Applications (filter chips, search, full footprint, Uninstall/Reset) & Orphaned Leftovers.

use crate::app::CleanUpApp;
use crate::state::{
    AppsFilter, AppsSubTab, display_path, footprint_kind_label, format_bytes, format_plural,
};
use crate::theme::{
    self, ACCENT_BLUE, BG_CARD, BG_CARD_HOVER, BG_CARD_SELECTED, BG_INPUT, BORDER_SUBTLE,
    ButtonVariant, GRAD_APPLICATIONS, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD,
    TIER_MOD_SOFT, TIER_RISKY, TIER_SAFE, TIER_SAFE_SOFT, c, ca,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_safety::SafetyTier;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let is_apps = state.apps_sub_tab == AppsSubTab::InstalledApps;

    // Segmented sub-tab switcher
    let seg_bar = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(
            div()
                .flex()
                .items_center()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(ca(BORDER_SUBTLE))
                .rounded_md()
                .p(px(2.))
                .gap(px(2.))
                .child(sub_tab_btn(
                    "sub-apps",
                    format!("Installed Apps ({})", state.installed_apps.len()),
                    is_apps,
                    cx.listener(|this, _, window, cx| {
                        this.app_search_focused = false;
                        window.focus(&this.focus_handle);
                        this.state.apps_sub_tab = AppsSubTab::InstalledApps;
                        cx.notify();
                    }),
                ))
                .child(sub_tab_btn(
                    "sub-orphans",
                    format!("Orphans ({})", state.orphans.len()),
                    !is_apps,
                    cx.listener(|this, _, window, cx| {
                        this.app_search_focused = false;
                        window.focus(&this.focus_handle);
                        this.state.apps_sub_tab = AppsSubTab::Orphans;
                        cx.notify();
                    }),
                )),
        )
        .child(if state.busy {
            theme::button("apps-refreshing", "Refreshing…", ButtonVariant::Disabled)
        } else {
            theme::button(
                "apps-refresh",
                "Refresh Apps & Orphans",
                ButtonVariant::Secondary,
            )
            .on_click(cx.listener(|this, _, _, cx| {
                this.trigger_load_apps_and_orphans(cx);
            }))
        });

    let body = if is_apps {
        render_installed_apps(app, cx).into_any_element()
    } else {
        render_orphans(app, cx).into_any_element()
    };

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(seg_bar)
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
            theme::gradient_bg(120., GRAD_APPLICATIONS.0, GRAD_APPLICATIONS.1)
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

fn render_installed_apps(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let filtered = state.filtered_app_indices();
    let search_focused = app.app_search_focused;

    let mut filter_row = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, &flt) in AppsFilter::ALL.iter().enumerate() {
        filter_row = filter_row.child(
            theme::filter_chip(("apps-flt", i), flt.label(), state.apps_filter == flt).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.state.apps_filter = flt;
                    cx.notify();
                }),
            ),
        );
    }

    let search_box = div()
        .flex()
        .items_center()
        .gap_2()
        .child(
            div()
                .id("app-search-box")
                .track_focus(&app.app_search_focus)
                .flex_1()
                .px_3()
                .py_1p5()
                .rounded_md()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(if search_focused {
                    c(GRAD_APPLICATIONS.0)
                } else {
                    ca(BORDER_SUBTLE)
                })
                .cursor_text()
                .text_xs()
                .text_color(if state.app_search.is_empty() {
                    c(TEXT_MUTED)
                } else {
                    c(TEXT_PRIMARY)
                })
                .on_click(cx.listener(|this, _, window, cx| {
                    this.app_search_focused = true;
                    window.focus(&this.app_search_focus);
                    cx.notify();
                }))
                .child(if state.app_search.is_empty() {
                    if search_focused {
                        "Type to filter apps by name or bundle ID…|".to_string()
                    } else {
                        "Click to filter apps by name or bundle ID…".to_string()
                    }
                } else if search_focused {
                    format!("{}|", state.app_search)
                } else {
                    state.app_search.clone()
                }),
        )
        .when(!state.app_search.is_empty(), |el| {
            el.child(
                theme::button("app-search-clear", "Clear", ButtonVariant::Secondary).on_click(
                    cx.listener(|this, _, _, cx| {
                        this.state.app_search.clear();
                        cx.notify();
                    }),
                ),
            )
        });

    let app_list = if state.installed_apps.is_empty() {
        if state.busy {
            theme::empty_state(
                "Indexing installed applications…",
                "Inspecting Info.plist and Mach-O Team IDs without crawling bundle sizes.",
                None,
            )
            .into_any_element()
        } else {
            theme::empty_state(
                "No applications loaded yet",
                "Click Refresh Apps & Orphans to index /Applications and ~/Applications.",
                Some(
                    theme::gradient_button(
                        "apps-empty-load",
                        "Index Apps",
                        GRAD_APPLICATIONS.0,
                        GRAD_APPLICATIONS.1,
                        true,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_load_apps_and_orphans(cx);
                    }))
                    .into_any_element(),
                ),
            )
            .into_any_element()
        }
    } else if filtered.is_empty() {
        theme::empty_state(
            "No matching applications",
            if state.app_search.is_empty() {
                format!("No applications match the \"{}\" filter.", state.apps_filter.label())
            } else {
                format!(
                    "No installed apps match \"{}\" ({}).",
                    state.app_search,
                    state.apps_filter.label()
                )
            },
            None,
        )
        .into_any_element()
    } else {
        let mut scroll = div()
            .id("apps-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();

        for &idx in &filtered {
            let a = &state.installed_apps[idx];
            let selected = state.selected_app == Some(idx);
            let badge = if a.is_system_or_restricted {
                theme::pill_badge("SYS", c(TEXT_MUTED), ca(0x64748b2b))
            } else if a.is_running {
                theme::pill_badge("RUN", c(TIER_MOD), ca(TIER_MOD_SOFT))
            } else {
                theme::pill_badge("APP", c(TIER_SAFE), ca(TIER_SAFE_SOFT))
            };

            scroll = scroll.child(
                div()
                    .id(("app-row", idx))
                    .w_full()
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(if selected {
                        c(BG_CARD_SELECTED)
                    } else {
                        c(BG_CARD)
                    })
                    .border_1()
                    .border_color(if selected {
                        c(GRAD_APPLICATIONS.0).opacity(0.65)
                    } else {
                        ca(BORDER_SUBTLE)
                    })
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .on_click(cx.listener(move |this, _, window, cx| {
                        this.select_app(idx, window, cx);
                    }))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .min_w_0()
                            .flex_1()
                            .child(badge)
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .flex_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(c(TEXT_PRIMARY))
                                            .truncate()
                                            .child(a.display_name.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c(TEXT_MUTED))
                                            .truncate()
                                            .child(if a.bundle_id.is_empty() {
                                                a.path.display().to_string()
                                            } else {
                                                a.bundle_id.clone()
                                            }),
                                    ),
                            ),
                    )
                    .when(a.app_bytes > 0, |el| {
                        el.child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(format_bytes(a.app_bytes)),
                        )
                    }),
            );
        }
        scroll.into_any_element()
    };

    let detail_pane = render_app_footprint_pane(app, cx);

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
                .gap_2()
                .child(filter_row)
                .child(search_box)
                .child(app_list),
        )
        .child(
            div()
                .w(px(368.))
                .flex_none()
                .min_h_0()
                .flex()
                .flex_col()
                .child(detail_pane),
        )
}

fn render_app_footprint_pane(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let Some(selected_app) = state.selected_app_ref() else {
        return theme::empty_state(
            "Select an application",
            "Click an app to lazily inspect its macOS caches, preferences, containers, and Team-ID shared data.",
            None,
        )
        .into_any_element();
    };

    let can_modify = !selected_app.is_system_or_restricted
        && !selected_app.is_running
        && !state.footprint_loading
        && state
            .active_footprint
            .as_ref()
            .is_some_and(|fp| fp.app.path == selected_app.path);

    let mut card = theme::glass_card()
        .flex_1()
        .min_h_0()
        .p_4()
        .flex()
        .flex_col()
        .gap_2p5()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_2()
                .child(
                    div()
                        .min_w_0()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .truncate()
                        .child(selected_app.display_name.clone()),
                )
                .child(
                    theme::button("app-reveal", "Reveal", ButtonVariant::Secondary).on_click({
                        let path = selected_app.path.clone();
                        cx.listener(move |this, _, _, cx| {
                            if let Err(err) = workers::reveal_in_finder(&path) {
                                this.state.error_banner = Some(err);
                                cx.notify();
                            }
                        })
                    }),
                ),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap_0p5()
                .w_full()
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(format!(
                            "Bundle: {}",
                            if selected_app.bundle_id.is_empty() {
                                "none"
                            } else {
                                &selected_app.bundle_id
                            }
                        )),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child(format!(
                            "Team: {}  •  v{}",
                            selected_app.team_id.as_deref().unwrap_or("none"),
                            selected_app.version.as_deref().unwrap_or("?")
                        )),
                ),
        );

    if selected_app.is_system_or_restricted {
        card = card.child(
            div()
                .px_2p5()
                .py_1p5()
                .rounded_md()
                .bg(ca(0xf43f5e24))
                .text_xs()
                .text_color(c(TIER_RISKY))
                .child("System or SIP-restricted app — Uninstall & Reset are disabled."),
        );
    } else if selected_app.is_running {
        card = card.child(
            div()
                .px_2p5()
                .py_1p5()
                .rounded_md()
                .bg(ca(TIER_MOD_SOFT))
                .text_xs()
                .text_color(c(TIER_MOD))
                .child("Application is currently running — quit it before uninstalling or resetting."),
        );
    }

    if state.footprint_loading {
        card = card.child(
            div()
                .flex_1()
                .w_full()
                .min_w_0()
                .px_3()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .child(
                    div()
                        .w_full()
                        .text_center()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child("Computing full Library footprint & Team-ID Group Container ref-counts…"),
                ),
        );
    } else if let Some(fp) = state
        .active_footprint
        .as_ref()
        .filter(|fp| fp.app.path == selected_app.path)
    {
        let max_item_bytes = fp
            .items
            .iter()
            .map(|i| i.alloc_bytes)
            .max()
            .unwrap_or(1)
            .max(1);

        card = card.child(
            div()
                .p_2p5()
                .rounded_md()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(ca(BORDER_SUBTLE))
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(format!(
                            "Bundle: {}  •  {}",
                            format_bytes(fp.app.app_bytes),
                            format_plural(fp.items.len() as u64, "item", "items")
                        )),
                )
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TIER_SAFE))
                        .child(format!("{} deletable", format_bytes(fp.deletable_alloc_bytes))),
                ),
        );

        let mut list = div()
            .id("footprint-items-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();

        for (i, item) in fp.items.iter().enumerate() {
            let ratio = (item.alloc_bytes as f32 / max_item_bytes as f32).clamp(0.0, 1.0);
            list = list.child(
                div()
                    .id(("fp-item", i))
                    .px_2p5()
                    .py_1p5()
                    .rounded_md()
                    .bg(c(BG_INPUT))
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
                                    .flex_1()
                                    .child(theme::tier_pill(item.tier))
                                    .child(
                                        div()
                                            .flex()
                                            .flex_col()
                                            .min_w_0()
                                            .flex_1()
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(c(TEXT_PRIMARY))
                                                    .truncate()
                                                    .child(footprint_kind_label(item.kind)),
                                            )
                                            .child(
                                                div()
                                                    .text_xs()
                                                    .text_color(c(TEXT_MUTED))
                                                    .truncate()
                                                    .child(display_path(
                                                        &item.path,
                                                        Some(&state.home),
                                                    )),
                                            ),
                                    ),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(format_bytes(item.alloc_bytes)),
                            ),
                    )
                    .child(theme::gradient_bar(
                        ratio,
                        GRAD_APPLICATIONS.0,
                        GRAD_APPLICATIONS.1,
                        3.,
                    )),
            );
        }

        if !fp.shared_group_containers_kept.is_empty() {
            list = list.child(
                div()
                    .mt_2()
                    .p_2()
                    .rounded_md()
                    .bg(ca(TIER_SAFE_SOFT))
                    .border_1()
                    .border_color(c(TIER_SAFE).opacity(0.35))
                    .text_xs()
                    .text_color(c(TIER_SAFE))
                    .child(format!(
                        "Preserving {} shared <TeamID>.* Group Container(s) used by sibling apps.",
                        fp.shared_group_containers_kept.len()
                    )),
            );
        }

        card = card.child(list);
    }

    let reset_btn = if can_modify {
        theme::button("app-reset", "Reset App", ButtonVariant::Secondary).on_click(cx.listener(
            |this, _, _, cx| {
                if let Err(err) = this.state.stage_uninstall_app_confirmation(true) {
                    this.state.error_banner = Some(err.to_string());
                }
                cx.notify();
            },
        ))
    } else {
        theme::button("app-reset", "Reset App", ButtonVariant::Disabled)
    };

    let uninstall_btn = if can_modify {
        theme::button("app-uninstall", "Uninstall App", ButtonVariant::Danger).on_click(
            cx.listener(|this, _, _, cx| {
                if let Err(err) = this.state.stage_uninstall_app_confirmation(false) {
                    this.state.error_banner = Some(err.to_string());
                }
                cx.notify();
            }),
        )
    } else {
        theme::button("app-uninstall", "Uninstall App", ButtonVariant::Disabled)
    };

    card = card.child(
        div()
            .mt_auto()
            .pt_1()
            .flex()
            .items_center()
            .justify_end()
            .gap_2()
            .child(reset_btn)
            .child(uninstall_btn),
    );

    card.into_any_element()
}

fn render_orphans(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let selected_indices = state.selected_orphan_indices();
    let selected_bytes = state.selected_orphan_alloc_bytes();

    let list_el = if state.orphans.is_empty() {
        theme::empty_state(
            "No orphaned leftovers found",
            "Refresh Apps & Orphans to scan ~/Library for reverse-DNS leftovers from uninstalled apps.",
            None,
        )
        .into_any_element()
    } else {
        let mut scroll = div()
            .id("orphans-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();

        for (idx, orphan) in state.orphans.iter().enumerate() {
            let checked = state.orphan_selected.contains(&idx);
            let tier = if orphan.gate_deletable {
                SafetyTier::Risky
            } else {
                SafetyTier::Manual
            };
            let reveal_path = orphan.path.clone();

            scroll = scroll.child(
                div()
                    .id(("orphan-row", idx))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(if checked {
                        c(ACCENT_BLUE).opacity(0.55)
                    } else {
                        ca(BORDER_SUBTLE)
                    })
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .when(orphan.gate_deletable, |el| {
                        el.cursor_pointer().on_click(cx.listener(move |this, _, _, cx| {
                            this.state.toggle_orphan(idx);
                            cx.notify();
                        }))
                    })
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
                            .child(theme::checkbox(checked, !orphan.gate_deletable))
                            .child(theme::tier_pill(tier))
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .min_w_0()
                                    .flex_1()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui::FontWeight::SEMIBOLD)
                                            .text_color(c(TEXT_PRIMARY))
                                            .truncate()
                                            .child(orphan.identifier.clone()),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c(TEXT_MUTED))
                                            .truncate()
                                            .child(format!(
                                                "{}  •  {}",
                                                footprint_kind_label(orphan.location_kind),
                                                display_path(&orphan.path, Some(&state.home))
                                            )),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_none()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format_bytes(orphan.alloc_bytes)),
                            )
                            .child(
                                theme::button(
                                    ("orphan-reveal", idx),
                                    "Reveal",
                                    ButtonVariant::Secondary,
                                )
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    cx.stop_propagation();
                                    if let Err(err) = workers::reveal_in_finder(&reveal_path) {
                                        this.state.error_banner = Some(err);
                                        cx.notify();
                                    }
                                })),
                            ),
                    ),
            );
        }
        scroll.into_any_element()
    };

    let can_clean = !state.busy && !selected_indices.is_empty();
    let clean_btn = if can_clean {
        theme::button(
            "orphans-clean",
            format!("Clean Selected Orphans ({})", selected_indices.len()),
            ButtonVariant::Danger,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            if let Err(err) = this.state.stage_clean_orphans_confirmation() {
                this.state.error_banner = Some(err.to_string());
            }
            cx.notify();
        }))
    } else {
        theme::button(
            "orphans-clean",
            "Clean Selected Orphans",
            ButtonVariant::Disabled,
        )
    };

    let action_bar = theme::card()
        .px_3()
        .py_2p5()
        .flex()
        .items_center()
        .justify_between()
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    theme::button(
                        "orphans-sel-all",
                        "Select All Deletable",
                        ButtonVariant::Secondary,
                    )
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.state.select_all_deletable_orphans();
                        cx.notify();
                    })),
                )
                .child(
                    theme::button("orphans-clear", "Clear", ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.clear_orphan_selection();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(format!(
                            "{} selected ({})",
                            selected_indices.len(),
                            format_bytes(selected_bytes)
                        )),
                ),
        )
        .child(clean_btn);

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(list_el)
        .child(action_bar)
}
