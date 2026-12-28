//! View 5: My Clutter — segmented Large & Old Files (sortable) and 4-stage BLAKE3 Duplicates.

use crate::app::CleanUpApp;
use crate::i18n::RootKey;
use crate::state::{ClutterSubTab, LargeSortOrder, display_path, format_bytes};
use crate::theme::{
    self, BG_CARD, BG_CARD_HOVER, BG_INPUT, BORDER_SUBTLE, ButtonVariant, GRAD_MY_CLUTTER,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_MOD_SOFT, TIER_RISKY, TIER_SAFE,
    TIER_SAFE_SOFT, c, ca,
};
use crate::workers;
use gpui::{Context, SharedString, div, prelude::*, px};
use ocu_core::executor::ExecutionMode;
use ocu_sys::constants::EF_MAY_SHARE_BLOCKS;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    let is_large = state.clutter_sub_tab == ClutterSubTab::LargeFiles;

    let large_bytes: u64 = state
        .large_files
        .iter()
        .fold(0u64, |acc, f| acc.saturating_add(f.alloc_bytes));
    let dup_bytes = state
        .dupes_report
        .as_ref()
        .map(|r| r.total_reclaimable_bytes)
        .unwrap_or(0);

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
                    "clutter-sub-large",
                    format!("{} ({})", t.clutter_tab_large, state.large_files.len()),
                    is_large,
                    cx.listener(|this, _, _, cx| {
                        this.state.clutter_sub_tab = ClutterSubTab::LargeFiles;
                        cx.notify();
                    }),
                ))
                .child(sub_tab_btn(
                    "clutter-sub-dupes",
                    format!(
                        "{} ({})",
                        t.clutter_tab_dupes,
                        state
                            .dupes_report
                            .as_ref()
                            .map(|r| r.groups.len())
                            .unwrap_or(0)
                    ),
                    !is_large,
                    cx.listener(|this, _, _, cx| {
                        this.state.clutter_sub_tab = ClutterSubTab::Duplicates;
                        cx.notify();
                    }),
                )),
        )
        .child(theme::pill_badge(
            locale.fmt_reclaimable(&format_bytes(if is_large { large_bytes } else { dup_bytes })),
            c(GRAD_MY_CLUTTER.0),
            c(GRAD_MY_CLUTTER.0).opacity(0.16),
        ));

    let body = if is_large {
        render_large_files(app, cx).into_any_element()
    } else {
        render_duplicates(app, cx).into_any_element()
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
            theme::gradient_bg(120., GRAD_MY_CLUTTER.0, GRAD_MY_CLUTTER.1)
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

fn render_large_files(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    #[cfg(target_os = "macos")]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join("Library/Caches")),
        (locale.root_label(RootKey::Developer), state.home.join("Library/Developer")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(target_os = "linux")]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join(".cache")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(windows)]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join("AppData/Local/Temp")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];

    let mut root_pills = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, (label, path)) in roots.into_iter().enumerate() {
        let active = state.large_root == path;
        root_pills = root_pills.child(
            theme::filter_chip(("lg-root", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.large_root = path.clone();
                    cx.notify();
                },
            )),
        );
    }

    let scan_btn = if state.busy {
        theme::gradient_button(
            "lg-scanning",
            t.common_scanning,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
        )
    } else {
        theme::gradient_button(
            "lg-scan",
            t.clutter_scan_large,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            true,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_large_files_scan(cx);
        }))
    };

    let size_options = [(50u64, "50 MB"), (100, "100 MB"), (500, "500 MB"), (1024, "1 GB")];
    let mut size_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(t.clutter_min_size));
    for (i, &(mb, label)) in size_options.iter().enumerate() {
        let active = state.large_min_mb == mb;
        size_row = size_row.child(
            theme::filter_chip(("lg-sz", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.large_min_mb = mb;
                    cx.notify();
                },
            )),
        );
    }

    let age_options = [
        (None, t.clutter_any_age),
        (Some(30u64), "30d+"),
        (Some(90), "90d+"),
        (Some(180), "180d+"),
    ];
    let mut age_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(t.clutter_age));
    for (i, &(days, label)) in age_options.iter().enumerate() {
        let active = state.large_older_days == days;
        age_row = age_row.child(
            theme::filter_chip(("lg-age", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.large_older_days = days;
                    cx.notify();
                },
            )),
        );
    }

    let mut sort_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(t.clutter_sort));
    for (i, &ord) in LargeSortOrder::ALL.iter().enumerate() {
        sort_row = sort_row.child(
            theme::filter_chip(("lg-sort", i), locale.large_sort(ord), state.large_sort == ord)
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.large_sort = ord;
                    cx.notify();
                })),
        );
    }

    let controls = div()
        .flex()
        .flex_col()
        .gap_2()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .gap_3()
                .child(root_pills)
                .child(scan_btn),
        )
        .child(
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap_2()
                .child(size_row)
                .child(age_row)
                .child(sort_row),
        );

    let sorted_indices = state.sorted_large_file_indices();
    let max_bytes = state
        .large_files
        .iter()
        .map(|f| f.alloc_bytes)
        .max()
        .unwrap_or(1)
        .max(1);

    let list = if state.large_files.is_empty() {
        if state.busy {
            theme::empty_state(t.clutter_large_loading_t, t.clutter_large_loading_s, None)
                .into_any_element()
        } else {
            theme::empty_state(t.clutter_large_idle_t, t.clutter_large_idle_s, None)
                .into_any_element()
        }
    } else {
        let mut scroll = div()
            .id("large-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_1();

        for idx in sorted_indices {
            let file = &state.large_files[idx];
            let checked = state.large_selected.contains(&idx);
            let reveal_path = file.path.clone();
            let ratio = (file.alloc_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
            let file_name = file
                .path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| file.path.display().to_string());

            scroll = scroll.child(
                div()
                    .id(("lg-row", idx))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(c(BG_CARD))
                    .border_1()
                    .border_color(if checked {
                        c(GRAD_MY_CLUTTER.0).opacity(0.6)
                    } else {
                        ca(BORDER_SUBTLE)
                    })
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.state.toggle_large_file(idx);
                        cx.notify();
                    }))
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
                            .child(theme::checkbox(checked, false))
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
                                            .child(file_name),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(c(TEXT_MUTED))
                                            .truncate()
                                            .child(display_path(&file.path, Some(&state.home))),
                                    ),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .flex_none()
                            .child(
                                div()
                                    .w(px(76.))
                                    .child(theme::gradient_bar(
                                        ratio,
                                        GRAD_MY_CLUTTER.0,
                                        GRAD_MY_CLUTTER.1,
                                        5.,
                                    )),
                            )
                            .child(
                                div()
                                    .w(px(64.))
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(locale.fmt_unix_age(file.mtime_secs)),
                            )
                            .child(
                                div()
                                    .w(px(76.))
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format_bytes(file.alloc_bytes)),
                            )
                            .child(
                                theme::button(("lg-rev", idx), t.common_reveal, ButtonVariant::Secondary)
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

    let selected = state.selected_large_indices();
    let selected_bytes = state.selected_large_alloc_bytes();
    let is_perm = state.delete_mode == ExecutionMode::Permanent;
    let action_label = locale.fmt_remove_selected_btn(is_perm, selected.len());
    let action_btn = if !state.busy && !selected.is_empty() {
        let (s, e) = if is_perm {
            (TIER_RISKY, 0xe11d48)
        } else {
            GRAD_MY_CLUTTER
        };
        theme::gradient_button("lg-trash", action_label, s, e, true).on_click(cx.listener(
            |this, _, _, cx| {
                if let Err(err) = this.state.stage_trash_large_files_confirmation() {
                    this.state.error_banner = Some(err.to_string());
                }
                cx.notify();
            },
        ))
    } else {
        theme::gradient_button(
            "lg-trash",
            action_label,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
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
                    theme::button("lg-clear", t.common_clear, ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.clear_large_selection();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(locale.fmt_selected_bytes(
                            selected.len(),
                            &format_bytes(selected_bytes),
                            false,
                        )),
                ),
        )
        .child(action_btn);

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(controls)
        .child(list)
        .child(action_bar)
}

fn render_duplicates(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
    #[cfg(target_os = "macos")]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join("Library/Caches")),
        (locale.root_label(RootKey::Developer), state.home.join("Library/Developer")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(target_os = "linux")]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join(".cache")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(windows)]
    let roots = [
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Caches), state.home.join("AppData/Local/Temp")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];

    let mut root_pills = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, (label, path)) in roots.into_iter().enumerate() {
        let active = state.dupes_root == path;
        root_pills = root_pills.child(
            theme::filter_chip(("dp-root", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.dupes_root = path.clone();
                    cx.notify();
                },
            )),
        );
    }

    let size_options = [(1u64, "1 MB"), (10, "10 MB"), (50, "50 MB")];
    let mut size_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child(t.clutter_min_size));
    for (i, &(mb, label)) in size_options.iter().enumerate() {
        let active = state.dupes_min_mb == mb;
        size_row = size_row.child(
            theme::filter_chip(("dp-sz", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.dupes_min_mb = mb;
                    cx.notify();
                },
            )),
        );
    }

    let scan_btn = if state.busy {
        theme::gradient_button(
            "dp-scanning",
            t.common_scanning,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
        )
    } else {
        theme::gradient_button(
            "dp-scan",
            t.clutter_scan_dupes,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            true,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_dupes_scan(cx);
        }))
    };

    let controls = div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .child(root_pills)
        .child(
            div()
                .flex()
                .items_center()
                .gap_3()
                .child(size_row)
                .child(scan_btn),
        );

    let list = if let Some(report) = &state.dupes_report {
        if report.groups.is_empty() {
            theme::empty_state(t.clutter_dupes_empty_t, t.clutter_dupes_empty_s, None)
                .into_any_element()
        } else {
            let mut scroll = div()
                .id("dupes-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_2p5();

            for (g_idx, group) in report.groups.iter().enumerate() {
                let short_hash = &group.hash[..group.hash.len().min(12)];
                let selected_in_group = (0..group.files.len())
                    .filter(|&f| state.dupes_selected.contains(&(g_idx, f)))
                    .count();

                let mut card = theme::glass_card()
                    .p_3()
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
                                    .items_center()
                                    .gap_2()
                                    .child(
                                        div()
                                            .text_xs()
                                            .font_weight(gpui::FontWeight::BOLD)
                                            .text_color(c(GRAD_MY_CLUTTER.0))
                                            .child(locale.fmt_dup_group_header(g_idx, short_hash)),
                                    )
                                    .when(group.has_shared_clones, |el| {
                                        el.child(theme::pill_badge(
                                            t.clutter_apfs_clone,
                                            c(TIER_MOD),
                                            ca(TIER_MOD_SOFT),
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(locale.fmt_dup_group_meta(
                                        &format_bytes(group.size_bytes),
                                        &format_bytes(group.reclaimable_bytes),
                                    )),
                            ),
                    );

                for (f_idx, file) in group.files.iter().enumerate() {
                    let checked = state.dupes_selected.contains(&(g_idx, f_idx));
                    let is_last_remaining =
                        !checked && selected_in_group + 1 >= group.files.len();
                    let is_clone = (file.ext_flags & EF_MAY_SHARE_BLOCKS) != 0 && file.clone_id != 0;
                    let reveal_path = file.path.clone();

                    let file_row_id = SharedString::from(format!("dp-file-{g_idx}-{f_idx}"));
                    let rev_id = SharedString::from(format!("dp-rev-{g_idx}-{f_idx}"));

                    card = card.child(
                        div()
                            .id(file_row_id)
                            .px_2p5()
                            .py_1p5()
                            .rounded_md()
                            .bg(c(BG_INPUT))
                            .when(!is_last_remaining, |el| el.cursor_pointer())
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if is_last_remaining {
                                    this.state.status_message =
                                        locale.t().clutter_last_copy_msg.to_string();
                                } else if let Err(err) =
                                    this.state.toggle_duplicate(g_idx, f_idx)
                                {
                                    this.state.status_message = err.to_string();
                                }
                                cx.notify();
                            }))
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
                                    .child(theme::checkbox(checked, is_last_remaining))
                                    .when(is_last_remaining, |el| {
                                        el.child(theme::pill_badge(
                                            t.clutter_keep,
                                            c(TIER_SAFE),
                                            ca(TIER_SAFE_SOFT),
                                        ))
                                    })
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(if is_last_remaining {
                                                c(TEXT_PRIMARY)
                                            } else {
                                                c(TEXT_SECONDARY)
                                            })
                                            .truncate()
                                            .child(display_path(&file.path, Some(&state.home))),
                                    )
                                    .when(is_clone, |el| {
                                        el.child(
                                            div()
                                                .text_xs()
                                                .text_color(c(TIER_MOD))
                                                .child(t.clutter_clone_tag),
                                        )
                                    }),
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
                                            .text_color(c(TEXT_MUTED))
                                            .child(locale.fmt_unix_age(file.mtime_secs)),
                                    )
                                    .child(
                                        theme::button(rev_id, t.common_reveal, ButtonVariant::Secondary)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                cx.stop_propagation();
                                                if let Err(err) =
                                                    workers::reveal_in_finder(&reveal_path)
                                                {
                                                    this.state.error_banner = Some(err);
                                                    cx.notify();
                                                }
                                            })),
                                    ),
                            ),
                    );
                }

                scroll = scroll.child(card);
            }
            scroll.into_any_element()
        }
    } else if state.busy {
        theme::empty_state(t.clutter_dupes_loading_t, t.clutter_dupes_loading_s, None)
            .into_any_element()
    } else {
        theme::empty_state(t.clutter_dupes_idle_t, t.clutter_dupes_idle_s, None)
            .into_any_element()
    };

    let selected = state.selected_dupes_pairs();
    let selected_bytes = state.selected_dupes_alloc_bytes();
    let is_perm = state.delete_mode == ExecutionMode::Permanent;
    let action_label = locale.fmt_remove_selected_btn(is_perm, selected.len());
    let action_btn = if !state.busy && !selected.is_empty() {
        let (s, e) = if is_perm {
            (TIER_RISKY, 0xe11d48)
        } else {
            GRAD_MY_CLUTTER
        };
        theme::gradient_button("dp-trash", action_label, s, e, true).on_click(cx.listener(
            |this, _, _, cx| {
                if let Err(err) = this.state.stage_trash_duplicates_confirmation() {
                    this.state.error_banner = Some(err.to_string());
                }
                cx.notify();
            },
        ))
    } else {
        theme::gradient_button(
            "dp-trash",
            action_label,
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
        )
    };

    let has_dupes = state
        .dupes_report
        .as_ref()
        .is_some_and(|r| !r.groups.is_empty());
    let keep_newest_btn = if has_dupes {
        theme::button(
            "dp-keep-newest",
            t.clutter_keep_newest,
            ButtonVariant::Secondary,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let n = this.state.select_duplicate_extras_keep_newest();
            this.state.status_message = this.state.locale.fmt_dupes_kept_newest_status(n);
            cx.notify();
        }))
    } else {
        theme::button(
            "dp-keep-newest",
            t.clutter_keep_newest,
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
                .child(keep_newest_btn)
                .child(
                    theme::button("dp-clear", t.common_clear, ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.state.clear_dupes_selection();
                            cx.notify();
                        }),
                    ),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(locale.fmt_selected_bytes(
                            selected.len(),
                            &format_bytes(selected_bytes),
                            true,
                        )),
                ),
        )
        .child(action_btn);

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(controls)
        .child(list)
        .child(action_bar)
}
