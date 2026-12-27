//! View 5: My Clutter — segmented Large & Old Files (sortable) and 4-stage BLAKE3 Duplicates.

use crate::app::CleanUpApp;
use crate::state::{
    ClutterSubTab, LargeSortOrder, display_path, format_bytes, format_unix_age,
};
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
                    format!(
                        "Large & Old Files ({})",
                        state.large_files.len()
                    ),
                    is_large,
                    cx.listener(|this, _, _, cx| {
                        this.state.clutter_sub_tab = ClutterSubTab::LargeFiles;
                        cx.notify();
                    }),
                ))
                .child(sub_tab_btn(
                    "clutter-sub-dupes",
                    format!(
                        "Duplicates ({})",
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
            format!(
                "Reclaimable: {}",
                format_bytes(if is_large { large_bytes } else { dup_bytes })
            ),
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
    let roots = [
        ("Downloads", state.home.join("Downloads")),
        ("Caches", state.home.join("Library/Caches")),
        ("Developer", state.home.join("Library/Developer")),
        ("Home", state.home.clone()),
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
            "Scanning…",
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
        )
    } else {
        theme::gradient_button(
            "lg-scan",
            "Scan Large Files",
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
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child("Min Size:"));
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
        (None, "Any Age"),
        (Some(30u64), "30d+"),
        (Some(90), "90d+"),
        (Some(180), "180d+"),
    ];
    let mut age_row = div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child("Age:"));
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
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child("Sort:"));
    for (i, &ord) in LargeSortOrder::ALL.iter().enumerate() {
        sort_row = sort_row.child(
            theme::filter_chip(("lg-sort", i), ord.label(), state.large_sort == ord).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.state.large_sort = ord;
                    cx.notify();
                }),
            ),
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
            theme::empty_state(
                "Scanning for large & old files…",
                "Using bounded O(K × threads) min-heaps with zero dataless downloads.",
                None,
            )
            .into_any_element()
        } else {
            theme::empty_state(
                "No large file results yet",
                "Choose a root, minimum size, and optional age filter, then click Scan Large Files.",
                None,
            )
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
                                    .child(format_unix_age(file.mtime_secs)),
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
                                theme::button(("lg-rev", idx), "Reveal", ButtonVariant::Secondary)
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
    let action_label = match (is_perm, selected.is_empty()) {
        (true, true) => "Delete Selected Permanently".to_string(),
        (true, false) => format!("Delete Selected Permanently ({})", selected.len()),
        (false, true) => "Move Selected to Trash".to_string(),
        (false, false) => format!("Move Selected to Trash ({})", selected.len()),
    };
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
                    theme::button("lg-clear", "Clear", ButtonVariant::Secondary).on_click(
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
                        .child(format!(
                            "{} selected ({})",
                            selected.len(),
                            format_bytes(selected_bytes)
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
    let roots = [
        ("Downloads", state.home.join("Downloads")),
        ("Caches", state.home.join("Library/Caches")),
        ("Developer", state.home.join("Library/Developer")),
        ("Home", state.home.clone()),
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
        .child(div().text_xs().text_color(c(TEXT_MUTED)).child("Min Size:"));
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
            "Scanning…",
            GRAD_MY_CLUTTER.0,
            GRAD_MY_CLUTTER.1,
            false,
        )
    } else {
        theme::gradient_button(
            "dp-scan",
            "Scan Duplicates",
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
            theme::empty_state(
                "No duplicate files found",
                "All examined files have unique content hashes (hardlinks and dataless cloud files are excluded).",
                None,
            )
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
                                            .child(format!("Group {}  •  {short_hash}", g_idx + 1)),
                                    )
                                    .when(group.has_shared_clones, |el| {
                                        el.child(theme::pill_badge(
                                            "APFS CLONE",
                                            c(TIER_MOD),
                                            ca(TIER_MOD_SOFT),
                                        ))
                                    }),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(format!(
                                        "{} each  •  {} reclaimable",
                                        format_bytes(group.size_bytes),
                                        format_bytes(group.reclaimable_bytes)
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
                                        "At least 1 copy must be kept in every duplicate group."
                                            .to_string();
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
                                            "KEEP",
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
                                                .child("(clone)"),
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
                                            .child(format_unix_age(file.mtime_secs)),
                                    )
                                    .child(
                                        theme::button(rev_id, "Reveal", ButtonVariant::Secondary)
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
        theme::empty_state(
            "Running 4-stage BLAKE3 duplicate scan…",
            "Size bucket → 4 KiB head/tail F_NOCACHE → 128 KiB full hash → APFS clone check.",
            None,
        )
        .into_any_element()
    } else {
        theme::empty_state(
            "No duplicate scan results yet",
            "Choose a folder and minimum file size, then click Scan Duplicates (always keeps >= 1 copy).",
            None,
        )
        .into_any_element()
    };

    let selected = state.selected_dupes_pairs();
    let selected_bytes = state.selected_dupes_alloc_bytes();
    let is_perm = state.delete_mode == ExecutionMode::Permanent;
    let action_label = match (is_perm, selected.is_empty()) {
        (true, true) => "Delete Selected Permanently".to_string(),
        (true, false) => format!("Delete Selected Permanently ({})", selected.len()),
        (false, true) => "Move Selected to Trash".to_string(),
        (false, false) => format!("Move Selected to Trash ({})", selected.len()),
    };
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
            "Select Extras (Keep Newest)",
            ButtonVariant::Secondary,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            let n = this.state.select_duplicate_extras_keep_newest();
            this.state.status_message = format!(
                "Selected {n} older duplicate copy/copies while keeping the newest copy per group."
            );
            cx.notify();
        }))
    } else {
        theme::button(
            "dp-keep-newest",
            "Select Extras (Keep Newest)",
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
                    theme::button("dp-clear", "Clear", ButtonVariant::Secondary).on_click(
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
                        .child(format!(
                            "{} selected (~{})",
                            selected.len(),
                            format_bytes(selected_bytes)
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
