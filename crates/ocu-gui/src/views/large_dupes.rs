//! Views 4 & 5: Large & Old Files (Top-K) and 4-stage BLAKE3 Duplicate Finder.

use crate::app::CleanUpApp;
use crate::state::{display_path, format_bytes, format_unix_age};
use crate::theme::{
    self, ACCENT_BLUE, BG_CARD, BG_CARD_HOVER, BG_INPUT, BORDER_SUBTLE, ButtonVariant, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_MOD_SOFT, TIER_SAFE, TIER_SAFE_SOFT, c, ca,
};
use crate::workers;
use gpui::{Context, SharedString, div, prelude::*, px};
use ocu_core::executor::ExecutionMode;
use ocu_sys::constants::EF_MAY_SHARE_BLOCKS;

pub fn render_large_files(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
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
        theme::button("lg-cancel", "Cancel", ButtonVariant::Secondary).on_click(cx.listener(
            |this, _, _, cx| {
                this.cancel_active_operation(cx);
            },
        ))
    } else {
        theme::button("lg-scan", "Scan Large Files", ButtonVariant::Primary).on_click(cx.listener(
            |this, _, _, cx| {
                this.trigger_large_files_scan(cx);
            },
        ))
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

    let age_options = [(None, "Any Age"), (Some(30u64), "30d+"), (Some(90), "90d+"), (Some(180), "180d+")];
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
                .child(age_row),
        );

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

        for (idx, file) in state.large_files.iter().enumerate() {
            let checked = state.large_selected.contains(&idx);
            let reveal_path = file.path.clone();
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
                    .border_color(c(BORDER_SUBTLE))
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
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
                            .child(
                                div()
                                    .id(("lg-chk", idx))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.state.toggle_large_file(idx);
                                        cx.notify();
                                    }))
                                    .child(theme::checkbox(checked, false)),
                            )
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
                                    .w(px(72.))
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(format_unix_age(file.mtime_secs)),
                            )
                            .child(
                                div()
                                    .w(px(78.))
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::BOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format_bytes(file.alloc_bytes)),
                            )
                            .child(
                                theme::button(("lg-rev", idx), "Reveal", ButtonVariant::Secondary)
                                    .on_click(cx.listener(move |this, _, _, cx| {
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
        let variant = if is_perm {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };
        theme::button("lg-trash", action_label, variant).on_click(cx.listener(|this, _, _, cx| {
            if let Err(err) = this.state.stage_trash_large_files_confirmation() {
                this.state.error_banner = Some(err.to_string());
            }
            cx.notify();
        }))
    } else {
        theme::button("lg-trash", action_label, ButtonVariant::Disabled)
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
                        .child(format!("{} selected ({})", selected.len(), format_bytes(selected_bytes))),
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

pub fn render_duplicates(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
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
        theme::button("dp-cancel", "Cancel", ButtonVariant::Secondary).on_click(cx.listener(
            |this, _, _, cx| {
                this.cancel_active_operation(cx);
            },
        ))
    } else {
        theme::button("dp-scan", "Scan Duplicates", ButtonVariant::Primary).on_click(cx.listener(
            |this, _, _, cx| {
                this.trigger_dupes_scan(cx);
            },
        ))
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

                let mut card = theme::card()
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
                                            .text_color(c(ACCENT_BLUE))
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
                    let chk_id = SharedString::from(format!("dp-chk-{g_idx}-{f_idx}"));
                    let rev_id = SharedString::from(format!("dp-rev-{g_idx}-{f_idx}"));

                    card = card.child(
                        div()
                            .id(file_row_id)
                            .px_2p5()
                            .py_1p5()
                            .rounded_md()
                            .bg(c(BG_INPUT))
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
                                    .child(
                                        div()
                                            .id(chk_id)
                                            .cursor_pointer()
                                            .when(!is_last_remaining, |el| {
                                                el.on_click(cx.listener(move |this, _, _, cx| {
                                                    if let Err(err) =
                                                        this.state.toggle_duplicate(g_idx, f_idx)
                                                    {
                                                        this.state.error_banner =
                                                            Some(err.to_string());
                                                    }
                                                    cx.notify();
                                                }))
                                            })
                                            .child(theme::checkbox(checked, is_last_remaining)),
                                    )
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
        let variant = if is_perm {
            ButtonVariant::Danger
        } else {
            ButtonVariant::Primary
        };
        theme::button("dp-trash", action_label, variant).on_click(cx.listener(|this, _, _, cx| {
            if let Err(err) = this.state.stage_trash_duplicates_confirmation() {
                this.state.error_banner = Some(err.to_string());
            }
            cx.notify();
        }))
    } else {
        theme::button("dp-trash", action_label, ButtonVariant::Disabled)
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
                    })),
                )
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
                        .child(format!("{} selected (~{})", selected.len(), format_bytes(selected_bytes))),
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
