//! View 3: Space Lens APFS disk analyzer with root pills, breadcrumbs, and proportional bars.

use crate::app::CleanUpApp;
use crate::state::{display_path, format_bytes, format_count, format_plural};
use crate::theme::{
    self, ACCENT_BLUE, BG_CARD, BG_CARD_HOVER, BG_CARD_SELECTED, BORDER_SUBTLE, ButtonVariant,
    TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_RISKY, c,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_core::executor::ExecutionMode;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;

    // Quick root selector pills
    let roots = [
        ("Caches", state.home.join("Library/Caches")),
        ("Developer", state.home.join("Library/Developer")),
        ("Downloads", state.home.join("Downloads")),
        ("Home", state.home.clone()),
    ];

    let mut root_bar = div().flex().flex_wrap().items_center().gap_1p5();
    for (i, (label, path)) in roots.into_iter().enumerate() {
        let active = state.space_root == path;
        root_bar = root_bar.child(
            theme::filter_chip(("space-root", i), label, active).on_click(cx.listener(
                move |this, _, _, cx| {
                    this.state.space_root = path.clone();
                    this.trigger_analyze_disk(cx);
                },
            )),
        );
    }

    let scan_btn = if state.busy {
        theme::button("space-analyzing", "Analyzing…", ButtonVariant::Disabled)
    } else {
        theme::button("space-scan", "Analyze", ButtonVariant::Primary).on_click(cx.listener(
            |this, _, _, cx| {
                this.trigger_analyze_disk(cx);
            },
        ))
    };

    let top_row = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_3()
        .child(root_bar)
        .child(scan_btn);

    // Breadcrumb trail + Up button
    let crumbs = state.space_breadcrumbs();
    let can_go_up = crumbs.len() > 1;
    let mut crumb_row = div()
        .flex()
        .items_center()
        .flex_wrap()
        .gap_1p5()
        .child(
            if can_go_up {
                theme::button("space-up", "← Up", ButtonVariant::Secondary).on_click(cx.listener(
                    |this, _, _, cx| {
                        this.state.navigate_space_up();
                        cx.notify();
                    },
                ))
            } else {
                theme::button("space-up", "← Up", ButtonVariant::Disabled)
            },
        );

    for (i, (node_id, label)) in crumbs.into_iter().enumerate() {
        if i > 0 {
            crumb_row = crumb_row.child(div().text_xs().text_color(c(TEXT_MUTED)).child("/"));
        }
        let is_current = node_id == state.current_dir_id;
        crumb_row = crumb_row.child(
            theme::filter_chip(("crumb", node_id as usize), label, is_current).on_click(
                cx.listener(move |this, _, _, cx| {
                    this.state.navigate_space_to(node_id);
                    cx.notify();
                }),
            ),
        );
    }

    let body = if let Some(tree) = &state.disk_tree {
        let cur_node = tree
            .node(state.current_dir_id)
            .unwrap_or_else(|| tree.root());
        let kids = state.current_space_children();
        let max_bytes = kids.first().map(|n| n.alloc_bytes).unwrap_or(1).max(1);
        let parent_total = cur_node.alloc_bytes.max(1);

        let header = theme::card()
            .px_4()
            .py_2p5()
            .flex()
            .items_center()
            .justify_between()
            .child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TEXT_PRIMARY))
                    .child(display_path(&tree.full_path(cur_node.id), Some(&state.home))),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(format!(
                        "{} allocated  •  {}  •  {}  •  {} ms",
                        format_bytes(cur_node.alloc_bytes),
                        format_plural(cur_node.file_count, "file", "files"),
                        format_plural(cur_node.dir_count, "dir", "dirs"),
                        format_count(tree.elapsed_ms)
                    )),
            );

        let list = if kids.is_empty() {
            theme::empty_state(
                "No subdirectories here",
                "Files live directly inside this directory. Click Up to return to the parent folder.",
                None,
            )
            .into_any_element()
        } else {
            let mut scroll = div()
                .id("space-scroll")
                .flex_1()
                .min_h_0()
                .overflow_y_scroll()
                .flex()
                .flex_col()
                .gap_1p5();

            for node in kids {
                let node_id = node.id;
                let ratio_max = (node.alloc_bytes as f32 / max_bytes as f32).clamp(0.0, 1.0);
                let pct = (node.alloc_bytes as f64 / parent_total as f64) * 100.0;
                let fill = if pct >= 40.0 {
                    c(TIER_RISKY)
                } else if pct >= 15.0 {
                    c(TIER_MOD)
                } else {
                    c(ACCENT_BLUE)
                };
                let selected = state.space_selected_node == Some(node_id);
                let full_path = tree.full_path(node_id);

                scroll = scroll.child(
                    div()
                        .id(("space-node", node_id as usize))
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
                            c(ACCENT_BLUE).opacity(0.65)
                        } else {
                            c(BORDER_SUBTLE)
                        })
                        .hover(|s| s.bg(c(BG_CARD_HOVER)))
                        .cursor_pointer()
                        .flex()
                        .items_center()
                        .gap_3()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.state.navigate_space_to(node_id);
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(78.))
                                .flex_none()
                                .text_xs()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(format_bytes(node.alloc_bytes)),
                        )
                        .child(
                            div()
                                .w(px(48.))
                                .flex_none()
                                .text_xs()
                                .text_color(c(TEXT_SECONDARY))
                                .child(format!("{pct:>4.1}%")),
                        )
                        .child(
                            div()
                                .w(px(170.))
                                .flex_none()
                                .child(theme::storage_bar(ratio_max, fill, 10.)),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .text_xs()
                                        .font_weight(gpui::FontWeight::SEMIBOLD)
                                        .text_color(c(TEXT_PRIMARY))
                                        .truncate()
                                        .child(format!("{}/", node.name)),
                                )
                                .child(
                                    div()
                                        .text_xs()
                                        .text_color(c(TEXT_MUTED))
                                        .child(format!(
                                            "{} • {}",
                                            format_plural(node.file_count, "file", "files"),
                                            format_plural(node.dir_count, "dir", "dirs")
                                        )),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap_1p5()
                                .flex_none()
                                .child(
                                    theme::button(
                                        ("space-rev", node_id as usize),
                                        "Reveal",
                                        ButtonVariant::Secondary,
                                    )
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        if let Err(err) = workers::reveal_in_finder(&full_path) {
                                            this.state.error_banner = Some(err);
                                            cx.notify();
                                        }
                                    })),
                                )
                                .child(
                                    {
                                        let is_perm = state.delete_mode == ExecutionMode::Permanent;
                                        let (label, variant) = if is_perm {
                                            ("Delete", ButtonVariant::Danger)
                                        } else {
                                            ("Trash", ButtonVariant::Secondary)
                                        };
                                        theme::button(("space-del", node_id as usize), label, variant)
                                    }
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        cx.stop_propagation();
                                        if let Err(err) = this
                                            .state
                                            .stage_trash_space_lens_dir_confirmation(node_id)
                                        {
                                            this.state.error_banner = Some(err.to_string());
                                        }
                                        cx.notify();
                                    })),
                                ),
                        ),
                );
            }
            scroll.into_any_element()
        };

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_2p5()
            .child(header)
            .child(list)
            .into_any_element()
    } else if state.busy {
        theme::empty_state(
            "Analyzing disk usage…",
            "Building a compact directory arena via parallel getattrlistbulk(2).",
            None,
        )
        .into_any_element()
    } else {
        theme::empty_state(
            "Space Lens ready",
            "Pick a quick root above and click Analyze to inspect APFS space breakdown.",
            Some(
                theme::button("space-empty-go", "Analyze Selected Root", ButtonVariant::Primary)
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.trigger_analyze_disk(cx);
                    }))
                    .into_any_element(),
            ),
        )
        .into_any_element()
    };

    div()
        .flex_1()
        .min_h_0()
        .flex()
        .flex_col()
        .gap_3()
        .child(top_row)
        .child(crumb_row)
        .child(body)
}
