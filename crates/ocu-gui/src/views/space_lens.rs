//! View 6: Space Lens — Interactive Proportional Glowing Bubble Universe & directory drill-down.

use crate::app::CleanUpApp;
use crate::bubble_layout;
use crate::i18n::{Locale, RootKey};
use crate::state::{SpaceViewMode, display_path, format_bytes};
use crate::theme::{
    self, BG_CARD, BG_CARD_HOVER, BG_CARD_SELECTED, BG_INPUT, BORDER_SUBTLE, ButtonVariant,
    GRAD_SPACE_LENS, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD, TIER_RISKY, c, ca,
};
use crate::workers;
use gpui::{Context, div, prelude::*, px};
use ocu_core::analyzer::{DirNode, DiskTree};
use ocu_core::executor::ExecutionMode;

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();

    // Quick root selector pills
    #[cfg(target_os = "macos")]
    let roots = [
        (locale.root_label(RootKey::Caches), state.home.join("Library/Caches")),
        (locale.root_label(RootKey::Developer), state.home.join("Library/Developer")),
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(target_os = "linux")]
    let roots = [
        (locale.root_label(RootKey::Caches), state.home.join(".cache")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Home), state.home.clone()),
    ];
    #[cfg(windows)]
    let roots = [
        (locale.root_label(RootKey::Caches), state.home.join("AppData/Local/Temp")),
        (locale.root_label(RootKey::Developer), state.home.join(".cargo")),
        (locale.root_label(RootKey::Downloads), state.home.join("Downloads")),
        (locale.root_label(RootKey::Home), state.home.clone()),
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

    // View mode segmented toggle (`Split | Bubbles | List`)
    let mut mode_bar = div()
        .flex()
        .items_center()
        .bg(c(BG_INPUT))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .rounded_md()
        .p(px(2.))
        .gap(px(2.));
    for (i, &mode) in SpaceViewMode::ALL.iter().enumerate() {
        let active = state.space_view_mode == mode;
        mode_bar = mode_bar.child(
            div()
                .id(("space-mode", i))
                .px_2p5()
                .py(px(4.))
                .rounded(px(4.))
                .text_xs()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .cursor_pointer()
                .bg(if active {
                    theme::gradient_bg(120., GRAD_SPACE_LENS.0, GRAD_SPACE_LENS.1)
                } else {
                    ca(0).into()
                })
                .text_color(if active {
                    gpui::white()
                } else {
                    c(TEXT_SECONDARY)
                })
                .on_click(cx.listener(move |this, _, _, cx| {
                    this.state.space_view_mode = mode;
                    cx.notify();
                }))
                .child(locale.space_view_mode(mode)),
        );
    }

    let scan_btn = if state.busy {
        theme::gradient_button(
            "space-analyzing",
            t.space_analyzing,
            GRAD_SPACE_LENS.0,
            GRAD_SPACE_LENS.1,
            false,
        )
    } else {
        theme::gradient_button(
            "space-scan",
            t.space_analyze,
            GRAD_SPACE_LENS.0,
            GRAD_SPACE_LENS.1,
            true,
        )
        .on_click(cx.listener(|this, _, _, cx| {
            this.trigger_analyze_disk(cx);
        }))
    };

    let top_row = div()
        .flex()
        .flex_wrap()
        .items_center()
        .justify_between()
        .gap_2()
        .child(root_bar)
        .child(div().flex().items_center().gap_2().child(mode_bar).child(scan_btn));

    // Breadcrumb trail + Up button
    let crumbs = state.space_breadcrumbs();
    let can_go_up = crumbs.len() > 1;
    let mut crumb_row = div()
        .flex()
        .items_center()
        .flex_wrap()
        .gap_1p5()
        .child(if can_go_up {
            theme::button("space-up", t.space_up, ButtonVariant::Secondary).on_click(cx.listener(
                |this, _, _, cx| {
                    this.state.navigate_space_up();
                    cx.notify();
                },
            ))
        } else {
            theme::button("space-up", t.space_up, ButtonVariant::Disabled)
        });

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

        let header = theme::glass_card()
            .px_4()
            .py_2()
            .flex()
            .items_center()
            .justify_between()
            .gap_3()
            .child(
                div()
                    .min_w_0()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TEXT_PRIMARY))
                    .truncate()
                    .child(display_path(&tree.full_path(cur_node.id), Some(&state.home))),
            )
            .child(
                div()
                    .flex_none()
                    .text_xs()
                    .text_color(c(TEXT_SECONDARY))
                    .child(locale.fmt_space_header_meta(
                        &format_bytes(cur_node.alloc_bytes),
                        cur_node.file_count,
                        cur_node.dir_count,
                        tree.elapsed_ms,
                    )),
            );

        let view_area = if kids.is_empty() {
            theme::empty_state(t.space_no_subdirs_t, t.space_no_subdirs_s, None).into_any_element()
        } else {
            match state.space_view_mode {
                SpaceViewMode::Split => div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .gap_3()
                    .child(render_bubble_canvas(locale, tree, &kids, 420., 460., cx))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .flex()
                            .flex_col()
                            .child(render_dir_list(
                                app,
                                tree,
                                &kids,
                                max_bytes,
                                parent_total,
                                true,
                                cx,
                            )),
                    )
                    .into_any_element(),
                SpaceViewMode::Bubbles => div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .items_center()
                    .justify_center()
                    .child(render_bubble_canvas(locale, tree, &kids, 740., 460., cx))
                    .into_any_element(),
                SpaceViewMode::List => div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_col()
                    .child(render_dir_list(
                        app,
                        tree,
                        &kids,
                        max_bytes,
                        parent_total,
                        false,
                        cx,
                    ))
                    .into_any_element(),
            }
        };

        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap_2p5()
            .child(header)
            .child(view_area)
            .into_any_element()
    } else if state.busy {
        theme::empty_state(t.space_loading_t, t.space_loading_s, None).into_any_element()
    } else {
        theme::empty_state(
            t.space_idle_t,
            t.space_idle_s,
            Some(
                theme::gradient_button(
                    "space-empty-go",
                    t.space_analyze_selected,
                    GRAD_SPACE_LENS.0,
                    GRAD_SPACE_LENS.1,
                    true,
                )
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
        .gap_2p5()
        .child(top_row)
        .child(crumb_row)
        .child(body)
}

fn bubble_gradient(share: f32) -> (u32, u32) {
    if share >= 0.35 {
        (0xf43f5e, 0xec4899) // Coral → Pink
    } else if share >= 0.15 {
        (0xf59e0b, 0xf97316) // Amber → Orange
    } else if share >= 0.05 {
        (0x38bdf8, 0x2563eb) // Sky → Blue
    } else {
        (0x8b5cf6, 0x6366f1) // Violet → Indigo
    }
}

fn format_bubble_size(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    const TIB: f64 = GIB * 1024.0;

    let b = bytes as f64;
    if bytes < 1024 {
        format!("{bytes}B")
    } else if b < MIB {
        format!("{:.0}K", b / KIB)
    } else if b < GIB {
        let m = b / MIB;
        if m >= 100.0 {
            format!("{m:.0}M")
        } else {
            format!("{m:.1}M")
        }
    } else if b < TIB {
        format!("{:.1}G", b / GIB)
    } else {
        format!("{:.1}T", b / TIB)
    }
}

fn render_bubble_canvas(
    locale: Locale,
    tree: &DiskTree,
    kids: &[&DirNode],
    width: f32,
    height: f32,
    cx: &mut Context<CleanUpApp>,
) -> gpui::Div {
    const INSET: f32 = 8.0;
    let items: Vec<(u32, u64)> = kids.iter().map(|n| (n.id, n.alloc_bytes)).collect();
    let max_bubbles = if width >= 600. { 18 } else { 14 };
    let placed = bubble_layout::pack_bubbles(
        &items,
        (width - 2.0 * INSET).max(1.0),
        (height - 2.0 * INSET).max(1.0),
        max_bubbles,
    );

    let mut canvas = div()
        .relative()
        .flex_none()
        .w(px(width))
        .h(px(height))
        .rounded_xl()
        .overflow_hidden()
        .bg(theme::gradient_bg(155., 0x101424, 0x0b0d17))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .shadow(theme::soft_shadow());

    // Subtle concentric orbital guide rings behind bubbles
    let ring_size = width.min(height) * 0.72;
    canvas = canvas.child(
        div()
            .absolute()
            .left(px((width - ring_size) * 0.5))
            .top(px((height - ring_size) * 0.5))
            .w(px(ring_size))
            .h(px(ring_size))
            .rounded_full()
            .border_1()
            .border_color(gpui::white().opacity(0.05)),
    );

    for b in placed {
        let Some(node) = tree.node(b.node_id) else {
            continue;
        };
        let (start, end) = bubble_gradient(b.share);
        let d = (b.radius * 2.0).max(18.0);
        let left = b.cx - b.radius + INSET;
        let top = b.cy - b.radius + INSET;
        let node_id = b.node_id;

        let max_chars = (((b.radius * 2.0 - 20.0) / 6.2).floor() as usize).clamp(4, 16);
        let short_name = if node.name.chars().count() > max_chars {
            let prefix: String = node.name.chars().take(max_chars.saturating_sub(1)).collect();
            format!("{prefix}…")
        } else {
            node.name.clone()
        };
        let compact_size = format_bubble_size(b.alloc_bytes);

        let mut bubble = div()
            .id(("bubble", node_id as usize))
            .absolute()
            .left(px(left))
            .top(px(top))
            .w(px(d))
            .h(px(d))
            .rounded_full()
            .bg(theme::gradient_bg_alpha(135., start, end, 0.88, 0.72))
            .border_1()
            .border_color(gpui::white().opacity(0.32))
            .shadow(theme::glow_shadow(start))
            .cursor_pointer()
            .hover(|s| {
                s.border_color(gpui::white().opacity(0.75))
                    .opacity(0.96)
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.navigate_space_to(node_id);
                cx.notify();
            }))
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .overflow_hidden()
            .px_1();

        if b.radius >= 38.0 {
            bubble = bubble
                .child(
                    div()
                        .text_xs()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(gpui::white())
                        .whitespace_nowrap()
                        .child(short_name),
                )
                .child(
                    div()
                        .text_xs()
                        .text_color(gpui::white().opacity(0.88))
                        .whitespace_nowrap()
                        .child(compact_size),
                );
        } else if b.radius >= 24.0 {
            bubble = bubble.child(
                div()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(gpui::white())
                    .whitespace_nowrap()
                    .child(compact_size),
            );
        }

        canvas = canvas.child(bubble);
    }

    canvas = canvas.child(
        div()
            .absolute()
            .left(px(12.))
            .bottom(px(10.))
            .text_xs()
            .text_color(c(TEXT_MUTED))
            .child(locale.t().space_bubble_hint),
    );

    canvas
}

fn render_dir_list(
    app: &CleanUpApp,
    tree: &DiskTree,
    kids: &[&DirNode],
    max_bytes: u64,
    parent_total: u64,
    compact: bool,
    cx: &mut Context<CleanUpApp>,
) -> gpui::Stateful<gpui::Div> {
    let state = &app.state;
    let locale = state.locale;
    let t = locale.t();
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
        let (bar_s, bar_e) = if pct >= 35.0 {
            (TIER_RISKY, 0xec4899)
        } else if pct >= 15.0 {
            (TIER_MOD, 0xf97316)
        } else {
            GRAD_SPACE_LENS
        };
        let selected = state.space_selected_node == Some(node_id);
        let full_path = tree.full_path(node_id);
        let is_perm = state.delete_mode == ExecutionMode::Permanent;
        let (del_label, del_variant) = if is_perm {
            (t.common_delete, ButtonVariant::Danger)
        } else {
            (t.common_trash, ButtonVariant::Secondary)
        };

        let rev_path = full_path.clone();
        let row_actions = div()
            .flex()
            .items_center()
            .gap_1p5()
            .flex_none()
            .child(
                theme::button(
                    ("space-rev", node_id as usize),
                    t.common_reveal,
                    ButtonVariant::Secondary,
                )
                .on_click(cx.listener(move |this, _, _, cx| {
                    cx.stop_propagation();
                    if let Err(err) = workers::reveal_in_finder(&rev_path) {
                        this.state.error_banner = Some(err);
                        cx.notify();
                    }
                })),
            )
            .child(
                theme::button(("space-del", node_id as usize), del_label, del_variant).on_click(
                    cx.listener(move |this, _, _, cx| {
                        cx.stop_propagation();
                        if let Err(err) = this
                            .state
                            .stage_trash_space_lens_dir_confirmation(node_id)
                        {
                            this.state.error_banner = Some(err.to_string());
                        }
                        cx.notify();
                    }),
                ),
            );

        let row = div()
            .id(("space-node", node_id as usize))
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
                c(GRAD_SPACE_LENS.0).opacity(0.6)
            } else {
                ca(BORDER_SUBTLE)
            })
            .hover(|s| s.bg(c(BG_CARD_HOVER)))
            .cursor_pointer()
            .on_click(cx.listener(move |this, _, _, cx| {
                this.state.navigate_space_to(node_id);
                cx.notify();
            }));

        let styled_row = if compact {
            row.flex()
                .flex_col()
                .gap_1p5()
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
                                .flex_1()
                                .min_w_0()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .truncate()
                                .child(format!("{}/", node.name)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .font_weight(gpui::FontWeight::BOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .whitespace_nowrap()
                                .child(format_bytes(node.alloc_bytes)),
                        )
                        .child(row_actions),
                )
                .child(
                    div()
                        .w_full()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap_2p5()
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(theme::gradient_bar(ratio_max, bar_s, bar_e, 5.)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_xs()
                                .text_color(c(TEXT_MUTED))
                                .whitespace_nowrap()
                                .child(format!(
                                    "{} • {} • {:.1}%",
                                    locale.fmt_files(node.file_count),
                                    locale.fmt_dirs(node.dir_count),
                                    pct
                                )),
                        ),
                )
        } else {
            row.flex()
                .items_center()
                .gap_3()
                .child(
                    div()
                        .w(px(80.))
                        .flex_none()
                        .text_xs()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .whitespace_nowrap()
                        .child(format_bytes(node.alloc_bytes)),
                )
                .child(
                    div()
                        .w(px(48.))
                        .flex_none()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .whitespace_nowrap()
                        .child(format!("{pct:>4.1}%")),
                )
                .child(
                    div()
                        .w(px(140.))
                        .flex_none()
                        .child(theme::gradient_bar(ratio_max, bar_s, bar_e, 8.)),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .text_color(c(TEXT_PRIMARY))
                                .child(format!("{}/", node.name)),
                        )
                        .child(
                            div()
                                .w_full()
                                .text_xs()
                                .text_color(c(TEXT_MUTED))
                                .child(format!(
                                    "{} • {}",
                                    locale.fmt_files(node.file_count),
                                    locale.fmt_dirs(node.dir_count)
                                )),
                        ),
                )
                .child(row_actions)
        };

        scroll = scroll.child(styled_row);
    }

    scroll
}
