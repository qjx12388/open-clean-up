//! View 7: Restore & Safety — Audit Journal (`RENAME_EXCL`), APFS Disk Capacity bar, and Doctor.

use crate::app::CleanUpApp;
use crate::state::{display_path, format_bytes, format_plural, format_timestamp};
use crate::theme::{
    self, ACCENT_BLUE, BG_CARD_HOVER, BG_CARD_SELECTED, BG_INPUT, BORDER_SUBTLE, ButtonVariant,
    GRAD_RESTORE_SAFETY, GRAD_SPACE_LENS, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, TIER_MOD,
    TIER_MOD_SOFT, TIER_RISKY, TIER_RISKY_SOFT, TIER_SAFE, TIER_SAFE_SOFT, c, ca,
};
use gpui::{Context, div, prelude::*, px};

pub fn render(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> impl IntoElement {
    let audit_card = render_audit_restore_card(app, cx);
    let doctor_card = render_doctor_card(app, cx);

    div()
        .id("restore-safety-scroll")
        .flex_1()
        .min_h_0()
        .overflow_y_scroll()
        .flex()
        .flex_col()
        .gap_3()
        .child(audit_card)
        .child(doctor_card)
}

fn render_audit_restore_card(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let selected_tx_id = state.selected_tx.clone();
    let can_restore = !state.busy
        && selected_tx_id.as_deref().is_some_and(|id| {
            state
                .transactions
                .iter()
                .any(|t| t.tx_id == id && t.restorable_count > 0)
        });

    let header = div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .flex()
                .flex_col()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .child("Audit Journal & Safe Restore"),
                )
                .child(
                    div()
                        .w_full()
                        .text_xs()
                        .text_color(c(TEXT_MUTED))
                        .child("Restores trashed items atomically via RENAME_EXCL (never overwrites existing files)."),
                ),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap_2()
                .child(
                    theme::button("tx-refresh", "Refresh", ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.trigger_load_transactions(cx);
                        }),
                    ),
                )
                .child(if can_restore {
                    let tx_id = selected_tx_id.clone().unwrap_or_default();
                    theme::gradient_button(
                        "tx-restore",
                        "Restore Transaction",
                        GRAD_RESTORE_SAFETY.0,
                        GRAD_RESTORE_SAFETY.1,
                        true,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| {
                        if let Err(err) = this
                            .state
                            .stage_restore_transaction_confirmation(tx_id.clone())
                        {
                            this.state.error_banner = Some(err.to_string());
                        }
                        cx.notify();
                    }))
                } else {
                    theme::gradient_button(
                        "tx-restore",
                        "Restore Transaction",
                        GRAD_RESTORE_SAFETY.0,
                        GRAD_RESTORE_SAFETY.1,
                        false,
                    )
                }),
        );

    let tx_list = if state.transactions.is_empty() {
        div()
            .p_4()
            .rounded_md()
            .bg(c(BG_INPUT))
            .text_xs()
            .text_color(c(TEXT_SECONDARY))
            .child("No audit transactions recorded yet. Move-to-Trash operations log JSONL records here.")
            .into_any_element()
    } else {
        let mut rows = div().flex().flex_col().gap_1();
        for (idx, tx) in state.transactions.iter().enumerate() {
            let is_sel = state.selected_tx.as_deref() == Some(tx.tx_id.as_str());
            let tx_id = tx.tx_id.clone();
            rows = rows.child(
                div()
                    .id(("tx-row", idx))
                    .px_3()
                    .py_2()
                    .rounded_md()
                    .bg(if is_sel {
                        c(BG_CARD_SELECTED)
                    } else {
                        c(BG_INPUT)
                    })
                    .border_1()
                    .border_color(if is_sel {
                        c(GRAD_RESTORE_SAFETY.0).opacity(0.6)
                    } else {
                        ca(BORDER_SUBTLE)
                    })
                    .hover(|s| s.bg(c(BG_CARD_HOVER)))
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.trigger_load_tx_records(tx_id.clone(), cx);
                    }))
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
                                    .child(tx.tx_id.clone()),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_MUTED))
                                    .child(format!(
                                        "{}  •  {}  •  {} ok / {} fail",
                                        format_timestamp(tx.ts_unix_secs),
                                        tx.mode,
                                        tx.succeeded,
                                        tx.failed
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .flex_none()
                            .child(theme::pill_badge(
                                format!("{} restorable", tx.restorable_count),
                                if tx.restorable_count > 0 {
                                    c(TIER_SAFE)
                                } else {
                                    c(TEXT_MUTED)
                                },
                                if tx.restorable_count > 0 {
                                    ca(TIER_SAFE_SOFT)
                                } else {
                                    ca(0x64748b2b)
                                },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child(format_bytes(tx.reclaimed_alloc_bytes)),
                            ),
                    ),
            );
        }
        rows.into_any_element()
    };

    let mut card = theme::glass_card()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(header)
        .child(tx_list);

    if !state.selected_tx_records.is_empty() {
        let mut preview = div()
            .p_2p5()
            .rounded_md()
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
                    .child(format!(
                        "Records preview ({} total)",
                        state.selected_tx_records.len()
                    )),
            );
        for rec in state.selected_tx_records.iter().take(12) {
            preview = preview.child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .text_xs()
                            .text_color(c(TEXT_SECONDARY))
                            .truncate()
                            .child(format!(
                                "[{}] {}",
                                rec.outcome,
                                display_path(&rec.original_path, Some(&state.home))
                            )),
                    )
                    .child(
                        div()
                            .flex_none()
                            .text_xs()
                            .text_color(c(TEXT_MUTED))
                            .child(format_bytes(rec.alloc_bytes)),
                    ),
            );
        }
        if state.selected_tx_records.len() > 12 {
            preview = preview.child(
                div()
                    .text_xs()
                    .text_color(c(TEXT_MUTED))
                    .child(format!(
                        "… and {} more",
                        format_plural(
                            (state.selected_tx_records.len() - 12) as u64,
                            "record",
                            "records"
                        )
                    )),
            );
        }
        card = card.child(preview);
    }

    card
}

fn render_doctor_card(app: &CleanUpApp, cx: &mut Context<CleanUpApp>) -> gpui::Div {
    let state = &app.state;
    let disk_stats = state.disk_usage_stats();

    let mut card = theme::glass_card()
        .p_4()
        .flex()
        .flex_col()
        .gap_3()
        .child(
            div()
                .flex()
                .items_center()
                .justify_between()
                .child(
                    div()
                        .text_sm()
                        .font_weight(gpui::FontWeight::BOLD)
                        .text_color(c(TEXT_PRIMARY))
                        .child("System Health & APFS Storage"),
                )
                .child(
                    theme::button("doc-run", "Re-run Doctor", ButtonVariant::Secondary).on_click(
                        cx.listener(|this, _, _, cx| {
                            this.trigger_run_doctor(cx);
                        }),
                    ),
                ),
        );

    if let Some(doc) = &state.doctor_report {
        let fda_badge = if doc.fda_granted {
            theme::pill_badge("FDA GRANTED", c(TIER_SAFE), ca(TIER_SAFE_SOFT))
        } else {
            theme::pill_badge("FDA LIMITED", c(TIER_MOD), ca(TIER_MOD_SOFT))
        };
        let sip_badge = match doc.sip_enabled {
            Some(true) => theme::pill_badge("SIP ON", c(TIER_SAFE), ca(TIER_SAFE_SOFT)),
            Some(false) => theme::pill_badge("SIP OFF", c(TIER_RISKY), ca(TIER_RISKY_SOFT)),
            None => theme::pill_badge("SIP ?", c(TEXT_MUTED), ca(0x64748b2b)),
        };

        card = card.child(div().flex().items_center().gap_2().child(sip_badge).child(fda_badge));

        // Segmented APFS Disk Capacity bar (`Used / Purgeable / Strict Free / Total`)
        if let Some((used, strict_free, total, _)) = disk_stats {
            let purgeable = doc
                .important_available_bytes
                .unwrap_or(strict_free)
                .saturating_sub(strict_free);
            let true_used = used.saturating_sub(purgeable);
            let used_ratio = (true_used as f32 / total as f32).clamp(0.0, 1.0);
            let purge_ratio = (purgeable as f32 / total as f32).clamp(0.0, 1.0 - used_ratio);
            let free_ratio = (1.0 - used_ratio - purge_ratio).max(0.0);

            card = card.child(
                div()
                    .p_3()
                    .rounded_lg()
                    .bg(c(BG_INPUT))
                    .border_1()
                    .border_color(ca(BORDER_SUBTLE))
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .justify_between()
                            .child(
                                div()
                                    .text_xs()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .text_color(c(TEXT_PRIMARY))
                                    .child("APFS Disk Capacity"),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(c(TEXT_SECONDARY))
                                    .child(format!("{} total", format_bytes(total))),
                            ),
                    )
                    .child(
                        div()
                            .w_full()
                            .h(px(12.))
                            .rounded_full()
                            .bg(c(BG_CARD_SELECTED))
                            .border_1()
                            .border_color(ca(BORDER_SUBTLE))
                            .overflow_hidden()
                            .flex()
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(used_ratio))
                                    .bg(theme::gradient_bg(90., GRAD_SPACE_LENS.0, ACCENT_BLUE)),
                            )
                            .when(purge_ratio > 0.002, |el| {
                                el.child(
                                    div()
                                        .h_full()
                                        .w(gpui::relative(purge_ratio))
                                        .bg(c(TIER_MOD)),
                                )
                            })
                            .child(
                                div()
                                    .h_full()
                                    .w(gpui::relative(free_ratio))
                                    .bg(c(TIER_SAFE).opacity(0.28)),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_4()
                            .child(legend_dot(
                                c(GRAD_SPACE_LENS.0),
                                format!("Used: {}", format_bytes(true_used)),
                            ))
                            .child(legend_dot(
                                c(TIER_MOD),
                                format!("Purgeable: {}", format_bytes(purgeable)),
                            ))
                            .child(legend_dot(
                                c(TIER_SAFE),
                                format!("Strict Free: {}", format_bytes(strict_free)),
                            )),
                    ),
            );
        }

        card = card
            .child(
                div()
                    .flex()
                    .gap_6()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(kv_row("macOS", doc.macos_version.clone()))
                            .child(kv_row("Architecture", doc.arch.clone()))
                            .child(kv_row("P-Cores", doc.p_cores.to_string()))
                            .child(kv_row(
                                "RLIMIT_NOFILE",
                                doc.nofile_limit
                                    .map(|n| n.to_string())
                                    .unwrap_or_else(|| "unknown".to_string()),
                            )),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap_1p5()
                            .child(kv_row(
                                "real_dev (SSV / Data)",
                                format!(
                                    "{} / {}",
                                    doc.ssv_real_dev
                                        .map(|d| format!("{d:#x}"))
                                        .unwrap_or_else(|| "—".to_string()),
                                    doc.data_real_dev
                                        .map(|d| format!("{d:#x}"))
                                        .unwrap_or_else(|| "—".to_string()),
                                ),
                            ))
                            .child(kv_row(
                                "Strict Free Space",
                                doc.strict_free_bytes
                                    .map(format_bytes)
                                    .unwrap_or_else(|| "unknown".to_string()),
                            ))
                            .child(kv_row(
                                "Finder Available",
                                doc.important_available_bytes
                                    .map(format_bytes)
                                    .unwrap_or_else(|| "unknown".to_string()),
                            ))
                            .child(kv_row(
                                "Local APFS Snapshots",
                                doc.local_snapshots.len().to_string(),
                            )),
                    ),
            )
            .child(
                div()
                    .mt_1()
                    .text_xs()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .text_color(c(TEXT_SECONDARY))
                    .child("Darwin Kernel Safety Capabilities"),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_1p5()
                    .child(cap_pill("O_RESOLVE_BENEATH", doc.caps.resolve_beneath))
                    .child(cap_pill("O_NOFOLLOW_ANY", doc.caps.nofollow_any))
                    .child(cap_pill("AT_REALDEV", doc.caps.at_realdev))
                    .child(cap_pill(
                        "AT_SYMLINK_NOFOLLOW_ANY",
                        doc.caps.at_symlink_nofollow_any,
                    ))
                    .child(cap_pill("AT_RESOLVE_BENEATH", doc.caps.at_resolve_beneath))
                    .child(cap_pill("AT_NODELETEBUSY", doc.caps.at_nodeletebusy))
                    .child(cap_pill("AT_UNIQUE", doc.caps.at_unique)),
            );

        if !doc.local_snapshots.is_empty() {
            let mut snaps = div()
                .mt_1()
                .p_2()
                .rounded_md()
                .bg(c(BG_INPUT))
                .border_1()
                .border_color(ca(BORDER_SUBTLE))
                .flex()
                .flex_col()
                .gap_0p5();
            for s in doc.local_snapshots.iter().take(6) {
                snaps = snaps.child(div().text_xs().text_color(c(TEXT_MUTED)).child(s.clone()));
            }
            if doc.local_snapshots.len() > 6 {
                snaps = snaps.child(
                    div()
                        .text_xs()
                        .text_color(c(TEXT_SECONDARY))
                        .child(format!(
                            "… and {} more",
                            format_plural(
                                (doc.local_snapshots.len() - 6) as u64,
                                "snapshot",
                                "snapshots"
                            )
                        )),
                );
            }
            card = card.child(snaps);
        }
    } else {
        card = card.child(
            div()
                .w_full()
                .text_xs()
                .text_color(c(TEXT_SECONDARY))
                .child("Running strictly read-only macOS diagnostics…"),
        );
    }

    card
}

fn legend_dot(color: gpui::Hsla, label: String) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .gap_1p5()
        .child(div().w(px(8.)).h(px(8.)).rounded_full().bg(color))
        .child(div().text_xs().text_color(c(TEXT_SECONDARY)).child(label))
}

fn cap_pill(name: &'static str, supported: bool) -> impl IntoElement {
    if supported {
        theme::pill_badge(name, c(TIER_SAFE), ca(TIER_SAFE_SOFT))
    } else {
        theme::pill_badge(name, c(TEXT_MUTED), ca(0x64748b2b))
    }
}

fn kv_row(key: &str, value: String) -> impl IntoElement {
    div()
        .flex()
        .items_center()
        .justify_between()
        .gap_2()
        .child(
            div()
                .flex_none()
                .text_xs()
                .text_color(c(TEXT_MUTED))
                .child(key.to_string()),
        )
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
