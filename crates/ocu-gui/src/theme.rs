//! Native macOS dark theme palette and reusable GPUI UI primitives for `open-clean-up-gui`.

use gpui::{
    AnyElement, Div, Hsla, SharedString, Stateful, div, prelude::*, px, rgb, rgba,
};
use ocu_safety::SafetyTier;

// =============================================================================
// Palette (native macOS dark aesthetic)
// =============================================================================

pub const BG_SIDEBAR: u32 = 0x16181f;
pub const BG_SURFACE: u32 = 0x1c1f28;
pub const BG_CARD: u32 = 0x232734;
pub const BG_CARD_HOVER: u32 = 0x2a2f3f;
pub const BG_CARD_SELECTED: u32 = 0x253249;
pub const BG_INPUT: u32 = 0x141720;
pub const BG_BACKDROP: u32 = 0x090b10cc;

pub const BORDER_SUBTLE: u32 = 0x2f3546;
pub const BORDER_STRONG: u32 = 0x414a63;

pub const TEXT_PRIMARY: u32 = 0xe8ecf4;
pub const TEXT_SECONDARY: u32 = 0x9aa4b8;
pub const TEXT_MUTED: u32 = 0x6b7488;

pub const ACCENT_BLUE: u32 = 0x3b82f6;
pub const ACCENT_BLUE_HOVER: u32 = 0x2563eb;
pub const ACCENT_BLUE_SOFT: u32 = 0x3b82f626;

pub const TIER_SAFE: u32 = 0x10b981;
pub const TIER_SAFE_SOFT: u32 = 0x10b98126;
pub const TIER_MOD: u32 = 0xf59e0b;
pub const TIER_MOD_SOFT: u32 = 0xf59e0b26;
pub const TIER_RISKY: u32 = 0xef4444;
pub const TIER_RISKY_SOFT: u32 = 0xef444426;
pub const TIER_INFO: u32 = 0x64748b;
pub const TIER_INFO_SOFT: u32 = 0x64748b2b;

pub const DANGER_RED: u32 = 0xdc2626;
pub const DANGER_RED_HOVER: u32 = 0xb91c1c;

#[inline]
pub fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

#[inline]
pub fn ca(hex_rgba: u32) -> Hsla {
    rgba(hex_rgba).into()
}

pub fn tier_colors(tier: SafetyTier) -> (Hsla, Hsla, &'static str) {
    match tier {
        SafetyTier::Safe => (c(TIER_SAFE), ca(TIER_SAFE_SOFT), "SAFE"),
        SafetyTier::Moderate => (c(TIER_MOD), ca(TIER_MOD_SOFT), "MOD"),
        SafetyTier::Risky => (c(TIER_RISKY), ca(TIER_RISKY_SOFT), "RISKY"),
        SafetyTier::Manual => (c(TIER_INFO), ca(TIER_INFO_SOFT), "INFO"),
        SafetyTier::Blocked => (c(TEXT_MUTED), ca(TIER_INFO_SOFT), "BLOCK"),
    }
}

// =============================================================================
// Reusable Styled Components
// =============================================================================

/// Elevated rounded surface card with subtle border.
pub fn card() -> Div {
    div()
        .bg(c(BG_CARD))
        .border_1()
        .border_color(c(BORDER_SUBTLE))
        .rounded_lg()
}

/// Compact pill badge with soft tinted background.
pub fn pill_badge(label: impl Into<SharedString>, fg: Hsla, soft_bg: Hsla) -> Div {
    div()
        .flex_none()
        .px_2()
        .py(px(2.))
        .rounded_full()
        .bg(soft_bg)
        .border_1()
        .border_color(fg.opacity(0.35))
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .text_color(fg)
        .child(label.into())
}

/// Safety-tier badge (`SAFE`, `MOD`, `RISKY`, `INFO`, `BLOCK`).
pub fn tier_pill(tier: SafetyTier) -> Div {
    let (fg, bg, label) = tier_colors(tier);
    pill_badge(label, fg, bg)
}

/// Clickable filter chip / segmented pill.
pub fn filter_chip(id: impl Into<gpui::ElementId>, label: impl Into<SharedString>, active: bool) -> Stateful<Div> {
    let base = div()
        .id(id)
        .flex_none()
        .px_2p5()
        .py(px(5.))
        .rounded_md()
        .text_xs()
        .font_weight(if active {
            gpui::FontWeight::SEMIBOLD
        } else {
            gpui::FontWeight::MEDIUM
        })
        .cursor_pointer();
    if active {
        base.bg(c(ACCENT_BLUE))
            .text_color(gpui::white())
            .border_1()
            .border_color(c(ACCENT_BLUE))
    } else {
        base.bg(c(BG_INPUT))
            .text_color(c(TEXT_SECONDARY))
            .border_1()
            .border_color(c(BORDER_SUBTLE))
            .hover(|s| s.bg(c(BG_CARD_HOVER)).text_color(c(TEXT_PRIMARY)))
    }
    .child(label.into())
}

/// Button visual variants.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonVariant {
    Primary,
    Secondary,
    Danger,
    Disabled,
}

/// Styled interactive button (caller attaches `.on_click(...)` when enabled).
pub fn button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    variant: ButtonVariant,
) -> Stateful<Div> {
    let base = div()
        .id(id)
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .px_3()
        .py(px(6.))
        .rounded_md()
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .border_1();

    let styled = match variant {
        ButtonVariant::Primary => base
            .bg(c(ACCENT_BLUE))
            .border_color(c(ACCENT_BLUE))
            .text_color(gpui::white())
            .cursor_pointer()
            .hover(|s| s.bg(c(ACCENT_BLUE_HOVER)).border_color(c(ACCENT_BLUE_HOVER))),
        ButtonVariant::Secondary => base
            .bg(c(BG_CARD))
            .border_color(c(BORDER_STRONG))
            .text_color(c(TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(c(BG_CARD_HOVER))),
        ButtonVariant::Danger => base
            .bg(c(DANGER_RED))
            .border_color(c(DANGER_RED))
            .text_color(gpui::white())
            .cursor_pointer()
            .hover(|s| s.bg(c(DANGER_RED_HOVER)).border_color(c(DANGER_RED_HOVER))),
        ButtonVariant::Disabled => base
            .bg(c(BG_INPUT))
            .border_color(c(BORDER_SUBTLE))
            .text_color(c(TEXT_MUTED))
            .opacity(0.65),
    };

    styled.child(label.into())
}

/// Crisp checkbox indicator square.
pub fn checkbox(checked: bool, disabled: bool) -> Div {
    let base = div()
        .flex_none()
        .w(px(16.))
        .h(px(16.))
        .rounded(px(4.))
        .border_1()
        .flex()
        .items_center()
        .justify_center()
        .text_xs()
        .font_weight(gpui::FontWeight::BOLD);

    if disabled {
        base.bg(c(BG_INPUT))
            .border_color(c(BORDER_SUBTLE))
            .text_color(c(TEXT_MUTED))
            .child("—")
    } else if checked {
        base.bg(c(ACCENT_BLUE))
            .border_color(c(ACCENT_BLUE))
            .text_color(gpui::white())
            .child("✓")
    } else {
        base.bg(c(BG_INPUT)).border_color(c(BORDER_STRONG))
    }
}

/// Proportional horizontal storage bar (`ratio` clamped to `0.0..=1.0`).
pub fn storage_bar(ratio: f32, fill: Hsla, height_px: f32) -> Div {
    let clamped = ratio.clamp(0.0, 1.0);
    div()
        .w_full()
        .h(px(height_px))
        .rounded_full()
        .bg(c(BG_INPUT))
        .border_1()
        .border_color(c(BORDER_SUBTLE))
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui::relative(clamped))
                .rounded_full()
                .bg(fill),
        )
}

/// Centered empty/loading state card inside content panes.
pub fn empty_state(title: impl Into<SharedString>, detail: impl Into<SharedString>, action: Option<AnyElement>) -> Div {
    let mut inner = card()
        .w_full()
        .max_w(px(420.))
        .min_w_0()
        .p_6()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_2()
        .child(
            div()
                .w_full()
                .text_center()
                .text_sm()
                .font_weight(gpui::FontWeight::SEMIBOLD)
                .text_color(c(TEXT_PRIMARY))
                .child(title.into()),
        )
        .child(
            div()
                .w_full()
                .text_center()
                .text_xs()
                .text_color(c(TEXT_SECONDARY))
                .child(detail.into()),
        );
    if let Some(el) = action {
        inner = inner.child(div().mt_2().child(el));
    }
    div()
        .flex_1()
        .size_full()
        .w_full()
        .min_w_0()
        .flex()
        .items_center()
        .justify_center()
        .p_4()
        .child(inner)
}
