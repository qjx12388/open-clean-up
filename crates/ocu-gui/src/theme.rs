//! CleanMyMac-inspired Deep Cosmic Obsidian palette and reusable GPUI `0.2.2` UI primitives.

use crate::i18n::Locale;
use crate::state::NavSection;
use gpui::{
    AnyElement, Background, BoxShadow, Div, Hsla, SharedString, Stateful, div, linear_color_stop,
    linear_gradient, point, prelude::*, px, rgb, rgba,
};
use ocu_safety::SafetyTier;

// =============================================================================
// Deep Cosmic Obsidian Palette
// =============================================================================

pub const BG_SIDEBAR_TOP: u32 = 0x131624;
pub const BG_SIDEBAR_BOT: u32 = 0x0d0f18;
pub const BG_SURFACE_TOP: u32 = 0x181b2a;
pub const BG_SURFACE_BOT: u32 = 0x11131e;

pub const BG_CARD: u32 = 0x1d2133;
pub const BG_CARD_HOVER: u32 = 0x252a40;
pub const BG_CARD_SELECTED: u32 = 0x24314f;
pub const BG_INPUT: u32 = 0x121522;
pub const BG_BACKDROP: u32 = 0x060810d4;

// Specular hairline borders (white with subtle alpha)
pub const BORDER_SUBTLE: u32 = 0xffffff14;
pub const BORDER_STRONG: u32 = 0xffffff24;

pub const TEXT_PRIMARY: u32 = 0xf1f5ff;
pub const TEXT_SECONDARY: u32 = 0xa8b2cc;
pub const TEXT_MUTED: u32 = 0x707b96;

pub const ACCENT_BLUE: u32 = 0x3b82f6;
pub const ACCENT_BLUE_HOVER: u32 = 0x2563eb;
pub const ACCENT_BLUE_SOFT: u32 = 0x3b82f626;

pub const TIER_SAFE: u32 = 0x10b981;
pub const TIER_SAFE_SOFT: u32 = 0x10b98124;
pub const TIER_MOD: u32 = 0xf59e0b;
pub const TIER_MOD_SOFT: u32 = 0xf59e0b24;
pub const TIER_RISKY: u32 = 0xf43f5e;
pub const TIER_RISKY_SOFT: u32 = 0xf43f5e24;
pub const TIER_INFO: u32 = 0x64748b;
pub const TIER_INFO_SOFT: u32 = 0x64748b2b;

pub const DANGER_RED: u32 = 0xe11d48;
pub const DANGER_RED_HOVER: u32 = 0xbe123c;

// 7 jewel-toned module gradient pairs (start, end)
pub const GRAD_SMART_CARE: (u32, u32) = (0xec4899, 0x8b5cf6); // Pink → Violet
pub const GRAD_CLEANUP: (u32, u32) = (0x10b981, 0x06b6d4); // Emerald → Cyan
pub const GRAD_PERFORMANCE: (u32, u32) = (0x6366f1, 0x3b82f6); // Indigo → Electric Blue
pub const GRAD_APPLICATIONS: (u32, u32) = (0xf59e0b, 0xf97316); // Amber → Coral
pub const GRAD_MY_CLUTTER: (u32, u32) = (0xa855f7, 0xec4899); // Violet → Fuchsia
pub const GRAD_SPACE_LENS: (u32, u32) = (0x38bdf8, 0x2563eb); // Sky Cyan → Blue
pub const GRAD_RESTORE_SAFETY: (u32, u32) = (0x10b981, 0x34d399); // Emerald → Mint

#[inline]
pub fn c(hex: u32) -> Hsla {
    rgb(hex).into()
}

#[inline]
pub fn ca(hex_rgba: u32) -> Hsla {
    rgba(hex_rgba).into()
}

/// Linear gradient background helper (`angle` in degrees; `0.` = top, `180.` = top→bottom).
#[inline]
pub fn gradient_bg(angle: f32, start: u32, end: u32) -> Background {
    linear_gradient(
        angle,
        linear_color_stop(c(start), 0.0),
        linear_color_stop(c(end), 1.0),
    )
}

/// Tinted translucent linear gradient background (`alpha` applied to both stops).
#[inline]
pub fn gradient_bg_alpha(angle: f32, start: u32, end: u32, start_alpha: f32, end_alpha: f32) -> Background {
    linear_gradient(
        angle,
        linear_color_stop(c(start).opacity(start_alpha), 0.0),
        linear_color_stop(c(end).opacity(end_alpha), 1.0),
    )
}

/// Ambient depth shadow for glass surfaces and floating tiles.
#[inline]
pub fn soft_shadow() -> Vec<BoxShadow> {
    vec![BoxShadow {
        color: ca(0x03050a70),
        offset: point(px(0.), px(6.)),
        blur_radius: px(18.),
        spread_radius: px(0.),
    }]
}

/// Subtle luminous halo tinted by `hex` for hero orbs, active CTAs, and storage bubbles.
#[inline]
pub fn glow_shadow(hex: u32) -> Vec<BoxShadow> {
    vec![
        BoxShadow {
            color: c(hex).opacity(0.32),
            offset: point(px(0.), px(4.)),
            blur_radius: px(20.),
            spread_radius: px(0.),
        },
        BoxShadow {
            color: ca(0x04060d66),
            offset: point(px(0.), px(2.)),
            blur_radius: px(8.),
            spread_radius: px(0.),
        },
    ]
}

/// Canonical jewel gradient pair for a sidebar module.
pub const fn module_gradient(section: NavSection) -> (u32, u32) {
    match section {
        NavSection::SmartCare => GRAD_SMART_CARE,
        NavSection::Cleanup => GRAD_CLEANUP,
        NavSection::Performance => GRAD_PERFORMANCE,
        NavSection::Applications => GRAD_APPLICATIONS,
        NavSection::MyClutter => GRAD_MY_CLUTTER,
        NavSection::SpaceLens => GRAD_SPACE_LENS,
        NavSection::RestoreSafety => GRAD_RESTORE_SAFETY,
    }
}

/// Crisp SF-safe geometric symbol for each module.
pub const fn module_symbol(section: NavSection) -> &'static str {
    match section {
        NavSection::SmartCare => "✦",
        NavSection::Cleanup => "◎",
        NavSection::Performance => "⚡",
        NavSection::Applications => "❖",
        NavSection::MyClutter => "◈",
        NavSection::SpaceLens => "◉",
        NavSection::RestoreSafety => "✓",
    }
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

/// Elevated rounded surface card with hairline specular border.
pub fn card() -> Div {
    div()
        .bg(c(BG_CARD))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .rounded_lg()
}

/// Elevated glass-style cosmic card with `rounded_xl`, hairline border, and soft shadow.
pub fn glass_card() -> Div {
    div()
        .bg(c(BG_CARD))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .rounded_xl()
        .shadow(soft_shadow())
}

/// Jewel-gradient rounded module icon badge containing a crisp geometric glyph.
pub fn module_icon(glyph: &'static str, start: u32, end: u32, size_px: f32) -> Div {
    let radius = (size_px * 0.28).clamp(5., 12.);
    div()
        .flex_none()
        .w(px(size_px))
        .h(px(size_px))
        .rounded(px(radius))
        .bg(gradient_bg(135., start, end))
        .border_1()
        .border_color(gpui::white().opacity(0.24))
        .flex()
        .items_center()
        .justify_center()
        .text_color(gpui::white())
        .font_weight(gpui::FontWeight::BOLD)
        .text_size(px((size_px * 0.48).max(10.)))
        .child(glyph)
}

/// Layered concentric glowing orb used in the Smart Care hero and mini brand mark.
pub fn smart_care_orb(
    size_px: f32,
    scanning: bool,
    start: u32,
    end: u32,
    center_title: impl Into<SharedString>,
    center_sub: impl Into<SharedString>,
) -> Div {
    let mid_size = (size_px * 0.78).max(20.);
    let core_size = (size_px * 0.58).max(14.);
    let title: SharedString = center_title.into();
    let sub: SharedString = center_sub.into();
    let show_text = size_px >= 72.;

    let mut core = div()
        .w(px(core_size))
        .h(px(core_size))
        .rounded_full()
        .bg(gradient_bg(135., start, end))
        .border_1()
        .border_color(gpui::white().opacity(if scanning { 0.55 } else { 0.38 }))
        .shadow(glow_shadow(if scanning { start } else { end }))
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap_0p5();

    if show_text {
        core = core
            .child(
                div()
                    .w_full()
                    .text_center()
                    .text_size(px((size_px * 0.16).clamp(13., 22.)))
                    .font_weight(gpui::FontWeight::BOLD)
                    .text_color(gpui::white())
                    .child(title),
            )
            .when(!sub.is_empty(), |el| {
                el.child(
                    div()
                        .w_full()
                        .text_center()
                        .text_xs()
                        .font_weight(gpui::FontWeight::MEDIUM)
                        .text_color(gpui::white().opacity(0.88))
                        .child(sub),
                )
            });
    } else {
        core = core.child(
            div()
                .text_size(px((size_px * 0.44).max(9.)))
                .text_color(gpui::white())
                .child("✦"),
        );
    }

    let middle = div()
        .w(px(mid_size))
        .h(px(mid_size))
        .rounded_full()
        .bg(gradient_bg_alpha(
            135.,
            start,
            end,
            if scanning { 0.36 } else { 0.24 },
            if scanning { 0.28 } else { 0.16 },
        ))
        .border_1()
        .border_color(gpui::white().opacity(if scanning { 0.28 } else { 0.16 }))
        .flex()
        .items_center()
        .justify_center()
        .child(core);

    div()
        .flex_none()
        .w(px(size_px))
        .h(px(size_px))
        .rounded_full()
        .bg(gradient_bg_alpha(
            135.,
            start,
            end,
            if scanning { 0.20 } else { 0.12 },
            if scanning { 0.14 } else { 0.08 },
        ))
        .border_1()
        .border_color(c(start).opacity(if scanning { 0.45 } else { 0.24 }))
        .shadow(glow_shadow(start))
        .flex()
        .items_center()
        .justify_center()
        .child(middle)
}

/// Glowing jewel-gradient pill CTA button.
pub fn gradient_button(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    start: u32,
    end: u32,
    enabled: bool,
) -> Stateful<Div> {
    let base = div()
        .id(id)
        .flex_none()
        .flex()
        .items_center()
        .justify_center()
        .px_4()
        .py(px(7.))
        .rounded_full()
        .text_xs()
        .font_weight(gpui::FontWeight::SEMIBOLD)
        .border_1();

    if enabled {
        base.bg(gradient_bg(120., start, end))
            .border_color(gpui::white().opacity(0.28))
            .text_color(gpui::white())
            .shadow(glow_shadow(start))
            .cursor_pointer()
            .hover(|s| s.opacity(0.92).border_color(gpui::white().opacity(0.45)))
    } else {
        base.bg(c(BG_INPUT))
            .border_color(ca(BORDER_SUBTLE))
            .text_color(c(TEXT_MUTED))
            .opacity(0.65)
    }
    .child(label.into())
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

/// Localized safety-tier badge reusing [`tier_colors`].
pub fn tier_pill_i18n(tier: SafetyTier, locale: Locale) -> Div {
    let (fg, bg, _) = tier_colors(tier);
    pill_badge(locale.tier_badge(tier), fg, bg)
}

/// Clickable filter chip / segmented pill.
pub fn filter_chip(
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    active: bool,
) -> Stateful<Div> {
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
        base.bg(gradient_bg(120., GRAD_PERFORMANCE.0, GRAD_PERFORMANCE.1))
            .text_color(gpui::white())
            .border_1()
            .border_color(gpui::white().opacity(0.24))
    } else {
        base.bg(c(BG_INPUT))
            .text_color(c(TEXT_SECONDARY))
            .border_1()
            .border_color(ca(BORDER_SUBTLE))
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
            .bg(gradient_bg(120., GRAD_PERFORMANCE.0, GRAD_PERFORMANCE.1))
            .border_color(gpui::white().opacity(0.22))
            .text_color(gpui::white())
            .cursor_pointer()
            .hover(|s| s.opacity(0.92)),
        ButtonVariant::Secondary => base
            .bg(c(BG_CARD))
            .border_color(ca(BORDER_STRONG))
            .text_color(c(TEXT_PRIMARY))
            .cursor_pointer()
            .hover(|s| s.bg(c(BG_CARD_HOVER))),
        ButtonVariant::Danger => base
            .bg(c(DANGER_RED))
            .border_color(gpui::white().opacity(0.18))
            .text_color(gpui::white())
            .cursor_pointer()
            .hover(|s| s.bg(c(DANGER_RED_HOVER))),
        ButtonVariant::Disabled => base
            .bg(c(BG_INPUT))
            .border_color(ca(BORDER_SUBTLE))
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
            .border_color(ca(BORDER_SUBTLE))
            .text_color(c(TEXT_MUTED))
            .child("—")
    } else if checked {
        base.bg(gradient_bg(135., GRAD_CLEANUP.0, GRAD_CLEANUP.1))
            .border_color(gpui::white().opacity(0.28))
            .text_color(gpui::white())
            .child("✓")
    } else {
        base.bg(c(BG_INPUT)).border_color(ca(BORDER_STRONG))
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
        .border_color(ca(BORDER_SUBTLE))
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui::relative(clamped))
                .rounded_full()
                .bg(fill),
        )
}

/// Proportional horizontal bar filled with a jewel linear gradient.
pub fn gradient_bar(ratio: f32, start: u32, end: u32, height_px: f32) -> Div {
    let clamped = ratio.clamp(0.0, 1.0);
    div()
        .w_full()
        .h(px(height_px))
        .rounded_full()
        .bg(c(BG_INPUT))
        .border_1()
        .border_color(ca(BORDER_SUBTLE))
        .overflow_hidden()
        .child(
            div()
                .h_full()
                .w(gpui::relative(clamped))
                .rounded_full()
                .bg(gradient_bg(90., start, end)),
        )
}

/// Centered empty/loading state card inside content panes.
pub fn empty_state(
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
    action: Option<AnyElement>,
) -> Div {
    let mut inner = glass_card()
        .w_full()
        .max_w(px(440.))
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
