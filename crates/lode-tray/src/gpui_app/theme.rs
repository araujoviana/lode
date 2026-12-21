//! High-craft Dark & Light color palettes for the GPUI Lode desktop interface.

use gpui::{Hsla, rgba};
use lode_tray::config::ThemeMode;

/// Semantic colors used across the search bar, filter chips, virtualized lists,
/// match-highlighted preview, diagnostics drawer, and footer status bar.
#[derive(Clone, Copy)]
pub struct ThemePalette {
    pub is_dark: bool,
    pub window_bg: Hsla,
    pub panel_bg: Hsla,
    pub surface_bg: Hsla,
    pub surface_elevated: Hsla,
    pub surface_hover: Hsla,
    pub border: Hsla,
    pub border_strong: Hsla,
    pub text_primary: Hsla,
    pub text_secondary: Hsla,
    pub text_muted: Hsla,
    pub accent: Hsla,
    pub accent_soft: Hsla,
    pub accent_text: Hsla,
    pub row_selected_bg: Hsla,
    pub row_selected_border: Hsla,
    pub match_bg: Hsla,
    pub match_fg: Hsla,
    pub danger: Hsla,
    pub danger_soft: Hsla,
    pub success: Hsla,
    pub success_soft: Hsla,
    pub warn: Hsla,
    pub warn_soft: Hsla,
    pub badge_win_bg: Hsla,
    pub badge_win_fg: Hsla,
    pub badge_wsl_bg: Hsla,
    pub badge_wsl_fg: Hsla,
    pub badge_net_bg: Hsla,
    pub badge_net_fg: Hsla,
    pub badge_loc_bg: Hsla,
    pub badge_loc_fg: Hsla,
}

impl ThemePalette {
    #[must_use]
    pub fn for_mode(mode: ThemeMode) -> Self {
        match mode {
            ThemeMode::Dark => Self::dark(),
            ThemeMode::Light => Self::light(),
        }
    }

    #[must_use]
    pub fn dark() -> Self {
        Self {
            is_dark: true,
            // Slightly translucent obsidian so Windows 11 Mica subtly bleeds through.
            window_bg: rgba(0x0c0e13eb).into(),
            panel_bg: rgba(0x12161ff0).into(),
            surface_bg: rgba(0x171c27ff).into(),
            surface_elevated: rgba(0x1d2331ff).into(),
            surface_hover: rgba(0x232a3bff).into(),
            border: rgba(0xffffff16).into(),
            border_strong: rgba(0xffffff28).into(),
            text_primary: rgba(0xf1f5f9ff).into(),
            text_secondary: rgba(0xb4bfd0ff).into(),
            text_muted: rgba(0x748096ff).into(),
            accent: rgba(0x6366f1ff).into(),
            accent_soft: rgba(0x6366f12b).into(),
            accent_text: rgba(0xc7d2feff).into(),
            row_selected_bg: rgba(0x6366f128).into(),
            row_selected_border: rgba(0x818cf880).into(),
            match_bg: rgba(0xf59e0b38).into(),
            match_fg: rgba(0xfcd34dff).into(),
            danger: rgba(0xf87171ff).into(),
            danger_soft: rgba(0xef444424).into(),
            success: rgba(0x34d399ff).into(),
            success_soft: rgba(0x10b98122).into(),
            warn: rgba(0xfbbf24ff).into(),
            warn_soft: rgba(0xf59e0b22).into(),
            badge_win_bg: rgba(0x3b82f626).into(),
            badge_win_fg: rgba(0x93c5fdff).into(),
            badge_wsl_bg: rgba(0x10b98126).into(),
            badge_wsl_fg: rgba(0x6ee7b7ff).into(),
            badge_net_bg: rgba(0xa855f726).into(),
            badge_net_fg: rgba(0xd8b4feff).into(),
            badge_loc_bg: rgba(0x64748b2e).into(),
            badge_loc_fg: rgba(0xcbd5e1ff).into(),
        }
    }

    #[must_use]
    pub fn light() -> Self {
        Self {
            is_dark: false,
            window_bg: rgba(0xf6f7fbec).into(),
            panel_bg: rgba(0xffffffff).into(),
            surface_bg: rgba(0xf1f4f9ff).into(),
            surface_elevated: rgba(0xe8edf5ff).into(),
            surface_hover: rgba(0xe2e8f0ff).into(),
            border: rgba(0x0f172a18).into(),
            border_strong: rgba(0x0f172a2e).into(),
            text_primary: rgba(0x0f172aff).into(),
            text_secondary: rgba(0x475569ff).into(),
            text_muted: rgba(0x64748bff).into(),
            accent: rgba(0x4f46e5ff).into(),
            accent_soft: rgba(0x4f46e51a).into(),
            accent_text: rgba(0x3730a3ff).into(),
            row_selected_bg: rgba(0x4f46e518).into(),
            row_selected_border: rgba(0x4f46e566).into(),
            match_bg: rgba(0xf59e0b36).into(),
            match_fg: rgba(0x92400eff).into(),
            danger: rgba(0xdc2626ff).into(),
            danger_soft: rgba(0xdc262618).into(),
            success: rgba(0x059669ff).into(),
            success_soft: rgba(0x05966918).into(),
            warn: rgba(0xd97706ff).into(),
            warn_soft: rgba(0xd9770618).into(),
            badge_win_bg: rgba(0x2563eb18).into(),
            badge_win_fg: rgba(0x1d4ed8ff).into(),
            badge_wsl_bg: rgba(0x05966918).into(),
            badge_wsl_fg: rgba(0x047857ff).into(),
            badge_net_bg: rgba(0x9333ea18).into(),
            badge_net_fg: rgba(0x7e22ceff).into(),
            badge_loc_bg: rgba(0x4755691a).into(),
            badge_loc_fg: rgba(0x334155ff).into(),
        }
    }
}
