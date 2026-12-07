"""TraceCore 5G enterprise dashboard package."""

from dashboard.theme import DARK_THEME, LIGHT_THEME, ThemeTokens, get_theme, inject_theme_css
from dashboard.assets import render_brand_logo_svg
from dashboard.views import (
    SECTIONS,
    SECTION_SHORT_LABELS,
    WORKSPACES,
    compute_dashboard_metrics,
    render_section,
    search_across_artifacts,
)


def inject_dark_theme_css() -> None:
    """Backwards-compatible alias for injecting the dark theme."""
    inject_theme_css(DARK_THEME)


__all__ = [
    "DARK_THEME",
    "LIGHT_THEME",
    "SECTIONS",
    "SECTION_SHORT_LABELS",
    "WORKSPACES",
    "ThemeTokens",
    "compute_dashboard_metrics",
    "get_theme",
    "inject_dark_theme_css",
    "inject_theme_css",
    "render_brand_logo_svg",
    "render_section",
    "search_across_artifacts",
]
