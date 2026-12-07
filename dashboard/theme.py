"""Enterprise design system tokens and CSS injection for TraceCore 5G."""

from __future__ import annotations

from dataclasses import dataclass
import streamlit as st


@dataclass(frozen=True)
class ThemeTokens:
    name: str
    is_dark: bool
    bg_canvas: str
    bg_surface: str
    bg_elevated: str
    bg_sidebar: str
    border: str
    border_hover: str
    text_primary: str
    text_secondary: str
    text_muted: str
    accent: str
    accent_soft: str
    accent_secondary: str
    critical: str
    high: str
    medium: str
    low: str
    verified: str
    grid_color: str


DARK_THEME = ThemeTokens(
    name="Obsidian Dark",
    is_dark=True,
    bg_canvas="#090C12",
    bg_surface="#0F141E",
    bg_elevated="#151C28",
    bg_sidebar="#0B0F17",
    border="#1E2635",
    border_hover="#334155",
    text_primary="#F1F5F9",
    text_secondary="#94A3B8",
    text_muted="#64748B",
    accent="#38BDF8",
    accent_soft="rgba(56, 189, 248, 0.13)",
    accent_secondary="#A78BFA",
    critical="#F43F5E",
    high="#FB923C",
    medium="#FACC15",
    low="#38BDF8",
    verified="#10B981",
    grid_color="rgba(148, 163, 184, 0.10)",
)

LIGHT_THEME = ThemeTokens(
    name="Atelier Light",
    is_dark=False,
    bg_canvas="#F8FAFC",
    bg_surface="#FFFFFF",
    bg_elevated="#F1F5F9",
    bg_sidebar="#F1F5F9",
    border="#CBD5E1",
    border_hover="#94A3B8",
    text_primary="#0F172A",
    text_secondary="#475569",
    text_muted="#64748B",
    accent="#0284C7",
    accent_soft="rgba(2, 132, 199, 0.12)",
    accent_secondary="#7C3AED",
    critical="#DC2626",
    high="#EA580C",
    medium="#CA8A04",
    low="#0284C7",
    verified="#059669",
    grid_color="rgba(15, 23, 42, 0.08)",
)


def get_theme(mode: str) -> ThemeTokens:
    return LIGHT_THEME if str(mode).lower().startswith("light") else DARK_THEME


def inject_theme_css(t: ThemeTokens) -> None:
    """Inject cohesive typography, hairline surfaces, custom nav rail, and high-contrast light/dark overrides."""
    st.markdown(
        f"""
        <style>
        @import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&family=JetBrains+Mono:wght@400;500;600&display=swap');

        :root {{
            --tc-canvas: {t.bg_canvas};
            --tc-surface: {t.bg_surface};
            --tc-elevated: {t.bg_elevated};
            --tc-sidebar: {t.bg_sidebar};
            --tc-border: {t.border};
            --tc-border-hover: {t.border_hover};
            --tc-text: {t.text_primary};
            --tc-text-2: {t.text_secondary};
            --tc-muted: {t.text_muted};
            --tc-accent: {t.accent};
            --tc-accent-soft: {t.accent_soft};
            --tc-accent-2: {t.accent_secondary};
            --tc-crit: {t.critical};
            --tc-high: {t.high};
            --tc-med: {t.medium};
            --tc-low: {t.low};
            --tc-ok: {t.verified};
        }}

        html, body, [class*="css"], .stApp {{
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif !important;
            background-color: var(--tc-canvas) !important;
            color: var(--tc-text) !important;
        }}

        code, pre, .tc-mono {{
            font-family: 'JetBrains Mono', ui-monospace, SFMono-Regular, Consolas, monospace !important;
            font-variant-numeric: tabular-nums;
        }}

        /* Clean minimal header without Streamlit Deploy clutter */
        [data-testid="stHeader"] {{
            background-color: transparent !important;
            height: 2.2rem !important;
        }}
        [data-testid="stAppDeployButton"],
        [data-testid="stMainMenu"],
        #MainMenu, footer,
        [data-testid="stToolbarActions"] {{
            display: none !important;
        }}
        [data-testid="stSidebarCollapseButton"] button,
        [data-testid="stSidebarCollapsedControl"] button {{
            color: var(--tc-text) !important;
            background-color: var(--tc-surface) !important;
            border: 1px solid var(--tc-border) !important;
        }}
        [data-testid="stSidebarCollapseButton"] *,
        [data-testid="stSidebarCollapsedControl"] *,
        [data-testid="stSidebar"] [data-testid="stIconMaterial"] {{
            fill: var(--tc-text) !important;
            color: var(--tc-text) !important;
        }}

        .main .block-container {{
            padding-top: 0.65rem !important;
            padding-bottom: 2.5rem !important;
            max-width: 1480px !important;
        }}

        /* Sidebar architectural rail */
        [data-testid="stSidebar"] {{
            background-color: var(--tc-sidebar) !important;
            border-right: 1px solid var(--tc-border) !important;
        }}
        [data-testid="stSidebar"] .block-container {{
            padding-top: 0.9rem !important;
        }}

        /* Left-aligned custom sidebar workspace buttons */
        [data-testid="stSidebar"] div[data-testid="stButton"] > button {{
            width: 100% !important;
            display: flex !important;
            justify-content: flex-start !important;
            align-items: center !important;
            text-align: left !important;
            background-color: transparent !important;
            color: var(--tc-text-2) !important;
            border: 1px solid transparent !important;
            border-radius: 7px !important;
            padding: 0.52rem 0.78rem !important;
            font-size: 0.85rem !important;
            font-weight: 500 !important;
            transition: all 140ms ease !important;
            margin-bottom: 2px !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button > div {{
            width: 100% !important;
            text-align: left !important;
            justify-content: flex-start !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button p {{
            color: var(--tc-text-2) !important;
            text-align: left !important;
            margin: 0 !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button:hover {{
            background-color: var(--tc-elevated) !important;
            border-color: var(--tc-border) !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button:hover p {{
            color: var(--tc-text) !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button[kind="primary"] {{
            background-color: var(--tc-accent-soft) !important;
            border: 1px solid var(--tc-accent) !important;
            box-shadow: inset 3px 0 0 var(--tc-accent) !important;
            font-weight: 600 !important;
        }}
        [data-testid="stSidebar"] div[data-testid="stButton"] > button[kind="primary"] p {{
            color: var(--tc-accent) !important;
        }}

        /* Inputs, selectboxes, multiselects, expanders (Light & Dark contrast safe) */
        [data-testid="stTextInput"] input,
        [data-testid="stTextArea"] textarea,
        [data-testid="stNumberInput"] input,
        [data-baseweb="select"] > div,
        [data-baseweb="input"] > div {{
            background-color: var(--tc-surface) !important;
            color: var(--tc-text) !important;
            border: 1px solid var(--tc-border) !important;
            border-radius: 7px !important;
        }}
        [data-baseweb="select"] span,
        [data-baseweb="select"] div,
        [data-baseweb="select"] svg {{
            color: var(--tc-text) !important;
            fill: var(--tc-text-2) !important;
        }}
        [data-baseweb="popover"],
        [data-baseweb="menu"],
        ul[role="listbox"] {{
            background-color: var(--tc-surface) !important;
            color: var(--tc-text) !important;
            border-color: var(--tc-border) !important;
        }}
        ul[role="listbox"] li {{
            color: var(--tc-text) !important;
        }}
        [data-baseweb="tag"] {{
            background-color: var(--tc-accent-soft) !important;
            color: var(--tc-accent) !important;
            border: 1px solid var(--tc-accent) !important;
        }}
        [data-testid="stNumberInput"] button {{
            background-color: var(--tc-elevated) !important;
            color: var(--tc-text) !important;
            border-color: var(--tc-border) !important;
        }}

        [data-testid="stExpander"] {{
            background-color: var(--tc-surface) !important;
            border: 1px solid var(--tc-border) !important;
            border-radius: 8px !important;
        }}
        [data-testid="stExpander"] summary,
        [data-testid="stExpander"] summary p,
        [data-testid="stExpander"] summary svg {{
            color: var(--tc-text) !important;
            fill: var(--tc-text) !important;
        }}

        [data-testid="stMarkdownContainer"] p,
        [data-testid="stMarkdownContainer"] li,
        [data-testid="stMarkdownContainer"] h1,
        [data-testid="stMarkdownContainer"] h2,
        [data-testid="stMarkdownContainer"] h3,
        [data-testid="stMarkdownContainer"] h4,
        label[data-testid="stWidgetLabel"] p {{
            color: var(--tc-text) !important;
        }}
        [data-testid="stCaptionContainer"] p {{
            color: var(--tc-text-2) !important;
        }}

        /* Segmented controls, Pills, Popover triggers, Tabs (explicit Light & Dark contrast) */
        [data-testid="stButtonGroup"] button,
        [data-baseweb="button-group"] button,
        [data-testid="stBaseButton-segmented_control"],
        [data-testid="stBaseButton-pills"],
        [data-testid="stPopover"] > div > button,
        button[kind="secondary"] {{
            background-color: var(--tc-surface) !important;
            color: var(--tc-text) !important;
            border: 1px solid var(--tc-border) !important;
        }}
        [data-testid="stButtonGroup"] button *,
        [data-baseweb="button-group"] button *,
        [data-testid="stBaseButton-segmented_control"] p,
        [data-testid="stBaseButton-pills"] p,
        [data-testid="stPopover"] button p,
        button[kind="secondary"] p {{
            color: var(--tc-text) !important;
        }}
        [data-testid="stButtonGroup"] button[aria-checked="true"],
        [data-testid="stButtonGroup"] button[aria-pressed="true"],
        [data-baseweb="button-group"] button[aria-checked="true"],
        [data-baseweb="button-group"] button[aria-pressed="true"],
        [data-testid="stBaseButton-segmented_controlActive"],
        [data-testid="stBaseButton-pillsActive"] {{
            background-color: var(--tc-accent-soft) !important;
            color: var(--tc-accent) !important;
            border: 1px solid var(--tc-accent) !important;
        }}
        [data-testid="stButtonGroup"] button[aria-checked="true"] *,
        [data-testid="stButtonGroup"] button[aria-pressed="true"] *,
        [data-baseweb="button-group"] button[aria-checked="true"] *,
        [data-baseweb="button-group"] button[aria-pressed="true"] *,
        [data-testid="stBaseButton-segmented_controlActive"] p,
        [data-testid="stBaseButton-pillsActive"] p {{
            color: var(--tc-accent) !important;
            font-weight: 600 !important;
        }}

        /* Primary CTA & Download buttons */
        .main div[data-testid="stButton"] > button[kind="primary"] {{
            background-color: var(--tc-accent) !important;
            color: #FFFFFF !important;
            border: 1px solid var(--tc-accent) !important;
            font-weight: 600 !important;
            border-radius: 7px !important;
        }}
        .main div[data-testid="stButton"] > button[kind="primary"] p {{
            color: #FFFFFF !important;
        }}
        .main div[data-testid="stDownloadButton"] > button {{
            background-color: var(--tc-surface) !important;
            color: var(--tc-text) !important;
            border: 1px solid var(--tc-border) !important;
            border-radius: 7px !important;
        }}
        .main div[data-testid="stDownloadButton"] > button p {{
            color: var(--tc-text) !important;
        }}
        .main div[data-testid="stDownloadButton"] > button:hover {{
            border-color: var(--tc-accent) !important;
        }}

        /* Dialog modal styling */
        [data-testid="stDialog"] [role="dialog"] {{
            background-color: var(--tc-surface) !important;
            color: var(--tc-text) !important;
            border: 1px solid var(--tc-border) !important;
        }}

        /* Tabs */
        button[data-baseweb="tab"] {{
            color: var(--tc-text-2) !important;
        }}
        button[data-baseweb="tab"][aria-selected="true"] {{
            color: var(--tc-accent) !important;
        }}

        /* Top workspace header bar */
        .tc-topbar {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            background-color: var(--tc-surface);
            border: 1px solid var(--tc-border);
            border-radius: 10px;
            padding: 12px 18px;
            margin-bottom: 12px;
        }}
        .tc-topbar-left {{
            display: flex;
            align-items: center;
            gap: 12px;
        }}
        .tc-title {{
            font-size: 1.05rem;
            font-weight: 650;
            letter-spacing: -0.02em;
            color: var(--tc-text);
            margin: 0;
        }}
        .tc-subtitle {{
            font-size: 0.78rem;
            color: var(--tc-text-2);
            margin: 2px 0 0 0;
        }}
        .tc-pill-row {{
            display: flex;
            flex-wrap: wrap;
            align-items: center;
            gap: 8px;
        }}
        .tc-pill {{
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 10px;
            border-radius: 999px;
            font-size: 0.73rem;
            font-weight: 500;
            border: 1px solid var(--tc-border);
            background-color: var(--tc-elevated);
            color: var(--tc-text-2);
            font-family: 'JetBrains Mono', monospace;
        }}
        .tc-pill-ok {{
            border-color: rgba(16, 185, 129, 0.40);
            color: var(--tc-ok);
        }}
        .tc-pill-warn {{
            border-color: rgba(251, 146, 60, 0.45);
            color: var(--tc-high);
        }}
        .tc-dot {{
            width: 7px;
            height: 7px;
            border-radius: 50%;
            display: inline-block;
        }}
        .tc-dot-pulse {{
            animation: tcPulse 2s infinite;
        }}
        @keyframes tcPulse {{
            0%, 100% {{ opacity: 1; transform: scale(1); }}
            50% {{ opacity: 0.45; transform: scale(1.25); }}
        }}

        /* Bento KPI cards */
        .tc-kpi-grid {{
            display: grid;
            grid-template-columns: repeat(5, minmax(0, 1fr));
            gap: 10px;
            margin-bottom: 14px;
        }}
        @media (max-width: 1100px) {{
            .tc-kpi-grid {{ grid-template-columns: repeat(3, minmax(0, 1fr)); }}
        }}
        @media (max-width: 640px) {{
            .tc-kpi-grid {{ grid-template-columns: repeat(1, minmax(0, 1fr)); }}
        }}
        .tc-kpi {{
            background-color: var(--tc-surface);
            border: 1px solid var(--tc-border);
            border-radius: 9px;
            padding: 13px 15px;
            transition: border-color 150ms ease, transform 150ms ease;
        }}
        .tc-kpi:hover {{
            border-color: var(--tc-border-hover);
            transform: translateY(-1px);
        }}
        .tc-kpi-label {{
            font-size: 0.72rem;
            text-transform: uppercase;
            letter-spacing: 0.06em;
            color: var(--tc-muted);
            font-weight: 600;
            display: flex;
            align-items: center;
            justify-content: space-between;
        }}
        .tc-kpi-val {{
            font-family: 'JetBrains Mono', monospace;
            font-size: 1.65rem;
            font-weight: 600;
            color: var(--tc-text);
            margin: 5px 0 3px 0;
            line-height: 1.1;
            font-variant-numeric: tabular-nums;
        }}
        .tc-kpi-sub {{
            font-size: 0.75rem;
            color: var(--tc-text-2);
        }}

        /* Panel containers & Badges */
        .tc-panel {{
            background-color: var(--tc-surface);
            border: 1px solid var(--tc-border);
            border-radius: 9px;
            padding: 14px 16px;
            margin-bottom: 12px;
        }}
        .tc-panel-title {{
            font-size: 0.88rem;
            font-weight: 600;
            color: var(--tc-text);
            letter-spacing: -0.01em;
            margin-bottom: 6px;
        }}
        .tc-badge {{
            display: inline-block;
            padding: 2px 8px;
            border-radius: 5px;
            font-family: 'JetBrains Mono', monospace;
            font-size: 0.71rem;
            font-weight: 600;
            text-transform: uppercase;
        }}
        .tc-badge-critical {{ background: rgba(244,63,94,0.16); color: var(--tc-crit); border: 1px solid rgba(244,63,94,0.35); }}
        .tc-badge-high {{ background: rgba(251,146,60,0.16); color: var(--tc-high); border: 1px solid rgba(251,146,60,0.35); }}
        .tc-badge-medium {{ background: rgba(250,204,21,0.15); color: var(--tc-med); border: 1px solid rgba(250,204,21,0.35); }}
        .tc-badge-low {{ background: rgba(56,189,248,0.14); color: var(--tc-low); border: 1px solid rgba(56,189,248,0.35); }}
        .tc-badge-ok {{ background: rgba(16,185,129,0.14); color: var(--tc-ok); border: 1px solid rgba(16,185,129,0.35); }}

        .tc-empty {{
            background-color: var(--tc-surface);
            border: 1px dashed var(--tc-border-hover);
            border-radius: 10px;
            padding: 28px 20px;
            text-align: center;
            color: var(--tc-text-2);
        }}
        </style>
        """,
        unsafe_allow_html=True,
    )
