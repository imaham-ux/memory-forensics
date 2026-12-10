"""Visual theme and small UI helpers for the Memory Forensics dashboard."""
import html

import streamlit as st

C = dict(bg="#0B1120", sidebar="#111827", card="#172033", border="#263449",
         accent="#38BDF8", accent2="#2DD4BF", text="#F1F5F9", muted="#94A3B8",
         high="#EF4444", medium="#F59E0B", low="#22C55E")
SEV_COLORS = {"High": C["high"], "Medium": C["medium"], "Low": C["low"]}

_CSS = """
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700&display=swap');
html, body, .stApp, [class*="css"] { font-family: 'Inter', 'Segoe UI', Roboto, sans-serif; }
.stApp { background: @bg@; color: @text@; }
[data-testid="stHeader"] { background: transparent; }
.block-container { padding-top: 1.5rem; max-width: 1500px; }
[data-testid="stSidebar"] { background: @sidebar@; border-right: 1px solid @border@; }
h1, h2, h3, h4 { color: @text@; letter-spacing: -0.01em; }
.brand { display:flex; align-items:center; gap:10px; padding: 4px 4px 14px 4px; }
.brand .logo { width:34px; height:34px; border-radius:9px; background:@accent@; color:@bg@;
  display:flex; align-items:center; justify-content:center; font-weight:700; }
.brand .t1 { font-weight:700; color:@text@; line-height:1.1; }
.brand .t2 { font-size:.72rem; color:@muted@; }
[data-testid="stSidebar"] div[role="radiogroup"] { gap: 2px; }
[data-testid="stSidebar"] div[role="radiogroup"] > label { padding: 8px 12px; border-radius: 8px; width: 100%;
  border: 1px solid transparent; cursor: pointer; }
[data-testid="stSidebar"] div[role="radiogroup"] > label:hover { background: @card@; }
[data-testid="stSidebar"] div[role="radiogroup"] > label > div:first-child { display: none; }
[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) {
  background: rgba(56,189,248,.12); border-color: @accent@; }
[data-testid="stSidebar"] div[role="radiogroup"] > label:has(input:checked) p { color: @accent@; font-weight: 600; }
.side-info { border-top: 1px solid @border@; margin-top: 14px; padding-top: 12px; font-size: .8rem; color: @muted@; }
.side-info b { color: @text@; }
.hero { background: @card@; border: 1px solid @border@; border-radius: 14px; padding: 18px 22px; margin-bottom: 16px; }
.hero h1 { margin: 0; font-size: 1.7rem; }
.hero .sub { color: @muted@; margin-top: 2px; }
.hero .meta { display:flex; flex-wrap:wrap; gap: 22px; margin-top: 14px; font-size: .85rem; color: @muted@; }
.hero .meta b { color: @text@; font-weight: 600; }
.page-title { font-size: 1.5rem; font-weight: 700; margin: 0 0 2px 0; }
.page-sub { color: @muted@; margin-bottom: 16px; font-size: .92rem; }
.kpi-grid { display:grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 14px; }
.kpi { background:@card@; border:1px solid @border@; border-radius:14px; padding:14px 18px;
  box-shadow: 0 1px 3px rgba(0,0,0,.35); }
.kpi .label { color:@muted@; font-size:.74rem; text-transform:uppercase; letter-spacing:.07em; }
.kpi .value { font-size:1.95rem; font-weight:700; margin-top:2px; }
.kpi .sub { color:@muted@; font-size:.78rem; }
.card { background:@card@; border:1px solid @border@; border-radius:14px; padding:16px 20px; margin-bottom:14px; }
.card .k { color:@muted@; font-size:.74rem; text-transform:uppercase; letter-spacing:.07em; }
.card .v { font-size:1.02rem; font-weight:600; word-break:break-all; margin-bottom:10px; }
.pill { display:inline-block; padding:2px 11px; border-radius:999px; font-size:.75rem; font-weight:600; border:1px solid; }
.note { border-left:3px solid @accent@; background:rgba(56,189,248,.08); padding:10px 14px;
  border-radius:8px; font-size:.88rem; margin: 6px 0 14px 0; }
.note.warn { border-left-color:@medium@; background:rgba(245,158,11,.09); }
.note.bad { border-left-color:@high@; background:rgba(239,68,68,.09); }
.note.good { border-left-color:@low@; background:rgba(34,197,94,.08); }
.pt { font-size:.9rem; }
.pt details { margin-left: 18px; border-left: 1px dashed @border@; padding-left: 10px; }
.pt > details { margin-left: 0; }
.pt summary { cursor:pointer; padding: 3px 6px; border-radius:6px; list-style-position: inside; }
.pt summary:hover, .pt .leaf:hover { background:@card@; }
.pt .leaf { margin-left: 28px; padding: 3px 6px; border-radius:6px; }
.pt .nm { font-weight:600; color:@text@; }
.pt .mt { color:@muted@; font-size:.78rem; margin-left:6px; }
.pt .cmd { color:@muted@; font-size:.74rem; display:block; margin-left: 4px; word-break:break-all; }
.pt .sel { background: rgba(56,189,248,.18); outline: 1px solid @accent@; }
.dot { display:inline-block; width:8px; height:8px; border-radius:50%; margin-right:6px; }
"""


def inject_css():
    css = _CSS
    for key, val in C.items():
        css = css.replace(f"@{key}@", val)
    st.markdown(f"<style>{css}</style>", unsafe_allow_html=True)


def esc(x):
    return html.escape(str(x))


def page_header(title, subtitle):
    st.markdown(f'<div class="page-title">{esc(title)}</div>'
                f'<div class="page-sub">{esc(subtitle)}</div>', unsafe_allow_html=True)


def kpi_row(items):
    """items: list of (label, value, sub, color_or_None)."""
    cells = []
    for label, value, sub, color in items:
        style = f' style="color:{color}"' if color else ""
        cells.append(f'<div class="kpi"><div class="label">{esc(label)}</div>'
                     f'<div class="value"{style}>{esc(value)}</div>'
                     f'<div class="sub">{esc(sub)}</div></div>')
    st.markdown(f'<div class="kpi-grid">{"".join(cells)}</div>', unsafe_allow_html=True)


def note(text, kind=""):
    st.markdown(f'<div class="note {kind}">{esc(text)}</div>', unsafe_allow_html=True)


def pill(text, color):
    return (f'<span class="pill" style="color:{color};border-color:{color};'
            f'background:{color}22">{esc(text)}</span>')


def info_card(pairs):
    """pairs: list of (key, value). Rendered as a two-column card grid."""
    cells = "".join(f'<div><div class="k">{esc(k)}</div><div class="v">{esc(v)}</div></div>'
                    for k, v in pairs)
    st.markdown('<div class="card" style="display:grid;grid-template-columns:repeat(auto-fit,'
                f'minmax(240px,1fr));gap:6px 24px">{cells}</div>', unsafe_allow_html=True)


def style_chart(fig, height=320):
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font=dict(color=C["text"], family="Inter, Segoe UI, sans-serif"),
                      margin=dict(l=10, r=10, t=44, b=10), height=height,
                      title=dict(font=dict(size=15)),
                      legend=dict(font=dict(color=C["muted"])))
    fig.update_xaxes(gridcolor=C["border"], zerolinecolor=C["border"], color=C["muted"])
    fig.update_yaxes(gridcolor=C["border"], zerolinecolor=C["border"], color=C["muted"])
    return fig
