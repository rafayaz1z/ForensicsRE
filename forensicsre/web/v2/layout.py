"""GUI v2 layout: the light theme (navy and teal), our own inline SVG icons, the page frame, JSON answers.

Analogy: the same locked reading room as GUI v1, refurnished as a workbench. Pages are HTML made here; the one script
(static/app.js, our own) is served from the same address under script-src 'self', so no inline script runs and nothing
comes from another computer. Every text from a case is coded (core/codes.py) and HTML-escaped (esc).
"""
from __future__ import annotations

import html as _html
import json

from ... import TOOL_NAME, __version__
from ..gui import attr, esc

CSP = ("default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; connect-src 'self'; img-src 'self' data:; "
       "form-action 'self'; base-uri 'none'; frame-ancestors 'none'; frame-src 'self'")     # frame: Print a report
JSON_TYPE = "application/json; charset=utf-8"
HTML_TYPE = "text/html; charset=utf-8"

BANNER = ("Indicators, not proof. \"Not found\" never means safe. Evidence is opened read-only and every step is "
          "written to the custody log.")

# ------------------------------------------------------------------------------------------------------------ icons
# Our own 24x24 line icons (stroke = currentColor). Drawn for this tool; no icon set is copied.
_PATHS = {
    "case": '<rect x="3" y="7" width="18" height="13" rx="2"/><path d="M9 7V5a1 1 0 0 1 1-1h4a1 1 0 0 1 1 1v2M3 12h18"/>',
    "plus": '<path d="M12 5v14M5 12h14"/>',
    "open": '<path d="M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v1H7l-4 9z"/><path d="M7 10h15l-3 9H3"/>',
    "disk": '<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
    "file": '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="M14 3v5h5"/>',
    "document": '<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8z"/><path d="M14 3v5h5"/>'
                '<path d="M8 13h8M8 17h6"/>',
    "folder": '<path d="M3 6a1 1 0 0 1 1-1h5l2 2h9a1 1 0 0 1 1 1v10a1 1 0 0 1-1 1H4a1 1 0 0 1-1-1z"/>',
    "search": '<circle cx="11" cy="11" r="6"/><path d="M20 20l-4.5-4.5"/>',
    "jobs": '<circle cx="12" cy="12" r="8"/><path d="M12 7v5l3 2"/>',
    "report": '<path d="M7 3h7l5 5v13H7z"/><path d="M14 3v5h5M10 13h6M10 17h6"/>',
    "shield": '<path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/><path d="M9 12l2 2 4-4"/>',
    "alert": '<path d="M12 4l9 16H3z"/><path d="M12 10v4M12 17v.5"/>',
    "keyboard": '<rect x="2" y="6" width="20" height="12" rx="2"/><path d="M6 10h1M10 10h1M14 10h1M18 10h0M7 14h10"/>',
    "code": '<path d="M9 8l-4 4 4 4M15 8l4 4-4 4"/>',
    "network": '<circle cx="12" cy="5" r="2"/><circle cx="5" cy="19" r="2"/><circle cx="19" cy="19" r="2"/><path d="M12 7v5M12 12l-6 5M12 12l6 5"/>',
    "clock": '<circle cx="12" cy="12" r="9"/><path d="M12 7v5h4"/>',
    "picture": '<rect x="3" y="5" width="18" height="14" rx="2"/><circle cx="9" cy="10" r="2"/><path d="M21 16l-5-5-8 8"/>',
    "windows": '<rect x="3" y="4" width="18" height="14" rx="1"/><path d="M3 8h18M8 21h8M12 18v3"/>',
    "globe": '<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"/>',
    "archive": '<rect x="3" y="4" width="18" height="4" rx="1"/><path d="M5 8v11a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8M10 12h4"/>',
    "bug": '<rect x="8" y="7" width="8" height="12" rx="4"/><path d="M12 7V4M5 10h3M16 10h3M5 15h3M16 15h3M9 4l1 3M15 4l-1 3"/>',
    "trash": '<path d="M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13"/><path d="M10 11v6M14 11v6"/>',
    "program": '<rect x="3" y="4" width="18" height="16" rx="2"/><path d="M3 8h18M7 12l3 2-3 2M12 16h4"/>',
    "flag": '<path d="M5 21V4M5 4h12l-2 4 2 4H5"/>',
    "custody": '<path d="M8 7h8M8 11h8M8 15h5"/><rect x="4" y="3" width="16" height="18" rx="2"/>',
    "hash": '<path d="M9 4L7 20M17 4l-2 16M4 9h16M3 15h16"/>',
    "close": '<path d="M6 6l12 12M18 6L6 18"/>',
    "chevron": '<path d="M9 6l6 6-6 6"/>',
    "back": '<path d="M15 6l-6 6 6 6"/>',
    "home": '<path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/>',
    "eye": '<path d="M2 12s4-7 10-7 10 7 10 7-4 7-10 7S2 12 2 12z"/><circle cx="12" cy="12" r="3"/>',
    "play": '<path d="M7 5l12 7-12 7z"/>',
    "stop": '<rect x="6" y="6" width="12" height="12" rx="1"/>',
    "lock": '<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>',
    "target": '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1"/>',
    "chat": '<path d="M4 5h16v11H9l-5 4z"/><path d="M8 9h8M8 12h5"/>',
    "info": '<circle cx="12" cy="12" r="9"/><path d="M12 11v6M12 7.5v.5"/>',
}


def words(text) -> str:
    """Escaped text with a line-break chance after each "_" (add-on ids such as code_viewer); the text is unchanged."""
    return esc(text).replace("_", "_<wbr>")


def icon(name, label=None, size=18) -> str:
    """An inline SVG icon; decorative (aria-hidden) unless a label is given."""
    inner = _PATHS.get(name, _PATHS["info"])
    aria = f'role="img" aria-label="{attr(label)}"' if label else 'aria-hidden="true" focusable="false"'
    return (f'<svg class="ic" width="{size}" height="{size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" '
            f'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" {aria}>{inner}</svg>')


ICON_NAMES = tuple(_PATHS)

# ------------------------------------------------------------------------------------------------------------- style
STYLE = """
:root { color-scheme: light; --navy:#14325c; --navy-2:#1d4477; --teal:#0e7c7b; --teal-l:#e3f3f2; --bg:#f5f7fa;
  --card:#ffffff; --fg:#1b2430; --muted:#5b6675; --line:#d8dee6; --line-2:#e9edf2; --sel:#d9efee; --hover:#eef3f8;
  --warn-bg:#fff6dc; --warn-fg:#6a4b00; --bad:#b3261e; --bad-bg:#fdecea; --ok:#1d7a3a; --ok-bg:#e6f4ea;
  --sev-critical:#8e1b14; --sev-high:#b3261e; --sev-medium:#a25b00; --sev-low:#2f6f9f; --sev-info:#5b6675;
  --mono: Consolas, "Cascadia Mono", "DejaVu Sans Mono", monospace; }
* { box-sizing: border-box; }
html, body { height: 100%; }
body { margin: 0; font: 14px/1.5 "Segoe UI", system-ui, "Noto Sans", "DejaVu Sans", Arial, sans-serif; color: var(--fg);
  background: var(--bg); }
a { color: var(--navy-2); } a:hover { color: var(--teal); }
:focus-visible { outline: 3px solid var(--teal); outline-offset: 2px; }
.ic { vertical-align: -4px; flex: none; }
.skip { position: absolute; left: -999px; } .skip:focus { left: 1em; top: .5em; z-index: 9; background: #fff; padding: .3em .6em; }
header.bar { display: flex; align-items: center; gap: 14px; height: 48px; padding: 0 14px; background: var(--navy);
  color: #fff; }
header.bar a, header.bar button.link { color: #fff; text-decoration: none; }
header.bar .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; font-size: 15px; letter-spacing: .2px; }
header.bar .brand .ver { font-weight: 400; opacity: .7; font-size: 12px; }
header.bar .case-name { padding: 2px 10px; border-left: 1px solid rgba(255,255,255,.25); }
header.bar .grow { flex: 1; }
header.bar form.gsearch { display: flex; align-items: center; background: rgba(255,255,255,.12); border-radius: 6px;
  padding: 0 8px; }
header.bar form.gsearch input { background: transparent; border: 0; color: #fff; padding: 6px; width: 22em; }
header.bar form.gsearch input::placeholder { color: rgba(255,255,255,.7); }
header.bar .tb { display: inline-flex; align-items: center; gap: 6px; padding: 5px 10px; border-radius: 6px; }
header.bar .tb:hover { background: rgba(255,255,255,.12); }
header.bar .badge { background: var(--teal); border-radius: 9px; padding: 0 7px; font-size: 12px; }
.banner { display: flex; align-items: center; gap: 8px; padding: 5px 14px; background: var(--teal-l); color: #0b4f4e;
  border-bottom: 1px solid #c4e4e2; font-size: 12.5px; }
main.page { max-width: 1100px; margin: 0 auto; padding: 22px 20px 40px; }
h1 { font-size: 22px; font-weight: 600; margin: 4px 0 14px; color: var(--navy); }
h2 { font-size: 16px; font-weight: 600; margin: 22px 0 10px; color: var(--navy); }
h3 { font-size: 14px; font-weight: 600; margin: 14px 0 6px; }
p, td, th, li { overflow-wrap: anywhere; }
.muted { color: var(--muted); }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px; }
.cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(230px, 1fr)); gap: 14px; }
.action-card { display: flex; gap: 14px; align-items: flex-start; text-decoration: none; color: var(--fg); }
.action-card:hover { border-color: var(--teal); box-shadow: 0 2px 8px rgba(20,50,92,.08); }
.action-card .big { display: grid; place-items: center; width: 42px; height: 42px; border-radius: 10px;
  background: var(--teal-l); color: var(--teal); }
.action-card strong { display: block; font-size: 15px; color: var(--navy); }
.btn { display: inline-flex; align-items: center; gap: 6px; padding: 7px 14px; border-radius: 7px; border: 1px solid var(--line);
  background: #fff; color: var(--fg); font: inherit; cursor: pointer; text-decoration: none; }
.btn:hover { background: var(--hover); }
.btn.primary { background: var(--teal); border-color: var(--teal); color: #fff; } .btn.primary:hover { background: #0b6867; }
.btn.danger { color: var(--bad); border-color: #e7b3ae; } .btn[disabled] { opacity: .5; cursor: not-allowed; }
.btn.small { padding: 3px 9px; font-size: 13px; }
table.grid { width: 100%; border-collapse: collapse; background: #fff; }
table.grid th, table.grid td { text-align: left; padding: 6px 10px; border-bottom: 1px solid var(--line-2); vertical-align: top; }
table.grid th { position: sticky; top: 0; background: #f0f3f7; font-weight: 600; color: var(--navy); font-size: 13px;
  border-bottom: 1px solid var(--line); white-space: nowrap; }
table.grid th[data-sort] { cursor: pointer; } table.grid th[aria-sort=ascending]::after { content: " \\25B2"; font-size: 10px; }
table.grid th[aria-sort=descending]::after { content: " \\25BC"; font-size: 10px; }
table.grid tbody tr:hover { background: var(--hover); }
table.grid tbody tr[data-href], table.grid tbody tr[data-row] { cursor: pointer; }
.empty { text-align: center; padding: 34px 20px; color: var(--muted); }
.empty .ic { color: var(--teal); } .empty strong { display: block; color: var(--fg); font-size: 15px; margin: 6px 0; }
.notice { padding: 10px 14px; border-radius: 8px; margin: 10px 0; }
.notice.bad { background: var(--bad-bg); color: var(--bad); } .notice.ok { background: var(--ok-bg); color: var(--ok); }
.notice.warn { background: var(--warn-bg); color: var(--warn-fg); }
.limits { font-size: 12.5px; color: var(--muted); border-left: 3px solid var(--line); padding: 2px 10px; margin: 10px 0; }
label.f { display: block; margin: 12px 0 4px; font-weight: 600; font-size: 13px; }
.hint { font-size: 12.5px; color: var(--muted); margin-top: 3px; }
input[type=text], input[type=search], input[type=number], select, textarea { font: inherit; padding: 7px 9px; width: 100%;
  border: 1px solid var(--line); border-radius: 6px; background: #fff; color: var(--fg); }
textarea { min-height: 70px; }
input[type=checkbox] { width: 16px; height: 16px; vertical-align: -3px; accent-color: var(--teal); }
.check { display: flex; gap: 10px; align-items: flex-start; padding: 10px 12px; border: 1px solid var(--line);
  border-radius: 8px; margin: 8px 0; background: #fff; }
.check.on { border-color: var(--teal); background: #f4fbfb; }
.steps { display: flex; gap: 6px; list-style: none; padding: 0; margin: 0 0 16px; counter-reset: s; }
.steps li { flex: 1; padding: 8px 10px; border-radius: 7px; background: var(--line-2); color: var(--muted); font-size: 13px; }
.steps li.cur { background: var(--navy); color: #fff; } .steps li.done { background: var(--teal-l); color: var(--teal); }
fieldset.step { border: 0; padding: 0; margin: 0 0 6px; } fieldset.step legend { font-size: 15px; font-weight: 600;
  color: var(--navy); padding: 0; margin-bottom: 4px; }
.js fieldset.step[hidden] { display: none; }
.row { display: flex; gap: 10px; align-items: center; flex-wrap: wrap; }
.sev { display: inline-block; min-width: 64px; text-align: center; padding: 0 8px; border-radius: 10px; font-size: 12px;
  font-weight: 600; color: #fff; background: var(--sev-info); }
.sev.critical { background: var(--sev-critical); } .sev.high { background: var(--sev-high); }
.sev.medium { background: var(--sev-medium); } .sev.low { background: var(--sev-low); }
.pill { display: inline-block; padding: 0 8px; border-radius: 10px; font-size: 12px; background: var(--line-2); color: var(--muted); }
.mono, pre, code { font-family: var(--mono); font-size: 12.5px; }
pre { margin: 0; white-space: pre-wrap; }
dialog { border: 1px solid var(--line); border-radius: 10px; padding: 18px 22px; max-width: 520px; }
dialog::backdrop { background: rgba(20,50,92,.35); }
kbd { font-family: var(--mono); font-size: 12px; border: 1px solid var(--line); border-bottom-width: 2px; border-radius: 4px;
  padding: 0 5px; background: #fff; }
aside.assist { position: fixed; top: 48px; right: 0; bottom: 0; width: min(440px, 92vw); background: #fff;
  border-left: 1px solid var(--line); box-shadow: -6px 0 18px rgba(20,50,92,.10); z-index: 40; display: flex;
  flex-direction: column; padding: 12px 14px; gap: 8px; overflow: hidden; }
aside.assist[hidden] { display: none; }
.assist-head { display: flex; justify-content: space-between; align-items: center; }
.assist-head strong { display: inline-flex; gap: 6px; align-items: center; color: var(--navy); font-size: 15px; }
.assist .hint { margin: 0; }
.assist-quick { display: flex; flex-wrap: wrap; gap: 6px; }
.assist-log { flex: 1; overflow: auto; border-top: 1px solid var(--line); padding-top: 8px; }
.assist-log .q { background: var(--teal-l); border-radius: 8px; padding: 6px 10px; margin: 8px 0 4px auto; max-width: 90%;
  width: fit-content; white-space: pre-wrap; }
.assist-log .a { border: 1px solid var(--line); border-radius: 8px; padding: 8px 10px; margin: 4px 0 10px; }
.assist-log .a pre { font-size: 12px; max-height: 22em; overflow: auto; }
.assist-log .a.ai { border-color: #e2b84b; background: #fffaf0; }
.assist-log .chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0; }
.assist-form textarea { width: 100%; resize: vertical; }
.assist-form .check.ai { margin: 6px 0; }
body.assist-open main.wb { margin-right: min(440px, 92vw); }
.tiles { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: 10px; }
a.tile { display: flex; flex-direction: column; gap: 6px; align-items: flex-start; padding: 12px 14px; border-radius: 10px;
  border: 1px solid var(--line); background: #fff; text-decoration: none; color: var(--fg); }
a.tile .n { font-size: 26px; font-weight: 600; color: var(--navy); }
a.tile:hover { border-color: var(--teal); }
.cards.two { display: grid; grid-template-columns: minmax(230px, .7fr) minmax(0, 2fr); gap: 14px; margin: 14px 0; }
td.num, th.num { white-space: nowrap; text-align: right; font-variant-numeric: tabular-nums; }
.home-actions { margin: 12px 0 6px; flex-wrap: wrap; }
.pill.ok { background: #e3f3ea; color: #1d6b3a; border-color: #b8dcc6; }
.pill.bad { background: #fbe9e7; color: #9b2c1f; border-color: #f0c2bb; }
.chips { display: flex; flex-wrap: wrap; gap: 6px; margin: 6px 0; }
header.bar .tb, header.bar .brand, header.bar .case-name { white-space: nowrap; }
header.bar .case-name { max-width: 22vw; overflow: hidden; text-overflow: ellipsis; }
header.bar form.gsearch { min-width: 140px; flex: 0 1 300px; }
@media (max-width: 1500px) { header.bar .brand .ver { display: none; } }
@media (max-width: 1250px) { header.bar .tb .tbl { display: none; } }
td.mono, th.mono { white-space: nowrap; }
table.grid tbody tr:nth-child(even) { background: #f8fafc; }
table.grid tbody tr:nth-child(even):hover { background: var(--hover); }
/* gui2-27: the selected row comes after the even-row rules (same weight, so the later rule wins on every row). */
table.grid tbody tr.sel, table.grid tbody tr.sel:hover { background: var(--sel); }
/* gui2-27: add-on ids break between words only (a <wbr> follows each "_"), never inside a word. */
td.words, span.words { overflow-wrap: normal; word-break: normal; }
.card > h2:first-child, .card > h3:first-child { margin-top: 0; }
.card + .card, .card + h2 { margin-top: 16px; }
[aria-busy="true"] { cursor: progress; }
[aria-busy="true"] > table, [aria-busy="true"] > dl, [aria-busy="true"] > pre { opacity: .55; transition: opacity .15s; }
.busy-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; border: 2px solid var(--teal);
  border-right-color: transparent; animation: spin .8s linear infinite; vertical-align: -1px; margin-right: 6px; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .busy-dot { animation: none; } }
.sr-only { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
#shortcuts th[scope=colgroup] { background: none; padding-top: 12px; }
footer.foot { color: var(--muted); font-size: 12px; text-align: center; padding: 14px; }
.toggle { display: inline-flex; gap: 6px; align-items: center; font-size: 13px; }
"""


# ------------------------------------------------------------------------------------------------------------- frame
SHORTCUTS = (
    ("Everywhere", (("?", "show this list"), ("/", "search (this case, or the case list)"), ("n", "new case"),
                    ("o", "open a case"), ("j", "the Jobs page"), ("Esc", "close a dialog or menu, leave a text box"))),
    ("In a case", (("h", "Case home (the overview)"), ("w", "the workbench"), ("a", "Add Data Source"),
                   ("c", "open or close the Assistant"), ("s", "Start (on Choose analyses)"))),
    ("In the workbench", (("1 to 8", "detail tabs: Hex, Text, Strings, Metadata, Preview, Code, Finding, Custody"),
                          ("\u2191 \u2193", "move in the table"), ("Enter", "open a folder or sort by a column"),
                          ("Shift+F10", "on a file row: the menu with Analyze this file"))),
)


def shortcuts_dialog() -> str:
    items = "".join(f'<tr><th colspan="2" scope="colgroup">{_html.escape(g)}</th></tr>'
                    + "".join(f"<tr><td><kbd>{_html.escape(k)}</kbd></td><td>{_html.escape(v)}</td></tr>" for k, v in rows)
                    for g, rows in SHORTCUTS)
    return ('<dialog id="shortcuts" aria-labelledby="sc-h"><h2 id="sc-h">Keyboard shortcuts</h2>'
            f'<table class="grid">{items}</table><p class="hint">Shortcuts work when the cursor is not in a text box.</p>'
            '<form method="dialog"><button class="btn">Close</button></form></dialog>')


def assistant_panel(ctx, case) -> str:
    """The Assistant side panel (filled by app.js; questions go to v2/c/<case>/assist/...)."""
    from .assistant import QUICK, WARNING
    quick = "".join(f'<button type="button" class="btn small js-quick" data-quick="{k}">{_html.escape(v)}</button>'
                    for k, v in QUICK.items())
    return (f'<aside id="assist" class="assist" hidden aria-label="Assistant" data-api="{attr("c/" + case.case_id + "/")}">'
            f'<div class="assist-head"><strong>{icon("chat")} Assistant</strong>'
            '<button type="button" class="btn small" id="assist-close" aria-label="Close the assistant">'
            f'{icon("close", size=14)}</button></div>'
            '<p class="hint">Answers come from the rule table and the guides (the same as run.py ask). Asking never runs '
            'anything; a suggestion opens Choose analyses with that add-on ticked. Every answer is written to the custody '
            'log as a fingerprint.</p>'
            f'<div class="assist-ctx muted" id="assist-ctx">Selection: none</div>'
            f'<div class="assist-quick">{quick}</div>'
            '<div class="assist-log" id="assist-log" aria-live="polite"></div>'
            '<form id="assist-form" class="assist-form" autocomplete="off">'
            '<label class="f" for="assist-q">Your question</label>'
            '<textarea id="assist-q" rows="2" maxlength="2000" placeholder="For example: why F0002?"></textarea>'
            '<label class="check ai"><input type="checkbox" id="ai-toggle">'
            '<span><strong>Local AI (EXPERIMENTAL)</strong>, off by default: LM Studio on this computer, the same as '
            'run.py ask --ai-chat.</span></label>'
            f'<p class="notice warn" id="ai-warning" hidden>{_html.escape(WARNING)}</p>'
            '<p class="muted" id="ai-state" hidden></p>'
            f'<button class="btn primary" type="submit">{icon("chat")} Ask</button></form></aside>')


def frame(ctx, title, body, case=None, main_class="page", top_extra="") -> bytes:
    """A full v2 page: top bar (brand, case name, global search when a case is open, jobs, reports, classic GUI),
    the honesty banner, the body, the shortcuts dialog and the one script."""
    v2 = ctx.url("v2/")
    bar = ['<header class="bar">', f'<a class="brand" href="{v2}">{icon("shield")} {TOOL_NAME} '
           f'<span class="ver">workbench {attr(__version__)}</span></a>']
    if case is not None:
        cname = case.meta.get("title") or case.case_id
        bar.append(f'<span class="case-name" title="Case {esc(case.case_id)}">{icon("case")} {esc(cname)} '
                   f'<span class="ver">({esc(case.case_id)})</span></span>')
    bar.append('<span class="grow"></span>')
    if case is not None:
        base = ctx.url(f"v2/c/{case.case_id}/")
        bar.append(f'<form class="gsearch" role="search" method="get" action="{base}">{icon("search")}'
                   '<input type="search" name="q" id="gsearch" placeholder="Search this case (/)" aria-label="Search this case" '
                   f'maxlength="200" value="{attr(ctx.q("q"))}"></form>')
        bar.append(f'<a class="tb" data-key="h" href="{base}home">{icon("home")} Case home</a>')
        bar.append(f'<a class="tb" data-key="w" href="{base}">{icon("eye")} Workbench</a>')
        bar.append(f'<a class="tb" href="{base}?node=reports">{icon("report")} Reports</a>')
        bar.append(f'<a class="tb" href="{base}tools" title="Verify, score, copy, search, CVE match">{icon("target")} Tools</a>')
        bar.append(f'<button type="button" class="tb link" id="assist-btn" aria-controls="assist" aria-expanded="false" '
                   f'data-key="c" style="background:none;border:0;cursor:pointer">{icon("chat")} Assistant</button>')
    bar.append(f'<a class="tb" id="jobs-link" href="{ctx.url("v2/jobs")}">{icon("jobs")} Jobs '
               f'<span class="badge" id="jobs-badge" hidden>0</span></a>')
    bar.append(top_extra)
    bar.append(f'<a class="tb" href="{ctx.url()}" title="The GUI v1 pages">Classic GUI</a>')
    bar.append('<button type="button" class="tb link" id="sc-open" style="background:none;border:0;cursor:pointer" '
               f'aria-label="Keyboard shortcuts">{icon("keyboard")}</button></header>')
    out = ['<!DOCTYPE html>', '<html lang="en">', '<head>', '<meta charset="utf-8">',
           '<meta name="referrer" content="same-origin">', '<meta name="viewport" content="width=device-width, initial-scale=1">',
           f'<meta name="fre-base" content="{attr(v2)}">',
           f'<meta name="fre-csrf" content="{attr(ctx.gui.csrf_for(ctx.session))}">',
           f"<title>{esc(title)} - {TOOL_NAME} workbench</title>", f"<style>{STYLE}</style>",
           f'<script src="{ctx.url("v2/static/app.js")}" defer></script>', "</head>",
           '<body class="theme-light">', '<a class="skip" href="#main">Skip to the content</a>', *bar,
           f'<div class="banner" role="note">{icon("info", size=15)} {_html.escape(BANNER)}</div>',
           f'<main id="main" class="{attr(main_class)}">', *body, "</main>",
           assistant_panel(ctx, case) if case is not None else "", shortcuts_dialog(),
           f'<input type="hidden" name="csrf" value="{attr(ctx.gui.csrf_for(ctx.session))}">',
           "</body>", "</html>", ""]
    return "\n".join(out).encode("utf-8")


def page(ctx, title, body, code=200, case=None, main_class="page"):
    return ("raw", code, frame(ctx, title, body, case=case, main_class=main_class), HTML_TYPE, CSP)


def as_json(data, code=200):
    return ("raw", code, json.dumps(data, ensure_ascii=False, sort_keys=True).encode("utf-8"), JSON_TYPE, CSP)


def empty(icon_name, title, text_html, action_html="") -> str:
    return (f'<div class="empty">{icon(icon_name, size=34)}<strong>{_html.escape(title)}</strong>'
            f'<p>{text_html}</p>{action_html}</div>')


def refused_page(ctx, message, case=None):
    body = ['<h1>Not done</h1>', f'<div class="notice bad" role="alert">{icon("alert")} {esc(message)}</div>',
            "<p>Nothing was run and nothing was changed. Go back and correct the form.</p>",
            f'<p><a class="btn" href="{ctx.url("v2/")}">{icon("back")} Start screen</a></p>']
    return page(ctx, "Not done", body, code=400, case=case)


def sev_badge(sev) -> str:
    s = sev if sev in ("info", "low", "medium", "high", "critical") else "info"
    return f'<span class="sev {s}">{s}</span>'
