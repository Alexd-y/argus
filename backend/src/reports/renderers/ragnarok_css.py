"""Self-contained Ragnarøk report stylesheet (§2 visual system).

The stylesheet — and the Inter web-fonts it needs — are returned as ONE inlined
string that ships *inside the Python package*. A prior design loaded the CSS from
``templates/reports/_shared/ragnarok.css`` at render time and swallowed a missing
file into ``""``; combined with an off-by-one path (``parents[2]`` →
``backend/src/templates`` instead of ``backend/templates``) this meant every
report rendered with an EMPTY ``<style>`` — the new Ragnarøk structure but no
design at all. This module removes that whole failure class: the renderer and its
styling can never be deployed apart, and there is no path to get wrong.

Fonts are embedded best-effort from ``templates/reports/_fonts/*.woff2``; when
those assets are absent the design degrades to a clean system-sans stack — never
to "no CSS".
"""

from __future__ import annotations

import base64
import functools
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

# backend/src/reports/renderers/ragnarok_css.py → parents[3] == backend/
_FONTS_DIR = Path(__file__).resolve().parents[3] / "templates" / "reports" / "_fonts"

# (family, weight, style, filename) — F4.1: nine faces, Inter 300/400/500/600/700/800
# + italic and JetBrains Mono 400/700. Every file ships Latin + Latin-Ext + Cyrillic
# (full-Unicode static woff2 from the upstream releases), so the report never falls
# back to a system serif for a weight it uses. A missing file is caught in CI by
# tests/reports/test_ragnarok_fonts.py (the runtime stays fail-soft — see _font_faces).
_FONT_FILES: tuple[tuple[str, int, str, str], ...] = (
    ("Inter", 300, "normal", "Inter-Light.woff2"),
    ("Inter", 400, "normal", "Inter-Regular.woff2"),
    ("Inter", 500, "normal", "Inter-Medium.woff2"),
    ("Inter", 600, "normal", "Inter-SemiBold.woff2"),
    ("Inter", 700, "normal", "Inter-Bold.woff2"),
    ("Inter", 800, "normal", "Inter-ExtraBold.woff2"),
    ("Inter", 400, "italic", "Inter-Italic.woff2"),
    ("JetBrains Mono", 400, "normal", "JetBrainsMono-Regular.woff2"),
    ("JetBrains Mono", 700, "normal", "JetBrainsMono-Bold.woff2"),
)


def _font_faces() -> str:
    """Return ``@font-face`` rules with base64-embedded woff2, or '' if unavailable."""
    faces: list[str] = []
    for family, weight, style, fname in _FONT_FILES:
        try:
            raw = (_FONTS_DIR / fname).read_bytes()
        except OSError:
            continue
        b64 = base64.b64encode(raw).decode("ascii")
        faces.append(
            f"@font-face{{font-family:'{family}';font-style:{style};font-weight:{weight};"
            f"font-display:swap;"
            f"src:url(data:font/woff2;base64,{b64}) format('woff2');}}"
        )
    if not faces:
        logger.info(
            "ragnarok_fonts_unavailable",
            extra={"event": "ragnarok_fonts_unavailable", "dir": str(_FONTS_DIR)},
        )
    return "".join(faces)


# --------------------------------------------------------------------------- #
# The stylesheet (single source of truth — kept in sync with the reference §2). #
# --------------------------------------------------------------------------- #
_RAGNAROK_CSS = r"""
:root{
  --ink:#0f172a; --ink-2:#475569; --muted:#94a3b8;
  --heading:#393a84; --accent:#a855f7; --accent-2:#6d28d9;
  --panel:#f4f1fb; --panel-2:#f7f5fc; --chip:#efe6fd; --line:#e2e8f0;
  /* F4.12 — fills for charts/backgrounds (solid on white / in the donut & bars). */
  --sev-critical:#dc2626; --sev-critical-bg:#fdecec;
  --sev-high:#ea580c; --sev-high-bg:#fff1e6;
  --sev-medium:#d97706; --sev-medium-bg:#fef6e0;
  --sev-low:#2563eb; --sev-low-bg:#e8f0fe;
  --sev-info:#64748b; --sev-info-bg:#f1f5f9;
  /* F4.12 — darker text tones for pills/chips so text on the pastel bg clears WCAG
     AA (>=4.5:1); the fills above are too light as text on their own pastel. */
  --sev-critical-tx:#b91c1c; --sev-high-tx:#c2410c; --sev-medium-tx:#b45309;
  --sev-low-tx:#1d4ed8; --sev-info-tx:#475569;
  --cover-1:#171850; --cover-2:#2c2d84; --cover-3:#6247c1; --cover-glow:#d4ccfc;
  /* F4.2 — body copy is a dark slate; only headings and emphasised values are ink. */
  --ink-body:#334155;
  /* F4.2 — type scale (single source of truth for every font-size in the report). */
  --fs-body:9.2pt; --fs-h2:15pt; --fs-h3:12.5pt; --fs-table:8.2pt; --fs-th:7.4pt;
  --fs-pill:7pt; --fs-callout:8pt; --fs-footer:7.5pt; --fs-small:7pt;
  --font:'Inter',system-ui,-apple-system,'Segoe UI',Roboto,sans-serif;
  --mono:'JetBrains Mono',ui-monospace,'DejaVu Sans Mono',Menlo,Consolas,monospace;
}

*{box-sizing:border-box;}
html,body{margin:0;padding:0;}
/* F4.16 — scanner output (URLs with query strings, JWTs, hashes) must never push the
   frame wider than the page. Wrap anywhere on every text element; nowrap is opt-in
   (ID / severity columns only). */
p,td,li,a,h1,h2,h3,.callout,.fmeta,.block-label,.toplist li,.short-row .sdesc,
.meta-grid .v,.kpi .n,.legend,.endmark,.caveat{overflow-wrap:anywhere;word-break:normal;}
body{font-family:var(--font);color:var(--ink-body);font-size:var(--fs-body);line-height:1.48;
  background:#eef1f6;-webkit-font-smoothing:antialiased;text-rendering:optimizeLegibility;}

/* F4.3 — the footer lives ONLY in the @page margin boxes (Chromium honours them in
   page.pdf()); the in-flow .doc-footer was a redundant second footer and is gone.
   font-family MUST be set here or the page-number counter falls back to a serif (that
   leaked LiberationSerif into pdffonts — F4.1). */
@page{size:A4 portrait;margin:18mm 17mm 20mm;
  @bottom-left{content:"__RGN_FOOTER__";font-family:var(--font);font-size:var(--fs-footer);color:#475569;}
  @bottom-right{content:counter(bd);font-family:var(--font);font-size:var(--fs-footer);color:#475569;}
}
/* F4.3 — Chromium ignores `counter-reset: page`, so the body uses its own custom
   counter `bd` incremented per body page: the numbered sequence restarts at 1 after the
   unnumbered cover (which neither increments nor prints a number). */
@page body{counter-increment:bd;}
@page cover{margin:0;@bottom-left{content:none;}@bottom-right{content:none;}}

/* Screen: a centred A4 "sheet" with a soft shadow; print: edge to edge. The body
   content is the `body` named page (F4.3 — custom page-number counter restarts at 1). */
.screen-wrap{max-width:210mm;margin:0 auto 18mm;padding:16mm 20mm;background:#fff;
  box-shadow:0 1px 3px rgba(15,23,42,.08),0 12px 40px rgba(15,23,42,.10);page:body;}

h1{font-size:26pt;font-weight:800;color:var(--ink);margin:0 0 6pt;line-height:1.14;letter-spacing:-.01em;}
h2{font-size:var(--fs-h2);font-weight:700;color:var(--heading);margin:22pt 0 9pt;line-height:1.2;}
h2 .num{color:var(--accent);font-weight:800;margin-right:.45em;}
h3{font-size:var(--fs-h3);font-weight:700;color:var(--heading);margin:14pt 0 6pt;}
/* F4.2 — a heading that opens a section (i.e. starts a page after a break) carries no
   top margin, so it sits flush to the top print margin instead of dropping down. */
.section:first-child>h2,.section>h2:first-child{margin-top:0;}
strong,b,.meta-grid .v{color:var(--ink);}
p{margin:0 0 7pt;color:var(--ink-body);}
a{color:var(--accent);text-decoration:none;}
a:hover{text-decoration:underline;}
small,.muted{color:var(--muted);}
.mono{font-family:var(--mono);}
hr{border:none;border-top:1px solid var(--line);margin:16pt 0;}

/* Cover ------------------------------------------------------------------ */
.cover{position:relative;height:297mm;width:100%;page:cover;overflow:hidden;color:var(--ink);
  display:flex;flex-direction:column;background:#fff;page-break-after:always;margin:0 auto;}
.cover .top{flex:0 0 55%;padding:30mm 24mm 0;}
.cover .brand{font-size:11pt;font-weight:800;letter-spacing:.32em;color:var(--accent);text-transform:uppercase;}
.cover .top h1{font-size:30pt;margin:16pt 0 2pt;}
.cover .doc-sub{font-size:17pt;color:var(--accent);font-weight:400;}
.cover .tier-badge{display:inline-block;margin-top:16pt;padding:5pt 14pt;border-radius:999px;
  background:var(--chip);color:var(--accent-2);font-weight:700;font-size:9pt;letter-spacing:.06em;text-transform:uppercase;}
.cover .meta{margin-top:22pt;color:var(--ink-2);font-size:10.5pt;line-height:1.9;}
.cover .meta b{color:var(--ink);font-weight:700;}
.cover .meta .sep{color:var(--accent);margin:0 .45em;}
.cover .meta .client{font-weight:700;color:var(--ink);}
.cover .meta .date{color:var(--ink-2);}
.cover .bottom{flex:1 1 45%;position:relative;color:#fff;overflow:hidden;
  background:
    radial-gradient(120% 90% at 18% 0%, var(--cover-glow) 0%, rgba(212,204,252,0) 42%),
    linear-gradient(160deg,var(--cover-3) 0%,var(--cover-2) 48%,var(--cover-1) 100%);}
.cover .bottom .wave{position:absolute;inset:0;width:100%;height:100%;}
.cover .bottom .content{position:absolute;left:24mm;right:24mm;bottom:16mm;top:14mm;
  display:flex;flex-direction:column;justify-content:flex-end;}
.cover .logo{font-size:16pt;font-weight:800;letter-spacing:.02em;}
.cover .contact{margin-top:9pt;font-size:8.5pt;line-height:1.8;opacity:.92;}
.cover .confidential{margin-top:14pt;font-size:7pt;opacity:.82;max-width:120mm;line-height:1.5;}

/* Cards & panels --------------------------------------------------------- */
.card{border:1px solid var(--line);border-radius:12px;padding:13pt 16pt;margin:11pt 0;background:#fff;}
.panel{background:var(--panel);border-radius:10px;padding:10pt 13pt;margin:9pt 0;}
.callout{background:var(--panel);border-left:3px solid var(--accent);border-radius:8px;
  padding:9pt 13pt;margin:10pt 0;font-size:var(--fs-callout);color:var(--ink-2);}
/* F4.15 — the "no weaknesses identified" result callout: same lavender panel, an
   all-clear green accent and ink text so it reads as a positive outcome, not a note. */
.callout.callout-clear{border-left-color:#16a34a;color:var(--ink);font-weight:600;}
.meta-grid{display:grid;grid-template-columns:repeat(3,1fr);gap:11pt 18pt;}
.meta-grid .k{font-size:7.5pt;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);margin-bottom:1pt;}
.meta-grid .v{font-size:10.5pt;font-weight:600;color:var(--ink);}
/* F4.5 — Domain and Scan ID are mono 700. */
.meta-grid .v.mono700{font-family:var(--mono);font-weight:700;font-size:9.6pt;}

/* KPI tiles -------------------------------------------------------------- */
/* F4.5 — borderless lavender tiles: icon + 19pt/700 number + 7.8pt/600 sentence-case
   label; the number turns red only when it is > 0 (the ".alert" modifier). */
.kpis{display:grid;grid-template-columns:repeat(4,1fr);gap:11pt;margin:14pt 0;}
.kpi{border:none;border-radius:12px;padding:13pt 10pt;text-align:center;background:#f4f1fb;}
.kpi .ico{color:var(--accent-2);margin-bottom:5pt;opacity:.85;}
.kpi .n{font-size:19pt;font-weight:700;color:var(--ink);line-height:1;}
.kpi .n.alert{color:var(--sev-critical);}
.kpi .l{font-size:7.8pt;font-weight:600;text-transform:none;letter-spacing:0;color:var(--muted);margin-top:5pt;}

/* Severity pills --------------------------------------------------------- */
.pill{display:inline-block;padding:2.5pt 9pt;border-radius:999px;font-size:var(--fs-pill);font-weight:700;
  letter-spacing:.04em;text-transform:uppercase;white-space:nowrap;}
.pill.critical{background:var(--sev-critical-bg);color:var(--sev-critical-tx);}
.pill.high{background:var(--sev-high-bg);color:var(--sev-high-tx);}
.pill.medium{background:var(--sev-medium-bg);color:var(--sev-medium-tx);}
.pill.low{background:var(--sev-low-bg);color:var(--sev-low-tx);}
.pill.info,.pill.informational{background:var(--sev-info-bg);color:var(--sev-info-tx);}

/* Charts ----------------------------------------------------------------- */
/* F4.1 — SVG <text> has no inherited font-family in Chromium, so the donut/gauge
   numerals fell back to Liberation Serif and that face leaked into pdffonts. Pin every
   chart label to the report sans so only Inter + JetBrains Mono are ever embedded. */
svg text{font-family:var(--font);}
.charts{display:flex;gap:26pt;align-items:center;flex-wrap:wrap;margin:12pt 0;}
.charts .donut-wrap{flex:0 0 auto;}
.legend{font-size:9pt;color:var(--ink-2);}
.legend .row{display:flex;align-items:center;gap:7pt;margin:3pt 0;}
.legend .sw{width:11pt;height:11pt;border-radius:3px;display:inline-block;flex:0 0 auto;}
.legend .lv{margin-left:auto;font-weight:700;color:var(--ink);padding-left:16pt;}
.bars{flex:1 1 230pt;min-width:200pt;}
.bars .bar-row{display:flex;align-items:center;gap:9pt;margin:5pt 0;font-size:8.5pt;}
.bars .bar-row .cat{flex:0 0 34%;color:var(--ink-2);text-align:right;}
.bars .bar-track{flex:1 1 auto;background:var(--panel-2);border-radius:999px;height:10pt;overflow:hidden;}
/* F4.6 — the fill is an inline <span>; width/height are ignored until it is a block,
   so without display:block nothing draws. */
.bars .bar{display:block;height:10pt;border-radius:999px;background:var(--accent);}
.bars .bar-row .cnt{flex:0 0 auto;font-weight:700;color:var(--ink);}

/* Exposure gauge --------------------------------------------------------- */
/* F4.5 — the §4.4 text sits LEFT under a "Overall Exposure Level: {Level}" heading;
   the 240° gradient dial sits RIGHT. */
.gauge{display:flex;align-items:center;gap:22pt;margin:12pt 0;flex-wrap:wrap;}
.gauge .gauge-text{flex:1 1 240pt;min-width:220pt;}
.gauge .gauge-head{font-size:11pt;font-weight:700;color:var(--ink);margin-bottom:5pt;}
.gauge .gauge-text p{font-size:9pt;color:var(--ink-2);margin:0;line-height:1.5;}
.gauge .gauge-dial{flex:0 0 auto;text-align:center;}
.gauge .lvl{font-size:8pt;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin-top:2pt;}

/* Tables ----------------------------------------------------------------- */
table{width:100%;border-collapse:collapse;font-size:var(--fs-table);margin:9pt 0;}
th{background:var(--panel-2);text-align:left;font-weight:700;color:var(--ink-2);
  padding:5pt 9pt;border-bottom:1.5px solid var(--line);font-size:var(--fs-th);text-transform:uppercase;letter-spacing:.05em;}
/* F4.5 — denser table rows (as in the reference) keep multi-row tables within budget. */
td{padding:5pt 9pt;border-bottom:1px solid var(--line);vertical-align:top;}
tbody tr:last-child td{border-bottom:none;}
td .z,td.z{color:var(--muted);}
/* F4.7 — the header row repeats on every page a table spans; rows never split. */
thead{display:table-header-group;}
tr{break-inside:avoid;}
/* F4.7 — Fix Plan by Owner: lavender header with rounded outer corners. */
.owner-table thead th{background:var(--chip);color:var(--accent-2);}
.owner-table thead th:first-child{border-top-left-radius:9px;}
.owner-table thead th:last-child{border-top-right-radius:9px;}
.owner-table td.hot{color:var(--sev-critical-tx);font-weight:700;}

/* Top-weakness / list ---------------------------------------------------- */
.toplist{list-style:none;margin:8pt 0;padding:0;}
.toplist li{padding:7pt 0;border-bottom:1px solid var(--line);font-size:9.5pt;display:flex;
  align-items:baseline;gap:8pt;}
.toplist li:last-child{border-bottom:none;}
.toplist .wid{font-family:var(--mono);color:var(--accent-2);font-size:8.5pt;}
.toplist .pill{margin-left:auto;}

/* Finding cards ---------------------------------------------------------- */
.finding{border:1px solid var(--line);border-radius:12px;padding:14pt 16pt;margin:12pt 0;
  break-inside:avoid;background:#fff;}
/* F4.9 — Full Report cards have NO box: a hairline separates them and there is no forced
   page break per card. Sub-blocks avoid breaking; a block heading never ends a page. */
.finding.full{border:none;border-radius:0;border-top:1px solid var(--line);
  padding:15pt 0 11pt;margin:0;break-inside:auto;background:transparent;}
.finding.full:first-of-type{border-top:none;}
.finding.full .block-label{break-after:avoid;margin:12pt 0 4pt;}
.finding.full .fhead{margin-bottom:3pt;}
.finding.full p{margin:0 0 8pt;}
.finding.full .callout,.finding.full .ownerbox,.finding.full .proof,
.finding.full .reflist,.finding.full table{break-inside:avoid;}
/* F4.10 — the compact (Fix Actions) card keeps the boxed shell; its title is 13pt ink
   (vs the full card's 12.5pt heading) and the Affected Asset is a single bullet. */
.finding.compact .ftitle{font-size:13pt;color:var(--ink);}
.assetlist{list-style:disc;margin:4pt 0 7pt 1.2em;padding:0;}
.assetlist li{margin:2.5pt 0;font-size:9pt;}
/* F4.9 — critical/high summary callout; the Details impact paragraph; bulleted,
   bold references with an external-link glyph. */
.fcallout{margin:8pt 0;}
.finding .impact{color:var(--ink-2);}
.reflist{list-style:disc;margin:4pt 0 7pt 1.2em;padding:0;}
.reflist li{margin:2.5pt 0;font-size:9pt;}
.extlink{color:var(--accent);font-weight:400;}
.proof .evref,.evref{font-size:8.5pt;color:var(--ink-2);margin:0 0 4pt;}
.finding .fhead{display:flex;justify-content:space-between;align-items:flex-start;gap:14pt;}
/* F4.16 — min-width:0 lets the title column shrink so a 300-char URL wraps instead of
   shoving the severity pill off the page; the pill column never shrinks. */
.finding .fhead>div:first-child{min-width:0;flex:1 1 auto;}
.finding .fhead>div:last-child{flex:0 0 auto;}
.finding .ftitle{font-size:12.5pt;font-weight:700;color:var(--heading);margin:0;line-height:1.3;
  overflow-wrap:anywhere;min-width:0;}
.finding .fmeta{font-size:8pt;color:var(--muted);margin:4pt 0 9pt;font-family:var(--mono);letter-spacing:.01em;}
.finding ol,.finding ul{margin:4pt 0 7pt 1.1em;padding:0;}
.finding li{margin:2.5pt 0;font-size:9pt;}
.finding .chips{margin:8pt 0 2pt;}
.chip{display:inline-block;background:var(--chip);color:var(--accent-2);border-radius:7px;
  padding:2.5pt 9pt;font-size:8pt;font-weight:600;margin:0 5pt 5pt 0;white-space:nowrap;}
/* Hardening-review status chips (F3.6). */
.chip.ok{background:#e7f6ec;color:#15803d;}
.chip.warn{background:var(--sev-medium-bg);color:var(--sev-medium-tx);}
.chip.bad{background:var(--sev-critical-bg);color:var(--sev-critical-tx);}
.chip.muted{background:var(--panel-2);color:var(--muted);}
.block-label{font-size:7.5pt;font-weight:800;text-transform:uppercase;letter-spacing:.08em;
  color:var(--accent);margin:11pt 0 3pt;}
.proof{background:#0f172a;color:#e2e8f0;border-radius:9px;padding:10pt 12pt;font-family:var(--mono);
  font-size:7.5pt;line-height:1.55;white-space:pre-wrap;word-break:break-word;overflow:hidden;margin:4pt 0;}
.proof .k{color:var(--accent);}
.locked{background:var(--panel);border:1px dashed #d8cdf4;border-radius:9px;padding:11pt 13pt;
  color:var(--ink-2);font-size:9pt;}
.locked .cta{display:inline-block;margin-top:7pt;color:var(--accent-2);font-weight:700;}

/* Continuous short findings (F3.7): compact rows + one upsell panel per group. */
.short-group{margin:10pt 0;}
.short-row{display:flex;align-items:baseline;gap:8pt;flex-wrap:wrap;padding:7pt 0;
  border-bottom:1px solid var(--line);}
.short-row .sid{font-size:8pt;color:var(--accent-2);}
.short-row .stitle{font-weight:600;color:var(--ink);font-size:9.5pt;}
.short-row .sdesc{flex-basis:100%;color:var(--ink-2);font-size:8.5pt;margin-top:3pt;}
.upsell{background:var(--panel);border:1px solid #d8cdf4;border-left:3px solid var(--accent);
  border-radius:9px;padding:10pt 13pt;margin:8pt 0 4pt;color:var(--ink-2);font-size:9pt;}
.upsell .cta{display:inline-block;margin-top:2pt;color:var(--accent-2);font-weight:700;text-decoration:none;}

/* F4.11 — Overview (free) Fix Actions: one sample writeup with a ribbon, then a compact
   locked table per severity band, then one upgrade panel. */
.sample-card{margin:10pt 0 14pt;}
.sample-ribbon{display:inline-block;background:var(--accent);color:#fff;font-size:7.3pt;
  font-weight:700;text-transform:uppercase;letter-spacing:.06em;padding:3pt 10pt;border-radius:8px;
  margin-bottom:6pt;}
.lockgroup{margin:12pt 0;break-inside:auto;}
.lockband{font-size:8.6pt;font-weight:800;text-transform:uppercase;letter-spacing:.05em;
  padding:4pt 10pt;border-radius:8px;margin:0 0 3pt;break-after:avoid;}
.lockband.sev-critical{background:var(--sev-critical-bg);color:var(--sev-critical-tx);}
.lockband.sev-high{background:var(--sev-high-bg);color:var(--sev-high-tx);}
.lockband.sev-medium{background:var(--sev-medium-bg);color:var(--sev-medium-tx);}
.lockband.sev-low{background:var(--sev-low-bg);color:var(--sev-low-tx);}
.lockband.sev-info{background:var(--sev-info-bg);color:var(--sev-info-tx);}
.lockwording{font-size:7.9pt;color:var(--ink-2);margin:0 0 5pt;}
.locktable{margin:0 0 4pt;}
.locktable .idcol{white-space:nowrap;}
.locktable td,.locktable th{padding-top:3.5pt;padding-bottom:3.5pt;}
.locktable th.lk,.locktable td.lk{width:14pt;text-align:center;color:var(--muted);padding-left:6pt;padding-right:0;}
.locktable .lk-ico{vertical-align:middle;}
.vh{position:absolute;width:1px;height:1px;overflow:hidden;clip:rect(0 0 0 0);white-space:nowrap;}

/* Methodology & Disclaimer appendix (F3.10): two-column technique list + end mark. */
ul.cols2{columns:2;column-gap:20pt;margin:6pt 0;}
ul.cols2 li{break-inside:avoid;}
.caveat{color:var(--ink-2);font-size:8.5pt;}
.endmark{margin-top:12pt;color:var(--muted);font-size:8pt;}

/* TOC / sections --------------------------------------------------------- */
/* F4.5 — roadmap-section density: tight list rows keep the three horizons inside
   the Executive-Summary page budget. */
.roadmap ul{list-style:disc;margin:3pt 0 9pt 1.2em;padding:0;}
.roadmap li{margin:1.4pt 0;font-size:9pt;line-height:1.36;}
.roadmap h3{margin:11pt 0 4pt;break-after:avoid;}
.roadmap h3 .chip{margin-left:2pt;}
.roadmap>p{margin:0 0 5pt;}

/* F4.8 — the table of contents: linked rows with dotted leaders and a page number
   (full report = numbered sections; fix actions = severity bands). The block takes its
   own page so filling the page numbers on pass 2 never repaginates the body. */
.toc-wrap{break-after:page;margin:0 0 6pt;}
.toc-title{font-size:var(--fs-h2);font-weight:700;color:var(--heading);margin:0 0 9pt;}
.toc{list-style:none;margin:0;padding:0;}
.toc li{margin:0;}
.toc li a{display:flex;align-items:baseline;text-decoration:none;color:var(--ink);
  padding:4pt 0;font-size:9.5pt;}
.toc li.lvl2 a{padding-left:16pt;color:var(--ink-2);font-size:9pt;}
.toc .t{flex:0 1 auto;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;}
.toc .t .n{color:var(--accent);font-weight:700;margin-right:5pt;}
.toc .ldr{flex:1 1 auto;margin:0 5pt;border-bottom:1px dotted var(--muted);
  align-self:flex-end;transform:translateY(-3px);min-width:10pt;}
.toc .pg{flex:0 0 auto;color:var(--muted);font-variant-numeric:tabular-nums;
  min-width:14pt;text-align:right;}
.section{page-break-inside:auto;}

/* F4.13 — HTML on screen: the document reads as a stack of 210 mm sheets with soft
   shadows (the cover is the first sheet); on a wide viewport the TOC becomes a sticky
   sidebar and the inline leaders/page numbers (a print concept) are hidden. The print
   CSS below is untouched. */
@media screen{
  body{background:#e9e8f0;}
  .cover{width:210mm;max-width:210mm;margin:24px auto 0;
    box-shadow:0 1px 3px rgba(15,23,42,.08),0 12px 40px rgba(15,23,42,.10);}
  .screen-wrap{margin:24px auto;}
  .toc .ldr,.toc .pg{display:none;}
  .toc li a{padding:3pt 0;}
  .toc li a:hover{color:var(--accent);}
  a:focus-visible,.toc li a:focus-visible{outline:2px solid var(--accent);outline-offset:2px;}
}
@media screen and (min-width:1100px){
  /* The TOC lifts out of the sheet into a sticky sidebar in the left gutter. */
  .toc-wrap{position:fixed;top:24px;left:max(12px,calc((100vw - 794px) / 2 - 212px));
    width:200px;max-height:calc(100vh - 48px);overflow:auto;margin:0;break-after:auto;
    background:#fff;border:1px solid var(--line);border-radius:10px;padding:13px 15px;
    box-shadow:0 1px 3px rgba(15,23,42,.08),0 10px 30px rgba(15,23,42,.08);z-index:5;}
  .toc-wrap .toc-title{font-size:11.5pt;margin-bottom:7px;}
  .toc-wrap .toc li a{font-size:8.6pt;}
}

/* Print refinements ------------------------------------------------------ */
@media print{
  body{background:#fff;}
  .screen-wrap{box-shadow:none;margin:0 auto;padding:0;max-width:none;}
  /* F4.10 — in Fix Actions (compact) each critical/high card starts a page; F4.9 — the
     Full Report has NO forced page break per card (cards flow with hairlines). */
  .finding.compact.sev-critical,.finding.compact.sev-high{break-before:page;}
  /* F4.18 — page-break hygiene: a heading or label never ends a page (so it is never
     orphaned from the content it introduces), and a table row never splits. */
  h2,h3,.block-label,.lockband,.toc-title,.gauge-head,.sample-ribbon{break-after:avoid;}
  tr{break-inside:avoid;}
  .kpi,.callout,.ownerbox,.lockgroup,.short-row{break-inside:avoid;}
  /* F4.18 — Full Report top-level sections start on a fresh page (scoped to the
     .doc-full-report document so the Executive Summary / Fix Actions documents, which
     share the .section markup, never force these breaks). The first section does not
     double-break — the TOC already closes with a page break before it. */
  .doc-full-report .section{break-before:page;}
  .doc-full-report .section:first-of-type{break-before:auto;}
}
"""


#: Neutral default footer used only when no brand is supplied (tests / admin raw
#: path). The brand is NOT hard-coded in the stylesheet (F1.6 / DES-SYS-03): the
#: live footer text comes from ``ctx["brand"]["footer"]`` via ``footer_text``.
_DEFAULT_FOOTER = "Ragnarøk by Svalbard Security · Confidential"

#: Characters stripped from an operator-supplied footer before it is dropped into
#: the CSS ``content:"…"`` inside a ``<style>`` element: ``"`` closes the string,
#: ``\`` starts a CSS escape, and ``<>`` plus newlines could break out of the
#: style element (D3). The footer is operator-controlled, not user input, so this
#: is defence-in-depth against a mis-set brand string, not an untrusted sink.
_FOOTER_UNSAFE = re.compile(r"[\\<>\r\n\t]")


def _sanitize_footer(footer_text: str | None) -> str:
    footer = footer_text or _DEFAULT_FOOTER
    footer = _FOOTER_UNSAFE.sub("", footer).replace('"', "'")
    return footer.strip() or _DEFAULT_FOOTER


@functools.lru_cache(maxsize=8)
def build_css(footer_text: str | None = None) -> str:
    """Return the complete inline stylesheet (embedded fonts + design tokens).

    ``footer_text`` is substituted into the ``@page`` print footer. The cache is
    keyed on ``footer_text`` so one brand's footer can never be served to
    another (F1.6 — ``build_css`` must not cache across brands).
    """
    footer = _sanitize_footer(footer_text)
    return _font_faces() + _RAGNAROK_CSS.replace("__RGN_FOOTER__", footer)


__all__ = ["build_css"]
