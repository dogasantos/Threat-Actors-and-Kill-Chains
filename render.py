#!/usr/bin/env python3
"""Render the README and its SVG figures from takc.json and takc.stats.json.

Kept apart from generate_takc.py so the data build and the presentation stay
separable. generate_takc.py calls render() after it writes the two JSON files.
Figures are plain SVG with their own light background panel, so they read the
same under GitHub's light and dark themes.
"""
from __future__ import annotations

import html
import json
from pathlib import Path

# Sequential single-hue ramp (light -> dark teal), for the heat cells.
RAMP = ["#eef6f6", "#cfe8e6", "#9fd3cf", "#66b8b2", "#2f9690", "#0f6e69", "#0a4f4b"]
INK = "#1b2b2a"
MUTED = "#5b6b6a"
GRID = "#d7e2e1"
PANEL = "#ffffff"
BAR = "#0f6e69"
BAR2 = "#d98c2b"  # ransomware subset


def esc(s: str) -> str:
    return html.escape(str(s), quote=True)


def ramp_color(value: int, vmax: int) -> str:
    if value <= 0 or vmax <= 0:
        return RAMP[0]
    idx = 1 + round((value / vmax) * (len(RAMP) - 2))
    return RAMP[min(idx, len(RAMP) - 1)]


def heatmap_svg(records, tactic_order, top_n=25) -> str:
    ranked = sorted(
        records,
        key=lambda r: sum(len(v) for v in r["killchain"].values()),
        reverse=True,
    )[:top_n]
    counts = [
        [len(r["killchain"].get(slug, ())) for slug in tactic_order] for r in ranked
    ]
    vmax = max((c for row in counts for c in row), default=1)

    left, top = 196, 158
    cell_w, cell_h, gap = 30, 20, 3
    cols, rows = len(tactic_order), len(ranked)
    width = left + cols * (cell_w + gap) + 24
    height = top + rows * (cell_h + gap) + 56

    p = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="Segoe UI,Helvetica,Arial,sans-serif">',
        f'<rect width="{width}" height="{height}" rx="14" fill="{PANEL}"/>',
        f'<text x="24" y="34" font-size="17" font-weight="700" fill="{INK}">'
        f'Techniques per tactic, top {rows} actors by breadth</text>',
        f'<text x="24" y="54" font-size="12" fill="{MUTED}">'
        f'Darker means more ATT&amp;CK techniques attributed in that tactic.</text>',
    ]
    for ci, slug in enumerate(tactic_order):
        x = left + ci * (cell_w + gap) + cell_w / 2
        p.append(
            f'<text x="{x:.1f}" y="{top - 8}" font-size="12" fill="{INK}" '
            f'text-anchor="start" transform="rotate(-45 {x:.1f} {top - 8})">{esc(slug)}</text>'
        )
    for ri, r in enumerate(ranked):
        y = top + ri * (cell_h + gap)
        label = r["threat-actor"]
        if len(label) > 26:
            label = label[:25] + "\u2026"
        p.append(
            f'<text x="{left - 10}" y="{y + cell_h - 6}" font-size="12" '
            f'fill="{INK}" text-anchor="end">{esc(label)}</text>'
        )
        for ci, slug in enumerate(tactic_order):
            x = left + ci * (cell_w + gap)
            v = counts[ri][ci]
            fill = ramp_color(v, vmax)
            tcolor = "#ffffff" if v > vmax * 0.55 else INK
            p.append(
                f'<rect x="{x}" y="{y}" width="{cell_w}" height="{cell_h}" rx="4" '
                f'fill="{fill}"><title>{esc(label)} \u2013 {esc(slug)}: {v}</title></rect>'
            )
            if v:
                p.append(
                    f'<text x="{x + cell_w / 2:.1f}" y="{y + cell_h - 6}" '
                    f'font-size="10" fill="{tcolor}" text-anchor="middle">{v}</text>'
                )
    # legend
    ly = top + rows * (cell_h + gap) + 24
    p.append(f'<text x="24" y="{ly + 12}" font-size="11" fill="{MUTED}">less</text>')
    for i, c in enumerate(RAMP):
        p.append(
            f'<rect x="{64 + i * 22}" y="{ly}" width="20" height="14" rx="3" fill="{c}"/>'
        )
    p.append(
        f'<text x="{64 + len(RAMP) * 22 + 6}" y="{ly + 12}" font-size="11" '
        f'fill="{MUTED}">more (max {vmax})</text>'
    )
    p.append("</svg>")
    return "\n".join(p)


def annual_svg(kev) -> str:
    per = kev.get("per_year", {})
    ransom = kev.get("per_year_ransomware", {})
    years = [y for y in sorted(per) if int(y) >= 2021]
    if not years:
        years = sorted(per)
    vals = [per[y] for y in years]
    vmax = max(vals + [1])

    left, top, right = 54, 70, 20
    plot_h, gap = 220, 26
    bar_w = 46
    width = left + len(years) * (bar_w + gap) + right
    height = top + plot_h + 56

    def sy(v):
        return top + plot_h - (v / vmax) * plot_h

    p = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="Segoe UI,Helvetica,Arial,sans-serif">',
        f'<rect width="{width}" height="{height}" rx="14" fill="{PANEL}"/>',
        f'<text x="24" y="32" font-size="17" font-weight="700" fill="{INK}">'
        f'CISA KEV: vulnerabilities added per year</text>',
        f'<text x="24" y="52" font-size="12" fill="{MUTED}">'
        f'The amber band marks those flagged as used in ransomware campaigns.</text>',
    ]
    for frac in (0, 0.5, 1):
        gy = top + plot_h - frac * plot_h
        gv = round(vmax * frac)
        p.append(
            f'<line x1="{left}" y1="{gy:.1f}" x2="{width - right}" y2="{gy:.1f}" '
            f'stroke="{GRID}" stroke-width="1"/>'
        )
        p.append(
            f'<text x="{left - 8}" y="{gy + 4:.1f}" font-size="10" fill="{MUTED}" '
            f'text-anchor="end">{gv}</text>'
        )
    for i, y in enumerate(years):
        x = left + i * (bar_w + gap) + gap / 2
        total = per[y]
        rv = ransom.get(y, 0)
        yt = sy(total)
        p.append(
            f'<rect x="{x:.1f}" y="{yt:.1f}" width="{bar_w}" height="{top + plot_h - yt:.1f}" '
            f'rx="4" fill="{BAR}"><title>{esc(y)}: {total} added</title></rect>'
        )
        if rv:
            yr = sy(rv)
            p.append(
                f'<rect x="{x:.1f}" y="{yr:.1f}" width="{bar_w}" height="{top + plot_h - yr:.1f}" '
                f'rx="4" fill="{BAR2}"><title>{esc(y)}: {rv} ransomware-linked</title></rect>'
            )
        p.append(
            f'<text x="{x + bar_w / 2:.1f}" y="{yt - 6:.1f}" font-size="11" '
            f'fill="{INK}" text-anchor="middle" font-weight="600">{total}</text>'
        )
        p.append(
            f'<text x="{x + bar_w / 2:.1f}" y="{top + plot_h + 18:.1f}" font-size="11" '
            f'fill="{MUTED}" text-anchor="middle">{esc(y)}</text>'
        )
    lx = left
    ly = height - 14
    p.append(f'<rect x="{lx}" y="{ly - 10}" width="12" height="12" rx="2" fill="{BAR}"/>')
    p.append(f'<text x="{lx + 18}" y="{ly}" font-size="11" fill="{MUTED}">added</text>')
    p.append(f'<rect x="{lx + 78}" y="{ly - 10}" width="12" height="12" rx="2" fill="{BAR2}"/>')
    p.append(
        f'<text x="{lx + 96}" y="{ly}" font-size="11" fill="{MUTED}">ransomware-linked</text>'
    )
    p.append("</svg>")
    return "\n".join(p)


def tactic_table(stats) -> str:
    rows = ["| Tactic | Actors | Techniques |", "|---|---:|---:|"]
    for t in stats["tactics"]:
        rows.append(f"| `{t['slug']}` | {t['actors']:,} | {t['techniques']:,} |")
    return "\n".join(rows)


def top_tech_table(stats, tech_names) -> str:
    rows = ["| Technique | Actors |", "|---|---:|"]
    for tid, n in stats["top_techniques"][:12]:
        name = tech_names.get(tid, "")
        label = f"`{tid}` {name}".strip()
        rows.append(f"| {label} | {n:,} |")
    return "\n".join(rows)


def readme(stats, records, tech_names) -> str:
    gen = stats["generated_at"][:10]
    kev = stats["kev"]
    years = kev.get("per_year", {})
    ransom = kev.get("per_year_ransomware", {})
    year_rows = ["| Year | KEV added | Ransomware-linked |", "|---|---:|---:|"]
    for y in sorted(years):
        if int(y) < 2021:
            continue
        year_rows.append(f"| {y} | {years[y]:,} | {ransom.get(y, 0):,} |")
    year_table = "\n".join(year_rows)

    sample = next((r for r in records if r["threat-actor"] == "APT28"), records[0])
    trimmed = {
        "threat-actor": sample["threat-actor"],
        "aliases": sample["aliases"][:3] + (["..."] if len(sample["aliases"]) > 3 else []),
        "sources": sample["sources"],
        "ransomware": sample["ransomware"],
        "attack-id": sample.get("attack-id", ""),
        "killchain": {
            k: sample["killchain"][k][:3] + (["..."] if len(sample["killchain"][k]) > 3 else [])
            for k in list(sample["killchain"])[:3]
        },
    }
    example = json.dumps(trimmed, indent=2)

    return f"""# ta-kc — Threat Actor Kill Chains

A daily index that maps threat actors to the MITRE ATT&CK techniques attributed
to them, grouped by the ATT&CK Enterprise tactics in kill-chain order. One
machine-readable file, `takc.json`, rebuilt every day from public sources.

![Techniques per tactic for the broadest actors](assets/matrix.svg)

<!-- stats:start -->
**{stats['actors']:,} actors** · **{stats['distinct_techniques']:,} distinct techniques** ·
{stats['by_source'].get('attack', 0):,} from MITRE ATT&CK ·
{stats['by_source'].get('ransomware.live', 0):,} from ransomware.live ·
{stats['both_sources']:,} in both · {stats['ransomware_actors']:,} ransomware crews

<sub>Data last rebuilt on {gen}.</sub>
<!-- stats:end -->

## What is in the file

`takc.json` is a JSON array. Each element is one actor:

```json
{example}
```

- **`threat-actor`** — the canonical name. Names from different sources are
  reconciled through MISP galaxy synonyms, so an actor appears once.
- **`aliases`** — every other name seen for the actor across the sources.
- **`sources`** — which feeds carry technique data for it: `attack`,
  `ransomware.live`, or both.
- **`ransomware`** — true when a ransomware crew.
- **`attack-id`** — the ATT&CK group id (`Gxxxx`) when the actor is a named
  ATT&CK group.
- **`killchain`** — tactic slug to the sorted list of ATT&CK technique ids
  (`Txxxx`, sub-techniques as `Txxxx.yyy`) the actor uses in that tactic.

## Tactics

Tactics and their kill-chain order are read live from the ATT&CK matrix, so an
ATT&CK change carries through without editing code. ATT&CK v20 renamed Defense
Evasion to **Stealth** (`stealth`) and split out **Defense Impairment**
(`defense-impairment`); both appear below.

<!-- tactics:start -->
{tactic_table(stats)}
<!-- tactics:end -->

## Most attributed techniques

<!-- toptech:start -->
{top_tech_table(stats, tech_names)}
<!-- toptech:end -->

## Annual exploitation (CISA KEV)

CISA KEV names no actor, so it adds no technique to the index. It does anchor the
timeline: how many vulnerabilities enter the catalogue each year and how many are
flagged as used in ransomware campaigns.

![CISA KEV additions per year](assets/annual.svg)

<!-- years:start -->
{year_table}
<!-- years:end -->

<sub>KEV catalogue version {kev.get('catalog_version', '')}, {kev.get('total', 0):,} entries.</sub>

## Sources

- **MITRE ATT&CK** (Enterprise STIX, `attack-stix-data`) — named Groups and the
  techniques attributed to them. The authoritative technique source.
- **ransomware.live** (v2 API) — ransomware crews and their mapped TTPs, for the
  crews ATT&CK does not track as Groups.
- **MISP galaxy** `threat-actor` cluster — synonyms, used only to merge names so
  the same actor is not listed twice.
- **CISA KEV** — the annual exploitation statistics above.

## Build it yourself

```sh
python3 generate_takc.py          # fetches every source, writes takc.json
```

Pass `--attack`, `--ransomware`, `--misp` or `--kev` to read a local copy of a
source instead of fetching it.

## Credits & license

Built and maintained by [dogasantos](https://github.com/dogasantos). The index
is derived from the sources above; each keeps its own terms. MITRE ATT&CK is
© The MITRE Corporation, released under the ATT&CK terms of use. ransomware.live
data is by Julien Mousqueton. MISP galaxy is by the MISP community. CISA KEV is
public-domain U.S. government work.

Released under the MIT License. See `LICENSE`.
"""


def render(root: Path, stats: dict, records: list, tech_names: dict) -> None:
    assets = root / "assets"
    assets.mkdir(exist_ok=True)
    (assets / "matrix.svg").write_text(heatmap_svg(records, stats["tactic_order"]))
    (assets / "annual.svg").write_text(annual_svg(stats["kev"]))
    (root / "README.md").write_text(readme(stats, records, tech_names))
