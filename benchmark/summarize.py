#!/usr/bin/env python3
"""Summarize bbx benchmark results: markdown table and an SVG chart.

Usage: python3 summarize.py RESULTS_DIR
Reads RESULTS_DIR/results.csv and writes RESULTS_DIR/summary.md and RESULTS_DIR/chart_<phase>.svg.
Standard library only.
"""
from __future__ import annotations

import csv
import statistics
import sys
from collections import defaultdict
from html import escape
from pathlib import Path

TOOL_ORDER = ["scp", "rsync", "rsyncW", "mscp", "bbcp", "rclone", "bbx_enc", "bbx_clear"]
TOOL_LABEL = {
    "scp": "scp",
    "rsync": "rsync",
    "rsyncW": "rsync -W",
    "mscp": "mscp",
    "bbcp": "bbcp",
    "rclone": "rclone",
    "bbx_enc": "bbx (encrypted)",
    "bbx_clear": "bbx (clear)",
}
PHASE_TITLE = {
    "A": "Phase A: one file, each tool at its usual setting",
    "B": "Phase B: one file, by connection count",
    "C": "Phase C: a folder of large files",
}


def key_of(r):
    tool = r["tool"]
    order = TOOL_ORDER.index(tool) if tool in TOOL_ORDER else len(TOOL_ORDER)
    return (r["phase"], r["direction"] != "push", order, int(r["conns"]))


def load(path: Path):
    with path.open(newline="") as f:
        return list(csv.DictReader(f))


def group(rows):
    g = defaultdict(lambda: {"ok": [], "bad": defaultdict(int), "secs": [], "cpu": [], "rss": []})
    for r in rows:
        k = (r["phase"], r["direction"], r["tool"], r["conns"])
        cell = g[k]
        if r["status"] == "OK":
            cell["ok"].append(float(r["mib_s"]))
            cell["secs"].append(float(r["seconds"]))
            if r.get("cpu_pct"):
                cell["cpu"].append(float(r["cpu_pct"]))
            if r.get("max_rss_kb"):
                cell["rss"].append(float(r["max_rss_kb"]))
        else:
            cell["bad"][r["status"]] += 1
    return g


def fmt(x, nd=2):
    return f"{x:.{nd}f}"


def table(g, phase):
    lines = [
        "| direction | tool | conns | median MiB/s | min | max | OK runs | not OK | median CPU % | median RSS MiB |",
        "|---|---|---:|---:|---:|---:|---:|---|---:|---:|",
    ]
    keys = sorted((k for k in g if k[0] == phase), key=lambda k: key_of(
        {"phase": k[0], "direction": k[1], "tool": k[2], "conns": k[3]}))
    for k in keys:
        c = g[k]
        ok = c["ok"]
        bad = ", ".join(f"{n} {s}" for s, n in sorted(c["bad"].items())) or "-"
        if ok:
            med, lo, hi = statistics.median(ok), min(ok), max(ok)
            cpu = fmt(statistics.median(c["cpu"]), 0) if c["cpu"] else "-"
            rss = fmt(statistics.median(c["rss"]) / 1024, 0) if c["rss"] else "-"
            lines.append(f"| {k[1]} | {TOOL_LABEL.get(k[2], k[2])} | {k[3]} | {fmt(med)} | {fmt(lo)} | {fmt(hi)} "
                         f"| {len(ok)} | {bad} | {cpu} | {rss} |")
        else:
            lines.append(f"| {k[1]} | {TOOL_LABEL.get(k[2], k[2])} | {k[3]} | - | - | - | 0 | {bad} | - | - |")
    return "\n".join(lines)


def chart(g, phase, out: Path):
    """Horizontal bars of median MiB/s with a min-max whisker, push and pull side by side."""
    panels = []
    for direction in ("push", "pull"):
        items = []
        for k, c in g.items():
            if k[0] != phase or k[1] != direction:
                continue
            label = TOOL_LABEL.get(k[2], k[2]) + ("" if k[2] in ("scp", "rsync", "rsyncW") else f" ×{k[3]}")
            if c["ok"]:
                items.append((key_of({"phase": k[0], "direction": k[1], "tool": k[2], "conns": k[3]}), label,
                              statistics.median(c["ok"]), min(c["ok"]), max(c["ok"])))
            else:
                items.append((key_of({"phase": k[0], "direction": k[1], "tool": k[2], "conns": k[3]}), label,
                              None, None, None))
        items.sort()
        panels.append((direction, items))
    vmax = max([i[4] for _, items in panels for i in items if i[4] is not None] or [1.0])
    vmax *= 1.1
    row_h, label_w, plot_w, pad = 24, 150, 300, 20
    rows = max(len(items) for _, items in panels) or 1
    panel_w = label_w + plot_w + pad
    width = panel_w * 2 + pad
    height = 60 + rows * row_h + 40
    s = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
         f'font-family="sans-serif" font-size="12">',
         '<rect width="100%" height="100%" fill="white"/>',
         f'<text x="{pad}" y="22" font-size="15" font-weight="bold">{escape(PHASE_TITLE.get(phase, phase))}</text>']
    for pi, (direction, items) in enumerate(panels):
        x0 = pad + pi * panel_w
        y0 = 50
        s.append(f'<text x="{x0}" y="{y0 - 6}" font-weight="bold">{direction} (median MiB/s, line = min to max)</text>')
        for ri, (_, label, med, lo, hi) in enumerate(items):
            y = y0 + ri * row_h
            s.append(f'<text x="{x0 + label_w - 6}" y="{y + 15}" text-anchor="end">{escape(label)}</text>')
            px = x0 + label_w
            if med is None:
                s.append(f'<text x="{px + 4}" y="{y + 15}" fill="#b00">no successful run</text>')
                continue
            w = plot_w * med / vmax
            fill = "#2b6cb0" if label.startswith("bbx") else "#a0aec0"
            s.append(f'<rect x="{px}" y="{y + 4}" width="{w:.1f}" height="{row_h - 8}" fill="{fill}"/>')
            xl, xh = px + plot_w * lo / vmax, px + plot_w * hi / vmax
            cy = y + row_h / 2
            s.append(f'<line x1="{xl:.1f}" y1="{cy}" x2="{xh:.1f}" y2="{cy}" stroke="black"/>')
            s.append(f'<text x="{px + w + 4:.1f}" y="{y + 15}">{med:.2f}</text>')
        axis_y = y0 + rows * row_h + 6
        s.append(f'<line x1="{x0 + label_w}" y1="{axis_y}" x2="{x0 + label_w + plot_w}" y2="{axis_y}" stroke="#555"/>')
        s.append(f'<text x="{x0 + label_w}" y="{axis_y + 16}">0</text>')
        s.append(f'<text x="{x0 + label_w + plot_w}" y="{axis_y + 16}" text-anchor="end">{vmax:.1f} MiB/s</text>')
    s.append("</svg>")
    out.write_text("\n".join(s))


def main():
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    rdir = Path(sys.argv[1])
    rows = load(rdir / "results.csv")
    if not rows:
        raise SystemExit("no rows in results.csv")
    g = group(rows)
    phases = sorted({r["phase"] for r in rows})
    md = ["# bbx benchmark summary", ""]
    first, last = min(r["started"] for r in rows), max(r["started"] for r in rows)
    md += [f"Runs from {first} to {last}. {len(rows)} transfers recorded, "
           f"{sum(r['status'] == 'OK' for r in rows)} OK.", "",
           "Rates are file bytes divided by wall time of the whole command, including ssh setup. "
           "A run counts as OK only if the command exited 0 and the destination checksum matched. "
           "CPU and memory are for the local process tree only.", ""]
    for p in phases:
        md += [f"## {PHASE_TITLE.get(p, p)}", "", table(g, p), "", f"![phase {p}](chart_{p}.svg)", ""]
        chart(g, p, rdir / f"chart_{p}.svg")
    bad = [r for r in rows if r["status"] != "OK"]
    md += ["## Runs that were not OK", ""]
    if bad:
        md += ["| started | cell | round | status | exit | note |", "|---|---|---:|---|---:|---|"]
        for r in bad:
            note = (r.get("note") or "").replace("|", "/")
            md.append(f"| {r['started']} | {r['cell']} | {r['round']} | {r['status']} | {r['exit_code']} | {note} |")
    else:
        md.append("None.")
    md.append("")
    vf = rdir / "versions.txt"
    if vf.exists():
        md += ["## Tool versions (last run)", "", "```", vf.read_text().strip().split("\n== ")[-1], "```", ""]
    (rdir / "summary.md").write_text("\n".join(md))
    print(f"wrote {rdir / 'summary.md'} and {len(phases)} chart(s)")


if __name__ == "__main__":
    main()
