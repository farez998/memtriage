"""Build the triage report: risk score, process tree, timeline, findings, IOCs, playbook."""

from __future__ import annotations

import csv
import html
import json
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .attack import technique
from .detections import Finding


def risk_level(total: int) -> str:
    if total >= 100:
        return "CRITICAL"
    if total >= 50:
        return "HIGH"
    if total >= 20:
        return "MEDIUM"
    return "LOW"


def process_tree(case: dict, flagged: dict[int, list[Finding]]) -> list[str]:
    """Text process tree from pslist, marking processes that have findings."""
    rows = {r.get("PID"): r for r in case["pslist"]}
    children = defaultdict(list)
    for pid, row in rows.items():
        children[row.get("PPID")].append(pid)
    roots = [pid for pid, row in rows.items() if row.get("PPID") not in rows]
    lines: list[str] = []

    def walk(pid, depth):
        row = rows[pid]
        mark = ""
        if pid in flagged:
            worst = max(flagged[pid], key=lambda f: f.score).severity.upper()
            mark = f"  <-- {worst}"
        lines.append(f"{'    ' * depth}{row.get('ImageFileName')} ({pid}){mark}")
        for child in sorted(children.get(pid, [])):
            walk(child, depth + 1)

    for root in sorted(roots, key=lambda p: p or 0):
        walk(root, 0)
    return lines


def timeline(case: dict, flagged: dict[int, list[Finding]]) -> list[dict]:
    events = []
    for row in case["pslist"]:
        if row.get("CreateTime"):
            events.append({"time": row["CreateTime"], "event": "process start",
                           "detail": f"{row.get('ImageFileName')} ({row.get('PID')})",
                           "flagged": row.get("PID") in flagged})
    for row in case["netscan"]:
        if row.get("Created"):
            events.append({"time": row["Created"], "event": "network connection",
                           "detail": f"{row.get('Owner')} ({row.get('PID')}) -> "
                                     f"{row.get('ForeignAddr')}:{row.get('ForeignPort')}",
                           "flagged": row.get("PID") in flagged})
    return sorted(events, key=lambda e: e["time"])


def build(case: dict, findings: list[Finding], case_name: str) -> dict:
    flagged: dict[int, list[Finding]] = defaultdict(list)
    for f in findings:
        if f.pid is not None:
            flagged[f.pid].append(f)
    total = sum(f.score for f in findings)
    tids = sorted({t for f in findings for t in f.techniques})
    iocs = sorted({i for f in findings for i in f.iocs})
    return {
        "case": case_name,
        "generated": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "tool": f"memtriage {__version__}",
        "risk_score": total,
        "risk_level": risk_level(total),
        "counts": {s: sum(1 for f in findings if f.severity == s)
                   for s in ("critical", "high", "medium", "low")},
        "processes_analysed": len(case["pslist"]),
        "findings": [{**f.__dict__, "score": f.score} for f in findings],
        "techniques": [technique(t) for t in tids],
        "iocs": iocs,
        "process_tree": process_tree(case, flagged),
        "timeline": timeline(case, flagged),
    }


def to_markdown(rep: dict) -> str:
    out = [
        f"# Memory Triage Report: {rep['case']}",
        "",
        f"Generated {rep['generated']} by {rep['tool']}",
        "",
        "## Summary",
        "",
        f"**Risk: {rep['risk_level']}** (score {rep['risk_score']}) across "
        f"{rep['processes_analysed']} processes. Findings: "
        + ", ".join(f"{n} {s}" for s, n in rep["counts"].items() if n) + ".",
        "",
        "## Findings",
        "",
        "| Severity | PID | Process | Finding | ATT&CK |",
        "|---|---|---|---|---|",
    ]
    for f in rep["findings"]:
        out.append(f"| {f['severity'].upper()} | {f['pid']} | {f['process']} | {f['title']} | "
                   f"{', '.join(f['techniques'])} |")
    out += ["", "### Evidence", ""]
    for i, f in enumerate(rep["findings"], 1):
        out.append(f"**{i}. {f['title']}** (PID {f['pid']})")
        out.append("")
        out.append("```")
        out.append(f["evidence"])
        out.append("```")
        out.append("")
    out += ["## Process tree", "", "```", *rep["process_tree"], "```", "", "## Timeline", "",
            "| Time (UTC) | Event | Detail |", "|---|---|---|"]
    for e in rep["timeline"]:
        flag = " ⚠" if e["flagged"] else ""
        out.append(f"| {e['time']} | {e['event']} | {e['detail']}{flag} |")
    out += ["", "## Indicators of compromise", ""]
    out += [f"- `{i}`" for i in rep["iocs"]] or ["- none extracted"]
    out += ["", "## MITRE ATT&CK techniques and response playbook", ""]
    for t in rep["techniques"]:
        out.append(f"### [{t['id']}]({t['url']}) {t['name']} ({t['tactic']})")
        out.append("")
        out += [f"- [ ] {step}" for step in t["playbook"]]
        out.append("")
    return "\n".join(out)


def to_html(rep: dict) -> str:
    esc = html.escape
    colors = {"critical": "#b42318", "high": "#c4320a", "medium": "#b54708", "low": "#475467"}
    rows = "".join(
        f"<tr><td><span class='sev' style='background:{colors[f['severity']]}'>{f['severity'].upper()}</span></td>"
        f"<td>{f['pid']}</td><td>{esc(f['process'])}</td><td>{esc(f['title'])}"
        f"<pre>{esc(f['evidence'])}</pre></td><td>{', '.join(f['techniques'])}</td></tr>"
        for f in rep["findings"])
    playbook = "".join(
        f"<h3><a href='{t['url']}'>{t['id']}</a> {esc(t['name'])}</h3><ul>"
        + "".join(f"<li>{esc(s)}</li>" for s in t["playbook"]) + "</ul>"
        for t in rep["techniques"])
    timeline_rows = "".join(
        f"<tr class='{'flag' if e['flagged'] else ''}'><td>{esc(e['time'])}</td>"
        f"<td>{esc(e['event'])}</td><td>{esc(e['detail'])}</td></tr>" for e in rep["timeline"])
    return f"""<!DOCTYPE html><html><head><meta charset="utf-8"><title>Memory Triage: {esc(rep['case'])}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;color:#101828}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}td,th{{border-bottom:1px solid #eaecf0;padding:6px;text-align:left;vertical-align:top}}
pre{{background:#f9fafb;padding:6px;white-space:pre-wrap;font-size:12px}}.sev{{color:#fff;padding:2px 6px;border-radius:4px;font-size:12px}}
.risk{{font-size:1.4rem;font-weight:700}}tr.flag td{{background:#fef3f2}}</style></head><body>
<h1>Memory Triage Report: {esc(rep['case'])}</h1><p>{esc(rep['generated'])} &middot; {esc(rep['tool'])}</p>
<p class="risk">Risk: {rep['risk_level']} (score {rep['risk_score']})</p>
<h2>Findings</h2><table><tr><th>Severity</th><th>PID</th><th>Process</th><th>Finding</th><th>ATT&amp;CK</th></tr>{rows}</table>
<h2>Process tree</h2><pre>{esc(chr(10).join(rep['process_tree']))}</pre>
<h2>Timeline</h2><table><tr><th>Time (UTC)</th><th>Event</th><th>Detail</th></tr>{timeline_rows}</table>
<h2>Indicators of compromise</h2><pre>{esc(chr(10).join(rep['iocs']) or 'none')}</pre>
<h2>Response playbook</h2>{playbook}</body></html>"""


def write_all(rep: dict, out_dir: str | Path) -> list[Path]:
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    files = {
        "report.md": to_markdown(rep),
        "report.html": to_html(rep),
        "report.json": json.dumps(rep, indent=2),
    }
    written = []
    for name, text in files.items():
        path = out_dir / name
        path.write_text(text, encoding="utf-8")
        written.append(path)
    ioc_path = out_dir / "iocs.csv"
    with ioc_path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.writer(fh)
        writer.writerow(["indicator", "type"])
        for ioc in rep["iocs"]:
            kind = ("url" if ioc.startswith("http") else "path" if "\\" in ioc
                    else "ip:port" if ":" in ioc else "ip")
            writer.writerow([ioc, kind])
    written.append(ioc_path)
    return written
