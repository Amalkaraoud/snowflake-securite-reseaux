"""Command-line front end:  python -m detection [--logs DIR] [--section ...] [--json FILE]"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from . import hunt_sql
from .logs import DEFAULT_LOG_DIR, AuditLogs
from .render import PHASE_COLOR, SEV_COLOR, banner, c, table, wrap
from .rules import RULES, Finding, run_all
from .timeline import Timeline, build_timeline


def format_findings(findings: list[Finding]) -> str:
    out = []
    for rule_id, title, _ in RULES:
        fs = [f for f in findings if f.rule == rule_id]
        out.append(f"\n{c(rule_id, 'bold')}  {title}  ->  {len(fs)} finding(s)")
        for f in fs:
            sev = c(f"{f.severity:<8}", SEV_COLOR[f.severity])
            where = "  ".join(x for x in [f.user or "", f.ip or "",
                                           f"session {f.session_id}" if f.session_id else ""] if x)
            out.append(f"  [{sev}] {f.time:%Y-%m-%d %H:%M:%S}  {where}")
            for d in f.details:
                out.append(wrap(d, "      - "))
            if f.attack:
                out.append(wrap("ATT&CK: " + "; ".join(f.attack), "      ", 78))
    counts = Counter(f.severity for f in findings)
    summary = ", ".join(f"{counts[s]} {s}" for s in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"] if counts[s])
    out.append(f"\n  Total: {len(findings)} findings ({summary})")
    return "\n".join(out)


def format_timeline(tl: Timeline) -> str:
    if not tl.events:
        return "\n  No HIGH or CRITICAL finding: there is no attack timeline to rebuild."
    out = []
    day = None
    for e in tl.events:
        if e.time.date() != day:
            day = e.time.date()
            out.append(f"\n  {c(e.time.strftime('%A %d %B %Y'), 'bold')}")
        phase = c(f"{e.phase:<18}", PHASE_COLOR.get(e.phase, "grey"))
        out.append(f"  {e.time:%H:%M:%S}  {phase} {e.user:<17} {e.ip:<14}")
        out.append(wrap(e.text, "             > ", 78))
        if e.technique:
            out.append(c(f"               {e.technique}", "grey"))

    dwell = (tl.contained - tl.first) if tl.contained else None
    total_rows = sum(tl.tables.values())
    out.append(banner("Reconstruction summary", "-"))
    out += [
        f"  Compromised account : {', '.join(tl.users)}",
        f"  Attacker IPs        : {', '.join(tl.attacker_ips)}",
        f"  Attacker sessions   : {', '.join(str(s) for s in tl.sessions)}",
        f"  First activity      : {tl.first:%Y-%m-%d %H:%M} UTC",
        f"  Last malicious act  : {tl.last_malicious:%Y-%m-%d %H:%M} UTC",
        f"  Containment         : {tl.contained:%Y-%m-%d %H:%M} UTC" if tl.contained else "  Containment         : none",
        f"  Exposure window     : {dwell.days} days {dwell.seconds // 3600} h" if dwell else "",
        f"  Data unloaded       : {total_rows:,} rows from {len(tl.tables)} tables",
        *[f"                        {t:<16} {n:>10,} rows" for t, n in tl.tables.items()],
        f"  Files retrieved     : {tl.files_retrieved} compressed CSV files via GET",
    ]
    return "\n".join(x for x in out if x)


def format_hunts(log_dir: Path) -> str:
    con = hunt_sql.connect(log_dir)
    out = []
    for path in hunt_sql.hunts():
        headers, rows = hunt_sql.run(con, path)
        out.append(f"\n  {c(path.name, 'bold')}  {hunt_sql.describe(path)}")
        out.append(table(headers, rows, max_width=26))
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m detection", description="Hunt UNC5537-style activity in Snowflake audit logs.")
    ap.add_argument("--logs", type=Path, default=DEFAULT_LOG_DIR, help="folder with login_history/sessions/query_history .jsonl")
    ap.add_argument("--section", choices=["all", "findings", "sql", "timeline"], default="all")
    ap.add_argument("--json", type=Path, help="also write findings + timeline as JSON")
    args = ap.parse_args(argv)

    logs = AuditLogs.load(args.logs)
    findings = run_all(logs)
    tl = build_timeline(logs, findings)
    if args.section in ("all", "findings"):
        print(banner("Detection findings"))
        print(format_findings(findings))
    if args.section in ("all", "sql"):
        print(banner("SQL hunts (SQLite, same logic as detection/sql/snowflake)"))
        print(format_hunts(args.logs))
    if args.section in ("all", "timeline"):
        print(banner("Attack timeline reconstructed from the logs"))
        print(format_timeline(tl))
    if args.json:
        args.json.write_text(json.dumps({
            "findings": [f.as_dict() for f in findings],
            "timeline": [{"time": e.time.isoformat(), "phase": e.phase, "technique": e.technique,
                          "source": e.source, "user": e.user, "ip": e.ip, "text": e.text} for e in tl.events],
        }, indent=2), encoding="utf-8")
        print(f"\n  wrote {args.json}")
    return 0
