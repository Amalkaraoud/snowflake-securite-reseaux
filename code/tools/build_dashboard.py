"""Build the interactive forensics dashboard: docs/index.html (served by GitHub Pages).

    python tools/build_dashboard.py

Everything on the page is computed here by the project's own code
(detection rules, timeline, policy model) and embedded as JSON. The page is a
single self-contained file: no external scripts, fonts or requests.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from detection.logs import AuditLogs  # noqa: E402
from detection.rules import run_all  # noqa: E402
from detection.timeline import build_timeline, classify  # noqa: E402
from lab import policy_sim  # noqa: E402

TEMPLATE = Path(__file__).resolve().parent / "dashboard_template.html"
OUT = ROOT / "docs" / "index.html"
POLICIES = {"as_breached": (False, False), "mfa_only": (True, False),
            "network_only": (False, True), "hardened": (True, True)}


def timeline_event(e, qindex: dict, lindex: dict) -> dict:
    """One reconstructed event, with what the replay needs: rows unloaded, files
    retrieved, and the sign-in it belongs to (to light it up on the chart)."""
    q = qindex.get((e.user, e.time)) if e.source == "QUERY_HISTORY" else None
    return {"t": e.time.isoformat(), "phase": e.phase, "tech": e.technique, "src": e.source,
            "user": e.user, "ip": e.ip, "text": e.text,
            "unl": q["ROWS_UNLOADED"] if q else 0,
            "files": q["ROWS_PRODUCED"] if q and q["QUERY_TYPE"] == "GET_FILES" else 0,
            "lid": lindex.get((e.user, e.time))}


def build_data() -> dict:
    logs = AuditLogs.load()
    findings = run_all(logs)
    tl = build_timeline(logs, findings)
    policies = {name: policy_sim.load_policy(name) for name in POLICIES}
    session_by_event = {s["LOGIN_EVENT_ID"]: s for s in logs.sessions}
    flagged = {(f.user, f.ip, f.time) for f in findings if f.rule == "SF-02"}
    flag_sev = {(f.user, f.ip, f.time): f.severity for f in findings if f.rule == "SF-02"}

    logins = []
    for r in logs.logins:
        s = session_by_event.get(r["EVENT_ID"])
        key = (r["USER_NAME"], r["CLIENT_IP"], r["_ts"])
        row = {
            "id": r["EVENT_ID"], "t": r["EVENT_TIMESTAMP"], "user": r["USER_NAME"], "ip": r["CLIENT_IP"],
            "ok": r["IS_SUCCESS"] == "YES", "err": r["ERROR_CODE"], "msg": r["ERROR_MESSAGE"],
            "f1": r["FIRST_AUTHENTICATION_FACTOR"], "f2": r["SECOND_AUTHENTICATION_FACTOR"],
            "client": f"{r['REPORTED_CLIENT_TYPE']} {r['REPORTED_CLIENT_VERSION']}",
            "sid": s["SESSION_ID"] if s else None,
            "app": s["_env"].get("APPLICATION") if s else None,
            "os": s["_env"].get("OS") if s else None,
            "flag": flag_sev.get(key) if key in flagged else None,
            "attacker": r["CLIENT_IP"] in tl.attacker_ips,
        }
        if row["ok"]:
            row["pol"] = {}
            for name, pol in policies.items():
                d = policy_sim.evaluate(r, pol)
                row["pol"][name] = [d.allowed, d.reasons[-1]]
        logins.append(row)

    queries = {}
    for sid, qs in logs._queries_by_session.items():
        queries[str(sid)] = [{
            "t": q["START_TIME"], "type": q["QUERY_TYPE"], "text": q["QUERY_TEXT"], "role": q["ROLE_NAME"],
            "rows": q["ROWS_PRODUCED"], "unl": q["ROWS_UNLOADED"], "status": q["EXECUTION_STATUS"],
            "phase": classify(q["QUERY_TEXT"])[0] if sid in tl.sessions else None,
            "tech": classify(q["QUERY_TEXT"])[1] if sid in tl.sessions else None,
        } for q in qs]

    qindex = {(q["USER_NAME"], q["_ts"]): q for q in logs.queries}
    lindex = {(r["USER_NAME"], r["_ts"]): r["EVENT_ID"] for r in logs.logins}
    return {
        "account": "EXAMPLECO",
        "counts": {"logins": len(logs.logins), "sessions": len(logs.sessions), "queries": len(logs.queries)},
        "policies": {k: {"mfa": v[0], "net": v[1], "name": policies[k]["name"]} for k, v in POLICIES.items()},
        "logins": logins,
        "queries": queries,
        "findings": [f.as_dict() for f in findings],
        "timeline": [timeline_event(e, qindex, lindex) for e in tl.events],
        "summary": {
            "users": tl.users, "ips": tl.attacker_ips, "sessions": tl.sessions,
            "first": tl.first.isoformat(), "last": tl.last_malicious.isoformat(),
            "contained": tl.contained.isoformat() if tl.contained else None,
            "tables": tl.tables, "files": tl.files_retrieved,
        },
    }


def main() -> int:
    data = json.dumps(build_data(), separators=(",", ":")).replace("</", "<\\/")
    html = TEMPLATE.read_text("utf-8").replace("/*__DATA__*/null", data)
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(html, encoding="utf-8", newline="\n")
    (OUT.parent / ".nojekyll").write_text("", encoding="utf-8")
    print(f"  wrote {OUT.relative_to(ROOT).as_posix()} ({OUT.stat().st_size / 1e3:.0f} kB)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
