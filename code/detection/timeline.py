"""Rebuild the attack timeline from the audit logs.

Method, as an analyst would do it by hand:
  1. Take the high-confidence findings and collect their pivots: attacker IPs,
     sessions and the compromised user.
  2. Pull every LOGIN_HISTORY row from those IPs (including failures and
     rejections), and every QUERY_HISTORY row in those sessions.
  3. Add the defenders' own response actions (statements that name the
     compromised user or create policies).
  4. Sort by time, label each event with a phase and an ATT&CK technique.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from .logs import AuditLogs
from .rules import Finding, sev_rank, strip_leading_comments

PHASE_RULES = [
    # (regex on query text, phase, ATT&CK technique)
    (r"^\s*SELECT\s+CURRENT_", "Discovery", "T1033 System Owner/User Discovery"),
    (r"^\s*SHOW\s+USERS", "Discovery", "T1087.004 Account Discovery: Cloud Account"),
    (r"^\s*SHOW\s+GRANTS", "Discovery", "T1069.003 Permission Groups Discovery: Cloud Groups"),
    (r"^\s*SHOW\s+(DATABASES|SCHEMAS|TABLES)", "Discovery", "T1619 Cloud Storage Object Discovery"),
    (r"^\s*SELECT\s+\*\s+FROM\s+\S+\s+LIMIT", "Collection", "T1213.006 Data from Information Repositories: Databases"),
    (r"^\s*CREATE\s+(OR\s+REPLACE\s+)?TEMP(ORARY)?\s+STAGE", "Staging", "T1074.002 Data Staged: Remote Data Staging"),
    (r"^\s*COPY\s+INTO\s+@", "Staging", "T1074.002 + T1560 (GZIP archive)"),
    (r"^\s*LIST\s+@", "Staging", "T1074.002 Data Staged: Remote Data Staging"),
    (r"^\s*GET\s+@", "Exfiltration", "T1567 Exfiltration Over Web Service"),
    (r"^\s*ALTER\s+USER\s+\S+\s+(SET\s+DISABLED|ABORT)", "Response", "Containment: disable account, kill queries"),
    (r"NETWORK.POLICY", "Response", "M1035 Limit Access to Resource Over Network"),
    (r"AUTHENTICATION\s+POLICY", "Response", "M1032 Multi-factor Authentication"),
    (r"^\s*ALTER\s+USER\s+\S+\s+SET\s+TYPE\s*=\s*SERVICE", "Response", "M1032 key-pair service user (no password)"),
]


@dataclass
class Event:
    time: datetime
    phase: str
    technique: str
    source: str
    user: str
    ip: str
    text: str


@dataclass
class Timeline:
    events: list[Event]
    attacker_ips: list[str]
    users: list[str]
    sessions: list[int]
    tables: dict[str, int]
    files_retrieved: int

    @property
    def first(self) -> datetime | None:
        return self.events[0].time if self.events else None

    @property
    def contained(self) -> datetime | None:
        return next((e.time for e in self.events if e.phase == "Response"), None)

    @property
    def last_malicious(self) -> datetime | None:
        return max((e.time for e in self.events if e.phase not in ("Response", "Blocked")), default=None)


def classify(text: str) -> tuple[str, str]:
    text = strip_leading_comments(text)
    for pattern, phase, tech in PHASE_RULES:
        if re.search(pattern, text, re.I):
            return phase, tech
    return "Activity", ""


def build_timeline(logs: AuditLogs, findings: list[Finding], min_severity: str = "HIGH") -> Timeline:
    strong = [f for f in findings if sev_rank(f.severity) >= sev_rank(min_severity)]
    ips = {f.ip for f in strong if f.ip}
    sessions = {f.session_id for f in strong if f.session_id}
    # Also any session opened from an attacker IP.
    for s in logs.sessions:
        lg = logs.login_for_session(s["SESSION_ID"])
        if lg and lg["CLIENT_IP"] in ips:
            sessions.add(s["SESSION_ID"])
    users = {f.user for f in strong if f.user}

    events: list[Event] = []
    for r in logs.logins:
        if r["CLIENT_IP"] not in ips:
            continue
        if r["IS_SUCCESS"] == "YES":
            s = next((x for x in logs.sessions if x["LOGIN_EVENT_ID"] == r["EVENT_ID"]), None)
            app = s["_env"].get("APPLICATION") if s else "?"
            mfa = r.get("SECOND_AUTHENTICATION_FACTOR") or "no MFA"
            events.append(Event(r["_ts"], "Initial access", "T1078.004 Valid Accounts: Cloud Accounts",
                                "LOGIN_HISTORY", r["USER_NAME"], r["CLIENT_IP"],
                                f"login OK  {r['FIRST_AUTHENTICATION_FACTOR']} / {mfa}  client={app}"))
        elif r.get("ERROR_CODE") == 390422:
            events.append(Event(r["_ts"], "Blocked", "network policy", "LOGIN_HISTORY", r["USER_NAME"],
                                r["CLIENT_IP"], f"login REJECTED {r['ERROR_CODE']} (IP not allowed)"))
        else:
            events.append(Event(r["_ts"], "Credential testing", "T1110.004 Credential Stuffing",
                                "LOGIN_HISTORY", r["USER_NAME"], r["CLIENT_IP"],
                                f"login FAILED {r['ERROR_CODE']} {r['ERROR_MESSAGE'] or ''}".strip()))

    tables: dict[str, int] = {}
    files = 0
    for sid in sorted(sessions):
        lg = logs.login_for_session(sid) or {}
        for q in logs.queries_in(sid):
            phase, tech = classify(q["QUERY_TEXT"])
            # A policy change made *by the suspect session* is not the defenders' response.
            if phase == "Response":
                phase, tech = "Defence tampering", "policy or account change by the suspect session"
            status = "" if q["EXECUTION_STATUS"] == "SUCCESS" else f"  [{q['EXECUTION_STATUS']}]"
            extra = f"  ({q['ROWS_UNLOADED']:,} rows)" if q["ROWS_UNLOADED"] else ""
            events.append(Event(q["_ts"], phase, tech, "QUERY_HISTORY", q["USER_NAME"],
                                lg.get("CLIENT_IP", "?"), q["QUERY_TEXT"] + extra + status))
            if q["ROWS_UNLOADED"]:
                m = re.search(r"FROM\s+\(?\s*SELECT\s+\*\s+FROM\s+([\w.]+)", q["QUERY_TEXT"], re.I)
                if m:
                    name = m.group(1).split(".")[-1]
                    tables[name] = tables.get(name, 0) + q["ROWS_UNLOADED"]
            if q["QUERY_TYPE"] == "GET_FILES":
                files += q["ROWS_PRODUCED"]

    # Defenders' response: statements by *other* users that touch the compromised
    # account or set access policies, after the intrusion began.
    if events:
        start = min(e.time for e in events)
        for q in logs.queries:
            if q["SESSION_ID"] in sessions or q["_ts"] < start:
                continue
            text = q["QUERY_TEXT"]
            if any(u in text for u in users) or classify(text)[0] == "Response":
                lg = logs.login_for_session(q["SESSION_ID"]) or {}
                events.append(Event(q["_ts"], "Response", classify(text)[1], "QUERY_HISTORY",
                                    q["USER_NAME"], lg.get("CLIENT_IP", "?"), text))

    events.sort(key=lambda e: e.time)
    return Timeline(events, sorted(ips), sorted(users), sorted(sessions), tables, files)
