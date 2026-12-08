"""Detection rules for UNC5537-style activity in Snowflake audit logs.

SF-01  Known malicious / IOC client application (FROSTBITE "rapeflake",
       "DBeaver_DBeaverUltimate")
SF-02  Password-only (no MFA) login from an IP never seen for that user
SF-03  Accounts that sign in with a password and no MFA (root-cause hygiene)
SF-04  Stage-and-exfiltrate chain: CREATE TEMP STAGE -> COPY INTO @stage -> GET
SF-05  Sign-in rejected by a network policy (error 390422)

Each rule returns Finding objects. run_all() runs them in order.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from .logs import AuditLogs

SEVERITIES = ["INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"]


def sev_rank(sev: str) -> int:
    return SEVERITIES.index(sev)


@dataclass
class Finding:
    rule: str
    severity: str
    time: datetime
    title: str
    user: str | None = None
    ip: str | None = None
    session_id: int | None = None
    details: list[str] = field(default_factory=list)
    attack: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {
            "rule": self.rule,
            "severity": self.severity,
            "time": self.time.isoformat(),
            "title": self.title,
            "user": self.user,
            "ip": self.ip,
            "session_id": self.session_id,
            "details": self.details,
            "attack": self.attack,
        }


# ---------------------------------------------------------------------------
# SF-01  Suspicious client application
# ---------------------------------------------------------------------------
# Indicators published by Snowflake (30 May / 2 June 2024) and Mandiant (10 June 2024).
SUSPICIOUS_CLIENTS = {
    "rapeflake": ("CRITICAL", "FROSTBITE, UNC5537's custom recon utility (self-named 'rapeflake')"),
    "frostbite": ("CRITICAL", "FROSTBITE, UNC5537's custom recon utility"),
    "dbeaver_dbeaverultimate": (
        "HIGH",
        "DBeaver Ultimate, listed as an IOC by Snowflake (legitimate tool: verify with the user)",
    ),
}


def suspicious_clients(logs: AuditLogs) -> list[Finding]:
    out = []
    for s in logs.sessions:
        app = str(s["_env"].get("APPLICATION", ""))
        hit = SUSPICIOUS_CLIENTS.get(app.lower())
        if not hit:
            continue
        severity, why = hit
        login = logs.login_for_session(s["SESSION_ID"]) or {}
        os_name = s["_env"].get("OS", "?")
        # DBeaver Ultimate is a legitimate product. Snowflake's published hunt pairs it
        # with Windows Server 2022; on a workstation OS it is only worth a look.
        if app.lower() == "dbeaver_dbeaverultimate" and "server" not in os_name.lower():
            severity = "LOW"
        qs = logs.queries_in(s["SESSION_ID"])
        details = [
            f"client application = '{app}'  ->  {why}",
            f"client OS = {os_name}" + ("  (server OS used as a desktop client: unusual)"
                                        if "server" in os_name.lower() else ""),
            f"auth = {s['AUTHENTICATION_METHOD']}, {len(qs)} queries in session",
        ]
        out.append(Finding("SF-01", severity, s["_ts"], f"Suspicious client '{app}'",
                           s["USER_NAME"], login.get("CLIENT_IP"), s["SESSION_ID"], details,
                           ["T1078.004 Valid Accounts: Cloud Accounts", "T1588.002 Obtain Capabilities: Tool"]))
    return out


# ---------------------------------------------------------------------------
# SF-02  Password-only login from an unusual IP
# ---------------------------------------------------------------------------
def _baseline_ips(logs: AuditLogs, until: datetime) -> dict[str, set[str]]:
    seen: dict[str, set[str]] = {}
    for r in logs.logins:
        if r["IS_SUCCESS"] == "YES" and r["_ts"] < until:
            seen.setdefault(r["USER_NAME"], set()).add(r["CLIENT_IP"])
    return seen


def _off_hours(ts: datetime) -> bool:
    return ts.weekday() >= 5 or not (6 <= ts.hour < 20)


def no_mfa_unusual_ip(logs: AuditLogs, baseline_days: int = 7) -> list[Finding]:
    """Flag successful password-only logins from an IP that is neither corporate
    nor in the user's own baseline (first *baseline_days* of the log)."""
    if not logs.logins:
        return []
    start = min(r["_ts"] for r in logs.logins)
    until = start + timedelta(days=baseline_days)
    baseline = _baseline_ips(logs, until)
    seen = {u: set(ips) for u, ips in baseline.items()}
    out = []
    for r in logs.logins:
        if r["IS_SUCCESS"] != "YES" or r["_ts"] < until:
            continue
        user, ip = r["USER_NAME"], r["CLIENT_IP"]
        known = ip in seen.get(user, set()) or logs.is_corporate(ip)
        if not logs.is_password_only(r) or known:
            seen.setdefault(user, set()).add(ip)
            continue
        window = r["_ts"] - timedelta(minutes=30)
        fails = [f for f in logs.logins
                 if f["CLIENT_IP"] == ip and f["IS_SUCCESS"] == "NO" and window <= f["_ts"] <= r["_ts"]]
        targeted = sorted({f["USER_NAME"] for f in fails})
        severity = "HIGH"
        details = [
            f"first factor PASSWORD, second factor: none  (no MFA)",
            f"{ip} never seen for {user}; baseline IPs: {', '.join(sorted(baseline.get(user, []))) or 'none'}",
            f"client {r['REPORTED_CLIENT_TYPE']} {r['REPORTED_CLIENT_VERSION']}",
        ]
        if _off_hours(r["_ts"]):
            details.append(f"off-hours: {r['_ts']:%A %H:%M} UTC")
        if fails:
            severity = "CRITICAL"
            details.append(f"{len(fails)} failed logins from the same IP in the previous 30 min "
                           f"(users tried: {', '.join(targeted)}) -> testing a list of stolen credentials")
        attack = ["T1078.004 Valid Accounts: Cloud Accounts"]
        if fails:
            attack.append("T1110.004 Brute Force: Credential Stuffing")
        out.append(Finding("SF-02", severity, r["_ts"], "Password-only login from unusual IP",
                           user, ip, None, details, attack))
        seen.setdefault(user, set()).add(ip)
    return out


# ---------------------------------------------------------------------------
# SF-03  Password-only accounts (root cause)
# ---------------------------------------------------------------------------
def password_only_accounts(logs: AuditLogs) -> list[Finding]:
    by_user: dict[str, list[dict]] = {}
    for r in logs.logins:
        if r["IS_SUCCESS"] == "YES" and logs.is_password_only(r):
            by_user.setdefault(r["USER_NAME"], []).append(r)
    out = []
    for user, rows in sorted(by_user.items()):
        ips = sorted({r["CLIENT_IP"] for r in rows})
        out.append(Finding(
            "SF-03", "LOW", rows[0]["_ts"], "Account signs in with a password and no MFA", user, None, None,
            [f"{len(rows)} password-only sign-ins between {rows[0]['_ts']:%d %b} and {rows[-1]['_ts']:%d %b}",
             f"source IPs: {', '.join(ips)}",
             "fix: enforce MFA (human) or key-pair / OAuth + TYPE=SERVICE (machine)"],
            ["M1032 Multi-factor Authentication"]))
    return out


# ---------------------------------------------------------------------------
# SF-04  Staging and exfiltration chain
# ---------------------------------------------------------------------------
_NAME = r"([A-Za-z0-9_.$\"]+)"
RE_CREATE_STAGE = re.compile(
    r"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(TEMP|TEMPORARY\s+)?\s*STAGE\s+(?:IF\s+NOT\s+EXISTS\s+)?" + _NAME, re.I)
# Stage references: named (@db.sch.stg), user (@~), table (@%tbl, @db.sch.%tbl).
_STAGE_REF = r"([A-Za-z0-9_.$\"~%]+)"
RE_UNLOAD = re.compile(r"^\s*COPY\s+INTO\s+'?@" + _STAGE_REF, re.I)
RE_GET = re.compile(r"^\s*GET\s+'?@" + _STAGE_REF, re.I)
# Unload straight to storage named in the statement, without any stage object.
RE_UNLOAD_URL = re.compile(r"^\s*COPY\s+INTO\s+'((?:s3|s3gov|gcs|azure)://[^']*)'", re.I)
_LEADING_NOISE = re.compile(r"^(?:\s+|/\*.*?\*/|--[^\n]*(?:\n|$)|//[^\n]*(?:\n|$))+", re.S)
GET_WINDOW = timedelta(hours=24)


def strip_leading_comments(sql: str) -> str:
    """Remove comments and blanks before the first keyword."""
    return _LEADING_NOISE.sub("", sql)
RE_SOURCE = re.compile(r"\bFROM\s+\(?\s*(?:SELECT\s+(\*|.+?)\s+FROM\s+)?([A-Za-z0-9_.$\"]+)", re.I)


def _stage_key(name: str, user: str = "") -> str:
    """Compare stages by their last name component, ignoring path and quotes.
    A user stage (@~) is private to one user, so the user is part of its key."""
    key = name.split("/")[0].replace('"', "").split(".")[-1].upper()
    return f"~{user.upper()}" if key == "~" else key


def stage_exfiltration(logs: AuditLogs) -> list[Finding]:
    """Unload followed (or not) by a download.

    The GET is looked for by stage across sessions (24 h window), because a
    permanent, user or table stage survives the session that filled it.
    """
    out = []
    all_gets: dict[str, list[dict]] = {}
    for q in sorted(logs.queries, key=lambda q: q["_ts"]):
        if q["EXECUTION_STATUS"] != "SUCCESS":
            continue
        if m := RE_GET.match(strip_leading_comments(q["QUERY_TEXT"])):
            all_gets.setdefault(_stage_key(m.group(1), q["USER_NAME"]), []).append(q)

    for sid, qs in logs._queries_by_session.items():
        created: dict[str, bool] = {}        # stage -> temporary?
        unloads: dict[str, list[dict]] = {}
        external: set[str] = set()           # keys that are raw storage URLs
        for q in qs:
            if q["EXECUTION_STATUS"] != "SUCCESS":
                continue
            text = strip_leading_comments(q["QUERY_TEXT"])
            if m := RE_CREATE_STAGE.match(text):
                created[_stage_key(m.group(2))] = bool(m.group(1))
            elif m := RE_UNLOAD.match(text):
                unloads.setdefault(_stage_key(m.group(1), q["USER_NAME"]), []).append(q)
            elif m := RE_UNLOAD_URL.match(text):
                unloads.setdefault(m.group(1), []).append(q)
                external.add(m.group(1))

        for stage, ul in unloads.items():
            first_unload = min(q["_ts"] for q in ul)
            got = [g for g in all_gets.get(stage, [])
                   if first_unload <= g["_ts"] <= first_unload + GET_WINDOW]
            temp = created.get(stage, False)
            if temp:   # a temporary stage only exists inside its own session
                got = [g for g in got if g["SESSION_ID"] == sid]
            ext = stage in external
            private = stage.startswith(("~", "%"))
            if not (got or temp or ext or private):
                continue  # e.g. a scheduled unload to a named external stage
            session = logs.session(sid) or {}
            login = logs.login_for_session(sid) or {}
            app = str(session.get("_env", {}).get("APPLICATION", "?"))
            rows = sum(q["ROWS_UNLOADED"] for q in ul)
            tables = []
            select_star = False
            for q in ul:
                if m := RE_SOURCE.search(q["QUERY_TEXT"]):
                    tables.append(m.group(2).split(".")[-1])
                    select_star |= (m.group(1) == "*")

            score, why = 0, []
            if ext:
                score += 3; why.append(f"unload straight to external storage {stage}")
            elif temp and got:
                score += 3; why.append("full chain: CREATE TEMP STAGE -> COPY INTO @stage -> GET")
            elif got:
                score += 2; why.append("COPY INTO @stage followed by GET to the client")
            elif temp:
                score += 1; why.append("data unloaded into a temporary stage (no GET seen yet)")
            else:
                score += 1; why.append("data unloaded into a user or table stage (no GET seen yet)")
            if any(g["SESSION_ID"] != sid for g in got):
                score += 1; why.append("downloaded by a different session than the one that unloaded")
            if select_star:
                score += 1; why.append("unloads whole tables (SELECT *)")
            if rows > 100_000:
                score += 2; why.append(f"bulk volume: {rows:,} rows unloaded")
            if login and logs.is_password_only(login):
                score += 1; why.append("session opened with a password only (no MFA)")
            if login and not logs.is_corporate(login["CLIENT_IP"]):
                score += 1; why.append(f"session IP {login['CLIENT_IP']} is outside the corporate range")
            if app.lower() in SUSPICIOUS_CLIENTS:
                score += 2; why.append(f"session client '{app}' is a known IOC")
            severity = ("CRITICAL" if score >= 7 else "HIGH" if score >= 5
                        else "MEDIUM" if score >= 3 else "LOW")
            first = first_unload
            details = [f"stage {stage}: {len(ul)} COPY INTO, {len(got)} GET; tables: {', '.join(tables)}",
                       *why, f"risk score {score}"]
            out.append(Finding("SF-04", severity, first, "Stage-and-exfiltrate query pattern",
                               session.get("USER_NAME"), login.get("CLIENT_IP"), sid, details,
                               ["T1074.002 Data Staged: Remote Data Staging",
                                "T1560 Archive Collected Data",
                                "T1567 Exfiltration Over Web Service"]))
    return sorted(out, key=lambda f: f.time)


# ---------------------------------------------------------------------------
# SF-05  Rejected by network policy
# ---------------------------------------------------------------------------
def network_policy_rejections(logs: AuditLogs) -> list[Finding]:
    return [
        Finding("SF-05", "INFO", r["_ts"], "Sign-in rejected by network policy", r["USER_NAME"], r["CLIENT_IP"],
                None, [f"error {r['ERROR_CODE']}: {r['ERROR_MESSAGE']}",
                       "the control worked, but the credential is still in the attacker's hands"],
                ["M1035 Limit Access to Resource Over Network"])
        for r in logs.logins
        if r["IS_SUCCESS"] == "NO" and r.get("ERROR_CODE") == 390422
    ]


RULES = [
    ("SF-01", "Suspicious client application (FROSTBITE / rapeflake, DBeaver Ultimate)", suspicious_clients),
    ("SF-02", "Password-only login from an unusual IP", no_mfa_unusual_ip),
    ("SF-03", "Accounts without MFA (root cause)", password_only_accounts),
    ("SF-04", "Staging and exfiltration query pattern", stage_exfiltration),
    ("SF-05", "Sign-ins rejected by network policy", network_policy_rejections),
]


def run_all(logs: AuditLogs) -> list[Finding]:
    findings: list[Finding] = []
    for _, _, fn in RULES:
        findings.extend(fn(logs))
    return findings
