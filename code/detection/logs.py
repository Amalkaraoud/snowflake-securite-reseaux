"""Load the three audit views (JSONL) and index them for correlation.

A real investigation would export these from SNOWFLAKE.ACCOUNT_USAGE
(LOGIN_HISTORY, SESSIONS, QUERY_HISTORY); see detection/sql/snowflake/.
The key forensic join is:

    LOGIN_HISTORY.EVENT_ID  ->  SESSIONS.LOGIN_EVENT_ID
    SESSIONS.SESSION_ID     ->  QUERY_HISTORY.SESSION_ID

QUERY_HISTORY has no client IP. You only learn where a query came from
by walking back through the session to the login.
"""
from __future__ import annotations

import ipaddress
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path

DEFAULT_LOG_DIR = Path(__file__).resolve().parent.parent / "lab" / "data"
DEFAULT_CORPORATE_CIDRS = ("192.0.2.0/24",)


def parse_ts(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def read_jsonl(path: Path) -> list[dict]:
    with Path(path).open(encoding="utf-8") as fh:
        return [json.loads(line) for line in fh if line.strip()]


@dataclass
class AuditLogs:
    logins: list[dict]
    sessions: list[dict]
    queries: list[dict]
    corporate_cidrs: tuple[str, ...] = DEFAULT_CORPORATE_CIDRS
    _sessions_by_id: dict = field(default_factory=dict, repr=False)
    _logins_by_event: dict = field(default_factory=dict, repr=False)
    _queries_by_session: dict = field(default_factory=dict, repr=False)

    def __post_init__(self) -> None:
        for r in self.logins:
            r["_ts"] = parse_ts(r["EVENT_TIMESTAMP"])
            self._logins_by_event[r["EVENT_ID"]] = r
        for s in self.sessions:
            s["_ts"] = parse_ts(s["CREATED_ON"])
            s["_env"] = json.loads(s.get("CLIENT_ENVIRONMENT") or "{}")
            self._sessions_by_id[s["SESSION_ID"]] = s
        for q in self.queries:
            q["_ts"] = parse_ts(q["START_TIME"])
            self._queries_by_session.setdefault(q["SESSION_ID"], []).append(q)
        for qs in self._queries_by_session.values():
            qs.sort(key=lambda q: q["_ts"])
        self._nets = [ipaddress.ip_network(c) for c in self.corporate_cidrs]

    @classmethod
    def load(cls, log_dir: Path | str = DEFAULT_LOG_DIR, **kw) -> "AuditLogs":
        d = Path(log_dir)
        return cls(
            read_jsonl(d / "login_history.jsonl"),
            read_jsonl(d / "sessions.jsonl"),
            read_jsonl(d / "query_history.jsonl"),
            **kw,
        )

    # -- correlation helpers ------------------------------------------------
    def session(self, session_id: int) -> dict | None:
        return self._sessions_by_id.get(session_id)

    def login_for_session(self, session_id: int) -> dict | None:
        s = self.session(session_id)
        return self._logins_by_event.get(s["LOGIN_EVENT_ID"]) if s else None

    def queries_in(self, session_id: int) -> list[dict]:
        return self._queries_by_session.get(session_id, [])

    def is_corporate(self, ip: str) -> bool:
        addr = ipaddress.ip_address(ip)
        return any(addr.version == n.version and addr in n for n in self._nets)

    @staticmethod
    def is_password_only(login: dict) -> bool:
        return login["FIRST_AUTHENTICATION_FACTOR"] == "PASSWORD" and not login.get(
            "SECOND_AUTHENTICATION_FACTOR"
        )
