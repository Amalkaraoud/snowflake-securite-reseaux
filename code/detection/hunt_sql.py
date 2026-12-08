"""Run the SQL hunting queries in detection/sql/sqlite against the lab logs.

The three JSONL views are loaded into an in-memory SQLite database whose
tables carry the Snowflake view names, so the queries read almost exactly
like the production versions in detection/sql/snowflake/.
"""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from .logs import DEFAULT_LOG_DIR

SQL_DIR = Path(__file__).resolve().parent / "sql" / "sqlite"
VIEWS = {"LOGIN_HISTORY": "login_history", "SESSIONS": "sessions", "QUERY_HISTORY": "query_history"}


def connect(log_dir: Path | str = DEFAULT_LOG_DIR) -> sqlite3.Connection:
    con = sqlite3.connect(":memory:")
    for table, stem in VIEWS.items():
        rows = [json.loads(x) for x in (Path(log_dir) / f"{stem}.jsonl").read_text("utf-8").splitlines() if x]
        cols = list(rows[0].keys())
        con.execute(f"CREATE TABLE {table} ({', '.join(cols)})")
        con.executemany(
            f"INSERT INTO {table} VALUES ({', '.join('?' * len(cols))})",
            [tuple(r.get(c) for c in cols) for r in rows],
        )
    return con


def hunts() -> list[Path]:
    return sorted(SQL_DIR.glob("*.sql"))


def describe(path: Path) -> str:
    """First comment line of a .sql file, without the '-- '."""
    for line in path.read_text("utf-8").splitlines():
        if line.startswith("--"):
            return line.lstrip("- ").strip()
    return path.stem


def run(con: sqlite3.Connection, path: Path) -> tuple[list[str], list[tuple]]:
    cur = con.execute(path.read_text("utf-8"))
    return [d[0] for d in cur.description], cur.fetchall()
