"""Generate a deterministic, synthetic Snowflake audit trail for the classroom demo.

The output mimics three Snowflake ACCOUNT_USAGE views for one fictional account
(EXAMPLECO, April 2024):

    LOGIN_HISTORY   one row per authentication attempt
    SESSIONS        one row per successful login (client application / OS)
    QUERY_HISTORY   one row per SQL statement, linked to its session

Everything is invented. No table data is generated: the logs only *describe*
queries, the same way a real audit trail does. IP addresses come from the
documentation ranges reserved by RFC 5737 / RFC 3849, so none of them is a
real host:

    192.0.2.0/24     ExampleCo corporate egress (legitimate)
    2001:db8::/32    hotel Wi-Fi used by a travelling analyst (legitimate)
    203.0.113.0/24   commercial VPN exit used by the attacker
    198.51.100.0/24  rented VPS used by the attacker

The attacker rows reproduce, as log entries only, the pattern Mandiant and
Snowflake documented for UNC5537 in 2024: password-only login with credentials
from an infostealer log, FROSTBITE ("rapeflake") reconnaissance, then a
DBeaver Ultimate session that runs SHOW TABLES -> CREATE TEMPORARY STAGE ->
COPY INTO @stage -> GET.

Run:  python lab/generate_logs.py            (writes lab/data/*.jsonl)
"""
from __future__ import annotations

import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

SEED = 5537
START = datetime(2024, 4, 1, tzinfo=timezone.utc)  # a Monday
DAYS = 30
DEFAULT_OUT = Path(__file__).resolve().parent / "data"

CORP_ETL_HOST = "192.0.2.200"
CORP_BI_HOST = "192.0.2.50"
CORP_CONTRACTOR_VPN = "192.0.2.80"
CORP_DBA = "192.0.2.10"
HOTEL_IP = "2001:db8:4::17"
ATTACKER_VPN = "203.0.113.61"
ATTACKER_VPS = "198.51.100.23"

DB = "SALES_DB"


def iso(ts: datetime) -> str:
    return ts.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


class AuditTrail:
    """Accumulates rows for the three views, handing out realistic-looking IDs."""

    def __init__(self, seed: int = SEED) -> None:
        self.rng = random.Random(seed)
        self.logins: list[dict] = []
        self.sessions: list[dict] = []
        self.queries: list[dict] = []
        self._event_id = 3_100_000_000
        self._session_id = 19_250_000_000_000

    # -- LOGIN_HISTORY + SESSIONS ---------------------------------------
    def login(
        self,
        ts: datetime,
        user: str,
        ip: str,
        client_type: str,
        client_version: str,
        first_factor: str,
        second_factor: str | None,
        *,
        application: str,
        os_name: str,
        success: bool = True,
        error_code: int | None = None,
        error_message: str | None = None,
    ) -> int | None:
        """Record one authentication attempt. Returns the session id on success."""
        self._event_id += self.rng.randint(3, 40)
        event_id = self._event_id
        self.logins.append(
            {
                "EVENT_ID": event_id,
                "EVENT_TIMESTAMP": iso(ts),
                "EVENT_TYPE": "LOGIN",
                "USER_NAME": user,
                "CLIENT_IP": ip,
                "REPORTED_CLIENT_TYPE": client_type,
                "REPORTED_CLIENT_VERSION": client_version,
                "FIRST_AUTHENTICATION_FACTOR": first_factor,
                "SECOND_AUTHENTICATION_FACTOR": second_factor,
                "IS_SUCCESS": "YES" if success else "NO",
                "ERROR_CODE": error_code,
                "ERROR_MESSAGE": error_message,
            }
        )
        if not success:
            return None
        self._session_id += self.rng.randint(1_000, 90_000)
        session_id = self._session_id
        self.sessions.append(
            {
                "SESSION_ID": session_id,
                "CREATED_ON": iso(ts + timedelta(milliseconds=180)),
                "USER_NAME": user,
                "AUTHENTICATION_METHOD": first_factor
                + (f"+{second_factor}" if second_factor else ""),
                "LOGIN_EVENT_ID": event_id,
                "CLIENT_APPLICATION_ID": f"{client_type} {client_version}",
                # Snowflake stores this column as a JSON string; keep it that way.
                "CLIENT_ENVIRONMENT": json.dumps(
                    {"APPLICATION": application, "OS": os_name}, sort_keys=True
                ),
            }
        )
        return session_id

    # -- QUERY_HISTORY ---------------------------------------------------
    def query(
        self,
        session_id: int,
        ts: datetime,
        user: str,
        role: str,
        text: str,
        query_type: str,
        *,
        rows_produced: int = 0,
        rows_unloaded: int = 0,
        bytes_scanned: int = 0,
        status: str = "SUCCESS",
        error_message: str | None = None,
        duration_ms: int | None = None,
        warehouse: str = "ANALYTICS_WH",
    ) -> None:
        qid = "01b3" + "".join(self.rng.choice("0123456789abcdef") for _ in range(4)) + "-" + "".join(
            self.rng.choice("0123456789abcdef") for _ in range(12)
        )
        if duration_ms is None:
            duration_ms = self.rng.randint(40, 2_500)
        self.queries.append(
            {
                "QUERY_ID": qid,
                "SESSION_ID": session_id,
                "START_TIME": iso(ts),
                "END_TIME": iso(ts + timedelta(milliseconds=duration_ms)),
                "USER_NAME": user,
                "ROLE_NAME": role,
                "WAREHOUSE_NAME": warehouse,
                "QUERY_TYPE": query_type,
                "QUERY_TEXT": text,
                "EXECUTION_STATUS": status,
                "ERROR_MESSAGE": error_message,
                "ROWS_PRODUCED": rows_produced,
                "ROWS_UNLOADED": rows_unloaded,
                "BYTES_SCANNED": bytes_scanned,
                "TOTAL_ELAPSED_TIME": duration_ms,
            }
        )

    def sorted(self) -> dict[str, list[dict]]:
        return {
            "login_history": sorted(self.logins, key=lambda r: (r["EVENT_TIMESTAMP"], r["EVENT_ID"])),
            "sessions": sorted(self.sessions, key=lambda r: (r["CREATED_ON"], r["SESSION_ID"])),
            "query_history": sorted(self.queries, key=lambda r: (r["START_TIME"], r["QUERY_ID"])),
        }


# ---------------------------------------------------------------------------
# Normal business activity
# ---------------------------------------------------------------------------
ANALYST_QUERIES = [
    "SELECT region, SUM(amount) FROM SALES_DB.PUBLIC.ORDERS WHERE order_date >= DATEADD(day, -7, CURRENT_DATE) GROUP BY region",
    "SELECT COUNT(*) FROM SALES_DB.PUBLIC.ORDERS WHERE status = 'RETURNED'",
    "SELECT product_id, AVG(amount) FROM SALES_DB.PUBLIC.ORDERS GROUP BY product_id ORDER BY 2 DESC LIMIT 20",
    "SELECT loyalty_tier, COUNT(*) FROM SALES_DB.PUBLIC.CUSTOMERS GROUP BY loyalty_tier",
    "SELECT * FROM SALES_DB.PUBLIC.DAILY_KPIS ORDER BY kpi_date DESC LIMIT 30",
    "SELECT store_id, SUM(amount) FROM SALES_DB.PUBLIC.ORDERS WHERE order_date = CURRENT_DATE - 1 GROUP BY store_id",
]
BI_QUERIES = [
    "SELECT kpi_date, revenue, orders FROM SALES_DB.PUBLIC.DAILY_KPIS WHERE kpi_date >= DATEADD(day, -90, CURRENT_DATE)",
    "SELECT region, SUM(amount) AS revenue FROM SALES_DB.PUBLIC.ORDERS GROUP BY region",
    "SELECT channel, COUNT(DISTINCT customer_id) FROM SALES_DB.PUBLIC.ORDERS GROUP BY channel",
    "SELECT DATE_TRUNC('week', order_date) AS wk, SUM(amount) FROM SALES_DB.PUBLIC.ORDERS GROUP BY 1",
]


def _jitter(rng: random.Random, base: datetime, minutes: int) -> datetime:
    return base + timedelta(minutes=rng.randint(0, minutes), seconds=rng.randint(0, 59))


def add_business_activity(t: AuditTrail) -> None:
    rng = t.rng
    for day in range(DAYS):
        d = START + timedelta(days=day)
        weekday = d.weekday() < 5
        after_ir = d >= datetime(2024, 4, 18, tzinfo=timezone.utc)

        # Nightly ETL job: key-pair service user, always from the ETL host.
        ts = d + timedelta(hours=2, minutes=rng.randint(0, 4))
        sid = t.login(ts, "ETL_SVC", CORP_ETL_HOST, "PYTHON_DRIVER", "3.7.0", "RSA_KEYPAIR", None,
                      application="PythonConnector", os_name="Linux")
        t.query(sid, ts + timedelta(seconds=5), "ETL_SVC", "ETL_ROLE",
                "COPY INTO SALES_DB.RAW.ORDERS_RAW FROM @SALES_DB.RAW.ETL_LANDING FILE_FORMAT = (TYPE = PARQUET)",
                "COPY", rows_produced=rng.randint(40_000, 60_000), bytes_scanned=rng.randint(30, 60) * 10**6,
                warehouse="ETL_WH")
        t.query(sid, ts + timedelta(minutes=2), "ETL_SVC", "ETL_ROLE",
                "MERGE INTO SALES_DB.PUBLIC.ORDERS o USING SALES_DB.RAW.ORDERS_RAW r ON o.order_id = r.order_id "
                "WHEN MATCHED THEN UPDATE SET status = r.status WHEN NOT MATCHED THEN INSERT VALUES (r.*)",
                "MERGE", rows_produced=rng.randint(40_000, 60_000), warehouse="ETL_WH")
        t.query(sid, ts + timedelta(minutes=4), "ETL_SVC", "ETL_ROLE",
                "INSERT INTO SALES_DB.PUBLIC.DAILY_KPIS SELECT CURRENT_DATE - 1, SUM(amount), COUNT(*) "
                "FROM SALES_DB.PUBLIC.ORDERS WHERE order_date = CURRENT_DATE - 1",
                "INSERT", rows_produced=1, warehouse="ETL_WH")

        # Month-end partner feed: a legitimate unload to a *named external* stage.
        if day == DAYS - 1:
            t.query(sid, ts + timedelta(minutes=6), "ETL_SVC", "ETL_ROLE",
                    "COPY INTO @SALES_DB.PUBLIC.PARTNER_EXPORT_S3/monthly/ FROM (SELECT store_id, SUM(amount) "
                    "FROM SALES_DB.PUBLIC.ORDERS GROUP BY store_id) FILE_FORMAT = (TYPE = CSV)",
                    "UNLOAD", rows_unloaded=412, warehouse="ETL_WH")

        # BI dashboard service account: password-only before the incident,
        # moved to key-pair authentication during the response (18 April).
        for hour in (7, 13):
            ts = d + timedelta(hours=hour, minutes=rng.randint(0, 3))
            if after_ir:
                sid = t.login(ts, "BI_SVC", CORP_BI_HOST, "JDBC_DRIVER", "3.14.4", "RSA_KEYPAIR", None,
                              application="Tableau", os_name="Linux")
            else:
                sid = t.login(ts, "BI_SVC", CORP_BI_HOST, "JDBC_DRIVER", "3.14.4", "PASSWORD", None,
                              application="Tableau", os_name="Linux")
            for i in range(rng.randint(4, 8)):
                t.query(sid, ts + timedelta(seconds=10 + 20 * i), "BI_SVC", "REPORTING",
                        rng.choice(BI_QUERIES), "SELECT", rows_produced=rng.randint(5, 400),
                        bytes_scanned=rng.randint(1, 80) * 10**6, warehouse="BI_WH")

        if not weekday:
            continue

        # Analyst with password + Duo MFA, working from the office.
        ts = _jitter(rng, d + timedelta(hours=8, minutes=15), 40)
        sid = t.login(ts, "ANALYST_LMARTIN", f"192.0.2.{rng.randint(20, 40)}", "SNOWFLAKE_UI", "2024.04",
                      "PASSWORD", "DUO_PUSH", application="Snowsight", os_name="Mac OS X")
        for i in range(rng.randint(4, 10)):
            t.query(sid, ts + timedelta(minutes=3 + 9 * i), "ANALYST_LMARTIN", "ANALYST",
                    rng.choice(ANALYST_QUERIES), "SELECT", rows_produced=rng.randint(1, 300),
                    bytes_scanned=rng.randint(1, 200) * 10**6)

        # Second analyst: also MFA. Travels on 9-10 April (hotel Wi-Fi, IPv6).
        ip = HOTEL_IP if d.day in (9, 10) else f"192.0.2.{rng.randint(20, 40)}"
        ts = _jitter(rng, d + timedelta(hours=9), 50)
        sid = t.login(ts, "ANALYST_RCHEN", ip, "SNOWFLAKE_UI", "2024.04", "PASSWORD", "DUO_PUSH",
                      application="Snowsight", os_name="Windows 11")
        for i in range(rng.randint(3, 8)):
            t.query(sid, ts + timedelta(minutes=4 + 11 * i), "ANALYST_RCHEN", "ANALYST",
                    rng.choice(ANALYST_QUERIES), "SELECT", rows_produced=rng.randint(1, 300),
                    bytes_scanned=rng.randint(1, 200) * 10**6)
        if d.day == 11:
            # Legitimate but look-alike: a small ad-hoc export through a temporary stage.
            base = ts + timedelta(minutes=95)
            stage = "SALES_DB.PUBLIC.RC_KPI_EXPORT"
            t.query(sid, base, "ANALYST_RCHEN", "ANALYST",
                    f"CREATE TEMPORARY STAGE {stage}", "CREATE", rows_produced=1)
            t.query(sid, base + timedelta(minutes=1), "ANALYST_RCHEN", "ANALYST",
                    f"COPY INTO @{stage}/kpis/ FROM (SELECT * FROM SALES_DB.PUBLIC.DAILY_KPIS) "
                    "FILE_FORMAT = (TYPE = CSV) SINGLE = TRUE", "UNLOAD", rows_unloaded=340)
            t.query(sid, base + timedelta(minutes=2), "ANALYST_RCHEN", "ANALYST",
                    f"GET @{stage}/kpis/ file://C:/Users/rchen/Downloads/", "GET_FILES", rows_produced=1)

        # DBA through SAML single sign-on (MFA enforced by the identity provider).
        ts = _jitter(rng, d + timedelta(hours=8), 30)
        sid = t.login(ts, "DBA_OKAFOR", CORP_DBA, "SNOWFLAKE_UI", "2024.04", "SAML2_ASSERTION", None,
                      application="Snowsight", os_name="Windows 11")
        t.query(sid, ts + timedelta(minutes=5), "DBA_OKAFOR", "SYSADMIN",
                "SHOW WAREHOUSES", "SHOW", rows_produced=3)
        t.query(sid, ts + timedelta(minutes=7), "DBA_OKAFOR", "SYSADMIN",
                "SELECT warehouse_name, SUM(credits_used) FROM SNOWFLAKE.ACCOUNT_USAGE.WAREHOUSE_METERING_HISTORY "
                "WHERE start_time >= DATEADD(day, -1, CURRENT_TIMESTAMP) GROUP BY 1", "SELECT", rows_produced=3)

        # Contractor: password only (exempted from MFA), via the corporate VPN.
        # Disabled during the incident response on 18 April.
        if d.weekday() in (0, 2, 4) and not after_ir:
            ts = _jitter(rng, d + timedelta(hours=10), 60)
            sid = t.login(ts, "CONTRACTOR_JSMITH", CORP_CONTRACTOR_VPN, "SNOWFLAKE_UI", "2024.04",
                          "PASSWORD", None, application="Snowsight", os_name="Windows 10")
            for i in range(rng.randint(2, 5)):
                t.query(sid, ts + timedelta(minutes=5 + 12 * i), "CONTRACTOR_JSMITH", "CONTRACTOR_RW",
                        rng.choice(ANALYST_QUERIES), "SELECT", rows_produced=rng.randint(1, 300),
                        bytes_scanned=rng.randint(1, 200) * 10**6)


# ---------------------------------------------------------------------------
# UNC5537-style intrusion, recorded as log entries only
# ---------------------------------------------------------------------------
BAD_PASSWORD = (390100, "Incorrect username or password was specified.")
IP_NOT_ALLOWED = (390422, "Incoming request with IP/Token {ip} is not allowed to access Snowflake.")

TARGET_TABLES = [("CUSTOMERS", 1_284_512), ("ORDERS", 6_902_337), ("LOYALTY_MEMBERS", 803_190)]


def add_intrusion(t: AuditTrail) -> None:
    # Sunday 14 April 2024, 03:11 UTC - credentials from an infostealer log are tried.
    # LMARTIN's password changed since the infection; JSMITH's never did.
    d = datetime(2024, 4, 14, 3, 11, 7, tzinfo=timezone.utc)
    for i, user in enumerate(["ANALYST_LMARTIN", "ANALYST_LMARTIN", "CONTRACTOR_JSMITH"]):
        ok = user == "CONTRACTOR_JSMITH"
        sid = t.login(d + timedelta(seconds=41 * i), user, ATTACKER_VPN, "JDBC_DRIVER", "3.13.30",
                      "PASSWORD", None, application="rapeflake", os_name="Windows Server 2022",
                      success=ok, error_code=None if ok else BAD_PASSWORD[0],
                      error_message=None if ok else BAD_PASSWORD[1])
    recon_session = sid
    ts = d + timedelta(minutes=2, seconds=9)
    role = "CONTRACTOR_RW"
    u = "CONTRACTOR_JSMITH"
    # FROSTBITE reconnaissance (user, role, IP, account, then the catalogue).
    t.query(recon_session, ts, u, role,
            "SELECT CURRENT_ACCOUNT(), CURRENT_ORGANIZATION_NAME(), CURRENT_USER(), CURRENT_ROLE(), "
            "CURRENT_IP_ADDRESS(), CURRENT_SESSION()", "SELECT", rows_produced=1, duration_ms=120)
    t.query(recon_session, ts + timedelta(seconds=4), u, role, "SHOW USERS", "SHOW",
            status="FAIL", error_message="SQL access control error: Insufficient privileges to operate on account",
            duration_ms=60)
    t.query(recon_session, ts + timedelta(seconds=7), u, role,
            "SHOW GRANTS TO USER CONTRACTOR_JSMITH", "SHOW", rows_produced=2, duration_ms=90)
    t.query(recon_session, ts + timedelta(seconds=11), u, role, "SHOW DATABASES", "SHOW",
            rows_produced=3, duration_ms=95)
    t.query(recon_session, ts + timedelta(seconds=16), u, role, "SHOW SCHEMAS IN DATABASE SALES_DB",
            "SHOW", rows_produced=3, duration_ms=88)

    # Monday 15 April 22:47 UTC - second session from a VPS, with DBeaver Ultimate.
    d = datetime(2024, 4, 15, 22, 47, 31, tzinfo=timezone.utc)
    sid = t.login(d, u, ATTACKER_VPS, "JDBC_DRIVER", "3.13.30", "PASSWORD", None,
                  application="DBeaver_DBeaverUltimate", os_name="Windows Server 2022")
    ts = d + timedelta(minutes=1, seconds=12)
    t.query(sid, ts, u, role, "SHOW TABLES IN SCHEMA SALES_DB.PUBLIC", "SHOW", rows_produced=7)
    step = timedelta(seconds=25)
    for table, rows in TARGET_TABLES:
        ts += step
        t.query(sid, ts, u, role, f"SELECT * FROM SALES_DB.PUBLIC.{table} LIMIT 10", "SELECT",
                rows_produced=10, bytes_scanned=2_000_000)
    stage = "SALES_DB.PUBLIC.TMP_STG_7F3A"
    ts += timedelta(minutes=1)
    t.query(sid, ts, u, role, f"CREATE OR REPLACE TEMPORARY STAGE {stage}", "CREATE", rows_produced=1)
    for table, rows in TARGET_TABLES:
        ts += timedelta(minutes=2, seconds=13)
        t.query(sid, ts, u, role,
                f"COPY INTO @{stage}/{table.lower()}/ FROM (SELECT * FROM SALES_DB.PUBLIC.{table}) "
                "FILE_FORMAT = (TYPE = CSV COMPRESSION = GZIP) OVERWRITE = TRUE",
                "UNLOAD", rows_unloaded=rows, bytes_scanned=rows * 310, duration_ms=95_000)
    ts += timedelta(minutes=3)
    t.query(sid, ts, u, role, f"LIST @{stage}", "LIST_FILES", rows_produced=24)
    for table, _ in TARGET_TABLES:
        ts += timedelta(minutes=4, seconds=2)
        t.query(sid, ts, u, role, f"GET @{stage}/{table.lower()}/ file:///C:/Users/Administrator/out/{table.lower()}/",
                "GET_FILES", rows_produced=8, duration_ms=180_000)

    # Thursday 18 April 10:02 UTC - incident response by the DBA (SSO session).
    d = datetime(2024, 4, 18, 10, 2, 0, tzinfo=timezone.utc)
    sid = t.login(d, "DBA_OKAFOR", CORP_DBA, "SNOWFLAKE_UI", "2024.04", "SAML2_ASSERTION", None,
                  application="Snowsight", os_name="Windows 11")
    ir = [
        ("ALTER USER CONTRACTOR_JSMITH SET DISABLED = TRUE", "ALTER_USER"),
        ("ALTER USER CONTRACTOR_JSMITH ABORT ALL QUERIES", "ALTER_USER"),
        ("CREATE NETWORK POLICY CORP_ONLY ALLOWED_IP_LIST = ('192.0.2.0/24')", "CREATE_NETWORK_POLICY"),
        ("ALTER ACCOUNT SET NETWORK_POLICY = CORP_ONLY", "ALTER_ACCOUNT"),
        ("CREATE AUTHENTICATION POLICY REQUIRE_MFA MFA_ENROLLMENT = REQUIRED "
         "AUTHENTICATION_METHODS = ('SAML', 'PASSWORD', 'KEYPAIR')", "CREATE_AUTHENTICATION_POLICY"),
        ("ALTER ACCOUNT SET AUTHENTICATION POLICY REQUIRE_MFA", "ALTER_ACCOUNT"),
        ("ALTER USER BI_SVC SET TYPE = SERVICE RSA_PUBLIC_KEY = 'MIIBIjANBgkq...' PASSWORD = NULL", "ALTER_USER"),
    ]
    for i, (text, qtype) in enumerate(ir):
        t.query(sid, d + timedelta(minutes=2 + i), "DBA_OKAFOR", "ACCOUNTADMIN", text, qtype, rows_produced=1)

    # Friday 19 April - the attacker comes back and is rejected by the network policy.
    d = datetime(2024, 4, 19, 1, 33, 12, tzinfo=timezone.utc)
    for i, (user, ip) in enumerate([("CONTRACTOR_JSMITH", ATTACKER_VPS), ("BI_SVC", ATTACKER_VPN)]):
        t.login(d + timedelta(minutes=6 * i), user, ip, "JDBC_DRIVER", "3.13.30", "PASSWORD", None,
                application="DBeaver_DBeaverUltimate", os_name="Windows Server 2022", success=False,
                error_code=IP_NOT_ALLOWED[0], error_message=IP_NOT_ALLOWED[1].format(ip=ip))


def generate(seed: int = SEED) -> dict[str, list[dict]]:
    trail = AuditTrail(seed)
    add_business_activity(trail)
    add_intrusion(trail)
    return trail.sorted()


def write(views: dict[str, list[dict]], out_dir: Path) -> dict[str, Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    paths = {}
    for name, rows in views.items():
        path = out_dir / f"{name}.jsonl"
        with path.open("w", encoding="utf-8", newline="\n") as fh:
            for row in rows:
                fh.write(json.dumps(row, sort_keys=False) + "\n")
        paths[name] = path
    return paths


def main(argv: list[str] | None = None) -> None:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output directory")
    ap.add_argument("--seed", type=int, default=SEED)
    args = ap.parse_args(argv)
    paths = write(generate(args.seed), args.out)
    root = Path(__file__).resolve().parent.parent
    for name, path in paths.items():
        n = sum(1 for _ in path.open(encoding="utf-8"))
        try:  # print repo-relative paths: no local user names in saved output
            shown = path.resolve().relative_to(root).as_posix()
        except ValueError:
            shown = path.name
        print(f"  wrote {n:>5} rows  {name.upper():<14} -> {shown}")


if __name__ == "__main__":
    main()
