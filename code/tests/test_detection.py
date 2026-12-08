"""Tests for the detection rules, timeline and SQL hunts."""
from __future__ import annotations

import ipaddress
import json
from pathlib import Path

import pytest

from detection import hunt_sql
from detection.logs import AuditLogs
from detection.rules import (
    RE_CREATE_STAGE, RE_GET, RE_UNLOAD, _stage_key, no_mfa_unusual_ip, network_policy_rejections,
    password_only_accounts, run_all, stage_exfiltration, suspicious_clients,
)
from detection.timeline import build_timeline, classify
from lab import generate_logs

ATTACKER_IPS = {"203.0.113.61", "198.51.100.23"}


@pytest.fixture(scope="module")
def log_dir(tmp_path_factory) -> Path:
    d = tmp_path_factory.mktemp("logs")
    generate_logs.write(generate_logs.generate(), d)
    return d


@pytest.fixture(scope="module")
def logs(log_dir) -> AuditLogs:
    return AuditLogs.load(log_dir)


@pytest.fixture(scope="module")
def findings(logs):
    return run_all(logs)


# -- the simulated environment -------------------------------------------------
def test_generator_is_deterministic():
    assert generate_logs.generate() == generate_logs.generate()


def test_committed_logs_match_generator():
    committed = Path(generate_logs.DEFAULT_OUT)
    for name, rows in generate_logs.generate().items():
        on_disk = [json.loads(x) for x in (committed / f"{name}.jsonl").read_text("utf-8").splitlines()]
        assert on_disk == rows, f"lab/data/{name}.jsonl is stale: run python lab/generate_logs.py"


def test_only_documentation_ip_ranges(logs):
    doc = [ipaddress.ip_network(n) for n in
           ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")]
    for r in logs.logins:
        ip = ipaddress.ip_address(r["CLIENT_IP"])
        assert any(ip.version == n.version and ip in n for n in doc), r["CLIENT_IP"]


def test_every_query_belongs_to_a_session(logs):
    for q in logs.queries:
        assert logs.login_for_session(q["SESSION_ID"]) is not None


# -- SF-01 suspicious client ---------------------------------------------------
def test_sf01_flags_rapeflake_and_dbeaver_only(logs):
    fs = suspicious_clients(logs)
    assert {(f.severity, f.ip) for f in fs} == {("CRITICAL", "203.0.113.61"), ("HIGH", "198.51.100.23")}
    assert any("rapeflake" in d for d in fs[0].details)


# -- SF-02 no-MFA login from unusual IP ----------------------------------------
def test_sf02_flags_both_attacker_logins(logs):
    fs = no_mfa_unusual_ip(logs)
    assert [(f.user, f.ip) for f in fs] == [("CONTRACTOR_JSMITH", "203.0.113.61"),
                                           ("CONTRACTOR_JSMITH", "198.51.100.23")]
    assert fs[0].severity == "CRITICAL"            # preceded by failed logins
    assert "T1110.004 Brute Force: Credential Stuffing" in fs[0].attack


def test_sf02_ignores_new_ip_when_mfa_was_used(logs):
    flagged = {(f.user, f.ip) for f in no_mfa_unusual_ip(logs)}
    assert ("ANALYST_RCHEN", "2001:db8:4::17") not in flagged


def test_sf03_lists_password_only_accounts(logs):
    assert {f.user for f in password_only_accounts(logs)} == {"BI_SVC", "CONTRACTOR_JSMITH"}


# -- SF-04 staging and exfiltration --------------------------------------------
def test_sf04_attacker_chain_is_critical(logs):
    fs = stage_exfiltration(logs)
    attacker = [f for f in fs if f.ip in ATTACKER_IPS]
    assert len(attacker) == 1 and attacker[0].severity == "CRITICAL"
    text = " ".join(attacker[0].details)
    assert "CUSTOMERS" in text and "ORDERS" in text and "LOYALTY_MEMBERS" in text
    assert "8,990,039 rows" in text


def test_sf04_lookalike_export_is_lower_severity(logs):
    fs = {f.user: f for f in stage_exfiltration(logs)}
    assert fs["ANALYST_RCHEN"].severity == "MEDIUM"


def test_sf04_ignores_scheduled_unload_to_named_stage(logs):
    assert "ETL_SVC" not in {f.user for f in stage_exfiltration(logs)}


@pytest.mark.parametrize("sql,stage", [
    ("CREATE TEMP STAGE x", "X"),
    ("create or replace temporary stage db.sch.Tmp_1", "TMP_1"),
    ('CREATE TEMPORARY STAGE IF NOT EXISTS "DB"."S"."exp"', "EXP"),
])
def test_create_stage_regex(sql, stage):
    m = RE_CREATE_STAGE.match(sql)
    assert m and m.group(1) and _stage_key(m.group(2)) == stage


def test_unload_and_get_regex():
    assert _stage_key(RE_UNLOAD.match("COPY INTO @db.s.stg/a/ FROM t").group(1)) == "STG"
    assert _stage_key(RE_GET.match("get @stg/a/ file:///tmp/").group(1)) == "STG"
    assert RE_UNLOAD.match("COPY INTO db.s.table FROM @stg") is None   # a load, not an unload


def test_sf05_network_policy_rejections(logs):
    fs = network_policy_rejections(logs)
    assert len(fs) == 2 and all(f.severity == "INFO" and f.ip in ATTACKER_IPS for f in fs)


def test_no_benign_user_at_high_severity(findings):
    for f in findings:
        if f.severity in ("HIGH", "CRITICAL"):
            assert f.ip in ATTACKER_IPS, f


# -- timeline ------------------------------------------------------------------
def test_timeline_reconstructs_attack_in_order(logs, findings):
    tl = build_timeline(logs, findings)
    assert tl.attacker_ips == sorted(ATTACKER_IPS)
    assert tl.users == ["CONTRACTOR_JSMITH"]
    assert [e.time for e in tl.events] == sorted(e.time for e in tl.events)
    phases = []
    for e in tl.events:
        if not phases or phases[-1] != e.phase:
            phases.append(e.phase)
    assert phases == ["Credential testing", "Initial access", "Discovery", "Initial access", "Discovery",
                      "Collection", "Staging", "Exfiltration", "Response", "Blocked"]
    assert sum(tl.tables.values()) == 8_990_039
    assert tl.files_retrieved == 24
    assert tl.contained.isoformat().startswith("2024-04-18T10:04")
    # benign activity must not leak into the attacker timeline
    assert not any(e.user in ("ANALYST_RCHEN", "ETL_SVC") for e in tl.events)


@pytest.mark.parametrize("sql,phase", [
    ("SHOW TABLES IN SCHEMA X", "Discovery"),
    ("SELECT * FROM T LIMIT 10", "Collection"),
    ("CREATE OR REPLACE TEMPORARY STAGE S", "Staging"),
    ("COPY INTO @S/x/ FROM (SELECT * FROM T)", "Staging"),
    ("GET @S/x/ file:///tmp/", "Exfiltration"),
    ("ALTER ACCOUNT SET NETWORK_POLICY = P", "Response"),
])
def test_classify(sql, phase):
    assert classify(sql)[0] == phase


# -- SQL hunts -------------------------------------------------------------------
def test_sql_hunts_agree_with_python_rules(log_dir):
    con = hunt_sql.connect(log_dir)
    results = {p.name: hunt_sql.run(con, p) for p in hunt_sql.hunts()}
    _, clients = results["01_suspicious_clients.sql"]
    assert {r[2] for r in clients} == ATTACKER_IPS
    _, new_ip = results["02_password_only_new_ip.sql"]
    assert [r[2] for r in new_ip] == ["203.0.113.61", "198.51.100.23"]
    headers, exfil = results["03_stage_exfil.sql"]
    top = dict(zip(headers, exfil[0]))
    assert top["client_ip"] == "198.51.100.23" and top["rows_unloaded"] == 8_990_039
