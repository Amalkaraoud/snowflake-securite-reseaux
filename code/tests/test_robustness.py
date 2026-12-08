"""Adversarial variants of the simulated attack. Each one was silent or wrong
before the corrections of December 2026."""
from __future__ import annotations

import copy
import json

import pytest

from detection.cli import format_timeline
from detection.logs import AuditLogs
from detection.rules import run_all, stage_exfiltration, suspicious_clients
from detection.timeline import build_timeline
from lab import generate_logs, policy_sim

BASE = generate_logs.generate()
ATTACK_SESSION = 19250007071450
RECON_SESSION = 19250007069268
ATTACKER_IPS = ("203.0.113.61", "198.51.100.23")
STAGE = "@SALES_DB.PUBLIC.TMP_STG_7F3A"


def logs_of(views: dict) -> AuditLogs:
    v = copy.deepcopy(views)
    return AuditLogs(v["login_history"], v["sessions"], v["query_history"])


def attack_queries(views):
    return [q for q in views["query_history"] if q["SESSION_ID"] == ATTACK_SESSION]


def attacker_hits(views):
    return [f for f in stage_exfiltration(logs_of(views)) if f.user == "CONTRACTOR_JSMITH"]


@pytest.mark.parametrize("target", ["@~/tmp", "@%ORDERS", "@SALES_DB.PUBLIC.%ORDERS", "'s3://x/y/'"])
def test_other_unload_targets_are_detected(target):
    v = copy.deepcopy(BASE)
    for q in attack_queries(v):
        q["QUERY_TEXT"] = q["QUERY_TEXT"].replace(STAGE, target)
    hits = attacker_hits(v)
    assert hits and hits[0].severity == "CRITICAL"


@pytest.mark.parametrize("prefix", ["/* job */ ", "-- job\n", "  // x\n/* y */ "])
def test_leading_comments_do_not_hide_statements(prefix):
    v = copy.deepcopy(BASE)
    for q in attack_queries(v):
        q["QUERY_TEXT"] = prefix + q["QUERY_TEXT"]
    assert attacker_hits(v)[0].severity == "CRITICAL"


def test_permanent_stage_downloaded_from_another_session():
    v = copy.deepcopy(BASE)
    for q in attack_queries(v):
        q["QUERY_TEXT"] = q["QUERY_TEXT"].replace("OR REPLACE TEMPORARY STAGE", "STAGE")
        if q["QUERY_TYPE"] == "GET_FILES":
            q["SESSION_ID"] = RECON_SESSION
    hits = attacker_hits(v)
    assert hits and hits[0].severity == "CRITICAL"
    assert any("different session" in d for d in hits[0].details)


def test_dbeaver_on_a_workstation_is_only_low():
    v = copy.deepcopy(BASE)
    s = [s for s in v["sessions"] if s["USER_NAME"] == "ANALYST_RCHEN"][-1]
    s["CLIENT_ENVIRONMENT"] = json.dumps({"APPLICATION": "DBeaver_DBeaverUltimate", "OS": "Windows 11"})
    assert [f.severity for f in suspicious_clients(logs_of(v)) if f.user == "ANALYST_RCHEN"] == ["LOW"]


def test_timeline_sums_a_table_unloaded_twice():
    v = copy.deepcopy(BASE)
    first = [q for q in attack_queries(v) if q["QUERY_TYPE"] == "UNLOAD"][0]
    v["query_history"].append(dict(first, QUERY_ID="dup", START_TIME="2024-04-15T22:59:00.000Z"))
    logs = logs_of(v)
    assert sum(build_timeline(logs, run_all(logs)).tables.values()) == 8_990_039 + first["ROWS_UNLOADED"]


def test_attacker_policy_change_is_not_containment():
    v = copy.deepcopy(BASE)
    ref = attack_queries(v)[0]
    v["query_history"].append(dict(ref, QUERY_ID="np", QUERY_TEXT="ALTER ACCOUNT UNSET NETWORK_POLICY",
                                   QUERY_TYPE="ALTER_ACCOUNT", START_TIME="2024-04-15T22:48:00.000Z"))
    logs = logs_of(v)
    tl = build_timeline(logs, run_all(logs))
    assert tl.contained.isoformat().startswith("2024-04-18T10:04")
    assert [e.phase for e in tl.events if "UNSET" in e.text] == ["Defence tampering"]


def test_clean_logs_do_not_crash():
    v = copy.deepcopy(BASE)
    v["login_history"] = [r for r in v["login_history"] if r["CLIENT_IP"] not in ATTACKER_IPS]
    events = {r["EVENT_ID"] for r in v["login_history"]}
    v["sessions"] = [s for s in v["sessions"] if s["LOGIN_EVENT_ID"] in events]
    sessions = {s["SESSION_ID"] for s in v["sessions"]}
    v["query_history"] = [q for q in v["query_history"] if q["SESSION_ID"] in sessions]
    logs = logs_of(v)
    assert "no attack timeline" in format_timeline(build_timeline(logs, run_all(logs)))


@pytest.mark.parametrize("name,before", [("mfa_only", 42), ("network_only", 2), ("hardened", 44)])
def test_policy_cost_on_all_legitimate_sign_ins(name, before):
    impact = policy_sim.impact(logs_of(BASE).logins, policy_sim.load_policy(name),
                               exclude_ips=ATTACKER_IPS, cutover="2024-04-18")
    assert impact["before"][:2] == (before, 98)
    assert impact["after"][:2] == (0, 67)
