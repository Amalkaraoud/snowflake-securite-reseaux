"""Tests for the access-policy model, the end-to-end demo, and the project's scope."""
from __future__ import annotations

import re
from pathlib import Path

import pytest

import run_demo
from detection.logs import AuditLogs
from lab import policy_sim

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture(scope="module")
def logs() -> AuditLogs:
    return AuditLogs.load()


def attacker_logins(logs):
    return [r for r in logs.logins if r["IS_SUCCESS"] == "YES"
            and r["CLIENT_IP"] in ("203.0.113.61", "198.51.100.23")]


def test_attacker_logins_succeeded_as_configured(logs):
    policy = policy_sim.load_policy("as_breached")
    assert len(attacker_logins(logs)) == 2
    assert all(policy_sim.evaluate(r, policy).allowed for r in attacker_logins(logs))


@pytest.mark.parametrize("policy", ["mfa_only", "network_only", "hardened"])
def test_each_control_rejects_the_attacker(logs, policy):
    p = policy_sim.load_policy(policy)
    assert not any(policy_sim.evaluate(r, p).allowed for r in attacker_logins(logs))


def test_hardened_rejects_with_network_error_first(logs):
    d = policy_sim.evaluate(attacker_logins(logs)[0], policy_sim.load_policy("hardened"))
    assert d.verdict == "REJECTED" and "390422" in d.reasons[-1]


def test_mfa_alone_rejects_stolen_password(logs):
    d = policy_sim.evaluate(attacker_logins(logs)[0], policy_sim.load_policy("mfa_only"))
    assert "MFA required" in d.reasons[-1]


@pytest.mark.parametrize("user", ["ANALYST_LMARTIN", "DBA_OKAFOR", "ETL_SVC", "BI_SVC"])
def test_hardened_keeps_legitimate_corporate_users_working(logs, user):
    p = policy_sim.load_policy("hardened")
    after = [r for r in logs.logins if r["USER_NAME"] == user and r["IS_SUCCESS"] == "YES"
             and r["EVENT_TIMESTAMP"] >= "2024-04-18T11"]
    assert after and all(policy_sim.evaluate(r, p).allowed for r in after)


def test_network_policy_supports_ipv6_and_blocklist():
    p = {"network_policy": {"name": "N", "allowed_ip_list": ["192.0.2.0/24", "2001:db8::/32"],
                            "blocked_ip_list": ["192.0.2.99"]}, "authentication_policy": None}
    row = {"FIRST_AUTHENTICATION_FACTOR": "RSA_KEYPAIR", "SECOND_AUTHENTICATION_FACTOR": None}
    assert policy_sim.evaluate({**row, "CLIENT_IP": "2001:db8:4::17"}, p).allowed
    assert not policy_sim.evaluate({**row, "CLIENT_IP": "192.0.2.99"}, p).allowed


def test_demo_runs_end_to_end(capsys):
    assert run_demo.main(["--no-save"]) == 0
    out = capsys.readouterr().out
    for expected in ["STEP 5/5", "rapeflake", "CREATE OR REPLACE TEMPORARY STAGE", "GET @SALES_DB",
                     "Reconstruction summary", "8,990,039 rows", "REJECTED"]:
        assert expected in out


def test_saved_demo_output_is_current(capsys):
    """demo_output/demo_run.txt is the fallback for class: it must match a fresh run."""
    run_demo.main(["--no-save"])
    fresh = re.sub(r"\x1b\[[0-9;]*m", "", capsys.readouterr().out)
    saved = (ROOT / "demo_output" / "demo_run.txt").read_text("utf-8")
    assert saved.strip() == fresh.strip(), "re-run: python run_demo.py"


def test_code_stays_on_the_analysis_side():
    """Guard the project scope: no runnable code may open network connections
    or use a Snowflake client library."""
    banned = re.compile(r"^\s*(import|from)\s+(socket|requests|urllib\.request|http\.client|httpx|aiohttp|"
                        r"snowflake|paramiko|ftplib|smtplib)\b", re.M)
    for path in ROOT.rglob("*.py"):
        if "node_modules" in path.parts or path.name.startswith("test_"):
            continue
        assert not banned.search(path.read_text("utf-8")), path
