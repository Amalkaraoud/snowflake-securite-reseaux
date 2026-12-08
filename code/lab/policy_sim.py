"""Evaluate recorded logins against a Snowflake-style access policy.

This is a *model* of how Snowflake decides whether a sign-in may proceed. It
takes LOGIN_HISTORY rows that are already in the audit trail, the attacker's
included, and asks one question about each: "if this policy had been in
force, would this exact sign-in have been accepted?"

It never contacts Snowflake or any other system. It only reads JSON.

Evaluation order (simplified from Snowflake's documentation):
  1. Network policy: the client IP must be in ALLOWED_IP_LIST and not in
     BLOCKED_IP_LIST. Otherwise error 390422 is returned before credentials
     are even checked.
  2. Authentication policy, allowed methods: the first factor must be one of
     AUTHENTICATION_METHODS.
  3. Authentication policy, MFA: with MFA_ENROLLMENT = REQUIRED, a PASSWORD
     sign-in must also complete a second factor. A stolen password alone
     cannot do that.

HYPOTHESIS (not verified on a real account): a sign-in without a second factor is
refused. This holds for a user already enrolled in MFA. For a user not yet enrolled,
MFA_ENROLLMENT = REQUIRED asks for enrolment; whether a holder of the password alone
could enrol their own factor has not been tested.

SSO (SAML) and key-pair sign-ins are not subject to the Snowflake MFA prompt:
MFA for SSO is enforced by the identity provider, and key-pair is used for
service users, which cannot use passwords.
"""
from __future__ import annotations

import ipaddress
import json
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

POLICY_DIR = Path(__file__).resolve().parent / "policies"

METHOD_OF_FACTOR = {
    "PASSWORD": "PASSWORD",
    "SAML2_ASSERTION": "SAML",
    "RSA_KEYPAIR": "KEYPAIR",
    "OAUTH_ACCESS_TOKEN": "OAUTH",
}


@dataclass
class Decision:
    allowed: bool
    reasons: list[str] = field(default_factory=list)

    @property
    def verdict(self) -> str:
        return "ALLOWED" if self.allowed else "REJECTED"


def load_policy(name_or_path: str | Path) -> dict:
    path = Path(name_or_path)
    if not path.suffix:
        path = POLICY_DIR / f"{name_or_path}.json"
    with path.open(encoding="utf-8") as fh:
        return json.load(fh)


def _ip_in(ip: str, cidrs: list[str]) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in ipaddress.ip_network(c, strict=False) for c in cidrs)


def evaluate(login: dict, policy: dict) -> Decision:
    """Return whether *login* (a LOGIN_HISTORY row) would pass *policy*."""
    ip = login["CLIENT_IP"]
    first = login["FIRST_AUTHENTICATION_FACTOR"]
    second = login.get("SECOND_AUTHENTICATION_FACTOR")
    reasons: list[str] = []

    net = policy.get("network_policy")
    if net:
        allowed = net.get("allowed_ip_list") or []
        blocked = net.get("blocked_ip_list") or []
        if (allowed and not _ip_in(ip, allowed)) or (blocked and _ip_in(ip, blocked)):
            return Decision(False, [
                f"network policy {net['name']}: 390422 Incoming request with IP {ip} is not allowed"
            ])
        reasons.append(f"network policy {net['name']}: {ip} is in the allowed list")

    auth = policy.get("authentication_policy") or {}
    methods = auth.get("authentication_methods") or ["ALL"]
    method = METHOD_OF_FACTOR.get(first, first)
    if "ALL" not in methods and method not in methods:
        return Decision(False, reasons + [
            f"authentication policy {auth['name']}: method {method} is not allowed"
        ])

    if auth.get("mfa_enrollment") == "REQUIRED" and method == "PASSWORD":
        if not second:
            return Decision(False, reasons + [
                f"authentication policy {auth['name']}: MFA required, but the sign-in "
                "presented a password only (the attacker has no second factor)"
            ])
        reasons.append(f"authentication policy {auth['name']}: MFA completed ({second})")
    elif method == "PASSWORD" and not second:
        reasons.append("password accepted with no second factor (MFA not enforced)")
    else:
        reasons.append(f"authenticated with {method}" + (f" + {second}" if second else ""))

    return Decision(True, reasons)


def compare(logins: list[dict], policy_names: list[str]) -> list[tuple[dict, dict[str, Decision]]]:
    """Evaluate every login under every policy (for the defence-in-depth matrix)."""
    policies = {n: load_policy(n) for n in policy_names}
    return [(lg, {n: evaluate(lg, p) for n, p in policies.items()}) for lg in logins]


def impact(logins: list[dict], policy: dict, *, exclude_ips=(), cutover: str = "") -> dict:
    """Replay every successful sign-in that is not the attacker's.

    Returns {"before"|"after": (rejected, total, Counter per user)} around *cutover*
    (an ISO date): the cost of switching the policy on before or after accounts
    were migrated."""
    out = {}
    for label, keep in (("before", lambda t: t < cutover), ("after", lambda t: t >= cutover)):
        rows = [r for r in logins if r["IS_SUCCESS"] == "YES" and r["CLIENT_IP"] not in exclude_ips
                and keep(r["EVENT_TIMESTAMP"])]
        rejected = Counter(r["USER_NAME"] for r in rows if not evaluate(r, policy).allowed)
        out[label] = (sum(rejected.values()), len(rows), rejected)
    return out
