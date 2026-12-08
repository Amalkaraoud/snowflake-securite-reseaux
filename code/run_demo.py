"""One-command classroom demo: Snowflake / UNC5537 forensic reconstruction.

    python run_demo.py            run everything, save output to demo_output/
    python run_demo.py --pause    stop between steps (for presenting live)

Steps
  1. Build the simulated environment: synthetic LOGIN_HISTORY, SESSIONS and
     QUERY_HISTORY for the fictional account EXAMPLECO (April 2024).
  2. Run detection rules SF-01..SF-05 over the logs.
  3. Run the same hunts as SQL (SQLite stand-in for ACCOUNT_USAGE).
  4. Reconstruct the attack timeline from the logs.
  5. Replay the attacker's recorded logins against four policies and show
     that MFA + a network policy reject them,
     and count the legitimate sign-ins each policy would also reject.

Everything is read-only analysis of local JSON files. Nothing connects to
Snowflake or to any other system.
"""
from __future__ import annotations

import argparse
import io
import sys
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from detection.cli import format_findings, format_hunts, format_timeline  # noqa: E402
from detection.logs import AuditLogs  # noqa: E402
from detection.render import banner, c, strip, table, wrap  # noqa: E402
from detection.rules import run_all  # noqa: E402
from detection.timeline import build_timeline  # noqa: E402
from lab import generate_logs, policy_sim  # noqa: E402

LOG_DIR = ROOT / "lab" / "data"
OUT_DIR = ROOT / "demo_output"
POLICIES = ["as_breached", "mfa_only", "network_only", "hardened"]


class Tee(io.TextIOBase):
    """Write to the console (with colour) and to a buffer (without)."""

    def __init__(self, console):
        self.console, self.buffer = console, io.StringIO()

    def write(self, s: str) -> int:
        self.console.write(s)
        self.buffer.write(strip(s))
        return len(s)

    def flush(self) -> None:
        self.console.flush()


def step(n: int, title: str, pause: bool) -> None:
    if pause and sys.stdin.isatty():
        input(c(f"\n  [Enter] for step {n}: {title} ", "grey"))
    print(banner(f"STEP {n}/5  {title}"))


def policy_impact_lines(logs: AuditLogs) -> list[str]:
    attacker_ips = ("203.0.113.61", "198.51.100.23")
    lines = []
    for name in POLICIES[1:]:
        impact = policy_sim.impact(logs.logins, policy_sim.load_policy(name), exclude_ips=attacker_ips,
                                   cutover="2024-04-18")
        before, after = impact["before"], impact["after"]
        lines.append(f"{name:<13} before response: {before[0]:>2}/{before[1]} rejected "
                     f"{dict(before[2])}   after: {after[0]}/{after[1]}")
    return lines


def policy_matrix(logs: AuditLogs) -> str:
    attacker = [r for r in logs.logins
                if r["IS_SUCCESS"] == "YES" and r["CLIENT_IP"] in ("203.0.113.61", "198.51.100.23")]
    legit = []
    for user in ["ANALYST_LMARTIN", "DBA_OKAFOR", "ETL_SVC"]:
        legit.append(next(r for r in logs.logins if r["USER_NAME"] == user and r["IS_SUCCESS"] == "YES"))
    legit.append(next(r for r in logs.logins if r["CLIENT_IP"].startswith("2001:db8")))  # travelling analyst

    names = {p: policy_sim.load_policy(p)["name"] for p in POLICIES}
    rows = []
    for who, group in (("attacker", attacker), ("legit", legit)):
        for lg, decisions in policy_sim.compare(group, POLICIES):
            factors = lg["FIRST_AUTHENTICATION_FACTOR"].replace("SAML2_ASSERTION", "SAML").replace("RSA_", "")
            factors += "+" + lg["SECOND_AUTHENTICATION_FACTOR"] if lg.get("SECOND_AUTHENTICATION_FACTOR") else ""
            rows.append((who, lg["EVENT_TIMESTAMP"][5:16].replace("T", " "), lg["USER_NAME"], lg["CLIENT_IP"],
                         factors, *[decisions[p].verdict for p in POLICIES]))
    out = ["  Columns: " + "; ".join(f"[{i + 1}] {names[p]}" for i, p in enumerate(POLICIES)), ""]
    tbl = table(["who", "when", "user", "ip", "factors", "[1]", "[2]", "[3]", "[4]"], rows, max_width=22)
    for line in tbl.splitlines():
        line = line.replace("REJECTED", c("REJECTED", "green")) if "attacker" in line else \
            line.replace("REJECTED", c("REJECTED", "yellow"))
        out.append(line.replace("ALLOWED ", c("ALLOWED ", "red")) if "attacker" in line else line)

    hardened = policy_sim.load_policy("hardened")
    out.append("\n  Why the hardened policy rejects the attacker's two sign-ins:")
    for lg in attacker:
        d = policy_sim.evaluate(lg, hardened)
        out.append(f"    {lg['EVENT_TIMESTAMP'][:16]}  {lg['USER_NAME']} from {lg['CLIENT_IP']}: {d.verdict}")
        out.append(wrap(d.reasons[-1], "      - "))
        no_net = dict(hardened, network_policy=None)
        out.append(wrap("and even from an allowed IP: " + policy_sim.evaluate(lg, no_net).reasons[-1], "      - "))
    out.append("\n  Cost of the hardened policy on ALL successful legitimate sign-ins:")
    out += ["    " + line for line in policy_impact_lines(logs)]
    out.append("\n  Model hypothesis: the attacker cannot complete or enrol a second factor.")
    out.append("\n  Note: the travelling analyst (hotel IP, MFA OK) is also blocked by the network\n"
               "  policy. That is the trade-off; it is handled with VPN / ZTNA egress or SSO.")
    return "\n".join(out)


def run(pause: bool = False) -> None:
    print(banner("Snowflake 2024 (UNC5537): forensic reconstruction demo\n"
                 "Synthetic logs, fictional account EXAMPLECO. Read-only analysis, no live systems."))

    step(1, "Build the simulated environment (synthetic audit logs)", pause)
    generate_logs.main(["--out", str(LOG_DIR)])
    logs = AuditLogs.load(LOG_DIR)
    print(f"  {len(logs.logins)} logins, {len(logs.sessions)} sessions, {len(logs.queries)} queries, "
          f"6 users, 30 days. Attacker rows are log entries only.")

    step(2, "Detection rules SF-01..SF-05", pause)
    findings = run_all(logs)
    print(format_findings(findings))

    step(3, "The same hunts as SQL (SQLite stand-in for SNOWFLAKE.ACCOUNT_USAGE)", pause)
    print(format_hunts(LOG_DIR))

    step(4, "Attack timeline reconstructed from the logs", pause)
    print(format_timeline(build_timeline(logs, findings)))

    step(5, "Would MFA + a network policy have stopped the same logins?", pause)
    print(policy_matrix(logs))

    print(banner("End of demo. Detection code: detection/   Logs: lab/data/   SQL: detection/sql/"))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run the full Snowflake / UNC5537 forensics demo.")
    ap.add_argument("--pause", action="store_true", help="wait for Enter between steps")
    ap.add_argument("--no-save", action="store_true", help="do not write demo_output/demo_run.txt")
    args = ap.parse_args(argv)

    tee = Tee(sys.stdout)
    with redirect_stdout(tee):
        run(args.pause)
    if not args.no_save:
        OUT_DIR.mkdir(exist_ok=True)
        path = OUT_DIR / "demo_run.txt"
        path.write_text(tee.buffer.getvalue(), encoding="utf-8", newline="\n")
        print(f"\n  Saved a copy of this output to {path.relative_to(ROOT).as_posix()}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
