"""MITRE ATT&CK Navigator layer for the techniques in the report .

    python tools/build_attack_layer.py

The technique list is read from docs/attack/mapping.md. Open the JSON file in
MITRE's ATT&CK Navigator with "Open Existing Layer".
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "docs" / "attack" / "mapping.md"
OUT = ROOT / "docs" / "attack" / "unc5537_layer.json"

# Which of our rules (detection/rules.py) sees each technique in Snowflake's own logs.
# Techniques missing here happen outside the victim's account and leave no trace there.
DETECTED_BY = {
    "T1078.004": "SF-02 no-MFA login from unusual IP, SF-03 password-only accounts",
    "T1110.004": "SF-02 escalates when failed logins precede the success",
    "T1090": "SF-02 source IP outside the 7-day baseline",
    "T1588.002": "SF-01 client application (rapeflake, DBeaver_DBeaverUltimate)",
    "T1033": "SF-01 (FROSTBITE session) and the timeline's recon phase",
    "T1087.004": "Timeline recon phase (SHOW USERS in the flagged session)",
    "T1069.003": "Timeline recon phase (SHOW GRANTS in the flagged session)",
    "T1619": "Timeline recon phase (SHOW TABLES in the flagged session)",
    "T1213.006": "Timeline collection phase (sample reads in the flagged session)",
    "T1074.002": "SF-04 CREATE TEMPORARY STAGE + COPY INTO",
    "T1560": "SF-04 compressed unload",
    "T1567": "SF-04 GET from the stage",
}
IN_LOGS, OUTSIDE = "#c8102e", "#9fb1be"


def techniques_from_report() -> list[dict]:
    section = REPORT.read_text("utf-8")
    rows = []
    for line in section.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) != 3 or not (m := re.match(r"(T\d{4}(?:\.\d{3})?)\s+(.*)", cells[1])):
            continue
        tid, name = m.groups()
        evidence = re.sub(r"[`*]", "", cells[2])
        rule = DETECTED_BY.get(tid)
        rows.append({
            "techniqueID": tid,
            "color": IN_LOGS if rule else OUTSIDE,
            "score": 2 if rule else 1,
            "comment": f"{cells[0]}: {evidence}." + (f" Detected in our lab by {rule}." if rule
                                                      else " Happens outside the victim's Snowflake account."),
            "enabled": True,
            "showSubtechniques": "." in tid,
        })
    return rows


def with_expanded_parents(rows: list[dict]) -> list[dict]:
    """The Navigator only expands a parent technique that is itself listed with
    showSubtechniques, so add each sub-technique's parent (uncoloured)."""
    listed = {r["techniqueID"] for r in rows}
    parents = sorted({r["techniqueID"].split(".")[0] for r in rows if "." in r["techniqueID"]} - listed)
    return rows + [{"techniqueID": p, "enabled": True, "showSubtechniques": True} for p in parents]


def build() -> dict:
    return {
        "name": "UNC5537: Snowflake customer data theft (2024)",
        "versions": {"attack": "20", "navigator": "5.3.2", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": "Techniques used by UNC5537 against Snowflake customer accounts (Mandiant, 10 June 2024), "
                       "as mapped in the project report by Amal Karaoud & Mahdi Ghozzi. "
                       "Red: visible in the victim's Snowflake audit logs and detected in our lab. "
                       "Grey: happens outside the account.",
        "sorting": 0,
        "layout": {"layout": "side", "showName": True, "showID": True, "aggregateFunction": "max"},
        "hideDisabled": False,
        "techniques": with_expanded_parents(techniques_from_report()),
        "gradient": {"colors": ["#ffffff", IN_LOGS], "minValue": 0, "maxValue": 2},
        "legendItems": [
            {"label": "Seen in Snowflake logs, detected in our lab", "color": IN_LOGS},
            {"label": "Outside the victim's account (no log trace)", "color": OUTSIDE},
        ],
        "showTacticRowBackground": True,
        "tacticRowBackground": "#0b1f2e",
        "selectTechniquesAcrossTactics": True,
    }


def main() -> int:
    layer = build()
    OUT.parent.mkdir(parents=True, exist_ok=True)
    OUT.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8", newline="\n")
    mapped = [t for t in layer["techniques"] if "score" in t]
    n = len(mapped); seen = sum(t["score"] == 2 for t in mapped)
    print(f"  wrote {OUT.relative_to(ROOT).as_posix()} ({n} techniques, {seen} visible in the logs)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
