"""Indicative MITRE ATT&CK mapping for the SIEM correlation rules.

Flow telemetry (OpenFlow counters) cannot confirm an ATT&CK *technique*: it only
shows network behaviour that is *consistent with* one. Every mapping below is
therefore an analyst hint, not an attribution. Reference: https://attack.mitre.org/
"""
from __future__ import annotations

from typing import Any

ATTACK_MAPPING: dict[str, dict[str, Any]] = {
    "SDN-RECON-FANOUT-001": {
        "tactic": "Discovery", "tactic_id": "TA0007",
        "technique": "Network Service Discovery", "technique_id": "T1046",
    },
    "SDN-RECON-SLOW-001": {
        "tactic": "Discovery", "tactic_id": "TA0007",
        "technique": "Network Service Discovery", "technique_id": "T1046",
    },
    "SDN-C2-BEACON-001": {
        "tactic": "Command and Control", "tactic_id": "TA0011",
        "technique": "Application Layer Protocol", "technique_id": "T1071",
    },
    "SDN-LATERAL-CHAIN-001": {
        "tactic": "Lateral Movement", "tactic_id": "TA0008",
        "technique": "Remote Services", "technique_id": "T1021",
    },
    "SDN-EXFIL-VOLUME-001": {
        "tactic": "Exfiltration", "tactic_id": "TA0010",
        "technique": "Exfiltration Over C2 Channel", "technique_id": "T1041",
    },
}

CHAIN_RULE_ID = "SDN-APT-CHAIN-001"


def attack_for_rule(rule_id: str) -> dict[str, Any] | None:
    """Return a copy of the indicative ATT&CK mapping for a rule, if any."""
    mapping = ATTACK_MAPPING.get(rule_id)
    return dict(mapping) if mapping else None


# Annotation scenario names (substring match) -> rules that can legitimately detect them.
# Used by the evaluation so that, e.g., a discovery alert never counts as detecting a
# concurrent beaconing stage on the same host.
SCENARIO_RULE_FAMILIES: dict[str, tuple[str, ...]] = {
    "recon": ("SDN-RECON-FANOUT-001", "SDN-RECON-SLOW-001"),
    "discovery": ("SDN-RECON-FANOUT-001", "SDN-RECON-SLOW-001"),
    "beacon": ("SDN-C2-BEACON-001",),
    "c2": ("SDN-C2-BEACON-001",),
    "lateral": ("SDN-LATERAL-CHAIN-001",),
    "exfil": ("SDN-EXFIL-VOLUME-001",),
    "transfer": ("SDN-EXFIL-VOLUME-001",),
}


def rules_expected_for(scenario: str) -> set[str] | None:
    """Rules able to detect an annotated scenario; None when the name says nothing."""
    name = scenario.lower()
    matched = {rule for key, rules in SCENARIO_RULE_FAMILIES.items() if key in name for rule in rules}
    return matched or None
