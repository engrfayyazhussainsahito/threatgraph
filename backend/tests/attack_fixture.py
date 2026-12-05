"""A small SYNTHETIC ATT&CK-shaped STIX bundle for tests. Descriptions are placeholders; only the structure
(and a few real IDs and names, needed to exercise realistic text) mirrors the official data."""

from __future__ import annotations

import json

TACTICS = [("initial-access", "TA0001", "Initial Access"), ("execution", "TA0002", "Execution")]

# attack_id, name, tactics, extra
TECHNIQUES = [
    ("T1566", "Phishing", ["initial-access"], {}),
    ("T1566.001", "Spearphishing Attachment", ["initial-access"], {"sub": True}),
    ("T1059", "Command and Scripting Interpreter", ["execution"], {}),
    ("T1059.001", "PowerShell", ["execution"], {"sub": True, "platforms": ["Windows"]}),
    ("T1053.002", "At", ["execution"], {"sub": True}),  # too short a name to match by name
    ("T9001.001", "Duplicate Name Example", ["execution"], {"sub": True}),  # fake IDs: two techniques,
    ("T9002.001", "Duplicate Name Example", ["execution"], {"sub": True}),  # one name
    ("T1070", "Indicator Removal", ["execution"], {"deprecated": True}),
    ("T1001", "Data Obfuscation", ["execution"], {"revoked": True}),
]


def stix_id(attack_id: str) -> str:
    digits = "".join(f"{ord(c):02x}" for c in attack_id)  # stable, unique per attack ID
    return "attack-pattern--00000000-0000-4000-8000-" + digits[-12:].rjust(12, "0")


def technique(attack_id, name, tactics, extra=None, modified="2025-01-01T00:00:00.000Z") -> dict:
    extra = extra or {}
    obj = {
        "type": "attack-pattern",
        "spec_version": "2.1",
        "id": stix_id(attack_id),
        "name": name,
        "description": f"SYNTHETIC TEST DESCRIPTION for {name}. (Citation: Some Report 2020) More text.",
        "modified": modified,
        "revoked": bool(extra.get("revoked")),
        "x_mitre_deprecated": bool(extra.get("deprecated")),
        "x_mitre_is_subtechnique": bool(extra.get("sub")),
        "x_mitre_version": "1.0",
        "x_mitre_platforms": extra.get("platforms", ["Windows", "Linux"]),
        "kill_chain_phases": [{"kill_chain_name": "mitre-attack", "phase_name": t} for t in tactics],
        "external_references": [
            {
                "source_name": "mitre-attack",
                "external_id": attack_id,
                "url": f"https://attack.mitre.org/techniques/{attack_id.replace('.', '/')}",
            },
            {"source_name": "Some Report 2020", "description": "x", "url": "https://example.org/x"},
        ],
    }
    return obj


def make_bundle(
    version="1.0", techniques=None, name="Enterprise ATT&CK", extra_objects=(), modified=None
) -> bytes:
    techniques = TECHNIQUES if techniques is None else techniques
    objs = [
        {
            "type": "x-mitre-collection",
            "id": "x-mitre-collection--00000000-0000-4000-8000-000000000001",
            "name": name,
            "x_mitre_version": version,
            "x_mitre_attack_spec_version": "3.3.0",
            "modified": modified or "2025-06-01T00:00:00.000Z",
        }
    ]
    for short, ext, tname in TACTICS:
        objs.append(
            {
                "type": "x-mitre-tactic",
                "id": f"x-mitre-tactic--00000000-0000-4000-8000-{ext.lower().encode().hex()}",
                "name": tname,
                "x_mitre_shortname": short,
                "external_references": [{"source_name": "mitre-attack", "external_id": ext}],
            }
        )
    for item in techniques:
        objs.append(technique(*item) if len(item) == 4 else technique(*item[:4], modified=item[4]))
    objs.extend(extra_objects)
    return json.dumps(
        {"type": "bundle", "id": "bundle--00000000-0000-4000-8000-000000000002", "objects": objs}
    ).encode()
