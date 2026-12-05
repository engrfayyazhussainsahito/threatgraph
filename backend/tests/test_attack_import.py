from __future__ import annotations

import json

import pytest
from sqlalchemy import select

from app.attack.importer import ImportError_, import_bundle, parse_bundle, version_key
from app.db.models import AttackTactic, AttackTechnique, AttackVersion

from .attack_fixture import TECHNIQUES, make_bundle


def test_parse_extracts_techniques_tactics_and_cleans_descriptions():
    p = parse_bundle(make_bundle())
    assert (p.domain, p.version, p.spec_version) == ("enterprise-att-ck", "1.0", "3.3.0")
    assert [t["attack_id"] for t in p.techniques] == [t[0] for t in TECHNIQUES]
    sub = next(t for t in p.techniques if t["attack_id"] == "T1566.001")
    assert sub["is_subtechnique"] and sub["parent_attack_id"] == "T1566"
    assert sub["tactics"] == ["initial-access"]
    assert sub["url"] == "https://attack.mitre.org/techniques/T1566/001"
    assert "Citation" not in sub["description"] and sub["description"].endswith("More text.")
    assert [t["shortname"] for t in p.tactics] == ["initial-access", "execution"]
    assert [t["attack_id"] for t in p.tactics] == ["TA0001", "TA0002"]


def test_other_object_types_are_counted_not_stored():
    extra = [{"type": "intrusion-set", "id": "intrusion-set--1", "name": "X"}] * 3
    p = parse_bundle(make_bundle(extra_objects=extra))
    assert p.other_objects == {"intrusion-set": 3}


@pytest.mark.parametrize(
    ("raw", "fragment"),
    [
        (b"not json", "not valid JSON"),
        (b"[" * 100_000, "not valid JSON"),
        (b'{"type": "indicator"}', "not a STIX bundle"),
        (b'{"type": "bundle", "objects": "x"}', "not a STIX bundle"),
        (json.dumps({"type": "bundle", "objects": []}).encode(), "exactly one x-mitre-collection"),
        (make_bundle(techniques=[]), "no ATT&CK techniques"),
        (make_bundle(techniques=[TECHNIQUES[0], TECHNIQUES[0]]), "more than once"),
    ],
)
def test_bad_bundles_are_refused_with_a_reason(raw, fragment):
    with pytest.raises(ImportError_, match=fragment):
        parse_bundle(raw)


def test_objects_without_a_valid_attack_id_are_skipped_and_reported():
    bad = {"type": "attack-pattern", "id": "attack-pattern--bad", "name": "Broken", "external_references": []}
    p = parse_bundle(make_bundle(extra_objects=[bad]))
    assert len(p.techniques) == len(TECHNIQUES)
    assert p.skipped == ["technique attack-pattern--bad: no valid ATT&CK ID"]


def test_version_ordering_is_numeric_not_textual():
    assert version_key("20.1") > version_key("9.0") > version_key("9")
    assert version_key("") == (0,)


# ------------------------------------------------------------------ versions
def test_first_import_creates_current_version_with_stats(db):
    v, created = import_bundle(
        db, make_bundle(), source_name="enterprise-attack.json", imported_by="a@example.com"
    )
    assert created and v.is_current and v.imported_by_email == "a@example.com"
    assert v.stats["added"] == len(TECHNIQUES) and v.stats["changed"] == 0 and v.stats["unchanged"] == 0
    assert (
        db.scalar(select(AttackTechnique).where(AttackTechnique.attack_id == "T1566")).added_in_version_id
        == v.id
    )
    assert len(db.scalars(select(AttackTactic)).all()) == 2


def test_importing_the_same_file_again_changes_nothing(db):
    raw = make_bundle()
    first, _ = import_bundle(db, raw, source_name="a.json", imported_by=None)
    again, created = import_bundle(db, raw, source_name="b.json", imported_by=None)
    assert not created and again.id == first.id
    assert len(db.scalars(select(AttackVersion)).all()) == 1


def test_newer_release_records_what_changed(db):
    v1, _ = import_bundle(db, make_bundle("1.0"), source_name=None, imported_by=None)
    changed = [
        (*t[:3], t[3])
        if t[0] != "T1566"
        else ("T1566", "Phishing", ["initial-access"], {}, "2026-01-01T00:00:00.000Z")
        for t in TECHNIQUES
    ]
    changed[changed.index(next(t for t in changed if t[0] == "T1059.001"))] = (
        "T1059.001",
        "PowerShell",
        ["execution"],
        {"sub": True, "deprecated": True, "platforms": ["Windows"]},
    )
    changed = [t for t in changed if t[0] != "T1053.002"]  # dropped from the new bundle
    changed.append(("T1204", "User Execution", ["execution"], {}))
    v2, created = import_bundle(
        db, make_bundle("2.0", techniques=changed), source_name=None, imported_by=None
    )
    assert created
    assert v2.stats["added"] == 1  # T1204
    assert v2.stats["changed"] == 2  # T1566 (modified) and T1059.001 (now deprecated)
    assert v2.stats["newly_deprecated_or_revoked"] == 1
    assert v2.stats["no_longer_in_bundle"] == 1
    assert v2.stats["unchanged"] == len(TECHNIQUES) - 1 - 2  # minus the dropped one and the two changed
    db.expire_all()
    assert db.get(AttackVersion, v1.id).is_current is False and db.get(AttackVersion, v2.id).is_current
    by_id = {t.attack_id: t for t in db.scalars(select(AttackTechnique))}
    assert by_id["T1053.002"].is_current is False
    assert by_id["T1566"].changed_in_version_id == v2.id and by_id["T1566"].added_in_version_id == v1.id
    assert by_id["T1204"].added_in_version_id == v2.id
    assert by_id["T1566.001"].changed_in_version_id == v1.id  # untouched since the first import


def test_older_release_is_refused_unless_explicitly_allowed(db):
    import_bundle(db, make_bundle("2.0"), source_name=None, imported_by=None)
    with pytest.raises(ImportError_) as err:
        import_bundle(db, make_bundle("1.5"), source_name=None, imported_by=None)
    assert err.value.code == "older_version" and "2.0 is already loaded" in str(err.value)
    v, created = import_bundle(db, make_bundle("1.5"), source_name=None, imported_by=None, allow_older=True)
    assert created and v.is_current


def test_each_domain_is_tracked_separately(db):
    import_bundle(db, make_bundle("1.0"), source_name=None, imported_by=None)
    mobile = [("T1400", "Mobile Thing", ["execution"], {})]
    v, _ = import_bundle(
        db, make_bundle("1.0", techniques=mobile, name="Mobile ATT&CK"), source_name=None, imported_by=None
    )
    assert v.domain == "mobile-att-ck"
    current = db.scalars(select(AttackVersion).where(AttackVersion.is_current.is_(True))).all()
    assert {c.domain for c in current} == {"enterprise-att-ck", "mobile-att-ck"}


def test_tactics_follow_the_matrix_order_when_the_bundle_has_a_matrix():
    import json

    raw = json.loads(make_bundle())
    ids = {o["x_mitre_shortname"]: o["id"] for o in raw["objects"] if o["type"] == "x-mitre-tactic"}
    raw["objects"].append(
        {"type": "x-mitre-matrix", "id": "x-mitre-matrix--1", "tactic_refs": [ids["execution"], ids["initial-access"]]}
    )
    p = parse_bundle(json.dumps(raw).encode())
    assert [t["shortname"] for t in p.tactics] == ["execution", "initial-access"]
    assert p.other_objects == {"x-mitre-matrix": 1}
