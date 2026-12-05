"""Import an official ATT&CK STIX bundle (e.g. enterprise-attack.json from mitre-attack/attack-stix-data).

The importer only reads data; it never executes anything from the bundle. It keeps one `AttackVersion`
row per import so the history of loaded releases is preserved, and records what changed between
releases. Only tactics and techniques (attack-pattern objects) are read here; other object types
(groups, software, campaigns) are counted but not stored yet.
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from app.db.base import utcnow
from app.db.models import AttackTactic, AttackTechnique, AttackVersion

DESCRIPTION_LIMIT = 6000
_CITATION = re.compile(r"\s*\(Citation:[^)]{0,300}\)")
_ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")
_TACTIC_ID = re.compile(r"^TA\d{4}$")


class ImportError_(Exception):  # noqa: N818 - named to avoid shadowing the builtin ImportError
    """Safe-to-display reason the bundle was refused."""

    def __init__(self, message: str, *, code: str = "invalid") -> None:
        super().__init__(message)
        self.code = code  # invalid | older_version


@dataclass
class ParsedBundle:
    domain: str
    version: str
    spec_version: str | None
    modified: datetime | None
    tactics: list[dict] = field(default_factory=list)
    techniques: list[dict] = field(default_factory=list)
    other_objects: dict[str, int] = field(default_factory=dict)
    skipped: list[str] = field(default_factory=list)


def _parse_time(value: object) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def version_key(version: str) -> tuple[int, ...]:
    parts = re.findall(r"\d+", version or "")
    return tuple(int(p) for p in parts) or (0,)


def _slug(name: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")
    return slug[:64] or "attack"


def clean_description(text: object) -> str:
    """Drop `(Citation: ...)` markers (the references they point to are not stored) and bound the size."""
    if not isinstance(text, str):
        return ""
    return _CITATION.sub("", text)[:DESCRIPTION_LIMIT]


def _attack_ref(obj: dict) -> dict | None:
    for ref in obj.get("external_references") or []:
        if isinstance(ref, dict) and ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
            return ref
    return None


def parse_bundle(raw: bytes) -> ParsedBundle:
    try:
        bundle = json.loads(raw)
    except (ValueError, RecursionError) as exc:
        raise ImportError_("file is not valid JSON") from exc
    if (
        not isinstance(bundle, dict)
        or bundle.get("type") != "bundle"
        or not isinstance(bundle.get("objects"), list)
    ):
        raise ImportError_("file is not a STIX bundle (expected type 'bundle' with an 'objects' list)")
    objects = [o for o in bundle["objects"] if isinstance(o, dict)]

    collections = [o for o in objects if o.get("type") == "x-mitre-collection"]
    if len(collections) != 1:
        raise ImportError_(
            "expected exactly one x-mitre-collection object (use the per-domain files, such as "
            "enterprise-attack.json, from the official attack-stix-data repository)"
        )
    coll = collections[0]
    version = str(coll.get("x_mitre_version") or "").strip()
    name = str(coll.get("name") or "").strip()
    if not version or not name:
        raise ImportError_("the collection object has no name or x_mitre_version")
    parsed = ParsedBundle(
        domain=_slug(name),
        version=version[:32],
        spec_version=str(coll.get("x_mitre_attack_spec_version") or "")[:16] or None,
        modified=_parse_time(coll.get("modified")),
    )

    counts: dict[str, int] = {}
    matrix_order: list[str] = []
    for obj in objects:
        kind = str(obj.get("type"))
        if kind == "x-mitre-tactic":
            ref = _attack_ref(obj)
            short = obj.get("x_mitre_shortname")
            if not isinstance(short, str) or not short or not isinstance(obj.get("name"), str):
                parsed.skipped.append(f"tactic {obj.get('id')}: missing name or shortname")
                continue
            ext = ref["external_id"] if ref and _TACTIC_ID.match(ref["external_id"]) else None
            parsed.tactics.append(
                {
                    "stix_id": str(obj.get("id")),
                    "shortname": short[:64],
                    "attack_id": ext,
                    "name": obj["name"][:128],
                }
            )
        elif kind == "attack-pattern":
            ref = _attack_ref(obj)
            attack_id = ref["external_id"] if ref else None
            if not attack_id or not _ATTACK_ID.match(attack_id):
                parsed.skipped.append(f"technique {obj.get('id')}: no valid ATT&CK ID")
                continue
            if not isinstance(obj.get("name"), str) or not isinstance(obj.get("id"), str):
                parsed.skipped.append(f"technique {attack_id}: missing name or id")
                continue
            phases = [
                p.get("phase_name")
                for p in obj.get("kill_chain_phases") or []
                if isinstance(p, dict) and p.get("kill_chain_name") == "mitre-attack"
            ]
            platforms = obj.get("x_mitre_platforms")
            parsed.techniques.append(
                {
                    "stix_id": obj["id"][:80],
                    "attack_id": attack_id,
                    "name": obj["name"][:255],
                    "description": clean_description(obj.get("description")),
                    "tactics": [p for p in phases if isinstance(p, str)][:20],
                    "platforms": [p for p in platforms if isinstance(p, str)][:30]
                    if isinstance(platforms, list)
                    else [],
                    "is_subtechnique": bool(obj.get("x_mitre_is_subtechnique")) or "." in attack_id,
                    "parent_attack_id": attack_id.split(".")[0] if "." in attack_id else None,
                    "url": (ref.get("url") or None) if ref else None,
                    "deprecated": bool(obj.get("x_mitre_deprecated")),
                    "revoked": bool(obj.get("revoked")),
                    "object_version": str(obj.get("x_mitre_version") or "")[:16] or None,
                    "modified": _parse_time(obj.get("modified")),
                }
            )
        elif kind == "x-mitre-matrix":
            refs = obj.get("tactic_refs")
            if isinstance(refs, list) and not matrix_order:
                matrix_order = [r for r in refs if isinstance(r, str)]
            counts[kind] = counts.get(kind, 0) + 1
        elif kind != "x-mitre-collection":
            counts[kind] = counts.get(kind, 0) + 1
    parsed.other_objects = counts
    # columns in matrix order (the order ATT&CK shows them); unlisted tactics keep bundle order after them
    rank = {sid: i for i, sid in enumerate(matrix_order)}
    parsed.tactics.sort(key=lambda t: rank.get(t["stix_id"], len(rank)))
    if not parsed.techniques:
        raise ImportError_("the bundle contains no ATT&CK techniques")
    ids = [t["attack_id"] for t in parsed.techniques]
    if len(set(ids)) != len(ids):
        raise ImportError_("the bundle lists the same ATT&CK ID more than once")
    return parsed


def import_bundle(
    db: Session, raw: bytes, *, source_name: str | None, imported_by: str | None, allow_older: bool = False
) -> tuple[AttackVersion, bool]:
    """Import a bundle. Returns (version row, created). Importing the identical file twice is a no-op
    that returns the existing row. A release older than the current one is refused unless allowed."""
    sha = hashlib.sha256(raw).hexdigest()
    parsed = parse_bundle(raw)

    existing = db.scalar(
        select(AttackVersion).where(AttackVersion.domain == parsed.domain, AttackVersion.sha256 == sha)
    )
    if existing is not None:
        return existing, False

    current = db.scalar(
        select(AttackVersion).where(AttackVersion.domain == parsed.domain, AttackVersion.is_current.is_(True))
    )
    if current and not allow_older and version_key(parsed.version) < version_key(current.version):
        raise ImportError_(
            f"this is ATT&CK {parsed.version}, but {current.version} is already loaded; "
            "importing an older release is refused unless you explicitly allow it",
            code="older_version",
        )

    version = AttackVersion(
        domain=parsed.domain,
        version=parsed.version,
        spec_version=parsed.spec_version,
        bundle_modified=parsed.modified,
        sha256=sha,
        source_name=(source_name or "")[:255] or None,
        imported_at=utcnow(),
        imported_by_email=imported_by,
        is_current=True,
    )
    db.add(version)
    db.flush()

    # tactics (small): upsert by shortname, keep the order the bundle lists them in
    known_tactics = {
        t.shortname: t for t in db.scalars(select(AttackTactic).where(AttackTactic.domain == parsed.domain))
    }
    for position, item in enumerate(parsed.tactics):
        row = known_tactics.get(item["shortname"])
        if row is None:
            row = AttackTactic(domain=parsed.domain, shortname=item["shortname"], name=item["name"])
            db.add(row)
        row.attack_id, row.name, row.position = item["attack_id"], item["name"], position

    existing_rows = {
        t.stix_id: t
        for t in db.scalars(select(AttackTechnique).where(AttackTechnique.domain == parsed.domain))
    }
    stats = {
        "techniques": len(parsed.techniques),
        "added": 0,
        "changed": 0,
        "unchanged": 0,
        "newly_deprecated_or_revoked": 0,
        "no_longer_in_bundle": 0,
        "skipped": len(parsed.skipped),
        "other_objects": parsed.other_objects,
    }
    seen: set[str] = set()
    for item in parsed.techniques:
        seen.add(item["stix_id"])
        row = existing_rows.get(item["stix_id"])
        if row is None:
            db.add(
                AttackTechnique(
                    domain=parsed.domain,
                    added_in_version_id=version.id,
                    changed_in_version_id=version.id,
                    is_current=True,
                    **item,
                )
            )
            stats["added"] += 1
            continue
        was_inactive = row.deprecated or row.revoked
        changed = (
            row.modified != item["modified"]
            or row.deprecated != item["deprecated"]
            or row.revoked != item["revoked"]
            or row.attack_id != item["attack_id"]
        )
        row.is_current = True
        if not changed:
            stats["unchanged"] += 1
            continue
        for key, value in item.items():
            setattr(row, key, value)
        row.changed_in_version_id = version.id
        stats["changed"] += 1
        if (row.deprecated or row.revoked) and not was_inactive:
            stats["newly_deprecated_or_revoked"] += 1
    missing = [r for sid, r in existing_rows.items() if sid not in seen]
    for row in missing:
        row.is_current = False
    stats["no_longer_in_bundle"] = len(missing)
    if parsed.skipped:
        stats["skipped_detail"] = parsed.skipped[:50]

    db.execute(
        update(AttackVersion)
        .where(AttackVersion.domain == parsed.domain, AttackVersion.id != version.id)
        .values(is_current=False)
    )
    version.stats = stats
    db.commit()
    return version, True
