"""Management commands.

    python -m app.cli create-user EMAIL --role admin
    python -m app.cli load-samples
    python -m app.cli import-attack PATH [--allow-older]   (official STIX bundle, e.g. enterprise-attack.json)

The password is read from TG_NEW_USER_PASSWORD if set, otherwise prompted for (hidden input).
"""

from __future__ import annotations

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from app.core import audit
from app.core.config import Settings
from app.core.security import hash_password
from app.db.models import Role, User
from app.db.session import make_engine, make_session_factory


def create_user(email: str, role: str, password: str, settings: Settings | None = None) -> User:
    settings = settings or Settings()
    if len(password) < settings.min_password_length:
        raise SystemExit(f"password must be at least {settings.min_password_length} characters")
    session_factory = make_session_factory(make_engine(settings.database_url))
    with session_factory() as db:
        email = email.lower()
        if db.scalar(select(User).where(User.email == email)):
            raise SystemExit(f"user {email} already exists")
        user = User(email=email, password_hash=hash_password(password), role=Role(role).value)
        db.add(user)
        db.commit()
        audit.record(
            db,
            action="user.create",
            actor_email="cli",
            target=f"user:{user.id}",
            detail=f"email={email} role={user.role} via=cli",
        )
        return user


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)
    cu = sub.add_parser("create-user", help="create a user account")
    cu.add_argument("email")
    cu.add_argument("--role", choices=[r.value for r in Role], default=Role.VIEWER.value)
    sub.add_parser("load-samples", help="load the bundled SIMULATED sample reports")
    ia = sub.add_parser("import-attack", help="import an official ATT&CK STIX bundle from a local file")
    ia.add_argument("path")
    ia.add_argument("--allow-older", action="store_true", help="accept a release older than the one loaded")
    args = parser.parse_args(argv)

    if args.command == "create-user":
        password = os.environ.get("TG_NEW_USER_PASSWORD") or getpass.getpass("Password: ")
        user = create_user(args.email, args.role, password)
        print(f"created {user.role} user {user.email} (id={user.id})")
    elif args.command == "load-samples":
        from app.samples.loader import load_samples

        settings = Settings()
        factory = make_session_factory(make_engine(settings.database_url))
        for r in load_samples(factory, settings):
            print(f"{r.status:9} #{r.document_id} {r.title} {r.detail}".rstrip())
    elif args.command == "import-attack":
        return import_attack(args.path, args.allow_older)
    return 0


def import_attack(path: str, allow_older: bool, settings: Settings | None = None) -> int:
    from app.attack.importer import ImportError_, import_bundle

    settings = settings or Settings()
    if os.path.getsize(path) > settings.attack_max_bytes:
        print(
            f"error: file is larger than the {settings.attack_max_bytes // (1024 * 1024)} MB limit",
            file=sys.stderr,
        )
        return 1
    with open(path, "rb") as fh:
        raw = fh.read()
    factory = make_session_factory(make_engine(settings.database_url))
    with factory() as db:
        try:
            version, created = import_bundle(
                db, raw, source_name=os.path.basename(path), imported_by="cli", allow_older=allow_older
            )
        except ImportError_ as exc:
            audit.record(db, action="attack.import_rejected", actor_email="cli", detail=str(exc)[:500])
            print(f"error: {exc}", file=sys.stderr)
            return 1
        audit.record(
            db,
            action="attack.import" if created else "attack.import_duplicate",
            actor_email="cli",
            target=f"attack:{version.domain}:{version.version}",
            detail=f"sha256={version.sha256}",
        )
    stats = version.stats or {}
    if created:
        print(
            f"imported {version.domain} {version.version}: {stats.get('added', 0)} added, "
            f"{stats.get('changed', 0)} changed, {stats.get('unchanged', 0)} unchanged"
        )
    else:
        print(f"{version.domain} {version.version} from this exact file was already loaded; nothing changed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
