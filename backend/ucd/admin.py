"""Commands run on the server itself.

python -m ucd.admin migrate                     create or update the database
python -m ucd.admin first-admin you@example.com  one-time link for the first Super Administrator
"""

import argparse
import asyncio
import hashlib
import os
import pathlib
import sys

import psycopg
from psycopg import sql

MIGRATIONS = pathlib.Path(os.environ.get("UCD_MIGRATIONS", "/app/migrations"))
SERVICE_ROLES = ("api", "platform")  # the others get a password when their service is built


def secret(name: str) -> str:
    from .config import SECRETS_DIR

    return pathlib.Path(SECRETS_DIR, name).read_text().strip()


def migrate() -> None:
    with psycopg.connect(
        host=os.environ.get("UCD_DB_HOST", "postgres"), port=os.environ.get("UCD_DB_PORT", "5432"),
        dbname=os.environ.get("UCD_DB_NAME", "ucd"), user="postgres", password=secret("postgres_password"),
        connect_timeout=30,
    ) as c:  # fmt: skip
        c.execute("SELECT pg_advisory_xact_lock(7331)")
        c.execute(
            "CREATE TABLE IF NOT EXISTS public.migrations"
            " (name text PRIMARY KEY, sha256 text NOT NULL, applied_at timestamptz DEFAULT now())"
        )
        c.execute("REVOKE ALL ON public.migrations FROM PUBLIC")
        done = dict(c.execute("SELECT name, sha256 FROM public.migrations").fetchall())
        for file in sorted(MIGRATIONS.glob("*.sql")):
            text = file.read_text()
            digest = hashlib.sha256(text.encode()).hexdigest()
            if file.name in done:
                if done[file.name] != digest:
                    sys.exit(f"{file.name} was changed after it was applied. Add a new migration instead.")
                continue
            c.execute(text)
            c.execute("INSERT INTO public.migrations (name, sha256) VALUES (%s, %s)", (file.name, digest))
            print("applied", file.name)
        # The database is closed to everyone by default; let the UCD services in.
        c.execute(
            sql.SQL(
                "GRANT CONNECT ON DATABASE {} TO ucd_api, ucd_platform, ucd_ingest, ucd_detect, ucd_respond"
            ).format(sql.Identifier(c.info.dbname))
        )
        for role in SERVICE_ROLES:
            c.execute(
                sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                    sql.Identifier(f"ucd_{role}"), sql.Literal(secret(f"ucd_db_password_{role}"))
                )
            )
    print("database is up to date")


async def first_admin(email: str) -> None:
    from .config import settings
    from .db import Database
    from .people import create_invitation

    db = Database(settings())
    await db.open()
    try:
        async with db.tx(platform=True) as c:
            row = await create_invitation(
                c, public_url=settings().public_url, org=None, role="super_admin", email=email, by=None
            )
        print(f"\nOpen this link once, within 3 days, and sign in as {email}:\n\n  {row['link']}\n")
    except psycopg.errors.InsufficientPrivilege:
        sys.exit("A Super Administrator already exists.")
    finally:
        await db.close()


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    commands = p.add_subparsers(dest="command", required=True)
    commands.add_parser("migrate")
    commands.add_parser("first-admin").add_argument("email")
    args = p.parse_args()
    if args.command == "migrate":
        migrate()
    else:
        asyncio.run(first_admin(args.email))
