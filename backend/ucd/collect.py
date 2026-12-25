"""Collection service. For now it links Wazuh agents to registered devices and follows
whether they are connected. Events come next.

    python -m ucd.collect"""

import asyncio
import hashlib
import json
import logging
import pathlib
from datetime import datetime

import psycopg
from psycopg.conninfo import make_conninfo

from .config import CollectSettings
from .wazuh import Wazuh, WazuhDown

log = logging.getLogger("ucd.collect")
EVERY = 15
ALIVE = pathlib.Path("/tmp/alive")  # noqa: S108 (the container's own memory; read by its health check)

BUILT_IN = "SELECT id FROM collectors WHERE kind = 'wazuh' AND organization_id IS NULL ORDER BY created_at LIMIT 1"


def _time(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value) if value and not value.startswith("9999") else None


async def sync_devices(db: psycopg.AsyncConnection, wazuh: Wazuh) -> dict[str, list[str]]:
    """One round. Returns the agent ids per outcome of `sync_agent` in the database."""
    collector = (await (await db.execute(BUILT_IN)).fetchone())[0]
    agents = await wazuh.agents()
    result: dict[str, list[str]] = {"linked": [], "known": [], "remove": [], "unknown": []}
    for a in agents:
        system = {k: v for k, v in (a.get("os") or {}).items() if k in ("name", "version", "platform", "arch")}
        row = await (await db.execute(
            "SELECT sync_agent(%s, %s, %s, %s, %s, %s, %s)",
            (collector, a["id"], hashlib.sha256(a["name"].encode()).digest(), _time(a["dateAdd"]), a.get("version"),
             json.dumps(system | {"ip": a.get("ip")}), _time(a.get("lastKeepAlive"))),
        )).fetchone()  # fmt: skip
        result[row[0]].append(a["id"])
    if result["remove"]:
        await wazuh.remove_agents(result["remove"])
    await db.execute("UPDATE collectors SET last_checked_at = now() WHERE id = %s", (collector,))
    return result


async def run(s: CollectSettings) -> None:
    wazuh = Wazuh(s.wazuh_url, "ucd-collect", s.wazuh_password_collect, s.wazuh_ca)
    info = make_conninfo(
        host=s.db_host, port=s.db_port, dbname=s.db_name, user="ucd_ingest", password=s.db_password_ingest,
        options="-c search_path=ucd -c statement_timeout=10000", connect_timeout=5,
    )  # fmt: skip
    unknown: set[str] = set()
    while True:
        try:
            async with await psycopg.AsyncConnection.connect(info, autocommit=True) as db:
                while True:
                    result = await sync_devices(db, wazuh)
                    for outcome in ("linked", "remove"):
                        if result[outcome]:
                            log.info("%s: agents %s", outcome, ", ".join(result[outcome]))
                    if new := set(result["unknown"]) - unknown:
                        log.warning("refused, no valid code: agents %s", ", ".join(sorted(new)))
                    unknown = set(result["unknown"])
                    ALIVE.touch()  # noqa: ASYNC240
                    await asyncio.sleep(EVERY)
        except (WazuhDown, psycopg.OperationalError) as e:
            log.error("round failed, trying again: %s", e if isinstance(e, WazuhDown) else type(e).__name__)
            await asyncio.sleep(EVERY)


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    asyncio.run(run(CollectSettings()))
