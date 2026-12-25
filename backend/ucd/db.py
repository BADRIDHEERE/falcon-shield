"""PostgreSQL access. Each request runs in one transaction that first states who is
asking and for which organization; row-level security does the rest."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from uuid import UUID

from psycopg import AsyncConnection
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg_pool import AsyncConnectionPool

from .config import Settings


class Database:
    def __init__(self, s: Settings):
        def pool(role: str, password: str, size: int) -> AsyncConnectionPool:
            info = make_conninfo(
                host=s.db_host, port=s.db_port, dbname=s.db_name, user=role, password=password,
                options="-c search_path=ucd -c statement_timeout=10000 "
                        "-c idle_in_transaction_session_timeout=15000",
            )  # fmt: skip
            return AsyncConnectionPool(
                info, min_size=1, max_size=size, open=False, timeout=5, kwargs={"row_factory": dict_row}
            )

        self.api = pool("ucd_api", s.db_password_api, 10)
        # Separate database role, used only by the Super Administrator endpoints.
        self.platform = pool("ucd_platform", s.db_password_platform, 2)

    async def open(self) -> None:
        await self.api.open()
        await self.platform.open()

    async def close(self) -> None:
        await self.api.close()
        await self.platform.close()

    @asynccontextmanager
    async def tx(
        self, *, user: UUID | None = None, org: UUID | None = None, platform: bool = False
    ) -> AsyncIterator[AsyncConnection]:
        async with (self.platform if platform else self.api).connection() as c:
            await c.execute(
                "SELECT set_config('ucd.org_id', %s, true), set_config('ucd.user_id', %s, true)",
                (str(org or ""), str(user or "")),
            )
            yield c
