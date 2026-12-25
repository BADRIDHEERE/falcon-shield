import logging
import os
import uuid
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from psycopg_pool import PoolTimeout
from valkey.asyncio import Valkey
from valkey.exceptions import ValkeyError

from . import auth, devices, overview, people
from .config import Settings, settings
from .db import Database
from .oidc import Oidc
from .sessions import Sessions
from .wazuh import Wazuh

log = logging.getLogger("ucd")

# Refusals raised by the database rules, in words for people.
DATABASE_ERRORS = {
    "UC001": (409, "wrong_email", "This invitation was sent to a different email address."),
    "UC002": (409, "already_member", "This person is already a member."),
    "UC003": (409, "email_in_use", "This email address belongs to another account."),
    "UC004": (409, "last_admin", "An organization needs at least one permanent administrator."),
    "42501": (403, "forbidden", "This is not allowed."),
    "23505": (409, "already_exists", "This already exists."),
}


def create_app(s: Settings | None = None, *, oidc: Oidc | None = None, wazuh: Wazuh | None = None) -> FastAPI:
    s = s or settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        valkey = Valkey(
            host=s.valkey_host, port=s.valkey_port, password=s.valkey_password or None,
            decode_responses=True, socket_timeout=3, socket_connect_timeout=3,
        )  # fmt: skip
        app.state.settings, app.state.db = s, Database(s)
        app.state.oidc, app.state.sessions = oidc or Oidc(s), Sessions(s, valkey)
        app.state.wazuh = wazuh or Wazuh(s.wazuh_url, "ucd-enroll", s.wazuh_password_enroll, s.wazuh_ca)
        await app.state.db.open()
        yield
        await app.state.db.close()
        await app.state.oidc.close()
        await app.state.wazuh.close()
        await valkey.aclose()

    app = FastAPI(title="Unified Cyber Defense", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    for module in (auth, people, overview, devices):
        app.include_router(module.router)

    def answer(status: int, code: str, message: str) -> JSONResponse:
        return JSONResponse({"detail": {"code": code, "message": message}}, status)

    @app.middleware("http")
    async def headers(request: Request, call_next):
        request_id = uuid.uuid4().hex
        try:
            response = await call_next(request)
        except (ValkeyError, PoolTimeout, psycopg.OperationalError) as e:
            log.error("%s dependency down: %s", request_id, type(e).__name__)
            response = answer(503, "unavailable", "A part of the platform is not answering. Try again soon.")
        except Exception:
            log.exception("%s unexpected error on %s %s", request_id, request.method, request.url.path)
            response = answer(500, "internal", f"Something went wrong. Reference: {request_id}")
        response.headers["X-Request-Id"] = request_id
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    @app.exception_handler(psycopg.Error)
    async def database_error(request: Request, e: psycopg.Error):
        if e.sqlstate in DATABASE_ERRORS:
            return answer(*DATABASE_ERRORS[e.sqlstate])
        raise e

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, e: RequestValidationError):
        # Names the field, never echoes the value back.
        field = ".".join(str(p) for p in e.errors()[0]["loc"][1:]) or "request"
        return answer(422, "invalid", f"Check this field: {field}.")

    @app.get("/api/health")
    async def health(request: Request) -> dict:
        """Ready means the database and the session store answer, not only that the process runs."""
        for platform in (False, True):
            async with request.app.state.db.tx(platform=platform) as c:
                await c.execute("SELECT 1")
        await request.app.state.sessions.v.ping()
        return {"ok": True}

    return app


def run() -> None:
    import uvicorn

    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    uvicorn.run(
        "ucd.main:create_app", factory=True, host="0.0.0.0", port=8000,  # noqa: S104 (container network only)
        proxy_headers=True, forwarded_allow_ips=os.environ.get("UCD_PROXY_IPS", "127.0.0.1"),
        server_header=False, access_log=False,
    )  # fmt: skip


if __name__ == "__main__":
    run()
