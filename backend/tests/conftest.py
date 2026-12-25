"""Runs the real app against a real PostgreSQL and Valkey. Only Keycloak is replaced,
by a small issuer that signs tokens with its own key.

    UCD_TEST_DSN     superuser on a throwaway PostgreSQL 18 server with trust login
    UCD_TEST_VALKEY  host:port of a throwaway Valkey
"""

import os
import pathlib
import time
import uuid

import httpx
import jwt
import psycopg
import pytest
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import rsa
from psycopg.conninfo import conninfo_to_dict

from ucd.config import Settings
from ucd.main import create_app
from ucd.oidc import Oidc

DSN = os.environ["UCD_TEST_DSN"]
VALKEY = os.environ.get("UCD_TEST_VALKEY", "localhost:6379").split(":")
MIGRATIONS = pathlib.Path(__file__).parents[2] / "database" / "migrations"
DB = "ucd_backend_test"
ROLES = ("ucd_api", "ucd_platform", "ucd_ingest", "ucd_detect", "ucd_respond", "ucd_owner")
ORIGIN = "https://localhost:8443"


class Issuer:
    """Answers like Keycloak's token and key endpoints."""

    def __init__(self, s: Settings):
        self.s, self.key = s, rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.claims: dict = {}
        self.refresh_status = 200
        self.down = False

    def sign(self, key=None, **claims) -> str:
        now = int(time.time())
        base = {"iss": self.s.oidc_issuer, "aud": self.s.oidc_client_id, "iat": now, "exp": now + 300}
        return jwt.encode(base | claims, key or self.key, algorithm="RS256", headers={"kid": "k1"})

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        if request.url.path.endswith("/certs"):
            jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.key.public_key(), as_dict=True)
            return httpx.Response(200, json={"keys": [jwk | {"kid": "k1", "use": "sig", "alg": "RS256"}]})
        if b"grant_type=refresh_token" in request.content:
            if self.refresh_status != 200:
                return httpx.Response(self.refresh_status, json={"error": "invalid_grant"})
            return httpx.Response(200, json={"refresh_token": "r2"})
        return httpx.Response(200, json={"id_token": self.sign(**self.claims), "refresh_token": "r1"})


def su(sql, args=None, org=""):
    with psycopg.connect(DSN, dbname=DB) as c:
        c.execute("SET search_path = ucd")
        c.execute("SELECT set_config('ucd.org_id', %s, true)", (str(org),))
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else cur.rowcount


@pytest.fixture(scope="session")
def config() -> Settings:
    with psycopg.connect(DSN, autocommit=True) as c:
        for name in (DB, "ucd_test"):  # the roles are shared by the whole server
            c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        for role in ROLES:
            c.execute(f"DROP ROLE IF EXISTS {role}")
        c.execute(f"CREATE DATABASE {DB}")
    with psycopg.connect(DSN, dbname=DB) as c:
        for f in sorted(MIGRATIONS.glob("*.sql")):
            c.execute(f.read_text())
    server = conninfo_to_dict(DSN)
    return Settings(
        public_url=ORIGIN, oidc_client_secret="x", db_host=server["host"], db_port=server.get("port", 5432),
        db_name=DB, db_password_api="x", db_password_platform="x", valkey_host=VALKEY[0], valkey_port=VALKEY[1],
        token_key=Fernet.generate_key().decode(), login_per_minute=10_000, requests_per_minute=10_000,
        writes_per_minute=10_000,
    )  # fmt: skip


@pytest.fixture(scope="session")
def issuer(config):
    return Issuer(config)


@pytest.fixture(scope="session")
async def app(config, issuer):
    app = create_app(config, oidc=Oidc(config, httpx.MockTransport(issuer.handle)))
    async with app.router.lifespan_context(app):
        yield app


@pytest.fixture(autouse=True)
def reset(issuer):
    issuer.claims, issuer.refresh_status, issuer.down = {}, 200, False


class Browser:
    """One person's browser."""

    def __init__(self, app, issuer, subject=None, email=None):
        self.issuer, self.app = issuer, app
        self.subject = subject or str(uuid.uuid4())
        self.email = email or f"{uuid.uuid4().hex}@example.test"
        self.sid = uuid.uuid4().hex
        self.http = httpx.AsyncClient(
            transport=httpx.ASGITransport(app, client=(f"10.{uuid.uuid4().int % 250}.0.1", 1)), base_url=ORIGIN
        )
        self.csrf = ""

    async def login(self, step_up=False, next="/", **claims):
        r = await self.http.get("/api/auth/login", params={"step_up": step_up, "next": next})
        sent = httpx.URL(r.headers["location"]).params
        self.issuer.claims = {
            "sub": self.subject, "email": self.email, "name": "Test Person", "nonce": sent["nonce"],
            "sid": self.sid, "auth_time": int(time.time()), "amr": ["pwd", "otp"],
        } | claims  # fmt: skip
        self.issuer.claims = {k: v for k, v in self.issuer.claims.items() if v is not None}
        r = await self.http.get("/api/auth/callback", params={"code": "c", "state": sent["state"]})
        me = await self.http.get("/api/me")
        self.csrf = me.json().get("csrf", "") if me.status_code == 200 else ""
        return r

    async def call(self, method, path, body=None, **headers):
        base = {"origin": ORIGIN, "x-ucd-csrf": self.csrf}
        return await self.http.request(method, path, json=body, headers=base | headers)

    async def session(self):
        return await self.app.state.sessions.load(self.http.cookies["__Host-ucd_session"])


@pytest.fixture
def browser(app, issuer):
    return lambda **kw: Browser(app, issuer, **kw)


@pytest.fixture
def make_org(browser):
    async def make():
        org = uuid.uuid4()
        su("INSERT INTO organizations (id,slug,name) VALUES (%s,%s,'Org')", (org, "o" + org.hex[:12]), org)
        people = {}
        for role in ("security_admin", "responder", "analyst", "auditor", "read_only"):
            b = browser()
            b.id = su("INSERT INTO users (keycloak_subject,email,display_name) VALUES (%s,%s,'P') RETURNING id",
                      (b.subject, b.email))[0][0]  # fmt: skip
            su("INSERT INTO memberships (organization_id,user_id,role_key) VALUES (%s,%s,%s)", (org, b.id, role), org)
            await b.login()
            people[role] = b
        return org, people

    return make


@pytest.fixture
async def root(browser):
    b = browser()
    b.id = su("INSERT INTO users (keycloak_subject,email,display_name) VALUES (%s,%s,'Root') RETURNING id",
              (b.subject, b.email))[0][0]  # fmt: skip
    su("INSERT INTO platform_admins (user_id) VALUES (%s)", (b.id,))
    await b.login()
    return b
