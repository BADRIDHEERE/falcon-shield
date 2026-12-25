"""Runs the real app against a real PostgreSQL and Valkey. Keycloak is replaced by a small
issuer that signs tokens with its own key, and Wazuh by a copy of the few answers UCD uses.
The browser test in e2e uses the real ones.

    UCD_TEST_DSN     superuser on a throwaway PostgreSQL 18 server with trust login
    UCD_TEST_VALKEY  host:port of a throwaway Valkey
"""

import json
import os
import pathlib
import time
import uuid
from datetime import UTC, datetime, timedelta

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
from ucd.wazuh import Wazuh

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


class WazuhServer:
    """Answers like the Wazuh 5.0 server API, with its status codes and body shapes."""

    def __init__(self):
        self.reset()

    def reset(self):
        self.agents: list[dict] = []
        self.codes: dict[str, dict] = {}
        self.down = False
        self.valid = "t0"
        self.sign_ins = 0

    def join(self, name, enrolled=None, seen="now"):
        now = datetime.now(UTC).replace(microsecond=0)
        number = f"{len(self.agents) + 1:03}-{uuid.uuid4().hex[:6]}"
        self.agents.append({
            "id": number, "name": name, "version": "v5.0.0", "status": "active", "ip": "10.0.0.9",
            "dateAdd": (enrolled or now).isoformat(), "os": {"name": "Ubuntu", "version": "24.04"},
        } | ({"lastKeepAlive": now.isoformat()} if seen else {}))  # fmt: skip
        return number

    def handle(self, request: httpx.Request) -> httpx.Response:
        if self.down:
            raise httpx.ConnectError("down")
        path, query = request.url.path, request.url.params
        if path == "/security/user/authenticate":
            self.sign_ins += 1
            self.valid = f"t{self.sign_ins}"
            return httpx.Response(200, text=self.valid)
        if request.headers["authorization"] != f"Bearer {self.valid}":
            return httpx.Response(401, json={"title": "Unauthorized"})
        items = []
        if path == "/agents" and request.method == "GET":
            start = int(query["offset"])
            items = self.agents[start : start + int(query["limit"])]
        elif path == "/agents":
            assert query["status"] == "all" and query["older_than"] == "0s"
            gone = query["agents_list"].split(",")
            self.agents = [a for a in self.agents if a["id"] not in gone]
        elif request.method == "POST":
            body, code = json.loads(request.content), uuid.uuid4().hex
            expires = datetime.now(UTC) + timedelta(seconds=int(body["ttl"][:-1]))
            self.codes[code] = body
            data = {"id": code, "token": "eyJ" + code, "address": body["address"], "expires": expires.isoformat()}
            return httpx.Response(200, json={"data": data, "error": 0})
        else:
            del self.codes[path.rsplit("/", 1)[1]]
        data = {"affected_items": items, "total_affected_items": len(self.agents)}
        return httpx.Response(200, json={"data": data, "error": 0})

    def client(self) -> Wazuh:
        return Wazuh("https://wazuh", "u", "p", "", httpx.MockTransport(self.handle))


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
def wazuh():
    return WazuhServer()


@pytest.fixture(scope="session")
async def app(config, issuer, wazuh):
    app = create_app(config, oidc=Oidc(config, httpx.MockTransport(issuer.handle)), wazuh=wazuh.client())
    async with app.router.lifespan_context(app):
        yield app


@pytest.fixture(autouse=True)
def reset(issuer, wazuh):
    wazuh.reset()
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
