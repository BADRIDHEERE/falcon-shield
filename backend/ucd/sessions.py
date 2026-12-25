"""Server-side sessions in Valkey. The browser holds one random id; Valkey is keyed by
its hash, and Keycloak tokens are encrypted, so a copy of Valkey gives no usable login."""

import hashlib
import json
import secrets
import time
from dataclasses import asdict, dataclass

from cryptography.fernet import Fernet
from valkey.asyncio import Valkey

from .config import Settings


@dataclass
class Session:
    subject: str
    user_id: str | None  # None until an invitation is accepted
    email: str
    name: str
    sid: str  # Keycloak session, for logout from there
    mfa_at: int
    csrf: str
    created: int
    checked: int  # when Keycloak last confirmed the account
    seen: int
    refresh_token: str
    id_token: str
    key: str = ""


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Sessions:
    def __init__(self, s: Settings, valkey: Valkey):
        self.s, self.v, self.box = s, valkey, Fernet(s.token_key)

    # -- login attempts: used once, ten minutes at most
    async def remember_login(self, login: dict) -> str:
        token = secrets.token_urlsafe(32)
        await self.v.set(f"login:{_hash(token)}", json.dumps(login), ex=600)
        return token

    async def take_login(self, token: str) -> dict | None:
        raw = await self.v.getdel(f"login:{_hash(token)}")
        return json.loads(raw) if raw else None

    # -- sessions
    async def create(self, **fields) -> tuple[str, Session]:
        token, now = secrets.token_urlsafe(32), int(time.time())
        session = Session(
            **fields, csrf=secrets.token_urlsafe(32), created=now, checked=now, seen=now, key=_hash(token)
        )
        await self.save(session)
        async with self.v.pipeline() as p:
            p.sadd(f"sid:{session.sid}", session.key)
            p.expire(f"sid:{session.sid}", self.s.session_max)
            await p.execute()
        return token, session

    async def save(self, session: Session, *, only_existing: bool = False) -> None:
        ttl = min(self.s.session_idle, session.created + self.s.session_max - int(time.time()))
        if ttl <= 0:
            return await self.delete(session.key)
        data = asdict(session)
        del data["key"]
        for secret in ("refresh_token", "id_token"):
            data[secret] = self.box.encrypt(data[secret].encode()).decode()
        # only_existing: a request that is still running must not bring back a session
        # that was signed out in the meantime.
        await self.v.set(f"session:{session.key}", json.dumps(data), ex=ttl, xx=only_existing)

    async def load(self, token: str) -> Session | None:
        key = _hash(token)
        raw = await self.v.get(f"session:{key}")
        if not raw:
            return None
        data = json.loads(raw)
        for secret in ("refresh_token", "id_token"):
            data[secret] = self.box.decrypt(data[secret].encode()).decode()
        return Session(**data, key=key)

    async def delete(self, key: str) -> None:
        await self.v.delete(f"session:{key}")

    async def delete_by_sid(self, sid: str) -> None:
        keys = await self.v.smembers(f"sid:{sid}")
        await self.v.delete(f"sid:{sid}", *(f"session:{k}" for k in keys))

    async def lock(self, name: str, seconds: int) -> bool:
        return bool(await self.v.set(f"lock:{name}", "1", ex=seconds, nx=True))

    # -- rate limits: fixed one-minute windows
    async def over_limit(self, what: str, who: str, per_minute: int) -> bool:
        key = f"rate:{what}:{_hash(who)}:{int(time.time() // 60)}"
        async with self.v.pipeline() as p:
            p.incr(key)
            p.expire(key, 120)
            count, _ = await p.execute()
        return count > per_minute
