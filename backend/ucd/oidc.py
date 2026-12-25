"""OpenID Connect with Keycloak: authorization code flow, PKCE, confidential client.
Tokens are handled only here and never reach the browser."""

import base64
import hashlib
import secrets
import time
from urllib.parse import urlencode

import httpx
import jwt

from .config import Settings

ALGORITHMS = ["RS256", "PS256", "ES256"]
LEEWAY = 30


class LoginRejected(Exception):
    """The login cannot be trusted. The message is safe to log, not shown to people."""


class SecondFactorMissing(LoginRejected):
    """Password only. Normal right after someone has set up their authenticator app."""


class ProviderDown(Exception):
    """Keycloak did not answer; says nothing about the user."""


class Oidc:
    def __init__(self, s: Settings, transport: httpx.AsyncBaseTransport | None = None):
        self.s = s
        self.http = httpx.AsyncClient(timeout=5, transport=transport, trust_env=False)
        self._keys: dict[str, jwt.PyJWK] = {}
        self._keys_at = 0.0

    async def close(self) -> None:
        await self.http.aclose()

    def authorize(self, *, step_up: bool) -> tuple[str, dict]:
        """Returns the URL to send the browser to, and what must be remembered to check the answer."""
        login = {
            "state": secrets.token_urlsafe(32),
            "nonce": secrets.token_urlsafe(32),
            "verifier": secrets.token_urlsafe(64),
            "started": int(time.time()),
        }
        challenge = base64.urlsafe_b64encode(hashlib.sha256(login["verifier"].encode()).digest())
        query = {
            "response_type": "code",
            "client_id": self.s.oidc_client_id,
            "redirect_uri": self.redirect_uri,
            "scope": "openid email profile",
            "state": login["state"],
            "nonce": login["nonce"],
            "code_challenge": challenge.rstrip(b"=").decode(),
            "code_challenge_method": "S256",
            "max_age": 0 if step_up else self.s.session_max,
        }
        if step_up:
            query["prompt"] = "login"  # max_age=0 alone lets a login from the same second through
        return f"{self.s.oidc_issuer}/protocol/openid-connect/auth?{urlencode(query)}", login

    @property
    def redirect_uri(self) -> str:
        return f"{self.s.public_url}/api/auth/callback"

    async def exchange(self, code: str, login: dict, *, step_up: bool) -> tuple[dict, dict]:
        tokens = await self._token(
            grant_type="authorization_code", code=code, redirect_uri=self.redirect_uri,
            code_verifier=login["verifier"],
        )  # fmt: skip
        claims = await self._verify(tokens["id_token"], ["sub", "nonce", "auth_time", "sid", "email"])
        if not secrets.compare_digest(str(claims["nonce"]), login["nonce"]):
            raise LoginRejected("nonce does not match")
        # Checked here as well as in Keycloak, so a changed Keycloak flow cannot switch MFA off.
        if not self.s.oidc_mfa_methods & set(claims.get("amr") or []):
            raise SecondFactorMissing("no second factor in this login")
        oldest = login["started"] if step_up else time.time() - self.s.session_max
        if claims["auth_time"] < oldest - LEEWAY:
            raise LoginRejected("the login is too old")
        return claims, tokens

    async def refresh(self, refresh_token: str) -> dict:
        """Raises LoginRejected when Keycloak says the account or session is no longer valid."""
        return await self._token(grant_type="refresh_token", refresh_token=refresh_token)

    async def verify_logout(self, token: str) -> str:
        claims = await self._verify(token, ["sid", "events", "jti"])
        if "http://schemas.openid.net/event/backchannel-logout" not in claims["events"] or "nonce" in claims:
            raise LoginRejected("not a logout token")
        return claims["sid"]

    def logout_url(self, id_token: str) -> str:
        query = {
            "id_token_hint": id_token,
            "client_id": self.s.oidc_client_id,
            "post_logout_redirect_uri": self.s.public_url + "/",
        }
        return f"{self.s.oidc_issuer}/protocol/openid-connect/logout?{urlencode(query)}"

    async def healthy(self) -> bool:
        try:
            await self._load_keys()
            return True
        except (ProviderDown, LoginRejected):
            return False

    async def _token(self, **data: str) -> dict:
        try:
            r = await self.http.post(
                f"{self.s.oidc_internal}/protocol/openid-connect/token",
                data=data,
                auth=(self.s.oidc_client_id, self.s.oidc_client_secret),
            )
        except httpx.HTTPError as e:
            raise ProviderDown(type(e).__name__) from e
        if r.status_code >= 500:
            raise ProviderDown(f"HTTP {r.status_code}")
        if r.status_code != 200:
            error = r.json().get("error") if "json" in r.headers.get("content-type", "") else r.status_code
            if error != "invalid_grant":  # wrong client secret and the like: our fault, not the user's
                raise ProviderDown(f"token endpoint said {error}")
            raise LoginRejected("invalid_grant")
        return r.json()

    async def _load_keys(self) -> None:
        try:
            r = await self.http.get(f"{self.s.oidc_internal}/protocol/openid-connect/certs")
            r.raise_for_status()
            keys = [k for k in r.json()["keys"] if k.get("use", "sig") == "sig" and k.get("alg") in ALGORITHMS]
            self._keys = {k["kid"]: jwt.PyJWK(k) for k in keys}
            self._keys_at = time.monotonic()
        except (httpx.HTTPError, KeyError, ValueError) as e:
            raise ProviderDown(type(e).__name__) from e

    async def _verify(self, token: str, require: list[str]) -> dict:
        try:
            kid = jwt.get_unverified_header(token).get("kid")
            # Unknown key: Keycloak may have rotated. Ask again, but not more than every 10 seconds.
            if kid not in self._keys and (not self._keys or time.monotonic() - self._keys_at > 10):
                await self._load_keys()
            if kid not in self._keys:
                raise LoginRejected("unknown signing key")
            return jwt.decode(
                token, self._keys[kid], algorithms=ALGORITHMS, audience=self.s.oidc_client_id,
                issuer=self.s.oidc_issuer, leeway=LEEWAY,
                options={"require": ["exp", "iat", "iss", "aud", *require]},
            )  # fmt: skip
        except jwt.PyJWTError as e:
            raise LoginRejected(f"{type(e).__name__}: {e}") from e
