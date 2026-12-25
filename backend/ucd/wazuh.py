"""Client for the Wazuh server API. Each UCD service signs in to Wazuh with its own
account, which can do only what that service needs (see `ucd.admin wazuh-setup`)."""

import asyncio
import ssl
from datetime import datetime
from typing import Any

import httpx

AGENT_FIELDS = "id,name,version,status,dateAdd,lastKeepAlive,registerIP,ip,os.name,os.version,os.platform,os.arch"


class WazuhDown(Exception):
    """Wazuh did not answer, or not in a usable way."""


class Wazuh:
    def __init__(self, url: str, user: str, password: str, ca: str,
                 transport: httpx.AsyncBaseTransport | None = None):  # fmt: skip
        self.url, self.login, self.ca, self.transport = url, (user, password), ca, transport
        self._http: httpx.AsyncClient | None = None
        self._token = ""
        self._signing_in = asyncio.Lock()

    async def close(self) -> None:
        if self._http:
            await self._http.aclose()

    async def _send(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        try:
            if not self._http:  # opened late: the certificate may not exist yet when the service starts
                verify = True if self.transport else ssl.create_default_context(cafile=self.ca)
                self._http = httpx.AsyncClient(
                    base_url=self.url, verify=verify, transport=self.transport, timeout=4, trust_env=False
                )
            return await self._http.request(method, path, **kwargs)
        except (httpx.HTTPError, OSError) as e:
            raise WazuhDown(f"{method} {path}: {type(e).__name__}") from e

    async def _sign_in(self, old: str) -> None:
        async with self._signing_in:
            if self._token != old:
                return  # someone else just did
            r = await self._send("POST", "/security/user/authenticate", params={"raw": "true"}, auth=self.login)
            if r.status_code != 200:
                raise WazuhDown(f"sign-in: HTTP {r.status_code}")
            self._token = r.text

    async def call(self, method: str, path: str, **kwargs: Any) -> dict:
        for _ in range(2):  # the second time with a new token, because tokens expire
            token = self._token
            if token:
                r = await self._send(method, path, headers={"Authorization": f"Bearer {token}"}, **kwargs)
                if r.status_code != 401:
                    break
            await self._sign_in(token)
        else:
            r = await self._send(method, path, headers={"Authorization": f"Bearer {self._token}"}, **kwargs)
        try:
            body = r.json()
        except ValueError:
            body = {}
        if r.status_code != 200 or body.get("error") != 0:
            raise WazuhDown(f"{method} {path}: HTTP {r.status_code}, error {body.get('error')}")
        return body["data"]

    # ------------------------------------------------------------ enrollment
    async def create_code(self, address: str, seconds: int) -> dict:
        """A one-time enrollment token. Returns its id, its text and when it expires."""
        body = {"address": address, "ttl": f"{seconds}s", "max_uses": 1, "description": "UCD device"}
        data = await self.call("POST", "/agents/enrollment-tokens", json=body)
        return {"id": data["id"], "token": data["token"], "expires_at": datetime.fromisoformat(data["expires"])}

    async def cancel_code(self, code_id: str) -> None:
        await self.call("DELETE", f"/agents/enrollment-tokens/{code_id}")

    # ---------------------------------------------------------------- agents
    async def agents(self) -> list[dict]:
        found: list[dict] = []
        while True:
            page = await self.call("GET", "/agents", params={
                "select": AGENT_FIELDS, "sort": "+id", "limit": 500, "offset": len(found),
            })  # fmt: skip
            found += page["affected_items"]
            if not page["affected_items"] or len(found) >= page["total_affected_items"]:
                return found

    async def remove_agents(self, ids: list[str]) -> None:
        await self.call("DELETE", "/agents", params={
            "agents_list": ",".join(ids), "status": "all", "older_than": "0s", "purge": "true",
        })  # fmt: skip
