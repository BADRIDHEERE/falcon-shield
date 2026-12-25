"""Registering devices and connecting them to Wazuh.

register (pending) -> authorize (active) -> one-time code -> the device joins -> retire"""

import hashlib
import logging
import secrets
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from pydantic import Field

from .auth import Caller, FreshMfa, error, permission
from .people import Body, Text
from .wazuh import WazuhDown

log = logging.getLogger("ucd.devices")
router = APIRouter(prefix="/api/orgs/{org_id}/devices", tags=["devices"])

View = Annotated[Caller, permission("dashboard.view")]
Manage = Annotated[Caller, permission("assets.manage")]

AGENT = "5.0.0"  # keep equal to the Wazuh server in compose.yaml, never newer
PACKAGES = "https://packages.wazuh.com/production/5.x"

LIST = """
    SELECT a.id, a.name, a.kind, a.environment, a.criticality, a.created_at, a.authorized_at,
           u.display_name AS authorized_by, g.agent_version, g.system, g.enrolled_at, g.last_seen_at,
           t.expires_at AS code_expires_at, c.last_checked_at,
           CASE WHEN a.status <> 'active' THEN a.status::text
                WHEN g.id IS NULL AND t.id IS NULL THEN 'not_connected'
                WHEN g.id IS NULL THEN 'waiting'
                -- Without fresh answers from Wazuh nobody knows; do not guess.
                WHEN c.last_checked_at IS NULL OR c.last_checked_at < now() - interval '2 minutes' THEN 'unknown'
                WHEN g.last_seen_at > now() - interval '5 minutes' THEN 'connected'
                ELSE 'disconnected' END AS state
      FROM assets a
      LEFT JOIN users u ON u.id = a.authorized_by
      LEFT JOIN asset_agents g ON g.asset_id = a.id AND g.replaced_at IS NULL
      LEFT JOIN collectors c ON c.id = g.collector_id
      LEFT JOIN LATERAL (SELECT e.id, e.expires_at FROM enrollment_tokens e
                          WHERE e.asset_id = a.id AND e.used_at IS NULL AND e.revoked_at IS NULL
                            AND e.expires_at > now() ORDER BY e.created_at DESC LIMIT 1) t ON true
     WHERE a.organization_id = %s AND a.kind IN ('windows','macos','linux')
     ORDER BY a.status, lower(a.name)"""


@router.get("")
async def devices(caller: View) -> list[dict]:
    return await (await caller.db.execute(LIST, (caller.org_id,))).fetchall()


class Device(Body):
    name: Text
    kind: Literal["windows", "macos", "linux"]
    environment: Literal["production", "test"] = "production"
    criticality: Annotated[int, Field(ge=1, le=5)] = 3


@router.post("", status_code=201)
async def register(body: Device, caller: Manage) -> dict:
    return await (await caller.db.execute(
        "INSERT INTO assets (organization_id, name, kind, environment, criticality)"
        " VALUES (%s, %s, %s, %s, %s) RETURNING id",
        (caller.org_id, body.name, body.kind, body.environment, body.criticality),
    )).fetchone()  # fmt: skip


async def _status(caller: Caller, device_id: UUID) -> dict:
    row = await (await caller.db.execute(
        "SELECT status::text, kind::text FROM assets WHERE id = %s AND organization_id = %s"
        " AND kind IN ('windows','macos','linux') FOR UPDATE", (device_id, caller.org_id),
    )).fetchone()  # fmt: skip
    if not row:
        raise error(404, "not_found", "Not found.")
    return row


class Authorization(Body):
    may_monitor: Literal[True]  # "our organization owns this device or has written permission"


@router.post("/{device_id}/authorize", status_code=204)
async def authorize(device_id: UUID, body: Authorization, caller: Manage) -> None:
    if (await _status(caller, device_id))["status"] != "pending":
        raise error(409, "wrong_state", "Only a device that waits for authorization can be authorized.")
    await caller.db.execute(
        "UPDATE assets SET status = 'active', authorized_by = %s, authorized_at = now() WHERE id = %s",
        (caller.user_id, device_id),
    )


async def _cancel_codes(request: Request, caller: Caller, device_id: UUID) -> None:
    rows = await (await caller.db.execute(
        "UPDATE enrollment_tokens SET revoked_at = now() WHERE asset_id = %s AND used_at IS NULL"
        " AND revoked_at IS NULL RETURNING external_id, expires_at > now() AS usable", (device_id,),
    )).fetchall()  # fmt: skip
    for row in rows:
        if row["usable"] and row["external_id"]:
            try:
                await request.app.state.wazuh.cancel_code(row["external_id"])
            except WazuhDown as e:
                # Still safe: UCD refuses an agent that joins with a cancelled code.
                log.warning("code not cancelled in Wazuh: %s", e)


@router.post("/{device_id}/enrollment", status_code=201)
async def enrollment(request: Request, device_id: UUID, caller: Manage) -> dict:
    """Makes a one-time code. It is in the answer only once; UCD keeps a hash."""
    device = await _status(caller, device_id)
    if device["status"] != "active":
        raise error(409, "wrong_state", "Authorize this device first.")
    s = request.app.state.settings
    await _cancel_codes(request, caller, device_id)
    try:
        code = await request.app.state.wazuh.create_code(s.agent_address, s.enrollment_minutes * 60)
    except WazuhDown as e:
        log.error("no enrollment code: %s", e)
        raise error(503, "wazuh_down", "Wazuh is not answering, so no code could be made. Try again soon.") from e
    name = f"ucd-{secrets.token_hex(16)}"
    await caller.db.execute(
        "INSERT INTO enrollment_tokens (organization_id, asset_id, created_by, token_hash, external_id, expires_at)"
        " VALUES (%s, %s, %s, %s, %s, %s)",
        (caller.org_id, device_id, caller.user_id, hashlib.sha256(name.encode()).digest(), code["id"],
         code["expires_at"]),
    )  # fmt: skip
    return {
        "expires_at": code["expires_at"],
        "server": s.agent_address,
        "commands": commands(device["kind"], code["token"], name),
    }


def commands(kind: str, token: str, name: str) -> list[dict]:
    """What to run on the device. Token and name contain only letters, digits, - and _."""
    if kind == "windows":
        return [{"system": "Windows, in PowerShell as administrator", "command": (
            f'$f = "$env:TEMP\\wazuh-agent.msi"; '
            f"Invoke-WebRequest -UseBasicParsing {PACKAGES}/windows/wazuh-agent-{AGENT}.msi -OutFile $f; "
            f"Start-Process msiexec.exe -Wait -ArgumentList \"/i `\"$f`\" /q WAZUH_ENROLLMENT_TOKEN={token} "
            f'WAZUH_AGENT_NAME={name}"; Start-Service WazuhSvc'
        )}]  # fmt: skip
    download = 'd=$(mktemp -d) && curl -fsSLo "$d/wazuh-agent.{0}" "{1}"'
    if kind == "macos":
        url = f"{PACKAGES}/macos/wazuh-agent-{AGENT}.$(uname -m | sed s/x86_64/intel64/).pkg"
        return [{"system": "macOS, in Terminal", "command": (
            f"{download.format('pkg', url)} && "
            f"sudo sh -c \"umask 077; rm -f /tmp/wazuh_envs; printf '%s\\n' WAZUH_ENROLLMENT_TOKEN=\\'{token}\\' "
            f"WAZUH_AGENT_NAME=\\'{name}\\' > /tmp/wazuh_envs\" && "
            f'sudo installer -pkg "$d/wazuh-agent.pkg" -target / && '
            "sudo launchctl bootstrap system /Library/LaunchDaemons/com.wazuh.agent.plist"
        )}]  # fmt: skip
    values = f"sudo WAZUH_ENROLLMENT_TOKEN='{token}' WAZUH_AGENT_NAME='{name}'"
    start = "sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent"
    deb = f"{PACKAGES}/apt/pool/main/w/wazuh-agent/wazuh-agent_{AGENT}_$(dpkg --print-architecture).deb"
    rpm = f"{PACKAGES}/yum/wazuh-agent-{AGENT}.$(uname -m).rpm"
    return [
        {"system": "Ubuntu, Debian",
         "command": f'{download.format("deb", deb)} && {values} dpkg -i "$d/wazuh-agent.deb" && {start}'},
        {"system": "Red Hat, Rocky, Alma, Fedora, Amazon Linux, SUSE",
         "command": f"sudo rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH && "
                    f'{download.format("rpm", rpm)} && {values} rpm -i "$d/wazuh-agent.rpm" && {start}'},
    ]  # fmt: skip


@router.post("/{device_id}/retire", status_code=204, dependencies=[FreshMfa])
async def retire(request: Request, device_id: UUID, caller: Manage) -> None:
    """Ends monitoring for good. The collection service then removes the agent from Wazuh."""
    if (await _status(caller, device_id))["status"] == "retired":
        raise error(409, "wrong_state", "This device is already retired.")
    await caller.db.execute("UPDATE assets SET status = 'retired' WHERE id = %s", (device_id,))
    await _cancel_codes(request, caller, device_id)
