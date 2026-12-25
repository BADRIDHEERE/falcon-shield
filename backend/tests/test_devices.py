import re
import subprocess
import time
import uuid
from datetime import UTC, datetime, timedelta

import psycopg
import pytest
from conftest import DB, DSN, su

from ucd.collect import sync_devices
from ucd.devices import commands
from ucd.wazuh import WazuhDown


@pytest.fixture
async def collect(app, wazuh):
    """One round of the collection service, with its real database role."""

    async def once():
        async with await psycopg.AsyncConnection.connect(
            DSN, dbname=DB, user="ucd_ingest", options="-c search_path=ucd", autocommit=True
        ) as db:
            return await sync_devices(db, wazuh.client())

    return once


@pytest.fixture
async def device(make_org):
    """An authorized device, and its administrator."""
    org, people = await make_org()
    admin, url = people["security_admin"], f"/api/orgs/{org}/devices"
    r = await admin.call("POST", url, {"name": "Front desk", "kind": "linux"})
    assert r.status_code == 201
    url += "/" + r.json()["id"]
    assert (await admin.call("POST", url + "/authorize", {"may_monitor": True})).status_code == 204
    return admin, url


async def show(admin, url):
    return next(d for d in (await admin.http.get(url.rsplit("/", 1)[0])).json() if d["id"] == url.rsplit("/", 1)[1])


async def code(admin, url):
    r = await admin.call("POST", url + "/enrollment")
    assert r.status_code == 201, r.text
    return re.search(r"WAZUH_AGENT_NAME='([\w-]+)'", r.json()["commands"][0]["command"])[1]


async def test_from_registration_to_retirement(device, wazuh, collect):
    admin, url = device
    assert (await show(admin, url))["state"] == "not_connected"
    name = await code(admin, url)
    [made] = wazuh.codes.values()
    assert made["max_uses"] == 1 and made["ttl"] == "3600s" and made["address"] == "localhost"
    assert (await show(admin, url))["state"] == "waiting"

    number = wazuh.join(name)
    assert (await collect())["linked"] == [number]
    d = await show(admin, url)
    assert d["state"] == "connected" and d["system"]["name"] == "Ubuntu" and d["authorized_by"] == "Test Person"
    assert (await collect())["known"] == [number]

    assert (await admin.call("POST", url + "/retire")).status_code == 204
    assert (await collect())["remove"] == [number]
    assert wazuh.agents == [] and (await show(admin, url))["state"] == "retired"
    for action, body in (("authorize", {"may_monitor": True}), ("enrollment", None), ("retire", None)):
        assert (await admin.call("POST", f"{url}/{action}", body)).status_code == 409


async def test_unknown_machine_is_not_linked(device, wazuh, collect):
    admin, url = device
    await code(admin, url)
    number = wazuh.join("stranger")
    assert (await collect())["unknown"] == [number]
    assert (await show(admin, url))["state"] == "waiting"
    assert [a["id"] for a in wazuh.agents] == [number]  # left alone, but its data is refused


async def test_new_code_cancels_the_old_one(device, wazuh, collect):
    admin, url = device
    old, new = await code(admin, url), await code(admin, url)
    assert len(wazuh.codes) == 1
    a, b = wazuh.join(old), wazuh.join(new)
    result = await collect()
    assert result["unknown"] == [a] and result["linked"] == [b]


async def test_codes_are_never_stored_or_logged(device, wazuh):
    admin, url = device
    name = await code(admin, url)
    secret = "eyJ" + next(iter(wazuh.codes))
    org = url.split("/")[3]
    kept = str(su("SELECT row_to_json(t)::text FROM enrollment_tokens t WHERE organization_id=%s", (org,), org))
    kept += (await admin.http.get(f"/api/orgs/{org}/audit")).text + (await admin.http.get(url.rsplit("/", 1)[0])).text
    assert name not in kept and secret not in kept


async def test_device_must_be_authorized_first(make_org, wazuh):
    org, people = await make_org()
    admin, url = people["security_admin"], f"/api/orgs/{org}/devices"
    url += "/" + (await admin.call("POST", url, {"name": "PC", "kind": "windows"})).json()["id"]
    assert (await show(admin, url))["state"] == "pending"
    assert (await admin.call("POST", url + "/enrollment")).status_code == 409
    assert (await admin.call("POST", url + "/authorize", {"may_monitor": False})).status_code == 422
    assert wazuh.codes == {}


async def test_other_organizations_devices_do_not_exist(device, make_org):
    _, url = device
    org, people = await make_org()
    mine = f"/api/orgs/{org}/devices"
    stranger = people["security_admin"]
    assert (await stranger.http.get(mine)).json() == []
    for action, body in (("authorize", {"may_monitor": True}), ("enrollment", None), ("retire", None)):
        r = await stranger.call("POST", f"{mine}/{url.rsplit('/', 1)[1]}/{action}", body)
        assert r.status_code == 404


async def test_wazuh_outage_is_told_and_leaves_no_code(device, wazuh, collect):
    admin, url = device
    wazuh.down = True
    r = await admin.call("POST", url + "/enrollment")
    assert r.status_code == 503 and r.json()["detail"]["code"] == "wazuh_down"
    assert (await show(admin, url))["state"] == "not_connected"
    with pytest.raises(WazuhDown):
        await collect()
    # Retiring must work even then: the cancelled code is refused by UCD itself.
    wazuh.down = False
    name = await code(admin, url)
    wazuh.down = True
    assert (await admin.call("POST", url + "/retire")).status_code == 204
    wazuh.down = False
    wazuh.join(name)
    assert len((await collect())["unknown"]) == 1


async def test_state_is_unknown_when_nobody_is_checking(device, wazuh, collect):
    admin, url = device
    wazuh.join(await code(admin, url))
    await collect()
    su("UPDATE asset_agents SET last_seen_at=now()-interval '10 minutes'")
    assert (await show(admin, url))["state"] == "disconnected"
    su("UPDATE collectors SET last_checked_at=now()-interval '10 minutes'")
    assert (await show(admin, url))["state"] == "unknown"


async def test_retiring_needs_a_recent_code(device):
    admin, url = device
    s = await admin.session()
    s.mfa_at = int(time.time()) - 600
    await admin.app.state.sessions.save(s)
    assert (await admin.call("POST", url + "/retire")).json()["detail"]["code"] == "step_up"


async def test_expired_wazuh_sign_in_is_renewed(wazuh):
    client = wazuh.client()
    await client.agents()
    wazuh.valid = "expired"
    await client.agents()
    assert wazuh.sign_ins == 2


async def test_more_agents_than_fit_on_one_page(wazuh):
    for _ in range(501):
        wazuh.join(uuid.uuid4().hex, datetime.now(UTC) - timedelta(days=1))
    assert len(await wazuh.client().agents()) == 501


@pytest.mark.parametrize("kind", ["linux", "macos"])
def test_commands_are_valid_shell(kind, tmp_path):
    """Runs them with harmless stand-ins for the programs, and reads what each one received."""
    seen = tmp_path / "seen"
    fakes = f"""
        log() {{ printf '%s\\n' "$*" >> {seen}; }}
        curl() {{ log curl "$@"; }}; dpkg() {{ echo amd64; }}; uname() {{ echo x86_64; }}
        sudo() {{ if [ "$1" = sh ]; then
                    bash -c "$(printf '%s' "$3" | sed 's#/tmp/wazuh_envs#{tmp_path}/envs#g')"
                  else log sudo "$@"; fi; }}
    """
    for item in commands(kind, "eyJ_tok-en", "ucd-abc"):
        subprocess.run(["bash", "-euc", fakes + item["command"]], check=True)
    text = seen.read_text()
    if kind == "macos":
        assert (tmp_path / "envs").read_text() == "WAZUH_ENROLLMENT_TOKEN='eyJ_tok-en'\nWAZUH_AGENT_NAME='ucd-abc'\n"
        assert (tmp_path / "envs").stat().st_mode & 0o077 == 0
        assert "/macos/wazuh-agent-5.0.0.intel64.pkg" in text
    else:
        assert "sudo WAZUH_ENROLLMENT_TOKEN=eyJ_tok-en WAZUH_AGENT_NAME=ucd-abc dpkg -i /" in text
        assert "wazuh-agent_5.0.0_amd64.deb" in text and "/yum/wazuh-agent-5.0.0.x86_64.rpm" in text
