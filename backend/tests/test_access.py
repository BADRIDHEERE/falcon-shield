import re
import time
import uuid

import pytest
from conftest import su
from fastapi.routing import APIRoute

EVERYONE = {"security_admin", "responder", "analyst", "auditor", "read_only"}
ADMIN = {"security_admin"}
AUDIT = {"security_admin", "auditor"}

# Who may call what. A new endpoint must be added here, or the first test fails.
MATRIX = {
    ("GET", "/api/orgs/{org_id}/dashboard"): EVERYONE,
    ("GET", "/api/orgs/{org_id}/members"): EVERYONE,
    ("PATCH", "/api/orgs/{org_id}/members/{user_id}"): ADMIN,
    ("GET", "/api/orgs/{org_id}/invitations"): ADMIN,
    ("POST", "/api/orgs/{org_id}/invitations"): ADMIN,
    ("DELETE", "/api/orgs/{org_id}/invitations/{invitation_id}"): ADMIN,
    ("GET", "/api/orgs/{org_id}/devices"): EVERYONE,
    ("POST", "/api/orgs/{org_id}/devices"): ADMIN,
    ("POST", "/api/orgs/{org_id}/devices/{device_id}/authorize"): ADMIN,
    ("POST", "/api/orgs/{org_id}/devices/{device_id}/enrollment"): ADMIN,
    ("POST", "/api/orgs/{org_id}/devices/{device_id}/retire"): ADMIN,
    ("GET", "/api/orgs/{org_id}/audit"): AUDIT,
    ("GET", "/api/orgs/{org_id}/audit/verify"): AUDIT,
}
PLATFORM = {
    ("GET", "/api/platform/organizations"),
    ("POST", "/api/platform/organizations"),
    ("PATCH", "/api/platform/organizations/{target_id}"),
    ("POST", "/api/platform/organizations/{target_id}/admin-invitation"),
}
SIGNED_IN = {("GET", "/api/me"), ("POST", "/api/invitations/accept"), ("POST", "/api/auth/logout")}
PUBLIC = {
    ("GET", "/api/health"), ("GET", "/api/auth/login"), ("GET", "/api/auth/callback"),
    ("POST", "/api/auth/backchannel-logout"),
}  # fmt: skip
BODIES = {
    "/api/orgs/{org_id}/invitations": lambda: {"email": f"{uuid.uuid4().hex}@example.test", "role": "analyst"},
    "/api/orgs/{org_id}/devices": lambda: {"name": "PC", "kind": "linux"},
    "/api/orgs/{org_id}/devices/{device_id}/authorize": lambda: {"may_monitor": True},
    "/api/orgs/{org_id}/members/{user_id}": lambda: {"role": "analyst"},
    "/api/platform/organizations": lambda: {"name": "N", "slug": "n" + uuid.uuid4().hex[:9], "admin_email": "a@b.test"},
    "/api/platform/organizations/{target_id}": lambda: {"status": "active"},
    "/api/platform/organizations/{target_id}/admin-invitation": lambda: {"email": "a@b.test"},
    "/api/invitations/accept": lambda: {"token": "x" * 43},
}


def routes(app):
    def walk(items):
        for r in items:
            if isinstance(r, APIRoute):
                yield from ((m, r.path) for m in r.methods)
            elif hasattr(r, "original_router"):
                yield from walk(r.original_router.routes)

    return set(walk(app.routes))


def fill(path, org):
    return re.sub(r"\{\w+\}", str(uuid.uuid4()), path.replace("{org_id}", str(org)))


def test_every_endpoint_is_listed(app):
    found = routes(app)
    assert len(found) > 10
    assert found == set(MATRIX) | PLATFORM | SIGNED_IN | PUBLIC


async def test_nothing_but_sign_in_works_without_a_session(app, browser):
    b = browser()
    for method, path in routes(app) - PUBLIC:
        body = BODIES.get(path, lambda: None)()
        r = await b.call(method, fill(path, uuid.uuid4()), body)
        assert r.status_code == 401, (method, path)


async def test_every_role_against_every_endpoint(app, make_org):
    org, people = await make_org()
    outsider = (await make_org())[1]["security_admin"]
    for (method, path), allowed in MATRIX.items():
        body = BODIES.get(path, lambda: None)
        for role, b in people.items():
            r = await b.call(method, fill(path, org), body())
            if role in allowed:
                # 404: allowed in, but the random member or invitation does not exist
                assert r.status_code in ((200, 201) if path.count("{") == 1 else (404,)), (role, path, r.text)
            else:
                assert r.status_code == 403 and r.json()["detail"]["code"] == "forbidden", (role, method, path)
        r = await outsider.call(method, fill(path, org), body())
        assert r.status_code == 404, ("outsider", method, path)
    for method, path in PLATFORM:
        for b in people.values():
            r = await b.call(method, fill(path, org), BODIES.get(path, lambda: None)())
            assert r.status_code == 404, (method, path)


async def test_super_admin_cannot_open_an_organization(make_org, root):
    org, _ = await make_org()
    for method, path in MATRIX:
        r = await root.call(method, fill(path, org), BODIES.get(path, lambda: None)())
        assert r.status_code == 404


async def test_full_path_from_new_organization_to_new_analyst(browser, root):
    slug = "s" + uuid.uuid4().hex[:9]
    admin = browser()
    r = await root.call("POST", "/api/platform/organizations",
                        {"name": "Acme", "slug": slug, "admin_email": admin.email})  # fmt: skip
    org, link = r.json()["id"], r.json()["invitation"]["link"]
    assert link.startswith("https://localhost:8443/invite#")

    await admin.login()
    assert (await admin.call("GET", f"/api/orgs/{org}/dashboard")).status_code == 404
    r = await admin.call("POST", "/api/invitations/accept", {"token": link.split("#")[1]})
    assert r.json() == {"organization_id": org}
    [mine] = (await admin.http.get("/api/me")).json()["organizations"]
    assert mine["role"] == "Security Administrator" and "members.manage" in mine["permissions"]

    # The Super Administrator cannot come back in through a second invitation.
    r = await root.call("POST", f"/api/platform/organizations/{org}/admin-invitation", {"email": root.email})
    assert r.status_code == 403

    analyst = browser()
    r = await admin.call("POST", f"/api/orgs/{org}/invitations", {"email": analyst.email, "role": "analyst"})
    token = r.json()["link"].split("#")[1]
    assert "link" not in (await admin.http.get(f"/api/orgs/{org}/invitations")).json()[0]
    thief = browser()
    await thief.login()
    assert (await thief.call("POST", "/api/invitations/accept", {"token": token})).status_code == 409
    await analyst.login()
    assert (await analyst.call("POST", "/api/invitations/accept", {"token": token})).status_code == 200
    assert (await analyst.call("POST", "/api/invitations/accept", {"token": token})).status_code == 410

    log = (await admin.http.get(f"/api/orgs/{org}/audit")).json()
    assert {("insert", "memberships"), ("insert", "invitations")} <= {(e["action"], e["object_type"]) for e in log}
    assert token not in str(log)
    assert (await admin.http.get(f"/api/orgs/{org}/audit/verify")).json() == {"intact": True, "broken_at": None}


async def test_removed_member_loses_access_at_once(make_org):
    org, people = await make_org()
    analyst, admin = people["analyst"], people["security_admin"]
    assert (await analyst.http.get(f"/api/orgs/{org}/dashboard")).status_code == 200
    r = await admin.call("PATCH", f"/api/orgs/{org}/members/{analyst.id}", {"status": "revoked"})
    assert r.status_code == 204
    assert (await analyst.http.get(f"/api/orgs/{org}/dashboard")).status_code == 404
    assert (await analyst.http.get("/api/me")).json()["organizations"] == []


async def test_last_administrator_gets_a_clear_refusal(make_org):
    org, people = await make_org()
    admin = people["security_admin"]
    r = await admin.call("PATCH", f"/api/orgs/{org}/members/{admin.id}", {"role": "analyst"})
    assert r.status_code == 409 and r.json()["detail"]["code"] == "last_admin"


async def test_changing_access_needs_a_recent_code(make_org):
    org, people = await make_org()
    admin = people["security_admin"]
    s = await admin.session()
    s.mfa_at = int(time.time()) - 600
    await admin.app.state.sessions.save(s)
    body = {"email": "x@example.test", "role": "analyst"}
    r = await admin.call("POST", f"/api/orgs/{org}/invitations", body)
    assert r.status_code == 403 and r.json()["detail"]["code"] == "step_up"
    await admin.login(step_up=True)
    assert (await admin.call("POST", f"/api/orgs/{org}/invitations", body)).status_code == 201


async def test_suspended_organization_is_closed(make_org, root):
    org, people = await make_org()
    r = await root.call("PATCH", f"/api/platform/organizations/{org}", {"status": "suspended"})
    assert r.status_code == 204
    assert (await people["security_admin"].http.get(f"/api/orgs/{org}/dashboard")).status_code == 404


@pytest.mark.parametrize("body", [
    {"email": "not-an-email", "role": "analyst"}, {"email": "a@b.test", "role": "super_admin"},
    {"email": "a@b.test", "role": "analyst", "extra": 1},
    {"email": "a@b.test", "role": "analyst", "access_until": "2999-01-01T00:00:00Z", "reason": "long"},
])  # fmt: skip
async def test_bad_input_is_refused_without_echo(make_org, body):
    org, people = await make_org()
    r = await people["security_admin"].call("POST", f"/api/orgs/{org}/invitations", body)
    assert r.status_code == 422 and "not-an-email" not in r.text


async def test_dashboard_never_shows_numbers_without_a_source(make_org):
    org, people = await make_org()
    d = (await people["read_only"].http.get(f"/api/orgs/{org}/dashboard")).json()
    assert {s["state"] for s in d["sources"]} == {"not_connected"}
    assert d["alerts"] is d["vulnerabilities"] is d["risk"] is d["recent_alerts"] is None
    assert d["devices"] == {"authorized": 0, "pending": 0, "connected": None, "disconnected": None}


async def test_dashboard_counts_real_rows(make_org):
    org, people = await make_org()
    other, _ = await make_org()
    col = su("UPDATE collectors SET last_checked_at=now() WHERE name='Built-in Wazuh' RETURNING id")[0][0]
    for o, seen in ((org, "1 minute"), (org, "1 hour"), (other, "1 minute")):
        asset = su(
            "INSERT INTO assets (organization_id,kind,name,status,authorized_by,authorized_at)"
            " SELECT organization_id,'linux','h','active',user_id,now() FROM memberships"
            " WHERE organization_id=%s LIMIT 1 RETURNING id", (o,), o)[0][0]  # fmt: skip
        su("INSERT INTO asset_agents (organization_id,asset_id,collector_id,external_agent_id,last_seen_at)"
           " VALUES (%s,%s,%s,%s,now()-%s::interval)", (o, asset, col, uuid.uuid4().hex, seen))  # fmt: skip

    async def dashboard():
        return (await people["analyst"].http.get(f"/api/orgs/{org}/dashboard")).json()

    d = await dashboard()
    assert d["devices"] == {"authorized": 2, "pending": 0, "connected": 1, "disconnected": 1}
    # Connected, but no events yet: "0 alerts" would be a claim nobody checked.
    assert {s["key"]: s["state"] for s in d["sources"]}["endpoints"] == "waiting"
    assert d["alerts"] is d["vulnerabilities"] is None

    su("UPDATE asset_agents SET last_event_at=now() WHERE organization_id=%s", (org,), org)
    d = await dashboard()
    assert {s["key"]: s["state"] for s in d["sources"]}["endpoints"] == "receiving"
    assert d["alerts"] == {"open": 0, "critical": 0} and d["risk"] is None

    su("UPDATE collectors SET last_checked_at=now()-interval '1 hour'")
    assert (await dashboard())["devices"]["connected"] is None
