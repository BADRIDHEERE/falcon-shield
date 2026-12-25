import time

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa


async def test_login_sets_a_protected_cookie(browser):
    b = browser()
    r = await b.login()
    cookie = next(c for c in r.headers.get_list("set-cookie") if "ucd_session" in c)
    assert r.headers["location"] == "/"
    assert all(flag in cookie for flag in ("__Host-", "HttpOnly", "Secure", "SameSite=lax", "Path=/"))
    me = (await b.http.get("/api/me")).json()
    assert me["user_id"] is None and me["organizations"] == [] and not me["super_admin"]


@pytest.mark.parametrize("claims", [
    {"nonce": "other"}, {"aud": "other-app"}, {"iss": "https://evil.test"},
    {"exp": 1}, {"auth_time": 1}, {"auth_time": None},
])  # fmt: skip
async def test_untrustworthy_tokens_are_refused(browser, claims):
    b = browser()
    r = await b.login(**claims)
    assert r.headers["location"] == "/?signin=rejected"
    assert (await b.http.get("/api/me")).status_code == 401


async def test_token_signed_by_someone_else_is_refused(browser, issuer):
    real, issuer_sign = issuer.key, issuer.sign
    fake = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    issuer.sign = lambda **c: issuer_sign(key=fake, **c)
    try:
        r = await browser().login()
    finally:
        issuer.sign, issuer.key = issuer_sign, real
    assert r.headers["location"] == "/?signin=rejected"


async def test_callback_needs_the_browser_that_started_the_login(browser):
    a, b = browser(), browser()
    state = httpx.URL((await a.http.get("/api/auth/login")).headers["location"]).params["state"]
    r = await b.http.get("/api/auth/callback", params={"code": "c", "state": state})
    assert r.headers["location"] == "/?signin=expired"
    r = await a.http.get("/api/auth/callback", params={"code": "c", "state": "guess"})
    assert r.headers["location"] == "/?signin=expired"


async def test_login_does_not_redirect_to_other_sites(browser):
    for target in ("https://evil.test", "//evil.test", "/\\evil.test"):
        assert (await browser().login(next=target)).headers["location"] == "/"


async def test_session_id_changes_at_every_login(browser):
    b = browser()
    await b.login()
    first = b.http.cookies["__Host-ucd_session"]
    await b.login()
    assert b.http.cookies["__Host-ucd_session"] != first
    assert await b.app.state.sessions.load(first) is None


async def test_valkey_holds_no_usable_secret(browser):
    b = browser()
    await b.login()
    s = await b.session()
    raw = await b.app.state.sessions.v.get(f"session:{s.key}")
    assert s.id_token not in raw and b.http.cookies["__Host-ucd_session"] not in raw + s.key


async def test_changes_need_origin_and_csrf(browser):
    b = browser()
    await b.login()
    for headers in ({"origin": "https://evil.test"}, {"x-ucd-csrf": "wrong"}, {"origin": "null"}):
        assert (await b.call("POST", "/api/auth/logout", **headers)).status_code == 403
    r = await b.call("POST", "/api/auth/logout")
    assert "/logout?id_token_hint=" in r.json()["redirect"]
    assert (await b.http.get("/api/me")).status_code == 401


async def age(b, **fields):
    s = await b.session()
    for k, v in fields.items():
        setattr(s, k, int(time.time()) - v)
    await b.app.state.sessions.save(s)


async def test_account_locked_in_keycloak_loses_access(browser, issuer):
    b = browser()
    await b.login()
    await age(b, checked=301)
    issuer.refresh_status = 400
    assert (await b.http.get("/api/me")).status_code == 401
    assert (await b.http.get("/api/me")).status_code == 401


async def test_short_keycloak_outage_is_tolerated_but_not_a_long_one(browser, issuer):
    b = browser()
    await b.login()
    issuer.down = True
    await age(b, checked=301)
    assert (await b.http.get("/api/me")).status_code == 200
    await b.app.state.sessions.v.delete(f"lock:{(await b.session()).key}")
    await age(b, checked=901)
    assert (await b.http.get("/api/me")).status_code == 503
    # The very next request finds the lock taken; it must not slip through.
    assert (await b.http.get("/api/me")).status_code == 503


async def test_recheck_stores_the_new_refresh_token(browser):
    b = browser()
    await b.login()
    await age(b, checked=301)
    assert (await b.http.get("/api/me")).status_code == 200
    assert (await b.session()).refresh_token == "r2"


async def test_session_ends_after_twelve_hours(browser):
    b = browser()
    await b.login()
    s = await b.session()
    s.created -= 12 * 3600
    await b.app.state.sessions.save(s)
    assert (await b.http.get("/api/me")).status_code == 401


async def test_logout_from_keycloak_ends_the_session(browser, issuer):
    b = browser()
    await b.login()
    event = {"http://schemas.openid.net/event/backchannel-logout": {}}
    wrong = issuer.sign(sid=b.sid, jti="1", events={})
    assert (await b.http.post("/api/auth/backchannel-logout", data={"logout_token": wrong})).status_code == 400
    assert (await b.http.get("/api/me")).status_code == 200
    token = issuer.sign(sid=b.sid, jti="1", events=event)
    assert (await b.http.post("/api/auth/backchannel-logout", data={"logout_token": token})).status_code == 204
    assert (await b.http.get("/api/me")).status_code == 401


async def test_step_up_needs_a_new_check_by_the_same_person(browser):
    b = browser()
    await b.login()
    r = await b.login(step_up=True, auth_time=int(time.time()) - 120)
    assert r.headers["location"] == "/?signin=rejected"
    other = browser()
    r = await b.login(step_up=True, sub=other.subject)
    assert r.headers["location"] == "/?signin=different_user"


async def test_login_is_rate_limited(browser, config):
    b = browser()
    config.login_per_minute, old = 3, config.login_per_minute
    try:
        codes = [(await b.http.get("/api/auth/login")).status_code for _ in range(5)]
    finally:
        config.login_per_minute = old
    assert codes.count(429) >= 1 and codes[0] == 303


@pytest.mark.parametrize("amr", [["pwd"], [], None])
async def test_password_alone_asks_once_more_and_then_refuses(browser, amr):
    b = browser()
    r = await b.login(amr=amr, next="/invite")
    asked = httpx.URL(r.headers["location"]).params
    assert asked["max_age"] == "0" and asked["prompt"] == "login"
    assert (await b.http.get("/api/me")).status_code == 401
    b.issuer.claims |= {"nonce": asked["nonce"]}
    r = await b.http.get("/api/auth/callback", params={"code": "c", "state": asked["state"]})
    assert r.headers["location"] == "/?signin=rejected"
    assert (await b.http.get("/api/me")).status_code == 401
