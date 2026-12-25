"""Sign-in endpoints, and the checks every other endpoint depends on."""

import logging
import time
from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from psycopg import AsyncConnection

from .oidc import LoginRejected, ProviderDown, SecondFactorMissing
from .sessions import Session

log = logging.getLogger("ucd.auth")
router = APIRouter(prefix="/api/auth", tags=["sign-in"])

# __Host- cookies are only accepted over HTTPS, for this exact host, on path /.
SESSION_COOKIE = "__Host-ucd_session"
LOGIN_COOKIE = "__Host-ucd_login"
COOKIE = {"secure": True, "httponly": True, "samesite": "lax", "path": "/"}
RETURN_PATHS = ("/", "/devices", "/invite", "/members", "/organizations")


def error(status: int, code: str, message: str) -> HTTPException:
    return HTTPException(status, {"code": code, "message": message})


async def limit(request: Request, what: str, who: str, per_minute: int) -> None:
    if await request.app.state.sessions.over_limit(what, who, per_minute):
        raise error(429, "too_many_requests", "Too many requests. Wait a minute and try again.")


def client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


# ---------------------------------------------------------------- endpoints
@router.get("/login")
async def login(request: Request, next: str = "/", step_up: bool = False) -> Response:
    state = request.app.state
    await limit(request, "login", client_ip(request), state.settings.login_per_minute)
    return await _send_to_keycloak(state, next=next if next in RETURN_PATHS else "/", step_up=step_up)


async def _send_to_keycloak(app, *, next: str, step_up: bool, again: bool = False) -> Response:
    url, attempt = app.oidc.authorize(step_up=step_up or again)
    attempt |= {"next": next, "step_up": step_up or again, "again": again}
    response = RedirectResponse(url, 303)
    response.set_cookie(LOGIN_COOKIE, await app.sessions.remember_login(attempt), max_age=600, **COOKIE)
    return response


def _failed(reason: str) -> Response:
    response = RedirectResponse(f"/?signin={reason}", 303)
    response.delete_cookie(LOGIN_COOKIE, **COOKIE)
    return response


@router.get("/callback")
async def callback(
    request: Request,
    state: str = "",
    code: str = "",
    error: str = "",  # noqa: A002 (names set by OIDC)
) -> Response:
    app = request.app.state
    await limit(request, "login", client_ip(request), app.settings.login_per_minute)
    attempt = await app.sessions.take_login(request.cookies.get(LOGIN_COOKIE, ""))
    if not attempt or attempt["state"] != state:
        return _failed("expired")
    if error or not code:
        return _failed("cancelled")
    try:
        claims, tokens = await app.oidc.exchange(code, attempt, step_up=attempt["step_up"])
    except SecondFactorMissing as e:
        # Ask once more, for password and code together. A second miss means Keycloak is
        # not set up to require the code, and nobody gets in.
        if not attempt["again"]:
            return await _send_to_keycloak(app, next=attempt["next"], step_up=False, again=True)
        log.error("login rejected, check the Keycloak login flow: %s", e)
        return _failed("rejected")
    except LoginRejected as e:
        log.warning("login rejected: %s", e)
        return _failed("rejected")
    except ProviderDown as e:
        log.error("sign-in service: %s", e)
        return _failed("unavailable")

    old = await app.sessions.load(request.cookies.get(SESSION_COOKIE, ""))
    if attempt["step_up"] and old and old.subject != claims["sub"]:
        return _failed("different_user")
    name = claims.get("name") or claims.get("preferred_username") or claims["email"]
    async with app.db.tx() as c:
        user = await (await c.execute("SELECT user_id FROM sign_in(%s, %s)", (claims["sub"], name))).fetchone()
    # Always a new session id after a login, so an id planted earlier is worthless.
    if old:
        await app.sessions.delete(old.key)
    token, _ = await app.sessions.create(
        subject=claims["sub"], user_id=str(user["user_id"]) if user else None, email=claims["email"],
        name=name, sid=claims["sid"], mfa_at=claims["auth_time"],
        refresh_token=tokens["refresh_token"], id_token=tokens["id_token"],
    )  # fmt: skip
    response = RedirectResponse(attempt["next"], 303)
    response.delete_cookie(LOGIN_COOKIE, **COOKIE)
    response.set_cookie(SESSION_COOKIE, token, max_age=app.settings.session_max, **COOKIE)
    return response


@router.post("/backchannel-logout", status_code=204)
async def backchannel_logout(request: Request, logout_token: Annotated[str, Form(max_length=8192)]) -> None:
    """Keycloak calls this when a session ends there, for example when an account is locked."""
    app = request.app.state
    await limit(request, "logout", client_ip(request), 600)
    try:
        await app.sessions.delete_by_sid(await app.oidc.verify_logout(logout_token))
    except LoginRejected as e:
        raise error(400, "invalid_token", "Invalid logout token.") from e
    except ProviderDown as e:
        raise error(503, "unavailable", "Try again.") from e


# ------------------------------------------------------------------- checks
async def current_session(request: Request) -> Session:
    app = request.app.state
    token = request.cookies.get(SESSION_COOKIE)
    session = await app.sessions.load(token) if token else None
    if not session:
        raise error(401, "signed_out", "Sign in to continue.")
    s, now = app.settings, int(time.time())
    await limit(request, "requests", session.subject, s.requests_per_minute)

    if request.method not in ("GET", "HEAD"):
        # Two checks against requests forged by another website.
        if request.headers.get("origin") != s.public_url or request.headers.get("x-ucd-csrf") != session.csrf:
            raise error(403, "forged_request", "Reload the page and try again.")
        await limit(request, "writes", session.subject, s.writes_per_minute)

    if now - session.checked >= s.session_recheck:
        session = await _recheck(app, token, session, now)
    elif now - session.seen >= 60:
        session.seen = now
        await app.sessions.save(session, only_existing=True)
    return session


async def _recheck(app, token: str, session: Session, now: int) -> Session:
    """Asks Keycloak whether the account is still valid. One request does it, others carry
    on, but nobody passes once the last good answer is three intervals old."""
    if await app.sessions.lock(session.key, 10):
        try:
            tokens = await app.oidc.refresh(session.refresh_token)
        except LoginRejected as e:
            await app.sessions.delete(session.key)
            raise error(401, "signed_out", "Your session has ended. Sign in again.") from e
        except ProviderDown as e:
            log.error("could not recheck a session: %s", e)
        else:
            session.checked = session.seen = now
            session.refresh_token = tokens["refresh_token"]
            session.id_token = tokens.get("id_token", session.id_token)
            await app.sessions.save(session, only_existing=True)
            return session
    else:
        session = await app.sessions.load(token) or session
    if now - session.checked >= 3 * app.settings.session_recheck:
        raise error(503, "unavailable", "The sign-in service is not answering. Try again soon.")
    return session


SignedIn = Annotated[Session, Depends(current_session)]


@router.post("/logout")
async def logout(request: Request, response: Response, session: SignedIn) -> dict:
    app = request.app.state
    await app.sessions.delete(session.key)
    response.delete_cookie(SESSION_COOKIE, **COOKIE)
    return {"redirect": app.oidc.logout_url(session.id_token)}


@dataclass
class Caller:
    user_id: UUID
    org_id: UUID | None
    session: Session
    db: AsyncConnection


def permission(key: str) -> Any:
    """Dependency for /api/orgs/{org_id}/... endpoints. Opens the request's transaction
    only after the caller's current role in that organization grants `key`.

    scope="function" commits before the answer is sent, so "done" really means done."""

    async def check(request: Request, org_id: UUID, session: SignedIn) -> AsyncIterator[Caller]:
        # Same answer for "no such organization" and "not yours".
        hidden = error(404, "not_found", "Not found.")
        if not session.user_id:
            raise hidden
        user = UUID(session.user_id)
        async with request.app.state.db.tx(user=user, org=org_id) as c:
            row = await (await c.execute(
                "SELECT is_my_organization(%(o)s) AS member, has_permission(%(o)s, %(u)s, 'dashboard.view') AS active,"
                " has_permission(%(o)s, %(u)s, %(p)s) AS allowed",
                {"o": org_id, "u": user, "p": key},
            )).fetchone()  # fmt: skip
            if not row["member"] or not row["active"]:
                raise hidden
            if not row["allowed"]:
                raise error(403, "forbidden", "Your role does not allow this.")
            yield Caller(user, org_id, session, c)

    check.permission = key
    return Depends(check, scope="function")


async def _super_admin(request: Request, session: SignedIn) -> AsyncIterator[Caller]:
    if session.user_id:
        user = UUID(session.user_id)
        async with request.app.state.db.tx(user=user, platform=True) as c:
            row = await (await c.execute("SELECT is_platform_admin(%s) AS ok", (user,))).fetchone()
            if row["ok"]:
                yield Caller(user, None, session, c)
                return
    raise error(404, "not_found", "Not found.")


_super_admin.permission = "platform.manage"
SuperAdmin = Annotated[Caller, Depends(_super_admin, scope="function")]


def fresh_mfa(request: Request, session: SignedIn) -> None:
    """For changes to who has access: the second factor must have been used just now."""
    if time.time() - session.mfa_at > request.app.state.settings.step_up_age:
        raise error(403, "step_up", "Confirm it is you: sign in again with your code.")


FreshMfa = Depends(fresh_mfa)
