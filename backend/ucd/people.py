"""Who am I, members, invitations, organizations."""

import hashlib
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Request
from psycopg import AsyncConnection
from pydantic import (
    AfterValidator,
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    StringConstraints,
    model_validator,
)

from .auth import Caller, FreshMfa, SignedIn, SuperAdmin, client_ip, error, limit, permission

router = APIRouter(prefix="/api", tags=["people"])

Role = Literal["security_admin", "responder", "analyst", "auditor", "read_only"]
Text = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
Email = Annotated[
    str, StringConstraints(strip_whitespace=True, to_lower=True, max_length=254, pattern=r"^[^@\s<>]+@[^@\s<>]+$")
]


def _future(value: datetime) -> datetime:
    if not datetime.now(UTC) < value < datetime.now(UTC) + timedelta(days=90):
        raise ValueError("must be within the next 90 days")
    return value


class Body(BaseModel):
    model_config = ConfigDict(extra="forbid")


@router.get("/me")
async def me(request: Request, session: SignedIn) -> dict:
    out = {
        "email": session.email, "name": session.name, "csrf": session.csrf,
        "user_id": session.user_id, "mfa_at": session.mfa_at,
        "step_up_age": request.app.state.settings.step_up_age, "super_admin": False, "organizations": [],
    }  # fmt: skip
    if session.user_id:
        user = UUID(session.user_id)
        async with request.app.state.db.tx(user=user) as c:
            out["super_admin"] = (await (await c.execute("SELECT is_platform_admin(%s) AS ok", (user,))).fetchone())[
                "ok"
            ]
            out["organizations"] = await (await c.execute(
                """SELECT o.id, o.name, o.slug, r.name AS role, m.expires_at,
                          (SELECT array_agg(permission_key ORDER BY 1) FROM role_permissions p
                            WHERE p.role_key = m.role_key) AS permissions
                     FROM memberships m JOIN organizations o ON o.id = m.organization_id
                     JOIN roles r ON r.key = m.role_key
                    WHERE m.user_id = %s AND has_permission(o.id, m.user_id, 'dashboard.view')
                    ORDER BY o.name""", (user,),
            )).fetchall()  # fmt: skip
    return out


class Accept(Body):
    token: Annotated[str, StringConstraints(min_length=40, max_length=64)]


@router.post("/invitations/accept")
async def accept(request: Request, body: Accept, session: SignedIn) -> dict:
    await limit(request, "accept", client_ip(request), 10)
    async with request.app.state.db.tx() as c:
        row = await (await c.execute(
            "SELECT * FROM accept_invitation(%s, %s, %s, %s)",
            (hashlib.sha256(body.token.encode()).digest(), session.subject, session.email, session.name),
        )).fetchone()  # fmt: skip
    if not row:
        raise error(410, "invitation_gone", "This invitation was already used, cancelled or has expired.")
    session.user_id = str(row["user_id"])
    await request.app.state.sessions.save(session, only_existing=True)
    return {"organization_id": row["organization_id"]}


# ------------------------------------------------------------------ members
@router.get("/orgs/{org_id}/members")
async def members(caller: Annotated[Caller, permission("dashboard.view")]) -> list[dict]:
    return await (await caller.db.execute(
        """SELECT u.id, u.display_name AS name, u.email, m.role_key AS role, m.status, m.expires_at, m.reason
             FROM memberships m JOIN users u ON u.id = m.user_id
            WHERE m.organization_id = %s ORDER BY m.status, u.display_name""", (caller.org_id,),
    )).fetchall()  # fmt: skip


class MemberChange(Body):
    role: Role | None = None
    status: Literal["revoked"] | None = None

    @model_validator(mode="after")
    def one_change(self):
        if (self.role is None) == (self.status is None):
            raise ValueError("send either role or status")
        return self


@router.patch("/orgs/{org_id}/members/{user_id}", status_code=204, dependencies=[FreshMfa])
async def change_member(
    user_id: UUID, body: MemberChange, caller: Annotated[Caller, permission("members.manage")]
) -> None:
    done = await caller.db.execute(
        "UPDATE memberships SET role_key = coalesce(%s, role_key), status = coalesce(%s, status)"
        " WHERE organization_id = %s AND user_id = %s AND status = 'active'",
        (body.role, body.status, caller.org_id, user_id),
    )
    if not done.rowcount:
        raise error(404, "not_found", "Not found.")


# -------------------------------------------------------------- invitations
class Invitation(Body):
    email: Email
    role: Role
    access_until: Annotated[AwareDatetime, AfterValidator(_future)] | None = None
    reason: Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=500)] | None = None

    @model_validator(mode="after")
    def reason_for_temporary(self):
        if self.access_until and not self.reason:
            raise ValueError("temporary access needs a reason")
        return self


async def create_invitation(
    c: AsyncConnection, *, public_url: str, org: UUID | None, role: str, email: str, by: UUID | None,
    access_until: datetime | None = None, reason: str | None = None,
) -> dict:  # fmt: skip
    """Stores only a hash of the token. The link is shown once and cannot be recovered."""
    token = secrets.token_urlsafe(32)
    await c.execute(
        "UPDATE invitations SET revoked_at = now() WHERE organization_id IS NOT DISTINCT FROM %s::uuid"
        " AND lower(email) = lower(%s) AND accepted_at IS NULL AND revoked_at IS NULL",
        (org, email),
    )
    row = await (await c.execute(
        """INSERT INTO invitations (organization_id, role_key, role_scope, email, token_hash, invited_by,
                                    access_until, reason, expires_at)
           VALUES (%s, %s, %s, %s, %s, %s, %s, %s, now() + interval '3 days') RETURNING id, expires_at""",
        (org, role, "organization" if org else "platform", email, hashlib.sha256(token.encode()).digest(),
         by, access_until, reason),
    )).fetchone()  # fmt: skip
    # After #, so the token is never sent to a server or written to an access log.
    return {**row, "email": email, "link": f"{public_url}/invite#{token}"}


@router.get("/orgs/{org_id}/invitations")
async def invitations(caller: Annotated[Caller, permission("members.manage")]) -> list[dict]:
    return await (await caller.db.execute(
        """SELECT id, email, role_key AS role, created_at, expires_at, access_until, reason FROM invitations
            WHERE organization_id = %s AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > now()
            ORDER BY created_at DESC""", (caller.org_id,),
    )).fetchall()  # fmt: skip


@router.post("/orgs/{org_id}/invitations", status_code=201, dependencies=[FreshMfa])
async def invite(request: Request, body: Invitation, caller: Annotated[Caller, permission("members.manage")]) -> dict:
    return await create_invitation(
        caller.db, public_url=request.app.state.settings.public_url, org=caller.org_id, role=body.role,
        email=body.email, by=caller.user_id, access_until=body.access_until, reason=body.reason,
    )  # fmt: skip


@router.delete("/orgs/{org_id}/invitations/{invitation_id}", status_code=204)
async def cancel_invitation(invitation_id: UUID, caller: Annotated[Caller, permission("members.manage")]) -> None:
    done = await caller.db.execute(
        "UPDATE invitations SET revoked_at = now() WHERE id = %s AND organization_id = %s"
        " AND accepted_at IS NULL AND revoked_at IS NULL",
        (invitation_id, caller.org_id),
    )
    if not done.rowcount:
        raise error(404, "not_found", "Not found.")


# ------------------------------------------------- Super Administrator only
class Organization(Body):
    name: Text
    slug: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")]
    admin_email: Email


class OrganizationChange(Body):
    status: Literal["active", "suspended"]


class AdminInvitation(Body):
    email: Email = Field(description="First administrator, only while the organization has none")


@router.get("/platform/organizations")
async def organizations(caller: SuperAdmin) -> list[dict]:
    return await (await caller.db.execute(
        "SELECT id, name, slug, status, created_at, organization_has_admin(id) AS has_admin"
        " FROM organizations ORDER BY name"
    )).fetchall()  # fmt: skip


@router.post("/platform/organizations", status_code=201, dependencies=[FreshMfa])
async def create_organization(request: Request, body: Organization, caller: SuperAdmin) -> dict:
    org = await (await caller.db.execute(
        "INSERT INTO organizations (name, slug) VALUES (%s, %s) RETURNING id", (body.name, body.slug)
    )).fetchone()  # fmt: skip
    invitation = await create_invitation(
        caller.db, public_url=request.app.state.settings.public_url, org=org["id"], role="security_admin",
        email=body.admin_email, by=caller.user_id,
    )  # fmt: skip
    return {"id": org["id"], "invitation": invitation}


@router.patch("/platform/organizations/{target_id}", status_code=204, dependencies=[FreshMfa])
async def change_organization(target_id: UUID, body: OrganizationChange, caller: SuperAdmin) -> None:
    done = await caller.db.execute("UPDATE organizations SET status = %s WHERE id = %s", (body.status, target_id))
    if not done.rowcount:
        raise error(404, "not_found", "Not found.")


@router.post("/platform/organizations/{target_id}/admin-invitation", status_code=201, dependencies=[FreshMfa])
async def reinvite_admin(request: Request, target_id: UUID, body: AdminInvitation, caller: SuperAdmin) -> dict:
    return await create_invitation(
        caller.db, public_url=request.app.state.settings.public_url, org=target_id, role="security_admin",
        email=body.email, by=caller.user_id,
    )  # fmt: skip
