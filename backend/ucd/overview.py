"""Dashboard and audit log.

Honesty rule: a number is returned only when a source that could have produced it has
delivered data. Otherwise the value is null and the page says "not connected"."""

from typing import Annotated

from fastapi import APIRouter, Query, Request

from .auth import Caller, permission

router = APIRouter(prefix="/api/orgs/{org_id}", tags=["overview"])

SOURCES = {
    "endpoints": ("Computers and servers", ("wazuh",)),
    "network": ("Network traffic", ("zeek", "suricata")),
    "cloud": ("Cloud accounts", ("cloud",)),
    "identity": ("User accounts", ("identity",)),
    "email": ("Email", ("email",)),
    "mobile": ("Mobile devices", ("mdm",)),
    "backup": ("Backups", ("backup",)),
}


@router.get("/dashboard")
async def dashboard(request: Request, caller: Annotated[Caller, permission("dashboard.view")]) -> dict:
    async def one(sql: str) -> dict | None:
        return await (await caller.db.execute(sql, {"org": caller.org_id})).fetchone()

    async def many(sql: str) -> list[dict]:
        return await (await caller.db.execute(sql, {"org": caller.org_id})).fetchall()

    # A shared collector counts for an organization only once one of its devices reports through it.
    collectors = await many("""
        SELECT c.kind,
               CASE WHEN c.organization_id IS NULL
                    THEN (SELECT max(a.last_event_at) FROM asset_agents a WHERE a.collector_id = c.id)
                    ELSE c.last_event_at END AS last_data_at
          FROM collectors c
         WHERE c.organization_id = %(org)s
            OR EXISTS (SELECT 1 FROM asset_agents a WHERE a.collector_id = c.id)""")
    now = (await one("SELECT now() AS now"))["now"]

    sources = []
    for key, (name, kinds) in SOURCES.items():
        mine = [c for c in collectors if c["kind"] in kinds]
        last = max((c["last_data_at"] for c in mine if c["last_data_at"]), default=None)
        if not mine:
            state = "not_connected"
        elif last is None:
            state = "waiting"
        else:
            state = "receiving" if (now - last).total_seconds() < 900 else "silent"
        sources.append({"key": key, "name": name, "state": state, "last_data_at": last})
    has_data = any(s["last_data_at"] for s in sources)
    endpoint_data = next(s for s in sources if s["key"] == "endpoints")["last_data_at"] is not None

    # A connected agent is not yet a source: only events count as data.
    wazuh = await one("""
        SELECT coalesce(max(last_checked_at) > now() - interval '2 minutes', false) AS ok
          FROM collectors WHERE kind = 'wazuh' AND organization_id IS NULL""")
    devices = await one("""
        SELECT count(*) FILTER (WHERE status = 'active')  AS authorized,
               count(*) FILTER (WHERE status = 'pending') AS pending FROM assets""")
    links = await one("""
        SELECT count(DISTINCT a.id) FILTER (WHERE g.last_seen_at >  now() - interval '5 minutes') AS connected,
               count(DISTINCT a.id) FILTER (WHERE g.last_seen_at <= now() - interval '5 minutes'
                                               OR g.last_seen_at IS NULL) AS disconnected
          FROM assets a JOIN asset_agents g ON g.asset_id = a.id AND g.replaced_at IS NULL
         WHERE a.status = 'active'""")
    alerts = await one("""
        SELECT count(*) AS open, count(*) FILTER (WHERE severity = 'critical') AS critical
          FROM alerts WHERE status IN ('new','investigating') AND NOT is_test""")
    vulnerabilities = await one("""
        SELECT count(*) AS open, count(*) FILTER (WHERE v.known_exploited) AS known_exploited
          FROM asset_vulnerabilities a JOIN vulnerabilities v USING (cve_id) WHERE a.status = 'open'""")
    incidents = await one("""
        SELECT count(*) FILTER (WHERE status <> 'closed') AS open,
               count(*) FILTER (WHERE status = 'closed')  AS closed FROM incidents""")
    risk = await one("""
        SELECT score, factors, computed_at FROM risk_scores WHERE asset_id IS NULL
         ORDER BY computed_at DESC LIMIT 1""")
    recent = await many("""
        SELECT id, title, severity, status, risk_score, last_seen_at FROM alerts
         WHERE NOT is_test ORDER BY last_seen_at DESC LIMIT 10""")
    approvals = await one("""
        SELECT count(*) AS waiting FROM response_actions WHERE status = 'proposed' AND expires_at > now()""")

    try:
        sessions_ok = bool(await request.app.state.sessions.v.ping())
    except Exception:  # any failure means the same to the reader
        sessions_ok = False
    return {
        "generated_at": now,
        "sources": sources,
        "devices": {**devices, **(links if wazuh["ok"] else {"connected": None, "disconnected": None})},
        "alerts": alerts if has_data else None,
        "vulnerabilities": vulnerabilities if endpoint_data else None,
        "incidents": incidents,
        "approvals_waiting": approvals["waiting"],
        "risk": risk,
        "recent_alerts": recent if has_data else None,
        "platform": [
            {"name": "Database", "ok": True},  # this answer came from it
            {"name": "Sessions", "ok": sessions_ok},
            {"name": "Sign-in service", "ok": await request.app.state.oidc.healthy()},
            {"name": "Device connections", "ok": wazuh["ok"]},
        ],
    }


@router.get("/audit")
async def audit(
    caller: Annotated[Caller, permission("audit.view")],
    before: Annotated[int | None, Query(ge=1)] = None,
    size: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[dict]:
    return await (await caller.db.execute(
        """SELECT a.seq, a.occurred_at, a.action, a.object_type, a.object_id, a.detail,
                  u.display_name AS actor, a.actor_user_id
             FROM audit_log a LEFT JOIN users u ON u.id = a.actor_user_id
            WHERE a.organization_id = %s AND a.seq < coalesce(%s, 9223372036854775807)
            ORDER BY a.seq DESC LIMIT %s""", (caller.org_id, before, size),
    )).fetchall()  # fmt: skip


@router.get("/audit/verify")
async def verify(caller: Annotated[Caller, permission("audit.view")]) -> dict:
    row = await (await caller.db.execute("SELECT verify_audit(%s) AS broken_at", (caller.org_id,))).fetchone()
    return {"intact": row["broken_at"] is None, "broken_at": row["broken_at"]}
