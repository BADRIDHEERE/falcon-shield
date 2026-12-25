"""Proves the rules the design relies on. Needs an empty PostgreSQL 18 server:

    UCD_TEST_DSN="host=/tmp port=5432 user=postgres" pytest database/tests

The DSN must be a superuser on a throwaway server: the tests create and drop a database.
"""
import hashlib
import os
import pathlib
import uuid

import psycopg
import pytest
from psycopg import errors

DSN = os.environ["UCD_TEST_DSN"]
MIGRATIONS = pathlib.Path(__file__).parent.parent / "migrations"
DB = "ucd_test"
SERVICES = ["ucd_api", "ucd_platform", "ucd_ingest", "ucd_detect", "ucd_respond"]
DENIED = errors.InsufficientPrivilege
INVALID = errors.CheckViolation
SHA = hashlib.sha256(b"event").digest()


@pytest.fixture(scope="session", autouse=True)
def database():
    with psycopg.connect(DSN, autocommit=True) as c:
        for name in (DB, "ucd_backend_test"):  # the roles are shared by the whole server
            c.execute(f"DROP DATABASE IF EXISTS {name} WITH (FORCE)")
        for role in SERVICES + ["ucd_owner"]:
            c.execute(f"DROP ROLE IF EXISTS {role}")
        c.execute(f"CREATE DATABASE {DB}")
    with psycopg.connect(DSN, dbname=DB) as c:
        for f in sorted(MIGRATIONS.glob("*.sql")):
            c.execute(f.read_text())
    yield


def su(sql, args=None, org=""):
    with psycopg.connect(DSN, dbname=DB) as c:
        c.execute("SET search_path = ucd")
        c.execute("SELECT set_config('ucd.org_id', %s, true)", (str(org),))
        cur = c.execute(sql, args)
        return cur.fetchall() if cur.description else cur.rowcount


class As:
    """One transaction as a service role, with the context the backend would set."""

    def __init__(self, role, org=None, user=None):
        self.role, self.org, self.user = role, org, user

    def __enter__(self):
        self.c = psycopg.connect(DSN, dbname=DB, user=self.role)
        self.c.execute("SET search_path = ucd")
        self.c.execute("SELECT set_config('ucd.org_id', %s, true), set_config('ucd.user_id', %s, true)",
                       (str(self.org or ""), str(self.user or "")))
        return self.c

    def __exit__(self, exc, *_):
        try:
            self.c.rollback() if exc else self.c.commit()
        finally:
            self.c.close()


def user(email=None):
    return su("INSERT INTO users (keycloak_subject,email,display_name) VALUES (%s,%s,'U') RETURNING id",
              (uuid.uuid4(), email or uuid.uuid4().hex + "@example.test"))[0][0]


class Org:
    def __init__(self):
        with As("ucd_platform") as c:
            self.id = c.execute("INSERT INTO organizations (slug,name) VALUES (%s,'Org') RETURNING id",
                                ("o" + uuid.uuid4().hex[:12],)).fetchone()[0]
        self.admin, self.responder = self.member("security_admin"), self.member("responder")
        self.analyst, self.viewer = self.member("analyst"), self.member("read_only")
        self.asset = self.add_asset()

    def member(self, role):
        uid = user()
        su("INSERT INTO memberships (organization_id,user_id,role_key) VALUES (%s,%s,%s)",
           (self.id, uid, role), org=self.id)
        return uid

    def add_asset(self, env="production"):
        with As("ucd_api", self.id, self.admin) as c:
            asset = c.execute("INSERT INTO assets (organization_id,kind,name,environment) "
                              "VALUES (%s,'linux','host',%s) RETURNING id", (self.id, env)).fetchone()[0]
            c.execute("UPDATE assets SET status='active', authorized_by=%s, authorized_at=now() WHERE id=%s",
                      (self.admin, asset))
            return asset

    def token(self, asset=None, user=None, lasts="1 hour"):
        name = uuid.uuid4().hex
        with As("ucd_api", self.id, user or self.admin) as c:
            c.execute("INSERT INTO enrollment_tokens (organization_id,token_hash,asset_id,created_by,expires_at) "
                      "VALUES (%s,%s,%s,%s,now()+%s::interval)",
                      (self.id, hashlib.sha256(name.encode()).digest(), asset or self.asset, user or self.admin, lasts))
        return name

    def request(self, type_="isolate_endpoint", user=None, role="ucd_api", kind="user", ip=None, asset="own"):
        user = user or self.analyst
        asset = (self.asset if asset == "own" else asset) if ip is None else None
        with As(role, self.id, user if role == "ucd_api" else None) as c:
            return c.execute(
                "INSERT INTO response_actions (organization_id,action_type,target_asset_id,target_ip,"
                "requested_by_kind,requested_by,rationale) VALUES (%s,%s,%s,%s,%s,%s,'r') RETURNING id",
                (self.id, type_, asset, ip, kind, user if kind == "user" else None)).fetchone()[0]

    def decide(self, action, user, decision="approve", mfa="0 seconds", role="ucd_api"):
        with As(role, self.id, user) as c:
            c.execute("INSERT INTO action_approvals (organization_id,action_id,decision,decided_by,reason,mfa_at) "
                      "VALUES (%s,%s,%s,%s,'checked',now() - %s::interval)",
                      (self.id, action, decision, user, mfa))

    def step(self, action, status, role="ucd_respond"):
        with As(role, self.id) as c:
            c.execute("UPDATE response_actions SET status=%s WHERE id=%s", (status, action))

    def status(self, action):
        return su("SELECT status::text FROM response_actions WHERE id=%s", (action,))[0][0]

    def alert(self, detector, evidence=True, asset=None):
        with As("ucd_detect", self.id) as c:
            aid = c.execute(
                "INSERT INTO alerts (organization_id,detector_version_id,asset_id,title,severity,risk_score,"
                "dedup_key,first_seen_at,last_seen_at) VALUES (%s,%s,%s,'t','high',70,%s,now(),now()) RETURNING id",
                (self.id, detector, asset or self.asset, uuid.uuid4().hex)).fetchone()[0]
            if evidence:
                c.execute("INSERT INTO alert_evidence VALUES (%s,%s,'events','e1',now(),%s,'{}')",
                          (self.id, aid, SHA))
        return aid


def detector(org=None, status="active"):
    d = su("INSERT INTO detectors (organization_id,key,kind) VALUES (%s,%s,'rule') RETURNING id",
           (org, uuid.uuid4().hex))[0][0]
    return su("INSERT INTO detector_versions (detector_id,version,status,definition,content_sha256,validation) "
              "VALUES (%s,1,%s,'{}',%s,'{}') RETURNING id", (d, status, SHA))[0][0]


@pytest.fixture
def a():
    return Org()


@pytest.fixture
def b():
    return Org()


# ---- structure ------------------------------------------------------------
def test_every_tenant_table_has_row_security():
    assert su("""SELECT c.relname FROM pg_class c JOIN pg_attribute t ON t.attrelid=c.oid
                 WHERE c.relnamespace='ucd'::regnamespace AND c.relkind='r'
                   AND t.attname='organization_id' AND NOT c.relrowsecurity""") == []


def test_foreign_keys_between_tenant_tables_carry_the_organization():
    assert su("""
      WITH tenant AS (SELECT attrelid, attnum FROM pg_attribute WHERE attname='organization_id'
                      AND attnotnull AND attrelid IN (SELECT oid FROM pg_class
                      WHERE relnamespace='ucd'::regnamespace AND relkind='r'))
      SELECT k.conrelid::regclass, k.conname FROM pg_constraint k
        JOIN tenant s ON s.attrelid=k.conrelid JOIN tenant t ON t.attrelid=k.confrelid
       WHERE k.contype='f' AND NOT (s.attnum = ANY(k.conkey) AND t.attnum = ANY(k.confkey))""") == []


def test_no_service_can_bypass_or_delete():
    assert su("SELECT rolname FROM pg_roles WHERE rolname LIKE 'ucd_%%' AND (rolsuper OR rolbypassrls)", ()) == []
    assert su("""SELECT grantee, table_name FROM information_schema.role_table_grants
                 WHERE table_schema='ucd' AND grantee <> 'ucd_owner'
                   AND privilege_type IN ('DELETE','TRUNCATE')""") == []


# ---- tenant isolation -----------------------------------------------------
def test_reads_stay_inside_the_organization(a, b):
    with As("ucd_api", a.id, a.admin) as c:
        assert c.execute("SELECT DISTINCT organization_id FROM assets").fetchall() == [(a.id,)]
        assert c.execute("SELECT id FROM organizations").fetchall() == [(a.id,)]
        assert c.execute("SELECT count(*) FROM users WHERE id=%s", (b.admin,)).fetchone() == (0,)


def test_no_context_means_no_rows(a):
    with As("ucd_api") as c:
        assert c.execute("SELECT count(*) FROM assets").fetchone() == (0,)


def test_cannot_write_into_another_organization(a, b):
    with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
        c.execute("INSERT INTO assets (organization_id,kind,name) VALUES (%s,'linux','x')", (b.id,))


def test_cannot_target_another_organizations_device(a, b):
    with pytest.raises(errors.ForeignKeyViolation):
        a.request(asset=b.asset)


def test_super_admin_role_cannot_read_security_data(a):
    for table in ("alerts", "assets", "incidents", "response_actions", "memberships"):
        with pytest.raises(DENIED), As("ucd_platform", a.id) as c:
            c.execute(f"SELECT * FROM {table}")


# ---- device registration --------------------------------------------------
COLLECTOR = "SELECT id FROM collectors WHERE kind='wazuh' AND organization_id IS NULL ORDER BY created_at LIMIT 1"


def sync(name, number, enrolled="now()", seen="now()"):
    """What the collection service does for one agent it found in Wazuh."""
    with As("ucd_ingest") as c:
        return c.execute(f"SELECT sync_agent(({COLLECTOR}),%s,%s,date_trunc('second',{enrolled}),'v5','{{}}',{seen})",
                         (number, hashlib.sha256(name.encode()).digest())).fetchone()[0]


def owner(number):
    with As("ucd_ingest") as c:
        return [r[0] for r in c.execute(f"SELECT asset_id FROM resolve_agent(({COLLECTOR}),%s)", (number,)).fetchall()]


def joined(number):
    at = su("SELECT enrolled_at FROM asset_agents WHERE external_agent_id=%s", (number,))[0][0]
    return f"'{at.isoformat()}'::timestamptz"


@pytest.fixture
def number():
    return uuid.uuid4().hex


def test_device_starts_unauthorized_and_needs_a_named_authorizer(a):
    for extra in ("'active',NULL,NULL", f"'active','{a.admin}',now()", f"'pending','{a.admin}',now()"):
        with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
            c.execute("INSERT INTO assets (organization_id,kind,name,status,authorized_by,authorized_at) "
                      f"VALUES (%s,'linux','x',{extra})", (a.id,))
    with As("ucd_api", a.id, a.admin) as c:
        x = c.execute("INSERT INTO assets (organization_id,kind,name) VALUES (%s,'linux','x') RETURNING id",
                      (a.id,)).fetchone()[0]
    for by in (None, a.analyst):
        with pytest.raises((DENIED, INVALID)), As("ucd_api", a.id, a.admin) as c:
            c.execute("UPDATE assets SET status='active', authorized_by=%s, authorized_at=now() WHERE id=%s", (by, x))


def test_only_administrators_manage_devices(a):
    for person in (a.analyst, a.responder, a.viewer, None):
        with pytest.raises(DENIED), As("ucd_api", a.id, person) as c:
            c.execute("INSERT INTO assets (organization_id,kind,name) VALUES (%s,'linux','x')", (a.id,))
        with pytest.raises(DENIED), As("ucd_api", a.id, person) as c:
            c.execute("UPDATE assets SET status='retired' WHERE id=%s", (a.asset,))
    with pytest.raises(DENIED):
        a.token(user=a.analyst)


def test_authorization_is_final_history(a):
    with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE assets SET authorized_at=now()-interval '1 year' WHERE id=%s", (a.asset,))
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE assets SET status='retired' WHERE id=%s", (a.asset,))
    with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE assets SET status='active' WHERE id=%s", (a.asset,))


def test_no_code_for_a_device_that_is_not_authorized(a):
    with As("ucd_api", a.id, a.admin) as c:
        x = c.execute("INSERT INTO assets (organization_id,kind,name) VALUES (%s,'linux','x') RETURNING id",
                      (a.id,)).fetchone()[0]
    with pytest.raises(DENIED):
        a.token(asset=x)


def test_code_links_one_agent_once(a, number):
    name = a.token()
    assert sync(name, number) == "linked"
    assert owner(number) == [a.asset]
    assert sync(name, uuid.uuid4().hex) == "unknown"
    with As("ucd_api", a.id, a.admin) as c:
        assert c.execute("SELECT count(*) FROM audit_log WHERE action='device_connected' AND object_id=%s",
                         (str(a.asset),)).fetchone() == (1,)


def test_unknown_agent_is_refused_and_counted_once(number):
    for _ in range(2):
        assert sync("stranger", number) == "unknown"
    assert owner(number) == []
    assert su("SELECT count(*) FROM ingest_rejections WHERE external_agent_id=%s", (number,)) == [(1,)]


def test_code_must_be_valid_when_the_device_joined(a, number):
    assert sync(a.token(), number, enrolled="now()+interval '2 hours'") == "unknown"
    assert sync(a.token(), number, enrolled="now()-interval '1 day'") == "unknown"
    name = a.token()
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE enrollment_tokens SET revoked_at=now()")
    assert sync(name, number) == "unknown"


def test_known_agent_is_only_updated(a, number):
    name = a.token()
    assert sync(name, number) == "linked"
    enrolled = joined(number)
    assert sync(name, number, enrolled, "now()+interval '1 year'") == "known"
    assert su("SELECT last_seen_at <= now() FROM asset_agents WHERE external_agent_id=%s", (number,)) == [(True,)]


def test_retired_device_loses_its_agent(a, number):
    name = a.token()
    sync(name, number)
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE assets SET status='retired' WHERE id=%s", (a.asset,))
    assert owner(number) == []
    enrolled = joined(number)
    assert sync(name, number, enrolled) == "remove"


def test_reinstalled_device_replaces_its_old_agent(a, number):
    old = uuid.uuid4().hex
    first = a.token()
    sync(first, old)
    assert sync(a.token(), number) == "linked"
    assert owner(number) == [a.asset] and owner(old) == []
    enrolled = joined(old)
    assert sync(first, old, enrolled) == "remove"


def test_reused_agent_number_does_not_reach_the_old_device(a, b, number):
    sync(a.token(), number)
    assert sync("stranger", number, "now()+interval '1 minute'") == "unknown"
    assert owner(number) == []
    assert sync(b.token(), number, "now()+interval '2 minutes'") == "linked"
    assert owner(number) == [b.asset]


def test_collection_service_cannot_link_without_a_code(a):
    with pytest.raises(DENIED), As("ucd_ingest", a.id) as c:
        c.execute(f"INSERT INTO asset_agents (organization_id,asset_id,collector_id,external_agent_id) "
                  f"VALUES (%s,%s,({COLLECTOR}),'001')", (a.id, a.asset))


# ---- honest alerts --------------------------------------------------------
def test_alert_without_evidence_is_refused(a):
    with pytest.raises(INVALID):
        a.alert(detector(), evidence=False)
    a.alert(detector())


def test_only_active_detectors_raise_alerts(a):
    with pytest.raises(INVALID):
        a.alert(detector(status="shadow"))


def test_cannot_use_another_organizations_detector(a, b):
    with pytest.raises(DENIED):
        a.alert(detector(org=b.id))


def test_lab_devices_mark_their_alerts_as_test(a):
    aid = a.alert(detector(), asset=a.add_asset("test"))
    assert su("SELECT is_test FROM alerts WHERE id=%s", (aid,)) == [(True,)]


def test_api_cannot_create_alerts(a):
    with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
        c.execute("INSERT INTO alerts (organization_id) VALUES (%s)", (a.id,))


# ---- approvals ------------------------------------------------------------
def test_full_approval_path(a):
    x = a.request()
    assert a.status(x) == "proposed"
    with pytest.raises(INVALID):
        a.step(x, "executing")
    a.decide(x, a.responder)
    a.step(x, "executing")
    a.step(x, "succeeded")
    assert a.status(x) == "succeeded"


def test_ai_can_propose_but_never_approve(a):
    x = a.request(role="ucd_detect", kind="ai")
    assert a.status(x) == "proposed"
    with pytest.raises(DENIED):
        a.decide(x, a.responder, role="ucd_detect")
    with pytest.raises(DENIED):
        a.step(x, "approved", role="ucd_detect")


def test_ai_cannot_pose_as_a_person(a):
    with pytest.raises(DENIED):
        a.request(role="ucd_detect", kind="user")


def test_requester_cannot_approve_own_request(a):
    x = a.request(user=a.responder)
    with pytest.raises(DENIED):
        a.decide(x, a.responder)


def test_self_approval_is_opt_in_and_flagged(a):
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE organizations SET allow_self_approval=true")
    x = a.request(user=a.responder)
    a.decide(x, a.responder)
    assert su("SELECT self_approval FROM action_approvals WHERE action_id=%s", (x,)) == [(True,)]


def test_approver_needs_permission_and_fresh_mfa(a):
    x = a.request()
    with pytest.raises(DENIED):
        a.decide(x, a.viewer)
    with pytest.raises(DENIED):
        a.decide(x, a.responder, mfa="10 minutes")


def test_expired_membership_loses_permission(a):
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE memberships SET reason='support', expires_at=now()-interval '1 minute' "
                  "WHERE user_id=%s", (a.responder,))
    with pytest.raises(DENIED):
        a.decide(a.request(), a.responder)


def test_api_cannot_approve_or_execute_directly(a):
    x = a.request()
    for status in ("approved", "executing"):
        with pytest.raises((DENIED, INVALID)):
            a.step(x, status, role="ucd_api")


def test_expired_request_cannot_run(a):
    with As("ucd_api", a.id, a.analyst) as c:
        x = c.execute("INSERT INTO response_actions (organization_id,action_type,target_asset_id,requested_by_kind,"
                      "requested_by,rationale,expires_at) VALUES (%s,'isolate_endpoint',%s,'user',%s,'r',"
                      "now()-interval '1 second') RETURNING id", (a.id, a.asset, a.analyst)).fetchone()[0]
    with pytest.raises(INVALID):
        a.decide(x, a.responder)


def test_request_cannot_be_retargeted(a):
    other = a.add_asset()
    x = a.request()
    with pytest.raises(DENIED), As("ucd_api", a.id, a.analyst) as c:
        c.execute("UPDATE response_actions SET target_asset_id=%s WHERE id=%s", (other, x))


def test_protected_targets_are_refused(a):
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("INSERT INTO protected_targets (organization_id,network,reason) VALUES (%s,'10.0.0.0/24','core')", (a.id,))
        c.execute("INSERT INTO protected_targets (organization_id,asset_id,reason) VALUES (%s,%s,'dc')", (a.id, a.asset))
    with pytest.raises(DENIED):
        a.request("block_ip", ip="10.0.0.7")
    with pytest.raises(DENIED):
        a.request("block_ip", ip="10.0.0.0/8")  # a wider block that would swallow it
    with pytest.raises(DENIED):
        a.request()
    a.request("block_ip", ip="203.0.113.9")


def test_target_protected_after_approval_is_still_refused(a):
    x = a.request()
    a.decide(x, a.responder)
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("INSERT INTO protected_targets (organization_id,asset_id,reason) VALUES (%s,%s,'dc')", (a.id, a.asset))
    with pytest.raises(DENIED):
        a.step(x, "executing")


# ---- audit ----------------------------------------------------------------
def verify(org):
    with As("ucd_api", org.id, org.admin) as c:
        return c.execute("SELECT verify_audit(%s)", (org.id,)).fetchone()[0]


def test_approval_is_audited_with_actor(a):
    x = a.request()
    a.decide(x, a.responder)
    assert su("SELECT actor_user_id, db_role FROM audit_log WHERE object_type='action_approvals' "
              "AND detail->>'action_id'=%s", (str(x),)) == [(a.responder, "ucd_api")]


def test_services_cannot_change_audit(a):
    for sql in ("UPDATE audit_log SET action='x'", "DELETE FROM audit_log",
                "INSERT INTO audit_log SELECT * FROM audit_log"):
        with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
            c.execute(sql)


@pytest.mark.parametrize("tamper", [
    "UPDATE audit_log SET action='nothing' WHERE chain_id=%s AND seq=3",
    "DELETE FROM audit_log WHERE chain_id=%s AND seq=3",
    "DELETE FROM audit_log a WHERE chain_id=%s AND seq=(SELECT max(seq) FROM audit_log WHERE chain_id=a.chain_id)",
])
def test_tampering_is_detected_even_by_a_superuser(a, tamper):
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("SELECT write_audit(%s,'login','session',NULL,'{}')", (a.id,))
    a.request()
    assert verify(a) is None
    assert su(tamper, (a.id,)) == 1
    assert verify(a) is not None


def test_shared_collectors_are_visible_but_other_tenants_collectors_are_not(a, b):
    with As("ucd_platform") as c:
        q = "INSERT INTO collectors (kind,name,organization_id) VALUES ('zeek','s',%s) RETURNING id"
        shared, theirs = (c.execute(q, (o,)).fetchone()[0] for o in (None, b.id))
    with As("ucd_api", a.id, a.admin) as c:
        seen = {r[0] for r in c.execute("SELECT id FROM collectors")}
    assert shared in seen and theirs not in seen


def test_secret_columns_never_reach_audit_or_api(a):
    assert su("SELECT count(*) FROM audit_log WHERE detail::text ~ 'token_hash\":|secret_ref\":'") == [(0,)]
    with pytest.raises(DENIED), As("ucd_api", a.id, a.admin) as c:
        c.execute("SELECT secret_ref FROM collectors")


# ---- invitations and membership -------------------------------------------
def invite(org, by, role="analyst", email="new@example.test", db="ucd_api", scope="organization", ctx=True, until=None):
    token = os.urandom(32)
    with As(db, org if ctx else None, by) as c:
        c.execute("INSERT INTO invitations (organization_id,role_key,role_scope,email,token_hash,invited_by,"
                  "expires_at,access_until,reason) VALUES (%s,%s,%s,%s,%s,%s,now()+interval '1 day',%s,%s)",
                  (org, role, scope, email, hashlib.sha256(token).digest(), by, until, "help" if until else None))
    return token


def accept(token, email="new@example.test", subject=None):
    with As("ucd_api") as c:
        return c.execute("SELECT * FROM accept_invitation(%s,%s,%s,'New')",
                         (hashlib.sha256(token).digest(), subject or uuid.uuid4(), email)).fetchall()


@pytest.fixture
def root():
    uid = user()
    su("INSERT INTO platform_admins (user_id) VALUES (%s)", (uid,))
    return uid


def role_of(org, uid):
    return su("SELECT role_key,status FROM memberships WHERE organization_id=%s AND user_id=%s", (org, uid))


def test_invitation_creates_one_membership_and_works_once(a):
    mail = uuid.uuid4().hex + "@example.test"
    t = invite(a.id, a.admin, email=mail)
    [(uid, org)] = accept(t, mail.upper())
    assert org == a.id and role_of(a.id, uid) == [("analyst", "active")]
    assert accept(t, mail) == []
    assert su("SELECT count(*) FROM audit_log WHERE organization_id=%s AND object_type='memberships' "
              "AND actor_user_id=%s", (a.id, uid)) == [(1,)]


def test_invitation_for_someone_else_is_refused(a):
    with pytest.raises(psycopg.Error) as e:
        accept(invite(a.id, a.admin, email="right@example.test"), "wrong@example.test")
    assert e.value.sqlstate == "UC001"


def test_only_member_managers_invite(a, b):
    for uid in (a.analyst, a.responder, a.viewer, b.admin):
        with pytest.raises(DENIED):
            invite(a.id, uid)


def test_organization_admin_cannot_create_a_super_admin(a):
    with pytest.raises(psycopg.Error):
        invite(a.id, a.admin, role="super_admin", scope="platform")
    with pytest.raises(DENIED):
        invite(None, a.admin, role="super_admin", scope="platform", ctx=False)


def test_super_admin_invites_only_the_first_admin(a, root):
    with As("ucd_platform", user=root) as c:
        empty = c.execute("INSERT INTO organizations (slug,name) VALUES (%s,'E') RETURNING id",
                          ("e" + uuid.uuid4().hex[:12],)).fetchone()[0]
    with pytest.raises(DENIED):
        invite(empty, root, role="analyst", db="ucd_platform", ctx=False)
    mail = uuid.uuid4().hex + "@example.test"
    accept(invite(empty, root, role="security_admin", email=mail, db="ucd_platform", ctx=False), mail)
    with pytest.raises(DENIED):  # it now has an administrator, who decides from here on
        invite(empty, root, role="security_admin", db="ucd_platform", ctx=False)
    with pytest.raises(DENIED):
        invite(a.id, root, role="security_admin", db="ucd_platform", ctx=False)


def test_last_administrator_cannot_be_removed(a):
    for change in ("status='revoked'", "role_key='analyst'", "expires_at=now()+interval '1 day', reason='x'"):
        with pytest.raises(psycopg.Error) as e, As("ucd_api", a.id, a.admin) as c:
            c.execute(f"UPDATE memberships SET {change} WHERE user_id=%s", (a.admin,))
        assert e.value.sqlstate == "UC004"
    a.member("security_admin")
    with As("ucd_api", a.id, a.admin) as c:
        c.execute("UPDATE memberships SET status='revoked' WHERE user_id=%s", (a.admin,))


def test_members_cannot_change_roles_without_permission(a):
    with pytest.raises(DENIED), As("ucd_api", a.id, a.analyst) as c:
        c.execute("UPDATE memberships SET role_key='security_admin' WHERE user_id=%s", (a.analyst,))


def test_sign_in_is_recorded_for_each_organization(a):
    sub = su("SELECT keycloak_subject FROM users WHERE id=%s", (a.analyst,))[0][0]
    with As("ucd_api") as c:
        assert c.execute("SELECT user_id FROM sign_in(%s,'New name')", (sub,)).fetchall() == [(a.analyst,)]
        assert c.execute("SELECT * FROM sign_in(%s,'x')", (uuid.uuid4(),)).fetchall() == []
    assert su("SELECT count(*) FROM audit_log WHERE organization_id=%s AND action='sign_in'", (a.id,)) == [(1,)]
    assert verify(a) is None


def test_user_sees_only_own_organizations(a, b):
    with As("ucd_api", None, a.analyst) as c:
        assert c.execute("SELECT id FROM organizations").fetchall() == [(a.id,)]
        assert c.execute("SELECT organization_id FROM memberships").fetchall() == [(a.id,)]
