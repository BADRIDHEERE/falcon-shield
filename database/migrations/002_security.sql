-- Tenant isolation, approval rules, audit chain and least-privilege grants.
SET ROLE ucd_owner;
SET search_path = ucd;

-- ---------------------------------------------------------- request context
-- The backend sets these with SET LOCAL at the start of each transaction, from the
-- verified session. If they are missing, tenant tables return no rows.
CREATE FUNCTION current_org() RETURNS uuid LANGUAGE sql STABLE
  RETURN nullif(current_setting('ucd.org_id', true), '')::uuid;
CREATE FUNCTION current_user_id() RETURNS uuid LANGUAGE sql STABLE
  RETURN nullif(current_setting('ucd.user_id', true), '')::uuid;

CREATE FUNCTION has_permission(p_org uuid, p_user uuid, p_permission text)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (
    SELECT 1 FROM memberships m
      JOIN users u ON u.id = m.user_id AND u.status = 'active'
      JOIN organizations o ON o.id = m.organization_id AND o.status = 'active'
      JOIN role_permissions rp ON rp.role_key = m.role_key
     WHERE m.organization_id = p_org AND m.user_id = p_user AND m.status = 'active'
       AND (m.expires_at IS NULL OR m.expires_at > now())
       AND rp.permission_key = p_permission)
$$;

-- ------------------------------------------------------- row level security
-- ucd_owner cannot log in, so ENABLE is enough: every role the services use is
-- subject to these policies.
DO $$
DECLARE t text;
BEGIN
  FOR t IN SELECT c.table_name FROM information_schema.columns c
            WHERE c.table_schema = 'ucd' AND c.column_name = 'organization_id'
              AND c.table_name NOT IN ('memberships','detectors')
  LOOP
    EXECUTE format('ALTER TABLE ucd.%I ENABLE ROW LEVEL SECURITY', t);
    EXECUTE format('CREATE POLICY tenant ON ucd.%I USING (organization_id = ucd.current_org())
                    WITH CHECK (organization_id = ucd.current_org())', t);
  END LOOP;
END $$;

ALTER TABLE organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY own_org ON organizations
  USING (id = current_org()) WITH CHECK (id = current_org());
CREATE POLICY platform_all ON organizations TO ucd_platform USING (true) WITH CHECK (true);

ALTER TABLE memberships ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON memberships
  USING (organization_id = current_org()) WITH CHECK (organization_id = current_org());
CREATE POLICY own_memberships ON memberships FOR SELECT USING (user_id = current_user_id());

CREATE FUNCTION is_member_of_current_org(p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM memberships WHERE organization_id = current_org() AND user_id = p_user)
$$;
ALTER TABLE users ENABLE ROW LEVEL SECURITY;
CREATE POLICY visible_users ON users FOR SELECT
  USING (id = current_user_id() OR is_member_of_current_org(id));
CREATE POLICY platform_all ON users TO ucd_platform USING (true) WITH CHECK (true);

ALTER TABLE detectors ENABLE ROW LEVEL SECURITY;
CREATE POLICY readable ON detectors FOR SELECT
  USING (organization_id IS NULL OR organization_id = current_org());
CREATE POLICY own ON detectors
  USING (organization_id = current_org()) WITH CHECK (organization_id = current_org());
ALTER TABLE detector_versions ENABLE ROW LEVEL SECURITY;
CREATE POLICY readable ON detector_versions FOR SELECT
  USING (EXISTS (SELECT 1 FROM detectors d WHERE d.id = detector_id));
CREATE POLICY own ON detector_versions
  USING (EXISTS (SELECT 1 FROM detectors d WHERE d.id = detector_id AND d.organization_id = current_org()))
  WITH CHECK (EXISTS (SELECT 1 FROM detectors d WHERE d.id = detector_id AND d.organization_id = current_org()));

CREATE POLICY shared_readable ON collectors FOR SELECT TO ucd_api, ucd_respond
  USING (organization_id IS NULL);
CREATE POLICY ingest_all ON collectors TO ucd_ingest USING (true) WITH CHECK (true);
CREATE POLICY platform_all ON collectors TO ucd_platform USING (true) WITH CHECK (true);
CREATE POLICY platform_chain ON audit_log FOR SELECT TO ucd_platform
  USING (organization_id IS NULL);

-- ------------------------------------------------------------- audit chain
CREATE FUNCTION audit_payload(a audit_log) RETURNS bytea LANGUAGE sql STABLE AS $$
  SELECT convert_to(jsonb_build_array(a.chain_id, a.seq, a.organization_id, extract(epoch FROM a.occurred_at),
    a.actor_user_id, a.db_role, a.action, a.object_type, a.object_id, a.detail)::text, 'UTF8')
$$;

CREATE FUNCTION write_audit(p_org uuid, p_action text, p_object_type text,
                            p_object_id text, p_detail jsonb)
RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE r audit_log; head audit_chain_heads;
        c uuid := coalesce(p_org, '00000000-0000-0000-0000-000000000000');
BEGIN
  IF p_org IS DISTINCT FROM current_org() AND session_user <> 'ucd_platform' THEN
    RAISE EXCEPTION 'audit entry for another organization' USING ERRCODE = '42501';
  END IF;
  INSERT INTO audit_chain_heads VALUES (c, 0, sha256(convert_to(c::text, 'UTF8')))
    ON CONFLICT DO NOTHING;
  SELECT * INTO head FROM audit_chain_heads WHERE chain_id = c FOR UPDATE;
  r.chain_id := c;            r.seq := head.last_seq + 1;
  r.organization_id := p_org; r.occurred_at := clock_timestamp();
  r.actor_user_id := current_user_id();
  r.db_role := session_user;  r.action := p_action;
  r.object_type := p_object_type; r.object_id := p_object_id; r.detail := p_detail;
  r.prev_hash := head.last_hash;
  r.hash := sha256(r.prev_hash || audit_payload(r));
  INSERT INTO audit_log SELECT r.*;
  UPDATE audit_chain_heads SET last_seq = r.seq, last_hash = r.hash WHERE chain_id = c;
END $$;

-- Catches edits, gaps and a cut-off tail. Someone who owns the whole server could
-- rebuild both tables, so the latest hash is also copied to write-once storage.
-- Returns the first broken sequence number, or NULL when the chain is intact.
CREATE FUNCTION verify_audit(p_org uuid) RETURNS bigint
LANGUAGE plpgsql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE r audit_log; head audit_chain_heads; expected bigint := 1; prev bytea;
        c uuid := coalesce(p_org, '00000000-0000-0000-0000-000000000000');
BEGIN
  IF p_org IS DISTINCT FROM current_org() AND session_user <> 'ucd_platform' THEN
    RAISE EXCEPTION 'not your organization' USING ERRCODE = '42501';
  END IF;
  prev := sha256(convert_to(c::text, 'UTF8'));
  FOR r IN SELECT * FROM audit_log WHERE chain_id = c ORDER BY seq LOOP
    IF r.seq <> expected OR r.prev_hash <> prev OR r.hash <> sha256(prev || audit_payload(r)) THEN
      RETURN expected;
    END IF;
    prev := r.hash; expected := expected + 1;
  END LOOP;
  SELECT * INTO head FROM audit_chain_heads WHERE chain_id = c;
  IF FOUND AND (head.last_seq <> expected - 1 OR head.last_hash <> prev) THEN RETURN expected; END IF;
  RETURN NULL;
END $$;

-- Sensitive tables are audited by the database, so no code path can skip it.
-- Values that could hold secrets are never copied, only the names of changed columns.
CREATE FUNCTION audit_row() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE n jsonb := to_jsonb(NEW); o jsonb := CASE WHEN TG_OP = 'UPDATE' THEN to_jsonb(OLD) END;
        org uuid; d jsonb;
BEGIN
  org := CASE WHEN TG_TABLE_NAME = 'organizations' THEN (n->>'id')::uuid
              ELSE (n->>'organization_id')::uuid END;
  d := jsonb_strip_nulls(jsonb_build_object(
    'status', n->'status', 'old_status', o->'status', 'role', n->'role_key',
    'action_type', n->'action_type', 'action_id', n->'action_id', 'decision', n->'decision',
    'self_approval', n->'self_approval', 'user_id', n->'user_id',
    'changed', (SELECT jsonb_agg(key ORDER BY key) FROM jsonb_each(n)
                 WHERE o IS NOT NULL AND value IS DISTINCT FROM o->key)));
  PERFORM write_audit(org, lower(TG_OP), TG_TABLE_NAME, coalesce(n->>'id', n->>'user_id'), d);
  RETURN NULL;
END $$;
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['organizations','platform_admins','memberships','api_keys','collectors',
    'assets','enrollment_tokens','protected_targets','response_actions','action_approvals',
    'action_executions','security_policies','alert_verdicts','incidents']
  LOOP
    EXECUTE format('CREATE TRIGGER audit AFTER INSERT OR UPDATE ON ucd.%I
                    FOR EACH ROW EXECUTE FUNCTION ucd.audit_row()', t);
  END LOOP;
END $$;
-- Collector heartbeats are not security decisions; do not audit them.
DROP TRIGGER audit ON collectors;
CREATE TRIGGER audit AFTER INSERT OR UPDATE OF organization_id, kind, name, secret_ref ON collectors
  FOR EACH ROW EXECUTE FUNCTION audit_row();

-- -------------------------------------------------------------- collection
-- Maps an agent to its owner before the tenant context is known.
CREATE FUNCTION resolve_agent(p_collector uuid, p_external_id text)
RETURNS TABLE (organization_id uuid, asset_id uuid, environment environment)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT a.organization_id, a.id, a.environment
    FROM asset_agents g JOIN assets a ON (a.organization_id, a.id) = (g.organization_id, g.asset_id)
    JOIN organizations o ON o.id = a.organization_id AND o.status = 'active'
   WHERE g.collector_id = p_collector AND g.external_agent_id = p_external_id AND a.status = 'active'
$$;

-- Uses a token exactly once. Returns nothing if it is unknown, used, revoked or expired.
CREATE FUNCTION consume_enrollment_token(p_hash bytea)
RETURNS TABLE (organization_id uuid, asset_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
#variable_conflict use_column
DECLARE t enrollment_tokens;
BEGIN
  SELECT * INTO t FROM enrollment_tokens e
   WHERE e.token_hash = p_hash AND e.used_at IS NULL AND e.revoked_at IS NULL AND e.expires_at > now()
     FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('ucd.org_id', t.organization_id::text, true);
  UPDATE enrollment_tokens SET used_at = now() WHERE id = t.id;
  RETURN QUERY SELECT t.organization_id, t.asset_id;
END $$;

-- A tenant row may use a shared collector or detector, or its own, never another's.
CREATE FUNCTION check_shared_reference() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE owner uuid; st detector_status;
BEGIN
  IF TG_TABLE_NAME = 'asset_agents' THEN
    SELECT c.organization_id INTO owner FROM collectors c WHERE c.id = NEW.collector_id;
  ELSE
    SELECT d.organization_id, v.status INTO owner, st
      FROM detector_versions v JOIN detectors d ON d.id = v.detector_id
     WHERE v.id = NEW.detector_version_id;
    IF TG_TABLE_NAME = 'alerts' AND st <> 'active' THEN
      RAISE EXCEPTION 'detector is %, only active detectors may raise alerts', st USING ERRCODE = '23514';
    END IF;
  END IF;
  IF owner IS NOT NULL AND owner <> NEW.organization_id THEN
    RAISE EXCEPTION 'belongs to another organization' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER shared_ref BEFORE INSERT OR UPDATE OF collector_id, organization_id ON asset_agents
  FOR EACH ROW EXECUTE FUNCTION check_shared_reference();
CREATE TRIGGER shared_ref BEFORE INSERT ON alerts
  FOR EACH ROW EXECUTE FUNCTION check_shared_reference();
CREATE TRIGGER shared_ref BEFORE INSERT ON alert_assessments
  FOR EACH ROW EXECUTE FUNCTION check_shared_reference();

-- ------------------------------------------------------------ honest alerts
CREATE FUNCTION mark_test_alert() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
BEGIN
  NEW.is_test := coalesce((SELECT a.environment = 'test' FROM assets a
    WHERE a.organization_id = NEW.organization_id AND a.id = NEW.asset_id), false);
  RETURN NEW;
END $$;
CREATE TRIGGER mark_test BEFORE INSERT ON alerts FOR EACH ROW EXECUTE FUNCTION mark_test_alert();

CREATE FUNCTION require_evidence() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM alert_evidence e
                  WHERE e.organization_id = NEW.organization_id AND e.alert_id = NEW.id) THEN
    RAISE EXCEPTION 'alert % cites no stored event', NEW.id USING ERRCODE = '23514';
  END IF;
  RETURN NULL;
END $$;
CREATE CONSTRAINT TRIGGER evidence_required AFTER INSERT ON alerts
  DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION require_evidence();

-- -------------------------------------------------------- response approval
CREATE FUNCTION is_protected(p_org uuid, p_ip inet, p_asset uuid, p_identity uuid)
RETURNS boolean LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM protected_targets t WHERE t.organization_id = p_org
    AND (t.network && p_ip OR t.asset_id = p_asset OR t.identity_id = p_identity))
$$;

-- Runs as the calling role on purpose: which service is asking decides what is allowed.
CREATE FUNCTION guard_action() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
DECLARE t action_types; undo boolean;
BEGIN
  SELECT * INTO t FROM action_types WHERE key = NEW.action_type;
  undo := EXISTS (SELECT 1 FROM action_types x WHERE x.undo_key = NEW.action_type);

  IF TG_OP = 'INSERT' THEN
    IF current_user = 'ucd_api' AND
       (NEW.requested_by_kind <> 'user' OR NEW.requested_by IS DISTINCT FROM current_user_id()) THEN
      RAISE EXCEPTION 'the API may only request actions as the signed-in user' USING ERRCODE = '42501';
    ELSIF current_user = 'ucd_detect' AND NEW.requested_by_kind = 'user' THEN
      RAISE EXCEPTION 'automation cannot act as a person' USING ERRCODE = '42501';
    END IF;
    IF NEW.requested_by_kind = 'user' AND
       NOT has_permission(NEW.organization_id, NEW.requested_by, 'response.request') THEN
      RAISE EXCEPTION 'requester lacks response.request' USING ERRCODE = '42501';
    END IF;
    IF (t.target = 'ip') <> (NEW.target_ip IS NOT NULL)
       OR (t.target = 'asset') <> (NEW.target_asset_id IS NOT NULL)
       OR (t.target = 'identity') <> (NEW.target_identity_id IS NOT NULL) THEN
      RAISE EXCEPTION 'action % needs exactly one target of type %', t.key, t.target USING ERRCODE = '23514';
    END IF;
    NEW.status := CASE WHEN t.impact = 'low' THEN 'approved' ELSE 'proposed' END;
  ELSE
    IF (to_jsonb(NEW) - '{status,updated_at}'::text[]) <> (to_jsonb(OLD) - '{status,updated_at}'::text[]) THEN
      RAISE EXCEPTION 'an action cannot be changed after it is requested' USING ERRCODE = '42501';
    END IF;
    IF NEW.status = OLD.status THEN RETURN NEW; END IF;
    IF (OLD.status::text || '>' || NEW.status::text) NOT IN (
        'proposed>approved','proposed>rejected','proposed>cancelled','proposed>expired',
        'approved>cancelled','approved>expired','approved>executing',
        'executing>succeeded','executing>failed','succeeded>reverted') THEN
      RAISE EXCEPTION 'illegal step % to %', OLD.status, NEW.status USING ERRCODE = '23514';
    END IF;
    IF NEW.status IN ('approved','rejected') AND current_user <> 'ucd_owner' THEN
      RAISE EXCEPTION 'approval needs a recorded decision' USING ERRCODE = '42501';
    END IF;
    IF NEW.status IN ('executing','succeeded','failed','reverted') AND current_user <> 'ucd_respond' THEN
      RAISE EXCEPTION 'only the response service may execute' USING ERRCODE = '42501';
    END IF;
    IF NEW.status IN ('approved','executing') AND NEW.expires_at <= now() THEN
      RAISE EXCEPTION 'the request has expired' USING ERRCODE = '23514';
    END IF;
    NEW.updated_at := now();
  END IF;

  IF NOT undo AND NEW.status IN ('proposed','approved','executing')
     AND is_protected(NEW.organization_id, NEW.target_ip, NEW.target_asset_id, NEW.target_identity_id) THEN
    RAISE EXCEPTION 'target is on the protected list' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard BEFORE INSERT OR UPDATE ON response_actions
  FOR EACH ROW EXECUTE FUNCTION guard_action();

CREATE FUNCTION decide_action() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE a response_actions;
BEGIN
  SELECT * INTO a FROM response_actions
   WHERE organization_id = NEW.organization_id AND id = NEW.action_id FOR UPDATE;
  IF a.status IS DISTINCT FROM 'proposed' THEN
    RAISE EXCEPTION 'nothing to decide' USING ERRCODE = '23514';
  END IF;
  IF NEW.decided_by IS DISTINCT FROM current_user_id() THEN
    RAISE EXCEPTION 'cannot decide for someone else' USING ERRCODE = '42501';
  END IF;
  IF NOT has_permission(NEW.organization_id, NEW.decided_by, 'response.approve') THEN
    RAISE EXCEPTION 'approver lacks response.approve' USING ERRCODE = '42501';
  END IF;
  IF NEW.mfa_at NOT BETWEEN now() - interval '5 minutes' AND now() + interval '30 seconds' THEN
    RAISE EXCEPTION 'a fresh MFA check is required' USING ERRCODE = '42501';
  END IF;
  NEW.decided_at := now();
  NEW.self_approval := NEW.decision = 'approve' AND a.requested_by IS NOT DISTINCT FROM NEW.decided_by;
  IF NEW.self_approval AND NOT (SELECT allow_self_approval FROM organizations WHERE id = NEW.organization_id) THEN
    RAISE EXCEPTION 'a second person must approve' USING ERRCODE = '42501';
  END IF;
  UPDATE response_actions
     SET status = CASE NEW.decision WHEN 'approve' THEN 'approved' ELSE 'rejected' END::action_status
   WHERE id = a.id;
  RETURN NEW;
END $$;
CREATE TRIGGER decide BEFORE INSERT ON action_approvals
  FOR EACH ROW EXECUTE FUNCTION decide_action();

-- ------------------------------------------------------------------ grants
-- Nobody gets DELETE. Append-only tables get no UPDATE either.
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA ucd FROM PUBLIC;
GRANT USAGE ON SCHEMA ucd TO ucd_api, ucd_platform, ucd_ingest, ucd_detect, ucd_respond;
GRANT EXECUTE ON FUNCTION current_org(), current_user_id(), has_permission(uuid,uuid,text),
  is_member_of_current_org(uuid), is_protected(uuid,inet,uuid,uuid),
  write_audit(uuid,text,text,text,jsonb)
  TO ucd_api, ucd_platform, ucd_ingest, ucd_detect, ucd_respond;
GRANT EXECUTE ON FUNCTION verify_audit(uuid) TO ucd_api, ucd_platform;
GRANT EXECUTE ON FUNCTION resolve_agent(uuid,text) TO ucd_ingest;
GRANT EXECUTE ON FUNCTION consume_enrollment_token(bytea) TO ucd_ingest;
GRANT SELECT ON permissions, roles, role_permissions, action_types, vulnerabilities
  TO ucd_api, ucd_platform, ucd_ingest, ucd_detect, ucd_respond;

GRANT SELECT ON organizations, users, memberships, api_keys, assets, asset_agents,
  enrollment_tokens, identities, detectors, detector_versions, alerts, alert_evidence,
  alert_assessments, alert_verdicts, risk_scores, incidents, incident_alerts, incident_entries,
  protected_targets, response_actions, action_approvals, action_executions, asset_vulnerabilities,
  security_policies, notifications, reports, audit_log TO ucd_api;
GRANT SELECT (id, organization_id, kind, name, version, last_event_at, created_at) ON collectors TO ucd_api;
GRANT INSERT ON memberships, api_keys, assets, enrollment_tokens, detectors, detector_versions,
  alert_verdicts, incidents, incident_alerts, incident_entries, protected_targets,
  response_actions, action_approvals, security_policies, notifications, reports TO ucd_api;
GRANT UPDATE (name, event_retention_days, allow_self_approval) ON organizations TO ucd_api;
GRANT UPDATE (role_key, status, reason, expires_at) ON memberships TO ucd_api;
GRANT UPDATE (revoked_at) ON api_keys, enrollment_tokens TO ucd_api;
GRANT UPDATE (name, status, environment, criticality, attributes, authorized_by, authorized_at) ON assets TO ucd_api;
GRANT UPDATE (status, validation) ON detector_versions TO ucd_api;
GRANT UPDATE (status) ON alerts, response_actions, notifications TO ucd_api;
GRANT UPDATE (title, severity, status, assignee, closed_at) ON incidents TO ucd_api;
GRANT UPDATE (status, accepted_reason) ON asset_vulnerabilities TO ucd_api;
GRANT UPDATE (active) ON security_policies TO ucd_api;

GRANT SELECT, INSERT, UPDATE ON organizations, users, platform_admins TO ucd_platform;
-- No access to memberships: a Super Administrator joins an organization only by invitation.
GRANT SELECT, INSERT, UPDATE ON collectors TO ucd_platform;
GRANT SELECT ON audit_log TO ucd_platform;

GRANT SELECT ON assets, asset_agents TO ucd_ingest;
GRANT INSERT, UPDATE (agent_version, last_seen_at) ON asset_agents TO ucd_ingest;
GRANT SELECT, UPDATE (version, last_event_at) ON collectors TO ucd_ingest;
GRANT SELECT, INSERT, UPDATE ON collector_cursors, vulnerabilities, asset_vulnerabilities, identities TO ucd_ingest;
GRANT INSERT ON ingest_rejections TO ucd_ingest;

GRANT SELECT ON organizations, assets, identities, detectors, detector_versions, alerts, alert_evidence,
  alert_assessments, alert_verdicts, asset_vulnerabilities, incidents, response_actions TO ucd_detect;
GRANT INSERT ON alerts, alert_evidence, alert_assessments, risk_scores, incidents, incident_alerts,
  incident_entries, response_actions, notifications TO ucd_detect;
GRANT UPDATE (last_seen_at, risk_score, severity) ON alerts TO ucd_detect;

GRANT SELECT ON organizations, assets, asset_agents, identities, response_actions, action_approvals,
  collectors TO ucd_respond;
GRANT UPDATE (status) ON response_actions TO ucd_respond;
GRANT INSERT ON action_executions, notifications TO ucd_respond;

RESET ROLE;
