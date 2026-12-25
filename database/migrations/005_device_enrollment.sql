-- Device registration.
--   1. An administrator registers a device (pending).
--   2. An administrator confirms the organization may monitor it (active).
--   3. UCD hands out a one-time code. The Wazuh agent on the device uses it to join.
--   4. The collection service links the new Wazuh agent to the registered device.
--
-- An agent proves which device it is with a random name that only the holder of the
-- code knows. UCD keeps the SHA-256 of that name in enrollment_tokens.token_hash.
SET ROLE ucd_owner;
SET search_path = ucd;

INSERT INTO collectors (kind, name) VALUES ('wazuh', 'Built-in Wazuh');
-- Last time the collection service got an answer from the tool. NULL = never.
ALTER TABLE collectors ADD COLUMN last_checked_at timestamptz;
GRANT SELECT (last_checked_at) ON collectors TO ucd_api;
GRANT UPDATE (last_checked_at) ON collectors TO ucd_ingest;

ALTER TABLE asset_agents
  ADD COLUMN system        jsonb NOT NULL DEFAULT '{}',  -- what the agent says about itself
  ADD COLUMN enrolled_at   timestamptz,
  ADD COLUMN replaced_at   timestamptz,                  -- the device enrolled again
  ADD COLUMN last_event_at timestamptz;                  -- a heartbeat is not an event
-- Wazuh may give the number of a removed agent to a new one, so only current numbers are unique.
ALTER TABLE asset_agents DROP CONSTRAINT asset_agents_collector_id_external_agent_id_key;
CREATE UNIQUE INDEX one_device_per_agent ON asset_agents (collector_id, external_agent_id) WHERE replaced_at IS NULL;
CREATE UNIQUE INDEX one_agent_per_device ON asset_agents (asset_id, collector_id) WHERE replaced_at IS NULL;
GRANT UPDATE (last_event_at) ON asset_agents TO ucd_ingest;
-- Linking goes only through sync_agent, which checks the code.
REVOKE INSERT ON asset_agents FROM ucd_ingest;
DROP FUNCTION consume_enrollment_token(bytea);

ALTER TABLE enrollment_tokens ADD COLUMN external_id text;  -- the code's id in Wazuh, to cancel it there

-- What only the database can guarantee, whatever the backend does.
CREATE FUNCTION guard_asset() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
BEGIN
  IF current_user <> 'ucd_api' THEN RETURN NEW; END IF;
  IF NOT coalesce(has_permission(NEW.organization_id, current_user_id(), 'assets.manage'), false) THEN
    RAISE EXCEPTION 'lacks assets.manage' USING ERRCODE = '42501';
  END IF;
  IF TG_OP = 'INSERT' THEN
    IF NEW.status <> 'pending' OR NEW.authorized_by IS NOT NULL THEN
      RAISE EXCEPTION 'a device starts as pending' USING ERRCODE = '42501';
    END IF;
  ELSIF OLD.status = 'retired' OR (NEW.status = 'pending' AND OLD.status <> 'pending') THEN
    RAISE EXCEPTION 'a retired device stays retired' USING ERRCODE = '42501';
  ELSIF NEW.status = 'active' AND OLD.status = 'pending' THEN
    IF NEW.authorized_by IS DISTINCT FROM current_user_id() THEN
      RAISE EXCEPTION 'cannot authorize for someone else' USING ERRCODE = '42501';
    END IF;
    NEW.authorized_at := now();
  ELSIF (NEW.authorized_by, NEW.authorized_at) IS DISTINCT FROM (OLD.authorized_by, OLD.authorized_at) THEN
    RAISE EXCEPTION 'the authorization cannot be rewritten' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard BEFORE INSERT OR UPDATE ON assets FOR EACH ROW EXECUTE FUNCTION guard_asset();

CREATE FUNCTION guard_enrollment() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
BEGIN
  IF current_user <> 'ucd_api' THEN RETURN NEW; END IF;
  IF NEW.created_by IS DISTINCT FROM current_user_id()
     OR NOT coalesce(has_permission(NEW.organization_id, current_user_id(), 'assets.manage'), false) THEN
    RAISE EXCEPTION 'lacks assets.manage' USING ERRCODE = '42501';
  END IF;
  -- Locks the device, so it cannot be retired while a code is being made for it.
  PERFORM 1 FROM assets WHERE id = NEW.asset_id AND status = 'active' FOR UPDATE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'the device is not authorized' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard BEFORE INSERT ON enrollment_tokens FOR EACH ROW EXECUTE FUNCTION guard_enrollment();

-- The collection service calls this for every agent Wazuh knows. Returns:
--   linked   a new agent used a valid code and now belongs to its device
--   known    an agent that was linked before; its last contact is updated
--   remove   the device was retired or enrolled again; this agent must go
--   unknown  no valid code matches; it stays unlinked and its data is refused
CREATE FUNCTION sync_agent(p_collector uuid, p_external_id text, p_name_hash bytea, p_enrolled_at timestamptz,
                           p_version text, p_system jsonb, p_last_seen_at timestamptz) RETURNS text
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
DECLARE g asset_agents; t enrollment_tokens; st asset_status;
BEGIN
  -- The same number with another joining date is another agent. It must not speak for the old device.
  UPDATE asset_agents SET replaced_at = now() WHERE collector_id = p_collector
     AND external_agent_id = p_external_id AND replaced_at IS NULL AND enrolled_at IS DISTINCT FROM p_enrolled_at;
  SELECT * INTO g FROM asset_agents WHERE collector_id = p_collector AND external_agent_id = p_external_id
     AND enrolled_at = p_enrolled_at ORDER BY replaced_at DESC NULLS FIRST LIMIT 1;
  IF FOUND THEN
    SELECT status INTO st FROM assets WHERE id = g.asset_id;
    IF st = 'retired' OR g.replaced_at IS NOT NULL THEN RETURN 'remove'; END IF;
    UPDATE asset_agents SET agent_version = p_version, system = p_system,
           last_seen_at = greatest(last_seen_at, least(p_last_seen_at, now())) WHERE id = g.id;
    RETURN 'known';
  END IF;

  SELECT * INTO t FROM enrollment_tokens e
   WHERE e.token_hash = p_name_hash AND e.used_at IS NULL AND e.revoked_at IS NULL
     -- Judged by when the device joined, so a pause of this service costs nobody their code.
     AND p_enrolled_at BETWEEN e.created_at - interval '1 minute' AND e.expires_at
     FOR UPDATE;
  IF FOUND THEN
    PERFORM set_config('ucd.org_id', t.organization_id::text, true);
    PERFORM 1 FROM assets WHERE id = t.asset_id AND status = 'active' FOR UPDATE;
  END IF;
  IF NOT FOUND THEN
    INSERT INTO ingest_rejections (collector_id, external_agent_id, reason, payload_sha256)
      SELECT p_collector, p_external_id, 'agent without a valid code', p_name_hash
       WHERE NOT EXISTS (SELECT 1 FROM ingest_rejections WHERE collector_id = p_collector
                            AND external_agent_id = p_external_id AND payload_sha256 = p_name_hash);
    RETURN 'unknown';
  END IF;
  UPDATE enrollment_tokens SET used_at = p_enrolled_at WHERE id = t.id;
  UPDATE asset_agents SET replaced_at = now()
   WHERE asset_id = t.asset_id AND collector_id = p_collector AND replaced_at IS NULL;
  INSERT INTO asset_agents (organization_id, asset_id, collector_id, external_agent_id, agent_version, system,
                            enrolled_at, last_seen_at)
    VALUES (t.organization_id, t.asset_id, p_collector, p_external_id, p_version, p_system,
            p_enrolled_at, least(p_last_seen_at, now()));
  PERFORM write_audit(t.organization_id, 'device_connected', 'assets', t.asset_id::text,
                      jsonb_build_object('agent_id', p_external_id));
  RETURN 'linked';
END $$;

-- An agent that was replaced no longer speaks for the device.
CREATE OR REPLACE FUNCTION resolve_agent(p_collector uuid, p_external_id text)
RETURNS TABLE (organization_id uuid, asset_id uuid, environment environment)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT a.organization_id, a.id, a.environment
    FROM asset_agents g JOIN assets a ON (a.organization_id, a.id) = (g.organization_id, g.asset_id)
    JOIN organizations o ON o.id = a.organization_id AND o.status = 'active'
   WHERE g.collector_id = p_collector AND g.external_agent_id = p_external_id AND a.status = 'active'
     AND g.replaced_at IS NULL
$$;

REVOKE ALL ON FUNCTION guard_asset(), guard_enrollment(),
  sync_agent(uuid,text,bytea,timestamptz,text,jsonb,timestamptz) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION sync_agent(uuid,text,bytea,timestamptz,text,jsonb,timestamptz) TO ucd_ingest;

RESET ROLE;
