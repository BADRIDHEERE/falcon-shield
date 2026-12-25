-- Invitations, sign-in and membership rules.
-- A Keycloak account alone gives nothing. A UCD user exists only after an invitation
-- is accepted, so open registration in Keycloak cannot reach any data.
--
-- Error codes the backend translates for people:
--   UC001 invitation is for another email   UC002 already a member
--   UC003 email belongs to another account  UC004 last administrator
SET ROLE ucd_owner;
SET search_path = ucd;

CREATE TABLE invitations (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid REFERENCES organizations,    -- NULL = Super Administrator
  role_key    text NOT NULL,
  role_scope  text NOT NULL,
  email       text NOT NULL CHECK (email LIKE '%_@_%'),
  token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  invited_by  uuid REFERENCES users,                -- NULL = first setup from the server
  access_until timestamptz,                         -- temporary support access
  reason      text,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_by uuid REFERENCES users,
  revoked_at  timestamptz,
  FOREIGN KEY (role_key, role_scope) REFERENCES roles (key, scope),
  CHECK ((organization_id IS NULL) = (role_scope = 'platform')),
  CHECK (access_until IS NULL OR reason IS NOT NULL),
  CHECK (expires_at <= created_at + interval '7 days')
);
CREATE INDEX ON invitations (organization_id, created_at DESC);

ALTER TABLE invitations ENABLE ROW LEVEL SECURITY;
CREATE POLICY tenant ON invitations TO ucd_api
  USING (organization_id = current_org()) WITH CHECK (organization_id = current_org());
CREATE POLICY platform_all ON invitations TO ucd_platform USING (true) WITH CHECK (true);
CREATE TRIGGER audit AFTER INSERT OR UPDATE ON invitations FOR EACH ROW EXECUTE FUNCTION audit_row();

CREATE FUNCTION is_platform_admin(p_user uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM platform_admins p JOIN users u ON u.id = p.user_id
                  WHERE p.user_id = p_user AND u.status = 'active')
$$;
CREATE FUNCTION platform_has_admin() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM platform_admins)
$$;
CREATE FUNCTION organization_has_admin(p_org uuid, p_except uuid DEFAULT NULL) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM memberships m JOIN users u ON u.id = m.user_id AND u.status = 'active'
                  WHERE m.organization_id = p_org AND m.role_key = 'security_admin'
                    AND m.status = 'active' AND m.expires_at IS NULL
                    AND m.user_id IS DISTINCT FROM p_except)
$$;

-- Runs as the calling role: what may be invited depends on which service asks.
CREATE FUNCTION guard_invitation() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
BEGIN
  IF NEW.invited_by IS DISTINCT FROM current_user_id() THEN
    RAISE EXCEPTION 'cannot invite for someone else' USING ERRCODE = '42501';
  END IF;
  IF NEW.organization_id IS NOT NULL AND current_user = 'ucd_api'
     AND has_permission(NEW.organization_id, NEW.invited_by, 'members.manage') THEN
    RETURN NEW;
  END IF;
  IF current_user = 'ucd_platform' THEN
    IF NEW.organization_id IS NULL AND
       (is_platform_admin(NEW.invited_by) OR (NEW.invited_by IS NULL AND NOT platform_has_admin())) THEN
      RETURN NEW;
    END IF;
    -- A Super Administrator may only start an organization off, never enter a running one.
    IF NEW.organization_id IS NOT NULL AND NEW.role_key = 'security_admin' AND NEW.access_until IS NULL
       AND is_platform_admin(NEW.invited_by) AND NOT organization_has_admin(NEW.organization_id) THEN
      RETURN NEW;
    END IF;
  END IF;
  RAISE EXCEPTION 'not allowed to send this invitation' USING ERRCODE = '42501';
END $$;
CREATE TRIGGER guard BEFORE INSERT ON invitations FOR EACH ROW EXECUTE FUNCTION guard_invitation();

CREATE FUNCTION accept_invitation(p_hash bytea, p_subject uuid, p_email text, p_name text)
RETURNS TABLE (user_id uuid, organization_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
#variable_conflict use_column
DECLARE i invitations; u users;
BEGIN
  SELECT * INTO i FROM invitations v
   WHERE v.token_hash = p_hash AND v.accepted_at IS NULL AND v.revoked_at IS NULL AND v.expires_at > now()
     FOR UPDATE;
  IF NOT FOUND THEN RETURN; END IF;
  IF lower(i.email) <> lower(p_email) THEN
    RAISE EXCEPTION 'invitation is for another email' USING ERRCODE = 'UC001';
  END IF;
  IF i.organization_id IS NOT NULL AND i.role_key = 'security_admin' THEN
    -- Two pending platform invitations must not both be usable.
    PERFORM 1 FROM organizations o WHERE o.id = i.organization_id FOR UPDATE;
    IF is_platform_admin(i.invited_by) AND organization_has_admin(i.organization_id)
       AND NOT has_permission(i.organization_id, i.invited_by, 'members.manage') THEN RETURN; END IF;
  END IF;

  SELECT * INTO u FROM users x WHERE x.keycloak_subject = p_subject;
  IF FOUND AND u.status <> 'active' THEN RETURN; END IF;
  IF NOT FOUND THEN
    BEGIN
      INSERT INTO users (keycloak_subject, email, display_name)
        VALUES (p_subject, lower(p_email), p_name) RETURNING * INTO u;
    EXCEPTION WHEN unique_violation THEN
      RAISE EXCEPTION 'email belongs to another account' USING ERRCODE = 'UC003';
    END;
  END IF;

  PERFORM set_config('ucd.user_id', u.id::text, true),
          set_config('ucd.org_id', coalesce(i.organization_id::text, ''), true);
  IF i.organization_id IS NULL THEN
    INSERT INTO platform_admins (user_id, granted_by) VALUES (u.id, i.invited_by) ON CONFLICT DO NOTHING;
    IF NOT FOUND THEN RAISE EXCEPTION 'already a member' USING ERRCODE = 'UC002'; END IF;
  ELSE
    INSERT INTO memberships AS m (organization_id, user_id, role_key, reason, expires_at)
      VALUES (i.organization_id, u.id, i.role_key, i.reason, i.access_until)
      ON CONFLICT ON CONSTRAINT memberships_pkey DO UPDATE
        SET role_key = EXCLUDED.role_key, status = 'active', reason = EXCLUDED.reason,
            expires_at = EXCLUDED.expires_at
        WHERE m.status = 'revoked' OR m.expires_at <= now();
    IF NOT FOUND THEN RAISE EXCEPTION 'already a member' USING ERRCODE = 'UC002'; END IF;
  END IF;
  UPDATE invitations SET accepted_at = now(), accepted_by = u.id WHERE id = i.id;
  RETURN QUERY SELECT u.id, i.organization_id;
END $$;

-- Finds the UCD user for a verified Keycloak login and records it in every
-- organization the person belongs to, so each auditor sees it.
CREATE FUNCTION sign_in(p_subject uuid, p_name text) RETURNS TABLE (user_id uuid)
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
#variable_conflict use_column
DECLARE u users; org uuid;
BEGIN
  UPDATE users SET display_name = p_name WHERE keycloak_subject = p_subject AND status = 'active'
    RETURNING * INTO u;
  IF NOT FOUND THEN RETURN; END IF;
  PERFORM set_config('ucd.user_id', u.id::text, true);
  FOR org IN SELECT m.organization_id FROM memberships m WHERE m.user_id = u.id AND m.status = 'active'
              ORDER BY 1 LOOP   -- fixed order, so two logins cannot deadlock on the audit chain
    PERFORM set_config('ucd.org_id', org::text, true);
    PERFORM write_audit(org, 'sign_in', 'users', u.id::text, '{}');
  END LOOP;
  PERFORM set_config('ucd.org_id', '', true);
  IF is_platform_admin(u.id) THEN PERFORM write_audit(NULL, 'sign_in', 'users', u.id::text, '{}'); END IF;
  RETURN QUERY SELECT u.id;
END $$;

CREATE FUNCTION guard_membership() RETURNS trigger LANGUAGE plpgsql SET search_path = ucd, pg_temp AS $$
BEGIN
  IF current_user = 'ucd_api' AND
     NOT coalesce(has_permission(NEW.organization_id, current_user_id(), 'members.manage'), false) THEN
    RAISE EXCEPTION 'lacks members.manage' USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER guard BEFORE INSERT OR UPDATE ON memberships FOR EACH ROW EXECUTE FUNCTION guard_membership();
REVOKE INSERT ON memberships FROM ucd_api;   -- joining happens only through an invitation

CREATE FUNCTION keep_last_admin() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
BEGIN
  IF OLD.role_key = 'security_admin' AND OLD.status = 'active' AND OLD.expires_at IS NULL
     AND (NEW.role_key <> 'security_admin' OR NEW.status <> 'active' OR NEW.expires_at IS NOT NULL) THEN
    PERFORM 1 FROM organizations WHERE id = OLD.organization_id FOR UPDATE;
    IF NOT organization_has_admin(OLD.organization_id, OLD.user_id) THEN
      RAISE EXCEPTION 'the last administrator cannot be removed' USING ERRCODE = 'UC004';
    END IF;
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER last_admin BEFORE UPDATE ON memberships FOR EACH ROW EXECUTE FUNCTION keep_last_admin();

CREATE FUNCTION is_my_organization(p_org uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = ucd, pg_temp AS $$
  SELECT EXISTS (SELECT 1 FROM memberships WHERE organization_id = p_org AND user_id = current_user_id()
                  AND status = 'active' AND (expires_at IS NULL OR expires_at > now()))
$$;
CREATE POLICY my_organizations ON organizations FOR SELECT TO ucd_api USING (is_my_organization(id));

REVOKE ALL ON FUNCTION is_platform_admin(uuid), platform_has_admin(), organization_has_admin(uuid,uuid),
  guard_invitation(), accept_invitation(bytea,uuid,text,text), sign_in(uuid,text), guard_membership(),
  keep_last_admin(), is_my_organization(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION is_platform_admin(uuid), is_my_organization(uuid) TO ucd_api, ucd_platform;
GRANT EXECUTE ON FUNCTION platform_has_admin(), organization_has_admin(uuid,uuid) TO ucd_platform;
GRANT EXECUTE ON FUNCTION accept_invitation(bytea,uuid,text,text), sign_in(uuid,text) TO ucd_api;
GRANT SELECT (id, organization_id, role_key, role_scope, email, invited_by, access_until, reason, created_at,
  expires_at, accepted_at, accepted_by, revoked_at) ON invitations TO ucd_api, ucd_platform;
GRANT INSERT, UPDATE (revoked_at) ON invitations TO ucd_api, ucd_platform;

RESET ROLE;
