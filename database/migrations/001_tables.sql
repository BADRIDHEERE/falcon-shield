-- Unified Cyber Defense: stage 1 schema (PostgreSQL 18).
-- Raw security events are NOT stored here. They live in OpenSearch; this
-- database holds identity, inventory, decisions and the audit trail.
--
-- Conventions
--   * Every tenant-owned table has organization_id NOT NULL.
--   * Foreign keys between tenant-owned tables include organization_id, so a row
--     can never point at another organization's row, even if the app has a bug.
--   * People are referenced through memberships, which are revoked, never deleted.

CREATE ROLE ucd_owner NOLOGIN;
CREATE ROLE ucd_api      LOGIN;  -- FastAPI request handlers
CREATE ROLE ucd_platform LOGIN;  -- Super Administrator endpoints only
CREATE ROLE ucd_ingest   LOGIN;  -- event collection workers
CREATE ROLE ucd_detect   LOGIN;  -- rules, statistics and AI workers
CREATE ROLE ucd_respond  LOGIN;  -- the only role that may execute actions

CREATE SCHEMA ucd AUTHORIZATION ucd_owner;
SET ROLE ucd_owner;
SET search_path = ucd;

CREATE TYPE severity     AS ENUM ('info','low','medium','high','critical');
CREATE TYPE actor_kind   AS ENUM ('user','rule','ai');
CREATE TYPE asset_kind   AS ENUM (
  'windows','macos','linux','physical_server','virtual_machine','network',
  'web_application','api','database','cloud_account','mobile_device',
  'identity_provider','file_store');
CREATE TYPE asset_status AS ENUM ('pending','active','retired');
CREATE TYPE environment  AS ENUM ('production','test');
CREATE TYPE alert_status AS ENUM ('new','investigating','resolved','dismissed');
CREATE TYPE incident_status AS ENUM
  ('open','investigating','contained','eradicated','recovered','closed');
CREATE TYPE action_status AS ENUM
  ('proposed','approved','rejected','cancelled','expired',
   'executing','succeeded','failed','reverted');
CREATE TYPE detector_status AS ENUM ('draft','shadow','active','retired');

-- ---------------------------------------------------------------- tenancy
CREATE TABLE organizations (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  name        text NOT NULL,
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','suspended')),
  -- Off by default. Only for organizations with a single responder.
  allow_self_approval boolean NOT NULL DEFAULT false,
  event_retention_days int NOT NULL DEFAULT 90 CHECK (event_retention_days BETWEEN 7 AND 3650),
  created_at  timestamptz NOT NULL DEFAULT now()
);

-- Passwords, MFA secrets and passkeys stay in Keycloak and never appear here.
CREATE TABLE users (
  id               uuid PRIMARY KEY DEFAULT uuidv7(),
  keycloak_subject uuid NOT NULL UNIQUE,
  email            text NOT NULL,
  display_name     text NOT NULL,
  status           text NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled')),
  created_at       timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX users_email_key ON users (lower(email));

CREATE TABLE permissions (key text PRIMARY KEY, description text NOT NULL);
CREATE TABLE roles (
  key   text PRIMARY KEY,
  name  text NOT NULL,
  scope text NOT NULL CHECK (scope IN ('platform','organization')),
  UNIQUE (key, scope)
);
CREATE TABLE role_permissions (
  role_key       text REFERENCES roles,
  permission_key text REFERENCES permissions,
  PRIMARY KEY (role_key, permission_key)
);

-- Super Administrators run the platform. This grant gives no access to any
-- organization's security data; that needs an ordinary, visible membership.
CREATE TABLE platform_admins (
  user_id    uuid PRIMARY KEY REFERENCES users,
  granted_by uuid REFERENCES users,
  granted_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE memberships (
  organization_id uuid NOT NULL REFERENCES organizations,
  user_id     uuid NOT NULL REFERENCES users,
  role_key    text NOT NULL,
  role_scope  text NOT NULL DEFAULT 'organization' CHECK (role_scope = 'organization'),
  status      text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
  reason      text,
  expires_at  timestamptz,           -- set for temporary support access
  created_at  timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (organization_id, user_id),
  FOREIGN KEY (role_key, role_scope) REFERENCES roles (key, scope),
  CHECK (expires_at IS NULL OR reason IS NOT NULL)
);
CREATE INDEX ON memberships (user_id);

CREATE TABLE api_keys (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  name        text NOT NULL,
  key_hash    bytea NOT NULL UNIQUE CHECK (length(key_hash) = 32),
  scopes      text[] NOT NULL CHECK (cardinality(scopes) > 0),
  created_by  uuid NOT NULL,
  expires_at  timestamptz NOT NULL,
  revoked_at  timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, created_by) REFERENCES memberships,
  CHECK (expires_at <= created_at + interval '1 year')
);

-- ------------------------------------------------- inventory and collection
-- A collector is a running tool that produces events: a Wazuh deployment, a Zeek
-- or Suricata sensor, a cloud log reader. NULL organization = shared collector.
CREATE TABLE collectors (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid REFERENCES organizations,
  kind        text NOT NULL CHECK (kind IN
                ('wazuh','zeek','suricata','cloud','identity','email','mdm','backup')),
  name        text NOT NULL,
  version     text,
  secret_ref  text,                  -- path in the secrets manager, never a secret
  last_event_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  CHECK (secret_ref IS NULL OR secret_ref LIKE 'kv/%')
);

CREATE TABLE collector_cursors (
  collector_id uuid REFERENCES collectors,
  stream       text,
  position     jsonb NOT NULL,
  updated_at   timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (collector_id, stream)
);

-- Events that could not be tied to a registered device are refused and counted.
CREATE TABLE ingest_rejections (
  id           uuid PRIMARY KEY DEFAULT uuidv7(),
  collector_id uuid NOT NULL REFERENCES collectors,
  external_agent_id text,
  reason       text NOT NULL,
  payload_sha256 bytea NOT NULL,
  seen_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE assets (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  kind        asset_kind NOT NULL,
  name        text NOT NULL,
  status      asset_status NOT NULL DEFAULT 'pending',
  environment environment NOT NULL DEFAULT 'production',
  criticality smallint NOT NULL DEFAULT 3 CHECK (criticality BETWEEN 1 AND 5),
  attributes  jsonb NOT NULL DEFAULT '{}',
  authorized_by uuid,
  authorized_at timestamptz,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, authorized_by) REFERENCES memberships,
  -- Nothing is monitored until a named person has authorized it.
  CHECK (status <> 'active' OR (authorized_by IS NOT NULL AND authorized_at IS NOT NULL))
);
CREATE INDEX ON assets (organization_id, status, kind);

CREATE TABLE asset_agents (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  asset_id    uuid NOT NULL,
  collector_id uuid NOT NULL REFERENCES collectors,
  external_agent_id text NOT NULL,
  agent_version text,
  last_seen_at timestamptz,          -- connected / disconnected is computed from this
  UNIQUE (collector_id, external_agent_id),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id)
);
CREATE INDEX ON asset_agents (organization_id, asset_id);

CREATE TABLE enrollment_tokens (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
  asset_id    uuid NOT NULL,         -- one token enrolls one registered asset
  created_by  uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  expires_at  timestamptz NOT NULL,
  used_at     timestamptz,
  revoked_at  timestamptz,
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id),
  FOREIGN KEY (organization_id, created_by) REFERENCES memberships,
  CHECK (expires_at <= created_at + interval '7 days')
);

-- Accounts being monitored in the customer's systems. Not platform logins.
CREATE TABLE identities (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  provider_asset_id uuid NOT NULL,
  external_id text NOT NULL,
  username    text NOT NULL,
  privileged  boolean NOT NULL DEFAULT false,
  status      text NOT NULL DEFAULT 'enabled' CHECK (status IN ('enabled','disabled')),
  UNIQUE (organization_id, id),
  UNIQUE (organization_id, provider_asset_id, external_id),
  FOREIGN KEY (organization_id, provider_asset_id) REFERENCES assets (organization_id, id)
);

-- --------------------------------------------------------------- detection
-- Rules, statistical baselines and ML models share one lifecycle.
CREATE TABLE detectors (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid REFERENCES organizations,   -- NULL = built in
  key         text NOT NULL,
  kind        text NOT NULL CHECK (kind IN ('rule','statistical','model')),
  UNIQUE NULLS NOT DISTINCT (organization_id, key)
);
CREATE TABLE detector_versions (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  detector_id uuid NOT NULL REFERENCES detectors,
  version     int NOT NULL,
  status      detector_status NOT NULL DEFAULT 'draft',
  definition  jsonb NOT NULL,
  content_sha256 bytea NOT NULL,
  validation  jsonb,                 -- test data set, precision, recall
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (detector_id, version),
  -- Nothing goes live without recorded test results.
  CHECK (status <> 'active' OR validation IS NOT NULL)
);

CREATE TABLE alerts (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  detector_version_id uuid NOT NULL REFERENCES detector_versions,
  asset_id    uuid,
  identity_id uuid,
  title       text NOT NULL,
  severity    severity NOT NULL,
  risk_score  smallint NOT NULL CHECK (risk_score BETWEEN 0 AND 100),
  attack_techniques text[] NOT NULL DEFAULT '{}',   -- MITRE ATT&CK ids
  status      alert_status NOT NULL DEFAULT 'new',
  is_test     boolean NOT NULL DEFAULT false,       -- set by trigger from the asset
  dedup_key   text NOT NULL,
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id),
  FOREIGN KEY (organization_id, identity_id) REFERENCES identities (organization_id, id),
  CHECK (last_seen_at >= first_seen_at)
);
CREATE UNIQUE INDEX alerts_open_dedup ON alerts (organization_id, dedup_key)
  WHERE status IN ('new','investigating');
CREATE INDEX ON alerts (organization_id, status, severity DESC, last_seen_at DESC);

-- Every alert must cite at least one stored event (enforced at commit).
CREATE TABLE alert_evidence (
  organization_id uuid NOT NULL,
  alert_id    uuid NOT NULL,
  event_index text NOT NULL,
  event_id    text NOT NULL,
  event_time  timestamptz NOT NULL,
  event_sha256 bytea NOT NULL CHECK (length(event_sha256) = 32),
  summary     jsonb NOT NULL,        -- key fields, kept after the event expires
  PRIMARY KEY (organization_id, alert_id, event_index, event_id),
  FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id)
);

CREATE TABLE alert_assessments (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  alert_id    uuid NOT NULL,
  detector_version_id uuid NOT NULL REFERENCES detector_versions,
  explanation text NOT NULL,
  factors     jsonb NOT NULL,        -- what raised or lowered the score, by how much
  recommendation text,
  confidence  numeric(4,3) CHECK (confidence BETWEEN 0 AND 1),
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id)
);

-- Analyst decisions. The only labels a model may learn from.
CREATE TABLE alert_verdicts (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  alert_id    uuid NOT NULL,
  verdict     text NOT NULL CHECK (verdict IN ('true_positive','false_positive','benign')),
  reason      text NOT NULL,
  decided_by  uuid NOT NULL,
  approved_for_training boolean NOT NULL DEFAULT false,
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id),
  FOREIGN KEY (organization_id, decided_by) REFERENCES memberships
);

CREATE TABLE risk_scores (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  asset_id    uuid,                  -- NULL = whole organization
  score       smallint NOT NULL CHECK (score BETWEEN 0 AND 100),
  factors     jsonb NOT NULL,
  computed_at timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id)
);
CREATE INDEX ON risk_scores (organization_id, asset_id, computed_at DESC);

-- --------------------------------------------------------------- incidents
CREATE TABLE incidents (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  title       text NOT NULL,
  severity    severity NOT NULL,
  status      incident_status NOT NULL DEFAULT 'open',
  opened_by_kind actor_kind NOT NULL,
  opened_by   uuid,
  assignee    uuid,
  opened_at   timestamptz NOT NULL DEFAULT now(),
  closed_at   timestamptz,
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, opened_by) REFERENCES memberships,
  FOREIGN KEY (organization_id, assignee)  REFERENCES memberships,
  CHECK ((opened_by_kind = 'user') = (opened_by IS NOT NULL)),
  CHECK ((status = 'closed') = (closed_at IS NOT NULL))
);
CREATE TABLE incident_alerts (
  organization_id uuid NOT NULL,
  incident_id uuid NOT NULL,
  alert_id    uuid NOT NULL,
  PRIMARY KEY (organization_id, incident_id, alert_id),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id),
  FOREIGN KEY (organization_id, alert_id)    REFERENCES alerts (organization_id, id)
);
CREATE TABLE incident_entries (      -- investigation timeline, append only
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  incident_id uuid NOT NULL,
  author_kind actor_kind NOT NULL,
  author_id   uuid,
  body        text NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id),
  FOREIGN KEY (organization_id, author_id) REFERENCES memberships,
  CHECK ((author_kind = 'user') = (author_id IS NOT NULL))
);

-- ---------------------------------------------------------------- response
CREATE TABLE action_types (
  key        text PRIMARY KEY,
  name       text NOT NULL,
  impact     text NOT NULL CHECK (impact IN ('low','high')),
  target     text NOT NULL CHECK (target IN ('none','ip','asset','identity')),
  undo_key   text REFERENCES action_types
);

-- Things the platform must never cut off: its own servers, domain controllers,
-- gateways, emergency accounts.
CREATE TABLE protected_targets (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  network     cidr,
  asset_id    uuid,
  identity_id uuid,
  reason      text NOT NULL,
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id),
  FOREIGN KEY (organization_id, identity_id) REFERENCES identities (organization_id, id),
  CHECK (num_nonnulls(network, asset_id, identity_id) = 1)
);

CREATE TABLE response_actions (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  action_type text NOT NULL REFERENCES action_types,
  incident_id uuid,
  alert_id    uuid,
  target_ip       inet,
  target_asset_id uuid,
  target_identity_id uuid,
  requested_by_kind actor_kind NOT NULL,
  requested_by uuid,
  rationale   text NOT NULL,
  status      action_status NOT NULL DEFAULT 'proposed',
  expires_at  timestamptz NOT NULL DEFAULT now() + interval '1 hour',
  created_at  timestamptz NOT NULL DEFAULT now(),
  updated_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, id),
  FOREIGN KEY (organization_id, incident_id) REFERENCES incidents (organization_id, id),
  FOREIGN KEY (organization_id, alert_id)    REFERENCES alerts (organization_id, id),
  FOREIGN KEY (organization_id, target_asset_id) REFERENCES assets (organization_id, id),
  FOREIGN KEY (organization_id, target_identity_id) REFERENCES identities (organization_id, id),
  FOREIGN KEY (organization_id, requested_by) REFERENCES memberships,
  CHECK ((requested_by_kind = 'user') = (requested_by IS NOT NULL)),
  CHECK (expires_at <= created_at + interval '24 hours')
);
CREATE INDEX ON response_actions (organization_id, status, created_at DESC);

CREATE TABLE action_approvals (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  action_id   uuid NOT NULL,
  decision    text NOT NULL CHECK (decision IN ('approve','reject')),
  decided_by  uuid NOT NULL,
  reason      text NOT NULL CHECK (length(trim(reason)) > 0),
  mfa_at      timestamptz NOT NULL,  -- when the approver last passed MFA
  self_approval boolean NOT NULL DEFAULT false,     -- set by trigger
  decided_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, action_id),
  FOREIGN KEY (organization_id, action_id) REFERENCES response_actions (organization_id, id),
  FOREIGN KEY (organization_id, decided_by) REFERENCES memberships
);

CREATE TABLE action_executions (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  action_id   uuid NOT NULL,
  connector   text NOT NULL,
  outcome     text NOT NULL CHECK (outcome IN ('started','confirmed','failed')),
  detail      jsonb NOT NULL,        -- the connector's real answer, secrets removed
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, action_id) REFERENCES response_actions (organization_id, id)
);

-- --------------------------------------- vulnerabilities, policy, reporting
CREATE TABLE vulnerabilities (       -- public CVE facts, shared by everyone
  cve_id      text PRIMARY KEY CHECK (cve_id ~ '^CVE-[0-9]{4}-[0-9]{4,}$'),
  summary     text NOT NULL,
  cvss        numeric(3,1) CHECK (cvss BETWEEN 0 AND 10),
  known_exploited boolean NOT NULL DEFAULT false,
  updated_at  timestamptz NOT NULL DEFAULT now()
);
CREATE TABLE asset_vulnerabilities (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  asset_id    uuid NOT NULL,
  cve_id      text NOT NULL REFERENCES vulnerabilities,
  package     text NOT NULL,
  installed_version text NOT NULL,
  fixed_version text,
  status      text NOT NULL DEFAULT 'open' CHECK (status IN ('open','fixed','accepted')),
  accepted_reason text,
  first_seen_at timestamptz NOT NULL,
  last_seen_at  timestamptz NOT NULL,
  UNIQUE (organization_id, asset_id, cve_id, package),
  FOREIGN KEY (organization_id, asset_id) REFERENCES assets (organization_id, id),
  CHECK (status <> 'accepted' OR accepted_reason IS NOT NULL)
);
CREATE INDEX ON asset_vulnerabilities (organization_id, status, cve_id);

CREATE TABLE security_policies (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL REFERENCES organizations,
  name        text NOT NULL,
  version     int NOT NULL,
  settings    jsonb NOT NULL,
  active      boolean NOT NULL DEFAULT false,
  created_by  uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  UNIQUE (organization_id, name, version),
  FOREIGN KEY (organization_id, created_by) REFERENCES memberships
);
CREATE UNIQUE INDEX one_active_policy ON security_policies (organization_id, name) WHERE active;

CREATE TABLE notifications (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  user_id     uuid NOT NULL,
  alert_id    uuid,
  action_id   uuid,
  channel     text NOT NULL CHECK (channel IN ('in_app','email','webhook')),
  status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','sent','failed','read')),
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, user_id) REFERENCES memberships,
  FOREIGN KEY (organization_id, alert_id) REFERENCES alerts (organization_id, id),
  FOREIGN KEY (organization_id, action_id) REFERENCES response_actions (organization_id, id)
);
CREATE TABLE reports (
  id          uuid PRIMARY KEY DEFAULT uuidv7(),
  organization_id uuid NOT NULL,
  kind        text NOT NULL,
  parameters  jsonb NOT NULL,
  status      text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','ready','failed')),
  storage_key text,
  sha256      bytea,
  requested_by uuid NOT NULL,
  created_at  timestamptz NOT NULL DEFAULT now(),
  FOREIGN KEY (organization_id, requested_by) REFERENCES memberships
);

-- ------------------------------------------------------------------- audit
-- One hash chain per organization; the all-zero id is the platform's own chain.
CREATE TABLE audit_chain_heads (
  chain_id uuid PRIMARY KEY,
  last_seq bigint NOT NULL,
  last_hash bytea NOT NULL
);
CREATE TABLE audit_log (
  chain_id    uuid NOT NULL,
  seq         bigint NOT NULL,
  organization_id uuid REFERENCES organizations,
  occurred_at timestamptz NOT NULL,
  actor_user_id uuid REFERENCES users,
  db_role     text NOT NULL,
  action      text NOT NULL,
  object_type text NOT NULL,
  object_id   text,
  detail      jsonb NOT NULL,
  prev_hash   bytea NOT NULL,
  hash        bytea NOT NULL,
  PRIMARY KEY (chain_id, seq)
);
CREATE INDEX ON audit_log (organization_id, occurred_at DESC);

RESET ROLE;
