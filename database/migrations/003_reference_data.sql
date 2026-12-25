-- Roles, permissions and the action catalogue. No sample alerts, devices or events.
SET ROLE ucd_owner;
SET search_path = ucd;

INSERT INTO roles VALUES
  ('super_admin','Super Administrator','platform'),
  ('security_admin','Security Administrator','organization'),
  ('analyst','Security Analyst','organization'),
  ('responder','Incident Responder','organization'),
  ('auditor','Auditor','organization'),
  ('read_only','Read-Only User','organization');

INSERT INTO permissions VALUES
  ('platform.manage','Create and suspend organizations, manage collectors'),
  ('dashboard.view','See dashboard, devices, alerts and incidents'),
  ('events.search','Search raw events'),
  ('members.manage','Add, change and revoke members'),
  ('assets.manage','Register, authorize and retire devices'),
  ('integrations.manage','Connect outside tools and create API keys'),
  ('policy.manage','Change security policies, protected list and detectors'),
  ('alerts.triage','Change alert status and record verdicts'),
  ('incidents.manage','Open, assign and update incidents'),
  ('response.request','Ask for a response action'),
  ('response.approve','Approve or reject a high-impact action'),
  ('reports.create','Generate reports'),
  ('audit.view','Read and verify the audit log');

INSERT INTO role_permissions
SELECT r, unnest(p) FROM (VALUES
  ('super_admin',    ARRAY['platform.manage']),
  ('security_admin', ARRAY['dashboard.view','events.search','members.manage','assets.manage',
      'integrations.manage','policy.manage','alerts.triage','incidents.manage',
      'response.request','response.approve','reports.create','audit.view']),
  ('analyst',        ARRAY['dashboard.view','events.search','alerts.triage','incidents.manage',
      'response.request','reports.create']),
  ('responder',      ARRAY['dashboard.view','events.search','alerts.triage','incidents.manage',
      'response.request','response.approve','reports.create']),
  ('auditor',        ARRAY['dashboard.view','reports.create','audit.view']),
  ('read_only',      ARRAY['dashboard.view'])
) v(r, p);

INSERT INTO action_types VALUES
  ('unblock_ip','Remove an IP address block','high','ip',NULL),
  ('release_endpoint','Reconnect an isolated endpoint','high','asset',NULL),
  ('enable_account','Re-enable an account','high','identity',NULL),
  ('notify_admins','Notify security administrators','low','none',NULL),
  ('block_ip','Block an IP address','high','ip','unblock_ip'),
  ('isolate_endpoint','Isolate an endpoint','high','asset','release_endpoint'),
  ('disable_account','Disable an account','high','identity','enable_account');

RESET ROLE;
