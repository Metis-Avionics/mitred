-- L6 Postgres authority: generation CAS + quarantine. Tenant-scoped PK.
CREATE TABLE IF NOT EXISTS l6_authority (
  tenant_id  text NOT NULL,
  key        text NOT NULL,
  value_hash text NOT NULL CHECK (value_hash ~ '^[0-9a-f]{64}$'),
  generation bigint NOT NULL CHECK (generation >= 1),
  vector     jsonb NOT NULL DEFAULT '{}'::jsonb,
  origin     text NOT NULL,
  event_id   text NOT NULL,
  PRIMARY KEY (tenant_id, key)
);
CREATE TABLE IF NOT EXISTS l6_applied_events (
  tenant_id text NOT NULL, event_id text NOT NULL, key text NOT NULL,
  PRIMARY KEY (tenant_id, event_id)
);
CREATE TABLE IF NOT EXISTS l6_quarantine (
  tenant_id text NOT NULL, event_id text NOT NULL, key text NOT NULL,
  PRIMARY KEY (tenant_id, event_id),
  l5_value_hash text NOT NULL, l6_value_hash text NOT NULL,
  l6_generation bigint NOT NULL, reason text NOT NULL,
  quarantined_at timestamptz NOT NULL DEFAULT now()
);
-- CAS apply (expected_generation > 0): 1 row = applied, 0 rows = stale/conflict.
-- UPDATE l6_authority SET value_hash=$3, generation=generation+1, vector=$4,
--   origin=$5, event_id=$6
-- WHERE tenant_id=$1 AND key=$2 AND generation=$expected;
-- CAS insert (expected_generation = 0):
-- INSERT INTO l6_authority VALUES (...) ON CONFLICT (tenant_id,key) DO NOTHING;
