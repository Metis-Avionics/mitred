\set ON_ERROR_STOP on
-- seed gen=2 (L6 advanced during partition)
INSERT INTO l6_authority VALUES ('t1','k1',repeat('a',64),2,'{"l6":2}','l6','e-l6');
-- CAS insert new key expected 0 -> 1 row
INSERT INTO l6_authority VALUES ('t1','k2',repeat('b',64),1,'{"l5":1}','l5','e2')
  ON CONFLICT (tenant_id,key) DO NOTHING RETURNING 'insert-k2' AS step, generation;
-- stale CAS expected 1 against gen 2 -> 0 rows (refused)
UPDATE l6_authority SET value_hash=repeat('c',64), generation=generation+1
 WHERE tenant_id='t1' AND key='k1' AND generation=1 RETURNING 'stale-should-not-appear';
SELECT 'after-stale' AS step, value_hash = repeat('a',64) AS l6_stands, generation FROM l6_authority WHERE tenant_id='t1' AND key='k1';
-- correct CAS expected 2 -> 1 row, gen 3
UPDATE l6_authority SET value_hash=repeat('d',64), generation=generation+1, vector='{"l6":2,"l5":1}', event_id='e3'
 WHERE tenant_id='t1' AND key='k1' AND generation=2 RETURNING 'cas-ok' AS step, generation;
-- quarantine losing concurrent write, idempotent on replay
INSERT INTO l6_quarantine VALUES ('e-l5','t1','k1',repeat('e',64),repeat('d',64),3,'concurrent vectors')
  ON CONFLICT (event_id) DO NOTHING;
INSERT INTO l6_quarantine VALUES ('e-l5','t1','k1',repeat('e',64),repeat('d',64),3,'concurrent vectors')
  ON CONFLICT (event_id) DO NOTHING;
SELECT 'quarantine-count' AS step, count(*) FROM l6_quarantine WHERE tenant_id='t1';
-- tenant isolation: same key other tenant independent
INSERT INTO l6_authority VALUES ('t2','k1',repeat('f',64),1,'{"l5":1}','l5','e-t2');
SELECT 'tenants' AS step, tenant_id, generation FROM l6_authority WHERE key='k1' ORDER BY tenant_id;
