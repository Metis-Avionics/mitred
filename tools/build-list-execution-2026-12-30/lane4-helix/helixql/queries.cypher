-- B10 Q3 — EXECUTED verbatim against embedded HelixDB 0.5.0 via
-- Client.cypher() on 2026-12-30. Raw output: ../outputs/q3_rule_status_counts.json
MATCH (r:Repo)-[:EVALUATED]->(e:Record)-[s:HAS_STATUS]->(ru:Rule)
RETURN r.name AS repo, s.status AS status, count(*) AS n
ORDER BY repo, status
