# P1 — pf.jwk symmetric keys shipped in PingFederate bounty profile
Location: profiles/pingfederate/instance/server/default/data/pf.jwk (9 kty=oct entries; key values NOT reproduced in this record).
Gate D: no map match (no advisory names this repo). PASS (not a duplicate).
Gate C: KILLED — classification. The repo's sole purpose is a pre-configured LOCAL bug-bounty sandbox profile for PingFederate (programme instruction: "Only assets available here are in scope"). Static demo signing keys in a deliberately distributed test profile protect no production system; an operator deploying this profile verbatim to production would be misusing a bounty fixture. This is an engineering/hardening observation (profiles should ship placeholder/rotate-on-boot keys), NOT a CONFIRMED security issue in the programme's intended deployment. Per pipeline law #11 it is labelled, never submitted as security.
Outcome: settled kill, suppression_allowed=false.
