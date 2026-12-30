# Gate record CL-B1-2 — chainlink deserialisation (1) + sql-construction (7) classes
Verify: KILLED at Verify — pattern false positives. Deserialisation: sole lead is a test function name (orm_test.go:24), no sink. SQL: GraphQL literal in CI action + test execute() calls; no SQL string construction from input in any stored lead.
Gate D: not reached. Gate C: not reached (no candidate). suppression_allowed=false.
