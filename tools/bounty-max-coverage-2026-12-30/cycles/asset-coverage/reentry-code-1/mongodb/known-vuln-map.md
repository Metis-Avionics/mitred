# Known-vulnerability map — MongoDB (handle: mongodb) — reentry-code-1, 2026-12-30

P1 pull BEFORE enumeration. Sources queried 2026-12-30 (browser search): GitHub release/security notes for mongo-csharp-driver, mongo-c-driver, mongo-go-driver, mongo-python-driver changelogs; GHSA for mongodb-mcp-server. Counts: C# driver 3.13.0 notes list 11 CVEs + 3.12.x list 2 more; C driver 2.5.x lists ≥12 CVEs; Go driver lists ≥3 CVEs; PyMongo 4.20.x lists ≥5 CVEs; MCP server 1 GHSA. This is a sample from release notes, not an exhaustive OSV pull — Gate D for Server Core and Evergreen is **UNRESOLVED**.

| ID | Component | Class |
|---|---|---|
| CVE-2026-159017 / GHSA-8rgp-3933-3hp2 | mongodb-mcp-server >=3.0.0 <3.6.0, HTTP transport | Missing authz, CWE-639: clients share export store, read other clients' exports. Fixed 3.6.0 |
| CVE-2026-114646, -114644, -114654, -114652, -114651, -114653, -114643, -114650, -114648, -114647 | mongo-csharp-driver, fixed 3.13.0 | BSON injection / DoS / CSFLE bypass cluster |
| CVE-2026-81530, CVE-2026-81529 | mongo-csharp-driver, 3.12.x patch | KMS key exposure in settings string; connection-option injection in URL builder |
| CVE-2026-135224, -135222, -135134, -129939, -120954, -120955, -120956, -120684, -120678, -114645, -106438, -106437, -106431 | mongo-c-driver / libbson / libmongoc, 2.5.x | OCSP validation, credential selection, malformed-reply memory safety, URI redaction, BSON bounds |
| CVE-2026-81521 | mongo-go-driver Client.BulkWrite | DB name containing '.' interpreted as different namespace |
| CVE-2026-107325 / CVE-2026-107324 | mongo-go-driver bson.Raw(Array).Validate | panic on malformed declared lengths |
| CVE-2026-149921, -135898, -135146, -129927, -129926 | mongo-python-driver (PyMongo) 4.20.x | GridFS filename type confusion, BSON decoder OOB read, OCSP hardening, error-message sanitisation, credential validation |

Steering: BSON length/bounds validation in sibling drivers (Rust, Node, Java, Ruby, PHP) is the adjacent-variant lane — **not enumerated** (execution_blocked, no clones).
Scope notes: Swift driver explicitly OUT of scope. Only github.com/mongodb org repos are bounty-eligible; kingfisher explicitly out of scope.
