# Known-vuln map — ruby — 2026-12-30 (blocked-set analysis completion, group 2)

Repo in scope: ruby/ruby — pinned HEAD (GitHub API, 2026-12-30): `01b99842a907236d81c09fb829d9cb8da91cd8cc`.
Bounty status: Pays bounty (programme-level); code asset row eligible_for_bounty=false in inventory — paid status of a code finding is programme-discretion, flagged.
Sources: banked P1 OSV pull in cycles/asset-coverage/candidates-code/ruby/ (+ cycles/ruby/ for defectdojo), fresh OSV query 2026-12-30, disclosed corpus at hackerone-disclosed-corpus-2026-12-30/.
OSV: Banked OSV RubyGems query: 0 IDs. Fresh OSV RubyGems 'ruby' query 2026-12-30: {} — that query's result only, NOT 'no known vulns': Ruby's CVE corpus lives in ruby-lang.org advisories / CVE IDs visible throughout the disclosed set below.
Disclosed corpus: 73 feed rows (coverage.csv: 73).
UNRESOLVED: GitHub Advisory repo-scoped API — rate-limited pack-wide in prior lanes; no NON-DUPLICATE verdict in this pack rests on it.

Disclosed-corpus classes (73 reports) that form the duplicate reference set, sampled: ReDoS — IPAddr #1485717, Psych #1487889, Time.rfc2822 #1485501, URI RFC3986 parser #1444501, REXML resource consumption #2666849; Deserialisation — XMLRPC does not limit deserialisable classes #1189419; Code injection — RDoc .rdoc_options #1187477, rdoc #1161691; CRLF/header injection — Net::HTTP #1718757, #1168205, CGI::Cookie #1204977; OS command injection — lib/un.rb #1158824; FTP PASV trust #1145454; IMAP StartTLS stripping CVE-2016-0772 #1178562; RDoc stored XSS CVE-2013-0256 #1977168 et al.

The disclosed corpus is a lower bound: programmes disclose selectively, so absence of a match is not proof of non-duplication.
suppression_allowed=false
