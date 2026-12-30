# Certificate addendum — scalability evidence as certificate input

Date: 2026-12-30. Source pack: `scalability-all-repos-2026-12-30` (this directory's parent pack).

Finding: the org-baseline spec (`spec/org-baseline.spec.toml` in
`policy-complexity-poweroften-release-2026-12-30/`) contains no rule consuming
benchmark, load or throughput evidence (verified by grep over the spec:
no scal*/bench/perf/load/throughput rule ids or keywords). Therefore the
scalability programme's evidence changes no certificate position.

Certificate status after binding this evidence (unchanged, per repo):
mitred REFUSED · theSix REFUSED · theDAF REFUSED · directus-rs REFUSED ·
theLiGI REFUSED · economic-prv REFUSED · theMQL REFUSED (UNPROVABLE, no clone) ·
seven REFUSED (UNPROVABLE, no clone) · Metis-Avionics REFUSED (UNPROVABLE, no clone).

This addendum binds the scalability pack's evidence hashes into the
certificate record at the next mv-3 re-verification run. Recommended spec
amendment (Leo's decision, not applied): add rule `sc-1` — a current,
scope-labelled capacity statement (measured, or OWED with exact command)
must exist per repo for certification.
