// B10 insights graph — HelixQL (classic .hx) schema.
// HONESTY NOTE (observed 2026-12-30): Helix CLI 3.10.1 (installed via the
// official install script) scaffolds NO .hx files — `helix init local`
// writes helix.toml + examples/request.json only, and current HelixDB
// queries are SDK operation trees / Cypher against POST /v2/query.
// This .hx pair is the v2-style HelixQL expression of the same model,
// filed for the Kali route if a v2 toolchain is used. The queries that
// were EXECUTED in this lane are the Python-SDK equivalents in
// ../run_helix_queries.py (DSL traversals, embedded Cypher, and the
// engine's NativeGraph analytics). Do not cite this file as executed.

N::Repo {
    key: String,
    name: String
}

N::Stage {
    key: String,
    name: String
}

N::Rule {
    key: String,
    name: String,
    evidence_stage: String
}

N::Record {
    key: String,
    kind: String,
    repo: String,
    stage: String,
    rule: String,
    status: String,
    content_hash: String
}

E::HasRecord {
    From: Repo,
    To: Record
}

E::AtStage {
    From: Record,
    To: Stage
}

E::Precedes {
    From: Stage,
    To: Stage
}

E::Evaluated {
    From: Repo,
    To: Record
}

E::HasStatus {
    From: Record,
    To: Rule,
    Properties: {
        status: String
    }
}

E::EvidenceFrom {
    From: Rule,
    To: Stage
}

E::HasGold {
    From: Repo,
    To: Record
}
