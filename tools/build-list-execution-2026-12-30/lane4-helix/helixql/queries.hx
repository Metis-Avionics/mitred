// B10 coupling queries — HelixQL (classic .hx) expression.
// See schema.hx header: these were NOT the executed form under CLI
// 3.10.1; executed equivalents are in ../run_helix_queries.py and the
// Cypher in ../helixql/queries.cypher (which DID execute, embedded).
// Betweenness has no HelixQL traversal expression here at all — in the
// executed run it came from the engine's NativeGraph.betweenness_centrality
// analytic, not from a query-language construct. That gap is a finding.

// Q-reach: stages reachable from scope (dependency closure forward)
QUERY ScopeClosure() =>
    start <- N<Stage>::{name: "scope"}
    closure <- start::Out<Precedes>
    RETURN closure

// Q-closure-report: everything report depends on (reverse closure)
QUERY ReportDependencies() =>
    start <- N<Stage>::{name: "report"}
    deps <- start::In<Precedes>
    RETURN deps

// Q-counts: rule evaluations for one repo (grouping by status is done
// by the caller — HelixQL returns the eval records, no GROUP BY seen)
QUERY RepoRuleEvals(repo_name: String) =>
    repo <- N<Repo>::{name: repo_name}
    evals <- repo::Out<Evaluated>
    RETURN evals

// Q-spof-step: direct successors of a stage (SPOF testing needs node
// removal + path search, which HelixQL expresses only as repeated
// traversal steps; the executed run used NativeGraph.induced_subgraph
// + shortest_path instead)
QUERY StageSuccessors(stage_name: String) =>
    s <- N<Stage>::{name: stage_name}
    succ <- s::Out<Precedes>
    RETURN succ
