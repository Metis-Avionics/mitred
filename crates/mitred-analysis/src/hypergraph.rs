//! AST hypergraph core: syn-based extraction, hyperedges for
//! multi-party interactions, coupling ranking with baselines.
//!
//! Formulas are pre-registered in
//! `docs/hypergraph-coupling-stress-preregistration.md` and must not
//! be tuned against stress outcomes.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use syn::visit::Visit;

/// Kind of multi-party interaction a hyperedge represents.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum HyperedgeKind {
    SharedState,
    AuthSpan,
    SharedType,
    CommonCallee,
    ImportGroup,
    /// Modules joined through a shared generic (polymorphic)
    /// function: definers + callers of the same generic fn name.
    /// Round-five lane B (Leo 2026-12-19, compiler-optimisation
    /// dual-use lens): simultaneously an attack-coupling fact and
    /// a monomorphization-cost fact. Extracted into
    /// `Hypergraph::polymorphic_edges`, NOT counted in the
    /// pre-registered H2/H3 scores — including it in a formula
    /// needs a new pre-registered revision, not a silent change.
    PolymorphicFunction,
}

impl HyperedgeKind {
    /// Pre-registered weight.
    pub fn weight(self) -> f64 {
        match self {
            HyperedgeKind::SharedState | HyperedgeKind::AuthSpan => 3.0,
            HyperedgeKind::SharedType => 2.0,
            HyperedgeKind::CommonCallee
            | HyperedgeKind::ImportGroup
            | HyperedgeKind::PolymorphicFunction => 1.0,
        }
    }
}

/// One hyperedge: a set of modules in one interaction.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Hyperedge {
    pub kind: HyperedgeKind,
    /// Interaction name (type, callee, state bearer, or module).
    pub name: String,
    /// Participating module paths, sorted.
    pub modules: Vec<String>,
}

/// Per-module coupling scores: hypergraph plus ablation baselines.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CouplingScore {
    pub path: String,
    /// Round-two formula H2 (bare names, linear size).
    pub hypergraph: f64,
    /// Round-three formula H3 (name-resolved, size-decayed),
    /// pre-registered in
    /// `docs/hypergraph-coupling-stress-round3-preregistration.md`.
    #[serde(default)]
    pub hypergraph_resolved: f64,
    pub pairwise_degree: u32,
    pub loc: u32,
    pub fan_in: u32,
    pub fan_out: u32,
}

/// Per-module polymorphism profile (AST-counted, round-five
/// lane B): where generic/dyn polymorphism actually lives, for
/// monomorphised-domain decisions. Counts are syn-AST sites,
/// not grep hits (`impl Trait` grep counts impl blocks).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ModulePolymorphism {
    pub path: String,
    /// `fn` definitions with type/const generic parameters or
    /// `impl Trait` arguments (each is a monomorphization site).
    pub generic_fn_defs: u32,
    /// Generic struct/enum/trait/type definitions.
    pub generic_type_defs: u32,
    /// `impl Trait` type sites anywhere in the module.
    pub impl_trait_sites: u32,
    /// `dyn Trait` type sites anywhere in the module.
    pub dyn_trait_sites: u32,
    /// Names of generic functions defined here, sorted.
    pub polymorphic_fns: Vec<String>,
}

/// Extracted hypergraph over a set of Rust modules.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Hypergraph {
    pub modules: Vec<String>,
    pub hyperedges: Vec<Hyperedge>,
    pub scores: Vec<CouplingScore>,
    /// Polymorphic-function hyperedges (definers + callers of a
    /// shared generic fn). Excluded from H2/H3 scores pending a
    /// pre-registered formula revision.
    #[serde(default)]
    pub polymorphic_edges: Vec<Hyperedge>,
    /// Per-module polymorphism profile, path-sorted.
    #[serde(default)]
    pub polymorphism: Vec<ModulePolymorphism>,
}

#[derive(Default)]
struct ModuleFacts {
    path: String,
    loc: u32,
    imports: BTreeSet<String>,
    type_refs: BTreeSet<String>,
    callees: BTreeSet<String>,
    state_names: BTreeSet<String>,
    /// Qualified (`a::b::Name`) type references only.
    resolved_types: BTreeSet<String>,
    /// Qualified callee paths only; method calls are unresolved.
    resolved_callees: BTreeSet<String>,
    /// Statics qualified by defining module path.
    resolved_state: BTreeSet<String>,
    generic_fn_defs: u32,
    generic_type_defs: u32,
    impl_trait_sites: u32,
    dyn_trait_sites: u32,
    polymorphic_fns: BTreeSet<String>,
}

struct FactVisitor<'a> {
    facts: &'a mut ModuleFacts,
}

const STATE_MARKERS: [&str; 6] = [
    "Mutex", "RwLock", "LazyLock", "OnceLock", "Atomic", "static",
];
const AUTH_MARKERS: [&str; 6] = [
    "permission",
    "authorize",
    "authorise",
    "authenticate",
    "entitlement",
    "check_access",
];

impl<'ast> Visit<'ast> for FactVisitor<'_> {
    fn visit_item_use(&mut self, node: &'ast syn::ItemUse) {
        fn collect(tree: &syn::UseTree, prefix: &str, out: &mut BTreeSet<String>) {
            match tree {
                syn::UseTree::Path(p) => collect(&p.tree, &format!("{prefix}{}::", p.ident), out),
                syn::UseTree::Name(n) => {
                    out.insert(format!("{prefix}{}", n.ident));
                }
                syn::UseTree::Rename(r) => {
                    out.insert(format!("{prefix}{}", r.ident));
                }
                syn::UseTree::Glob(_) => {
                    out.insert(format!("{prefix}*"));
                }
                syn::UseTree::Group(g) => {
                    for t in &g.items {
                        collect(t, prefix, out);
                    }
                }
            }
        }
        collect(&node.tree, "", &mut self.facts.imports);
        syn::visit::visit_item_use(self, node);
    }

    fn visit_path(&mut self, node: &'ast syn::Path) {
        if let Some(seg) = node.segments.last() {
            let name = seg.ident.to_string();
            if name.chars().next().is_some_and(|c| c.is_uppercase()) {
                self.facts.type_refs.insert(name);
                if node.segments.len() >= 2 {
                    let qualified = node
                        .segments
                        .iter()
                        .map(|s| s.ident.to_string())
                        .collect::<Vec<_>>()
                        .join("::");
                    self.facts.resolved_types.insert(qualified);
                }
            }
        }
        syn::visit::visit_path(self, node);
    }

    fn visit_expr_call(&mut self, node: &'ast syn::ExprCall) {
        if let syn::Expr::Path(p) = &*node.func {
            if let Some(seg) = p.path.segments.last() {
                self.facts.callees.insert(seg.ident.to_string());
            }
            if p.path.segments.len() >= 2 {
                let qualified = p
                    .path
                    .segments
                    .iter()
                    .map(|s| s.ident.to_string())
                    .collect::<Vec<_>>()
                    .join("::");
                self.facts.resolved_callees.insert(qualified);
            }
        }
        syn::visit::visit_expr_call(self, node);
    }

    fn visit_expr_method_call(&mut self, node: &'ast syn::ExprMethodCall) {
        self.facts.callees.insert(node.method.to_string());
        syn::visit::visit_expr_method_call(self, node);
    }

    fn visit_item_fn(&mut self, node: &'ast syn::ItemFn) {
        if is_polymorphic_fn(&node.sig) {
            self.facts.generic_fn_defs += 1;
            self.facts
                .polymorphic_fns
                .insert(node.sig.ident.to_string());
        }
        syn::visit::visit_item_fn(self, node);
    }

    fn visit_impl_item_fn(&mut self, node: &'ast syn::ImplItemFn) {
        if is_polymorphic_fn(&node.sig) {
            self.facts.generic_fn_defs += 1;
            self.facts
                .polymorphic_fns
                .insert(node.sig.ident.to_string());
        }
        syn::visit::visit_impl_item_fn(self, node);
    }

    fn visit_trait_item_fn(&mut self, node: &'ast syn::TraitItemFn) {
        if is_polymorphic_fn(&node.sig) {
            self.facts.generic_fn_defs += 1;
            self.facts
                .polymorphic_fns
                .insert(node.sig.ident.to_string());
        }
        syn::visit::visit_trait_item_fn(self, node);
    }

    fn visit_item_struct(&mut self, node: &'ast syn::ItemStruct) {
        if !node.generics.params.is_empty() {
            self.facts.generic_type_defs += 1;
        }
        syn::visit::visit_item_struct(self, node);
    }

    fn visit_item_enum(&mut self, node: &'ast syn::ItemEnum) {
        if !node.generics.params.is_empty() {
            self.facts.generic_type_defs += 1;
        }
        syn::visit::visit_item_enum(self, node);
    }

    fn visit_item_trait(&mut self, node: &'ast syn::ItemTrait) {
        if !node.generics.params.is_empty() {
            self.facts.generic_type_defs += 1;
        }
        syn::visit::visit_item_trait(self, node);
    }

    fn visit_item_type(&mut self, node: &'ast syn::ItemType) {
        if !node.generics.params.is_empty() {
            self.facts.generic_type_defs += 1;
        }
        syn::visit::visit_item_type(self, node);
    }

    fn visit_type_impl_trait(&mut self, node: &'ast syn::TypeImplTrait) {
        self.facts.impl_trait_sites += 1;
        syn::visit::visit_type_impl_trait(self, node);
    }

    fn visit_type_trait_object(&mut self, node: &'ast syn::TypeTraitObject) {
        self.facts.dyn_trait_sites += 1;
        syn::visit::visit_type_trait_object(self, node);
    }

    fn visit_item_static(&mut self, node: &'ast syn::ItemStatic) {
        self.facts.state_names.insert(node.ident.to_string());
        syn::visit::visit_item_static(self, node);
    }
}

/// A fn is polymorphic if it has type/const generic parameters
/// or `impl Trait` arguments. Lifetimes alone do not
/// monomorphise (erased), so they do not count.
fn is_polymorphic_fn(sig: &syn::Signature) -> bool {
    let has_type_or_const = sig
        .generics
        .params
        .iter()
        .any(|p| matches!(p, syn::GenericParam::Type(_) | syn::GenericParam::Const(_)));
    let has_impl_trait_arg = sig.inputs.iter().any(|arg| match arg {
        syn::FnArg::Typed(t) => matches!(&*t.ty, syn::Type::ImplTrait(_)),
        syn::FnArg::Receiver(_) => false,
    });
    has_type_or_const || has_impl_trait_arg
}

fn facts_for(path: &Path, rel: &str) -> Result<ModuleFacts, String> {
    // Fail-closed: an unreadable or unparseable module is refused
    // by name, never silently dropped from the graph (a dropped
    // module undercounts coupling and can hide a hub).
    let src = std::fs::read_to_string(path)
        .map_err(|e| format!("hypergraph: cannot read {}: {e}", path.display()))?;
    let file = syn::parse_file(&src)
        .map_err(|e| format!("hypergraph: cannot parse {}: {e}", path.display()))?;
    let mut facts = ModuleFacts {
        path: rel.to_string(),
        loc: src.lines().count() as u32,
        ..Default::default()
    };
    FactVisitor { facts: &mut facts }.visit_file(&file);
    // State-bearing type references count as state touches.
    for t in facts.type_refs.clone() {
        if STATE_MARKERS.iter().any(|m| t.starts_with(m)) {
            facts.state_names.insert(t);
        }
    }
    // Resolved state: statics qualified by defining module, plus
    // qualified state-bearing type references.
    for s in facts.state_names.clone() {
        facts.resolved_state.insert(format!("{}::{s}", facts.path));
    }
    for t in facts.resolved_types.clone() {
        let last = t.rsplit("::").next().unwrap_or(&t);
        if STATE_MARKERS.iter().any(|m| last.starts_with(m)) {
            facts.resolved_state.insert(t);
        }
    }
    Ok(facts)
}

fn collect_rs_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(root)
        .map_err(|e| format!("hypergraph: cannot read dir {}: {e}", root.display()))?;
    let mut paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry =
            entry.map_err(|e| format!("hypergraph: dir entry under {}: {e}", root.display()))?;
        let file_type = entry
            .file_type()
            .map_err(|e| format!("hypergraph: file type of {}: {e}", entry.path().display()))?;
        if file_type.is_symlink() {
            return Err(format!(
                "hypergraph: symlink {} refused (never follow links out of the analysed tree)",
                entry.path().display()
            ));
        }
        paths.push(entry.path());
    }
    paths.sort();
    for p in paths {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned());
        if p.is_dir() {
            if !matches!(name.as_deref(), Some("target" | ".git")) {
                collect_rs_files(&p, out)?;
            }
        } else if p.extension().is_some_and(|e| e == "rs") {
            out.push(p);
        }
    }
    Ok(())
}

/// Build the hypergraph over every `.rs` module under `root`.
/// Deterministic: sorted traversal, ordered collection; Rayon
/// parallel extraction with serial-identical results.
///
/// Fail-closed: a missing root, an unreadable directory entry, a
/// symlink, or an unreadable/unparseable `.rs` file is a typed
/// refusal naming the path — never an empty or partial graph
/// presented as complete (fail-open sweep 2026-12-19).
pub fn build_hypergraph(root: &Path) -> Result<Hypergraph, String> {
    if !root.is_dir() {
        return Err(format!(
            "hypergraph: root {} is not an existing directory",
            root.display()
        ));
    }
    let mut files = Vec::new();
    collect_rs_files(root, &mut files)?;
    files.sort();
    if files.is_empty() {
        return Err(format!(
            "hypergraph: no .rs modules under {} — an empty graph is not evidence",
            root.display()
        ));
    }

    let extract = |p: &PathBuf| {
        let rel = p
            .strip_prefix(root)
            .unwrap_or(p)
            .to_string_lossy()
            .into_owned();
        facts_for(p, &rel)
    };
    let facts: Vec<ModuleFacts> = {
        use rayon::prelude::*;
        files
            .par_iter()
            .map(extract)
            .collect::<Result<Vec<_>, String>>()?
    };
    // par_iter().collect() preserves order; facts are path-sorted.

    // fan-in/out over import last-segments matching module stems.
    let stems: BTreeMap<String, String> = facts
        .iter()
        .map(|f| {
            let stem = Path::new(&f.path)
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            (stem, f.path.clone())
        })
        .collect();
    let mut fan_in: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut fan_out: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in &facts {
        for imp in &f.imports {
            for seg in imp.split("::") {
                if let Some(target) = stems.get(seg)
                    && target != &f.path
                {
                    fan_out
                        .entry(f.path.clone())
                        .or_default()
                        .insert(target.clone());
                    fan_in
                        .entry(target.clone())
                        .or_default()
                        .insert(f.path.clone());
                }
            }
        }
    }

    // Hyperedges from shared names across >= 2 modules.
    let mut edges: Vec<Hyperedge> = Vec::new();
    let mut add_shared = |kind: HyperedgeKind,
                          pick: &dyn Fn(&ModuleFacts) -> &BTreeSet<String>,
                          keep: &dyn Fn(&str) -> bool| {
        let mut by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for f in &facts {
            for name in pick(f) {
                if keep(name) {
                    by_name
                        .entry(name.clone())
                        .or_default()
                        .insert(f.path.clone());
                }
            }
        }
        for (name, modules) in by_name {
            if modules.len() >= 2 {
                edges.push(Hyperedge {
                    kind,
                    name,
                    modules: modules.into_iter().collect(),
                });
            }
        }
    };
    add_shared(HyperedgeKind::SharedType, &|f| &f.type_refs, &|_| true);
    add_shared(HyperedgeKind::SharedState, &|f| &f.state_names, &|_| true);
    add_shared(HyperedgeKind::CommonCallee, &|f| &f.callees, &|_| true);
    add_shared(HyperedgeKind::AuthSpan, &|f| &f.callees, &|name| {
        let lower = name.to_lowercase();
        AUTH_MARKERS.iter().any(|m| lower.contains(m))
    });
    // Import-group: module + the modules its imports resolve to.
    for f in &facts {
        if let Some(targets) = fan_out.get(&f.path)
            && !targets.is_empty()
        {
            let mut modules: Vec<String> = targets.iter().cloned().collect();
            modules.push(f.path.clone());
            modules.sort();
            modules.dedup();
            if modules.len() >= 2 {
                edges.push(Hyperedge {
                    kind: HyperedgeKind::ImportGroup,
                    name: f.path.clone(),
                    modules,
                });
            }
        }
    }
    edges.sort_by(|a, b| (a.kind, &a.name, &a.modules).cmp(&(b.kind, &b.name, &b.modules)));

    // Round-three resolved hyperedges: qualified names only.
    let mut resolved_edges: Vec<Hyperedge> = Vec::new();
    let mut add_resolved = |kind: HyperedgeKind,
                            pick: &dyn Fn(&ModuleFacts) -> &BTreeSet<String>,
                            keep: &dyn Fn(&str) -> bool| {
        let mut by_name: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for f in &facts {
            for name in pick(f) {
                if keep(name) {
                    by_name
                        .entry(name.clone())
                        .or_default()
                        .insert(f.path.clone());
                }
            }
        }
        for (name, modules) in by_name {
            if modules.len() >= 2 {
                resolved_edges.push(Hyperedge {
                    kind,
                    name,
                    modules: modules.into_iter().collect(),
                });
            }
        }
    };
    add_resolved(HyperedgeKind::SharedType, &|f| &f.resolved_types, &|_| true);
    add_resolved(HyperedgeKind::SharedState, &|f| &f.resolved_state, &|_| {
        true
    });
    add_resolved(
        HyperedgeKind::CommonCallee,
        &|f| &f.resolved_callees,
        &|_| true,
    );
    add_resolved(HyperedgeKind::AuthSpan, &|f| &f.resolved_callees, &|name| {
        let last = name.rsplit("::").next().unwrap_or(name).to_lowercase();
        AUTH_MARKERS.iter().any(|m| last.contains(m))
    });
    for f in &facts {
        if let Some(targets) = fan_out.get(&f.path)
            && !targets.is_empty()
        {
            let mut modules: Vec<String> = targets.iter().cloned().collect();
            modules.push(f.path.clone());
            modules.sort();
            modules.dedup();
            if modules.len() >= 2 {
                resolved_edges.push(Hyperedge {
                    kind: HyperedgeKind::ImportGroup,
                    name: f.path.clone(),
                    modules,
                });
            }
        }
    }

    // Polymorphic-function hyperedges: definers + callers of the
    // same generic fn name, >= 2 modules with at least one caller
    // outside a defining module (a purely local generic fn is not
    // a multi-party interaction). Bare-name matching, like H2:
    // same-named generic fns in unrelated crates join — recorded
    // limitation, same class as CommonCallee.
    let mut poly_definers: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for f in &facts {
        for name in &f.polymorphic_fns {
            poly_definers
                .entry(name.clone())
                .or_default()
                .insert(f.path.clone());
        }
    }
    let mut polymorphic_edges: Vec<Hyperedge> = Vec::new();
    for (name, definers) in &poly_definers {
        let mut modules: BTreeSet<String> = definers.clone();
        let mut external_caller = false;
        for f in &facts {
            if f.callees.contains(name) {
                if !definers.contains(&f.path) {
                    external_caller = true;
                }
                modules.insert(f.path.clone());
            }
        }
        if external_caller && modules.len() >= 2 {
            polymorphic_edges.push(Hyperedge {
                kind: HyperedgeKind::PolymorphicFunction,
                name: name.clone(),
                modules: modules.into_iter().collect(),
            });
        }
    }
    polymorphic_edges
        .sort_by(|a, b| (a.kind, &a.name, &a.modules).cmp(&(b.kind, &b.name, &b.modules)));

    let polymorphism: Vec<ModulePolymorphism> = facts
        .iter()
        .map(|f| ModulePolymorphism {
            path: f.path.clone(),
            generic_fn_defs: f.generic_fn_defs,
            generic_type_defs: f.generic_type_defs,
            impl_trait_sites: f.impl_trait_sites,
            dyn_trait_sites: f.dyn_trait_sites,
            polymorphic_fns: f.polymorphic_fns.iter().cloned().collect(),
        })
        .collect();

    // Scoring (round-five lane B parallelisation): membership
    // index built once, then per-module scores computed with
    // Rayon ordered collection. Float addition order per module
    // is unchanged (edge indices ascending = original edge
    // iteration order), so scores are bit-identical to the
    // previous serial O(modules x edges x contains) scan at any
    // thread count — verified by parallel_bench hash.
    fn membership(edges: &[Hyperedge]) -> BTreeMap<&str, Vec<usize>> {
        let mut idx: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
        for (i, e) in edges.iter().enumerate() {
            for m in &e.modules {
                idx.entry(m.as_str()).or_default().push(i);
            }
        }
        idx
    }
    let edge_idx = membership(&edges);
    let resolved_idx = membership(&resolved_edges);
    let scores: Vec<CouplingScore> = {
        use rayon::prelude::*;
        facts
            .par_iter()
            .map(|f| {
                let fi = fan_in.get(&f.path).map_or(0, |s| s.len()) as u32;
                let fo = fan_out.get(&f.path).map_or(0, |s| s.len()) as u32;
                let hyper: f64 = edge_idx
                    .get(f.path.as_str())
                    .map(|idxs| {
                        idxs.iter()
                            .map(|&i| edges[i].kind.weight() * (edges[i].modules.len() - 1) as f64)
                            .sum::<f64>()
                    })
                    .unwrap_or(0.0)
                    + (fi * fo) as f64;
                // H3: size-decayed, ln(|e|) per resolved hyperedge.
                let hyper_resolved: f64 = resolved_idx
                    .get(f.path.as_str())
                    .map(|idxs| {
                        idxs.iter()
                            .map(|&i| {
                                resolved_edges[i].kind.weight()
                                    * (resolved_edges[i].modules.len() as f64).ln()
                            })
                            .sum::<f64>()
                    })
                    .unwrap_or(0.0)
                    + (fi * fo) as f64;
                CouplingScore {
                    path: f.path.clone(),
                    hypergraph: hyper,
                    hypergraph_resolved: hyper_resolved,
                    pairwise_degree: fi + fo,
                    loc: f.loc,
                    fan_in: fi,
                    fan_out: fo,
                }
            })
            .collect()
    };

    Ok(Hypergraph {
        modules: facts.iter().map(|f| f.path.clone()).collect(),
        hyperedges: edges,
        scores,
        polymorphic_edges,
        polymorphism,
    })
}

/// Rank module paths by a score selector, descending, ties broken
/// by path for determinism.
pub fn rank_by(graph: &Hypergraph, key: fn(&CouplingScore) -> f64) -> Vec<String> {
    let mut scored: Vec<&CouplingScore> = graph.scores.iter().collect();
    scored.sort_by(|a, b| {
        key(b)
            .partial_cmp(&key(a))
            .unwrap_or(std::cmp::Ordering::Equal)
            .then_with(|| a.path.cmp(&b.path))
    });
    scored.into_iter().map(|s| s.path.clone()).collect()
}

/// Freshness binding for a hypergraph snapshot (CAP closure
/// 2026-12-25): a served map must state its age, never present a
/// stale snapshot as current. `source_digest` binds the stamp to
/// the exact module/edge set it was minted for; a stamp replayed
/// onto a different graph does not verify.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreshnessStamp {
    /// Unix seconds when the snapshot was built (caller-supplied
    /// clock; this crate does not read wall time implicitly).
    pub built_at_unix: i64,
    /// SHA-256 hex over sorted modules + hyperedges (kind/name/modules).
    pub source_digest: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Freshness {
    Fresh {
        age_secs: i64,
    },
    /// Older than the caller's bound: serve only labelled stale,
    /// widen intervals, never as a current map.
    Stale {
        age_secs: i64,
        max_age_secs: i64,
    },
    /// Built-at in the future or digest mismatch: refuse, do not
    /// clamp or guess.
    Invalid,
}

impl Hypergraph {
    #[must_use]
    pub fn source_digest(&self) -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        let mut modules = self.modules.clone();
        modules.sort();
        for m in &modules {
            h.update(m.as_bytes());
            h.update([0]);
        }
        let mut edges: Vec<String> = self
            .hyperedges
            .iter()
            .map(|e| format!("{:?}\0{}\0{}", e.kind, e.name, e.modules.join("\0")))
            .collect();
        edges.sort();
        for e in &edges {
            h.update(e.as_bytes());
            h.update([0xff]);
        }
        h.finalize().iter().map(|b| format!("{b:02x}")).collect()
    }
    #[must_use]
    pub fn freshness_stamp(&self, built_at_unix: i64) -> FreshnessStamp {
        FreshnessStamp {
            built_at_unix,
            source_digest: self.source_digest(),
        }
    }
    /// Assess a stamp against this graph at `now_unix`. Negative
    /// age (clock skew / forged future stamp) and digest mismatch
    /// are `Invalid`, never silently fresh.
    #[must_use]
    pub fn assess_freshness(
        &self,
        stamp: &FreshnessStamp,
        now_unix: i64,
        max_age_secs: i64,
    ) -> Freshness {
        if stamp.source_digest != self.source_digest() || max_age_secs < 0 {
            return Freshness::Invalid;
        }
        let age = now_unix.saturating_sub(stamp.built_at_unix);
        if age < 0 {
            return Freshness::Invalid;
        }
        if age <= max_age_secs {
            Freshness::Fresh { age_secs: age }
        } else {
            Freshness::Stale {
                age_secs: age,
                max_age_secs,
            }
        }
    }
}

/// Report line binding map age into served output.
#[must_use]
pub fn freshness_report_line(f: Freshness) -> String {
    match f {
        Freshness::Fresh { age_secs } => format!("hypergraph map age {age_secs}s (within bound)"),
        Freshness::Stale {
            age_secs,
            max_age_secs,
        } => format!(
            "hypergraph map STALE: age {age_secs}s exceeds bound {max_age_secs}s — labelled degraded, not current"
        ),
        Freshness::Invalid => {
            "hypergraph map freshness INVALID (digest/clock) — refused as current".to_string()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> PathBuf {
        static FIXTURE_SEQ: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let seq = FIXTURE_SEQ.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!("mitred-hg-test-{}-{seq}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(
            dir.join("alpha.rs"),
            "use crate::beta::Shared;\nuse std::sync::Mutex;\nstatic CACHE: Mutex<u32> = Mutex::new(0);\nfn f() { check_permission(); beta::run(); let _ = Shared; }\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("beta.rs"),
            "pub struct Shared;\nfn g() { check_permission(); alpha::run(); }\nfn run() {}\n",
        )
        .expect("write");
        std::fs::write(dir.join("gamma.rs"), "fn h() { println!(\"x\"); }\n").expect("write");
        dir
    }

    #[test]
    fn hyperedges_capture_multi_party_interactions() {
        let graph = build_hypergraph(&fixture()).expect("hypergraph builds");
        assert_eq!(graph.modules.len(), 3);
        assert!(
            graph
                .hyperedges
                .iter()
                .any(|e| e.kind == HyperedgeKind::AuthSpan && e.modules.len() == 2)
        );
        assert!(
            graph
                .hyperedges
                .iter()
                .any(|e| e.kind == HyperedgeKind::CommonCallee && e.name == "check_permission")
        );
    }

    // Unhappy paths (Leo 2026-12-19: always walk the unhappy path).
    #[test]
    fn malformed_and_hostile_inputs_never_panic() {
        let dir = std::env::temp_dir().join(format!("mitred-hg-hostile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("broken.rs"), "fn ((( not rust !!!").expect("w");
        std::fs::write(dir.join("empty.rs"), "").expect("w");
        // Deterministic pseudo-random bytes as .rs (fuzz-lite).
        let mut seed = 0x2545_u64;
        for i in 0..32 {
            let bytes: Vec<u8> = (0..512)
                .map(|_| {
                    seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
                    (seed >> 33) as u8
                })
                .collect();
            std::fs::write(dir.join(format!("fuzz{i}.rs")), bytes).expect("w");
        }
        // Fail-closed: unparseable modules are refused by name,
        // never dropped into a partial graph; a missing root is
        // refused, never an empty graph.
        let refused = build_hypergraph(&dir).expect_err("hostile .rs refused");
        assert!(refused.contains("hypergraph:"), "{refused}");
        assert!(build_hypergraph(&dir.join("does-not-exist")).is_err());
    }

    proptest::proptest! {
        #[test]
        fn formula_invariants_hold(n in 1usize..12) {
            let dir = std::env::temp_dir().join(format!("mitred-hg-prop-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).expect("mkdir");
            for i in 0..n {
                std::fs::write(
                    dir.join(format!("m{i}.rs")),
                    format!("use crate::m{}::T; fn f{i}() {{ check_permission(); }}", (i + 1) % n.max(1)),
                ).expect("w");
            }
            let a = build_hypergraph(&dir).expect("hypergraph builds");
            let b = build_hypergraph(&dir).expect("hypergraph builds");
            proptest::prop_assert_eq!(
                serde_json::to_string(&a.scores).expect("j"),
                serde_json::to_string(&b.scores).expect("j")
            );
            for s in &a.scores {
                proptest::prop_assert!(s.hypergraph >= (s.fan_in * s.fan_out) as f64);
                proptest::prop_assert!(s.hypergraph.is_finite());
            }
        }
    }

    #[test]
    fn resolved_formula_excludes_generic_names_and_decays_size() {
        // alpha/beta share bare `String`/`clone` (generic, H2 only)
        // and qualified `crate::beta::Shared` + `auth::check_permission`.
        let dir = std::env::temp_dir().join(format!("mitred-hg-r3-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        for name in ["alpha", "beta"] {
            std::fs::write(
                dir.join(format!("{name}.rs")),
                "use crate::beta::Shared;\nfn f(s: String) { let _ = s.clone(); auth::check_permission(); let _ = Shared; }\n",
            )
            .expect("write");
        }
        let graph = build_hypergraph(&dir).expect("hypergraph builds");
        for s in &graph.scores {
            assert!(s.hypergraph_resolved.is_finite());
            assert!(s.hypergraph_resolved > 0.0, "qualified edges count");
            // Decay: resolved score must be far below linear H2
            // inflation from generic names on this fixture.
            assert!(s.hypergraph_resolved < s.hypergraph);
        }
        // Bare-only sharing yields zero resolved hyperedge score
        // (fan term may still apply; here no imports resolve).
        let dir2 = std::env::temp_dir().join(format!("mitred-hg-r3b-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir2);
        std::fs::create_dir_all(&dir2).expect("mkdir");
        for name in ["one", "two"] {
            std::fs::write(
                dir2.join(format!("{name}.rs")),
                "fn f(s: String) { let _ = s.clone(); }\n",
            )
            .expect("write");
        }
        let g2 = build_hypergraph(&dir2).expect("hypergraph builds");
        assert!(g2.scores.iter().all(|s| s.hypergraph_resolved == 0.0));
        assert!(g2.scores.iter().all(|s| s.hypergraph > 0.0));
    }

    #[test]
    fn polymorphic_function_hyperedges_join_definers_and_callers() {
        let dir = std::env::temp_dir().join(format!("mitred-hg-poly-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        // alpha defines a generic fn + dyn/impl sites; beta calls it;
        // gamma defines a purely local generic fn (no external caller).
        std::fs::write(
            dir.join("alpha.rs"),
            "pub fn process<T: Clone>(x: T) -> T { x.clone() }\n             pub fn takes_impl(v: impl Clone) { let _ = v; }\n             pub fn takes_dyn(v: &dyn Clone) { let _ = v; }\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("beta.rs"),
            "fn g() { let _ = alpha::process(1u32); }\n",
        )
        .expect("write");
        std::fs::write(
            dir.join("gamma.rs"),
            "fn local<T>(x: T) -> T { x } fn h() { let _ = local(1); }\n",
        )
        .expect("write");
        let graph = build_hypergraph(&dir).expect("hypergraph builds");
        let edge = graph
            .polymorphic_edges
            .iter()
            .find(|e| e.name == "process")
            .expect("process hyperedge");
        assert_eq!(edge.kind, HyperedgeKind::PolymorphicFunction);
        assert_eq!(edge.modules, vec!["alpha.rs", "beta.rs"]);
        assert!(
            !graph.polymorphic_edges.iter().any(|e| e.name == "local"),
            "local-only generic fn is not multi-party"
        );
        // Polymorphic edges are excluded from pre-registered scores:
        // they must not appear in the scored hyperedge list.
        assert!(
            graph
                .hyperedges
                .iter()
                .all(|e| e.kind != HyperedgeKind::PolymorphicFunction)
        );
        let alpha = graph
            .polymorphism
            .iter()
            .find(|m| m.path == "alpha.rs")
            .expect("alpha profile");
        assert_eq!(alpha.generic_fn_defs, 2, "process + takes_impl");
        assert_eq!(alpha.impl_trait_sites, 1);
        assert_eq!(alpha.dyn_trait_sites, 1);
        assert_eq!(alpha.polymorphic_fns, vec!["process", "takes_impl"]);
        // Lifetime-only generics do not monomorphise: not counted.
        std::fs::write(
            dir.join("delta.rs"),
            "fn borrow<'a>(x: &'a u32) -> &'a u32 { x }\n",
        )
        .expect("write");
        let graph = build_hypergraph(&dir).expect("hypergraph builds");
        let delta = graph
            .polymorphism
            .iter()
            .find(|m| m.path == "delta.rs")
            .expect("delta profile");
        assert_eq!(delta.generic_fn_defs, 0);
    }

    #[test]
    fn deterministic_and_ranked() {
        let dir = fixture();
        let a = build_hypergraph(&dir).expect("hypergraph builds");
        let b = build_hypergraph(&dir).expect("hypergraph builds");
        assert_eq!(
            serde_json::to_string(&a.scores).expect("json"),
            serde_json::to_string(&b.scores).expect("json")
        );
        let ranked = rank_by(&a, |s| s.hypergraph);
        assert_eq!(ranked.last().map(String::as_str), Some("gamma.rs"));
    }
}

#[cfg(test)]
mod freshness_tests {
    use super::*;
    fn graph() -> Hypergraph {
        Hypergraph {
            modules: vec!["b".into(), "a".into()],
            hyperedges: vec![Hyperedge {
                kind: HyperedgeKind::SharedState,
                name: "s".into(),
                modules: vec!["a".into(), "b".into()],
            }],
            scores: vec![],
            polymorphic_edges: vec![],
            polymorphism: vec![],
        }
    }
    #[test]
    fn freshness_age_bound_and_digest_binding() {
        let g = graph();
        let stamp = g.freshness_stamp(1_000);
        assert_eq!(
            g.assess_freshness(&stamp, 1_060, 300),
            Freshness::Fresh { age_secs: 60 }
        );
        assert_eq!(
            g.assess_freshness(&stamp, 2_000, 300),
            Freshness::Stale {
                age_secs: 1000,
                max_age_secs: 300
            }
        );
        assert_eq!(g.assess_freshness(&stamp, 999, 300), Freshness::Invalid);
        let mut other = graph();
        other.modules.push("c".into());
        assert_eq!(
            other.assess_freshness(&stamp, 1_060, 300),
            Freshness::Invalid
        );
        assert!(
            freshness_report_line(Freshness::Stale {
                age_secs: 1000,
                max_age_secs: 300
            })
            .contains("STALE")
        );
    }
}
