//! Round-five lane B: AST-counted polymorphism profile of a tree.
//! Usage: poly_profile <root> [top_n]
use mitred_analysis::hypergraph::build_hypergraph;

fn main() {
    let root = std::env::args().nth(1).expect("root arg");
    let top: usize = std::env::args()
        .nth(2)
        .and_then(|s| s.parse().ok())
        .unwrap_or(12);
    let graph = build_hypergraph(std::path::Path::new(&root)).expect("hypergraph builds");
    let (mut gf, mut gt, mut it, mut dt) = (0u32, 0u32, 0u32, 0u32);
    for m in &graph.polymorphism {
        gf += m.generic_fn_defs;
        gt += m.generic_type_defs;
        it += m.impl_trait_sites;
        dt += m.dyn_trait_sites;
    }
    println!(
        "root={root} modules={} generic_fn_defs={gf} generic_type_defs={gt} \
         impl_trait_sites={it} dyn_trait_sites={dt} polymorphic_edges={}",
        graph.modules.len(),
        graph.polymorphic_edges.len()
    );
    let mut ranked: Vec<_> = graph.polymorphism.iter().collect();
    ranked.sort_by_key(|m| std::cmp::Reverse(m.dyn_trait_sites + m.generic_fn_defs));
    for m in ranked.iter().take(top) {
        println!(
            "dyn={:>3} generic_fn={:>3} generic_type={:>3} impl_trait={:>3} {}",
            m.dyn_trait_sites, m.generic_fn_defs, m.generic_type_defs, m.impl_trait_sites, m.path
        );
    }
    let mut edges: Vec<_> = graph.polymorphic_edges.iter().collect();
    edges.sort_by_key(|e| std::cmp::Reverse(e.modules.len()));
    for e in edges.iter().take(top) {
        println!("poly_edge {} modules={}", e.name, e.modules.len());
    }
}
