//! Independent Rust oracles: cross-check nc-graph against petgraph and rustworkx-core on
//! every fixture graph (no NetworkX values involved). Prints a per-check summary.

mod common;

use std::collections::BTreeMap;

use common::{close, load_all};
use nc_graph as nc;
use petgraph::graph::{DiGraph, NodeIndex, UnGraph};
use petgraph::visit::EdgeRef;

#[derive(Default)]
struct Tally {
    checks: BTreeMap<&'static str, (usize, usize)>,
    mismatches: Vec<String>,
}

impl Tally {
    fn check(&mut self, fixture: &str, what: &'static str, ok: bool, detail: impl FnOnce() -> String) {
        let e = self.checks.entry(what).or_default();
        e.1 += 1;
        if ok {
            e.0 += 1;
        } else {
            self.mismatches.push(format!("{fixture} :: {what}: {}", detail()));
        }
    }
}

fn floats_close(a: &[f64], b: &[f64]) -> bool {
    a.len() == b.len() && a.iter().zip(b).all(|(x, y)| close(*x, *y))
}

fn unwrap_all(v: Vec<Option<f64>>) -> Vec<f64> {
    v.into_iter().map(|x| x.expect("value for every node")).collect()
}

fn sorted_sccs(mut comps: Vec<Vec<usize>>) -> Vec<Vec<usize>> {
    for c in &mut comps {
        c.sort_unstable();
    }
    comps.sort_unstable_by_key(|c| c[0]);
    comps
}

#[test]
fn petgraph_and_rustworkx_agree() {
    let mut t = Tally::default();
    for fx in load_all() {
        let g = fx.graph();
        let name = fx.name.as_str();
        let n = fx.n;

        if fx.directed {
            let mut pg = DiGraph::<(), f64>::with_capacity(n, fx.edges.len());
            for _ in 0..n {
                pg.add_node(());
            }
            for &(u, v, w) in &fx.edges {
                pg.add_edge(NodeIndex::new(u), NodeIndex::new(v), w);
            }
            let scc = sorted_sccs(petgraph::algo::tarjan_scc(&pg).into_iter().map(|c| c.into_iter().map(|x| x.index()).collect()).collect());
            let ours = nc::strongly_connected_components(&g);
            t.check(name, "petgraph tarjan_scc", ours == scc, || format!("{ours:?} vs {scc:?}"));

            let pd = petgraph::algo::dijkstra(&pg, NodeIndex::new(0), None, |e| *e.weight());
            let ours = nc::dijkstra(&g, 0);
            let ok = (0..n).all(|i| ours[i] == pd.get(&NodeIndex::new(i)).copied());
            t.check(name, "petgraph dijkstra", ok, || "distance mismatch".into());

            let rb = unwrap_all(rustworkx_core::centrality::betweenness_centrality(&pg, false, true, usize::MAX));
            let ours = nc::betweenness_centrality(&g, true);
            t.check(name, "rustworkx betweenness (normalized)", floats_close(&ours, &rb), || format!("{ours:?} vs {rb:?}"));
            let rb = unwrap_all(rustworkx_core::centrality::betweenness_centrality(&pg, false, false, usize::MAX));
            let ours = nc::betweenness_centrality(&g, false);
            t.check(name, "rustworkx betweenness (raw)", floats_close(&ours, &rb), || format!("{ours:?} vs {rb:?}"));
            let rc = unwrap_all(rustworkx_core::centrality::closeness_centrality(&pg, true, usize::MAX));
            let ours = nc::closeness_centrality(&g);
            t.check(name, "rustworkx closeness", floats_close(&ours, &rc), || format!("{ours:?} vs {rc:?}"));
            continue;
        }

        let mut pg = UnGraph::<(), f64>::with_capacity(n, fx.edges.len());
        for _ in 0..n {
            pg.add_node(());
        }
        for &(u, v, w) in &fx.edges {
            pg.add_edge(NodeIndex::new(u), NodeIndex::new(v), w);
        }

        // Articulation points.
        let ours = nc::articulation_points(&g);
        let mut pa: Vec<usize> = petgraph::algo::articulation_points::articulation_points(&pg).into_iter().map(|x| x.index()).collect();
        pa.sort_unstable();
        t.check(name, "petgraph articulation_points", ours == pa, || format!("{ours:?} vs {pa:?}"));
        let mut ra: Vec<usize> = rustworkx_core::connectivity::articulation_points(&pg, None).into_iter().map(|x| x.index()).collect();
        ra.sort_unstable();
        t.check(name, "rustworkx articulation_points", ours == ra, || format!("{ours:?} vs {ra:?}"));

        // Bridges.
        let ours = nc::bridges(&g);
        let mut pb: Vec<(usize, usize)> = petgraph::algo::bridges(&pg)
            .map(|e| {
                let (a, b) = (e.source().index(), e.target().index());
                (a.min(b), a.max(b))
            })
            .collect();
        pb.sort_unstable();
        t.check(name, "petgraph bridges", ours == pb, || format!("{ours:?} vs {pb:?}"));
        let mut rbr: Vec<(usize, usize)> =
            rustworkx_core::connectivity::bridges(&pg).into_iter().map(|(a, b)| (a.index().min(b.index()), a.index().max(b.index()))).collect();
        rbr.sort_unstable();
        t.check(name, "rustworkx bridges", ours == rbr, || format!("{ours:?} vs {rbr:?}"));

        // Components.
        let ours = nc::connected_components(&g).len();
        let pc = petgraph::algo::connected_components(&pg);
        t.check(name, "petgraph connected_components (count)", ours == pc, || format!("{ours} vs {pc}"));

        // Dijkstra (unit weights when the fixture is unweighted).
        let pd = petgraph::algo::dijkstra(&pg, NodeIndex::new(0), None, |e| *e.weight());
        let ours = nc::dijkstra(&g, 0);
        let ok = (0..n).all(|i| ours[i] == pd.get(&NodeIndex::new(i)).copied());
        t.check(name, "petgraph dijkstra", ok, || "distance mismatch".into());

        // Centralities.
        let rb = unwrap_all(rustworkx_core::centrality::betweenness_centrality(&pg, false, true, usize::MAX));
        let ours = nc::betweenness_centrality(&g, true);
        t.check(name, "rustworkx betweenness (normalized)", floats_close(&ours, &rb), || format!("{ours:?} vs {rb:?}"));
        let rb = unwrap_all(rustworkx_core::centrality::betweenness_centrality(&pg, false, false, usize::MAX));
        let ours = nc::betweenness_centrality(&g, false);
        t.check(name, "rustworkx betweenness (raw)", floats_close(&ours, &rb), || format!("{ours:?} vs {rb:?}"));
        let rc = unwrap_all(rustworkx_core::centrality::closeness_centrality(&pg, true, usize::MAX));
        let ours = nc::closeness_centrality(&g);
        t.check(name, "rustworkx closeness", floats_close(&ours, &rc), || format!("{ours:?} vs {rc:?}"));
    }

    println!("\n== oracle cross-checks ==");
    for (what, (pass, total)) in &t.checks {
        println!("{what:<44} {pass:>5}/{total}");
    }
    if !t.mismatches.is_empty() {
        for m in &t.mismatches {
            println!("  {m}");
        }
        panic!("{} oracle mismatch(es)", t.mismatches.len());
    }
}
