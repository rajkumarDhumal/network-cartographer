//! Golden-fixture conformance: every field of every NetworkX fixture in `fixtures/graphs/`.
//!
//! All mismatches are collected and printed as one summary before the test fails, so a
//! single run shows everything that is wrong.

mod common;

use std::collections::BTreeMap;

use common::{Fixture, close, f64_of, fixtures_dir, load_all, nested_list, node_map, usize_list, usize_of};
use nc_graph::*;
use serde_json::Value;

/// Power-iteration settings used for the eigenvector fixtures.
///
/// NetworkX's stopping rule (`Σ|Δx| < n·tol`) bounds the *step*, not the error; the error
/// is roughly step / (1 - λ₂/λ₁), so graphs with a small spectral gap (random trees with
/// 200–1000 nodes) need `tol = 1e-16` to land within 1e-9 relative of the dense-eigh
/// reference. On a few graphs (large stars) 1e-16 is below the rounding-noise floor of the
/// step and never triggers, so the harness falls back to 1e-15 — the strictest tolerance
/// that converges.
const EIG_ATTEMPTS: [(f64, usize); 2] = [(1e-16, 400_000), (1e-15, 1_000_000)];

fn eigenvector_for_fixture(g: &Graph) -> Option<Vec<f64>> {
    EIG_ATTEMPTS.iter().find_map(|&(tol, max_iter)| eigenvector_centrality(g, max_iter, tol))
}

#[derive(Default)]
struct Report {
    /// field -> (passed, checked)
    fields: BTreeMap<String, (usize, usize)>,
    mismatches: Vec<String>,
}

impl Report {
    fn record(&mut self, fixture: &str, field: &str, result: Result<(), String>) {
        let e = self.fields.entry(field.to_owned()).or_default();
        e.1 += 1;
        match result {
            Ok(()) => e.0 += 1,
            Err(msg) => self.mismatches.push(format!("{fixture} :: {field}: {msg}")),
        }
    }
}

fn eq<T: PartialEq + std::fmt::Debug>(actual: T, expected: T) -> Result<(), String> {
    if actual == expected { Ok(()) } else { Err(format!("expected {expected:?}, got {actual:?}")) }
}

fn floats(actual: &[f64], expected: &[Option<f64>]) -> Result<(), String> {
    if actual.len() != expected.len() {
        return Err(format!("length {} vs {}", actual.len(), expected.len()));
    }
    let mut bad = Vec::new();
    for (i, (&a, e)) in actual.iter().zip(expected).enumerate() {
        match e {
            None => bad.push(format!("node {i}: missing in fixture")),
            Some(e) if !close(a, *e) => {
                bad.push(format!("node {i}: expected {e:e}, got {a:e} (rel {:.2e})", ((a - e) / e).abs()));
            }
            _ => {}
        }
    }
    if bad.is_empty() {
        Ok(())
    } else {
        let total = bad.len();
        bad.truncate(5);
        Err(format!("{total} node(s) differ: {}", bad.join("; ")))
    }
}

fn opt_floats(actual: &[Option<f64>], expected: &[Option<f64>]) -> Result<(), String> {
    for (i, (a, e)) in actual.iter().zip(expected).enumerate() {
        match (a, e) {
            (None, None) => {}
            (Some(a), Some(e)) if close(*a, *e) => {}
            _ => return Err(format!("node {i}: expected {e:?}, got {a:?}")),
        }
    }
    Ok(())
}

/// Fields every fixture of the given kind must contain.
fn required_fields(fx: &Fixture, connected: bool) -> Vec<&'static str> {
    let mut req = vec![
        "bfs_order_from_0",
        "dfs_preorder_from_0",
        "shortest_path_lengths_from_0",
        "density",
        "betweenness_centrality",
        "closeness_centrality",
        "degree_centrality",
    ];
    if fx.directed {
        req.extend([
            "out_degree",
            "in_degree",
            "strongly_connected_components",
            "num_strongly_connected_components",
            "weakly_connected_components",
            "num_weakly_connected_components",
        ]);
    } else {
        req.extend(["connected_components", "num_components", "is_connected", "degree", "articulation_points", "bridges"]);
        if connected {
            req.extend(["diameter", "algebraic_connectivity"]);
        }
    }
    req
}

fn check_fixture(fx: &Fixture, rep: &mut Report) {
    let g = fx.graph();
    let n = fx.n;
    let name = fx.name.as_str();
    let exp = &fx.expected;
    let connected = connected_components(&g).len() == 1;
    let weighted = fx.edges.iter().any(|e| e.2 != 1.0) || exp.contains_key("dijkstra_from_0");

    // Presence of every field implied by the generator rules.
    let mut missing: Vec<&str> = required_fields(fx, connected).into_iter().filter(|f| !exp.contains_key(*f)).collect();
    if weighted && !exp.contains_key("dijkstra_from_0") {
        missing.push("dijkstra_from_0");
    }
    if !fx.directed && connected && n >= 3 && !exp.contains_key("eigenvector_centrality") && !exp.contains_key("eigenvector_centrality_skipped") {
        missing.push("eigenvector_centrality|eigenvector_centrality_skipped");
    }
    rep.record(name, "<required fields present>", if missing.is_empty() { Ok(()) } else { Err(format!("missing {missing:?}")) });

    // Absent-by-design outputs must also be absent from our API.
    if !fx.directed && !connected {
        rep.record(name, "<diameter/algebraic None when disconnected>", {
            let d = diameter(&g);
            let a = algebraic_connectivity(&g);
            if d.is_none() && a.is_none() { Ok(()) } else { Err(format!("got {d:?} / {a:?}")) }
        });
    }

    for (field, v) in exp {
        let res: Result<(), String> = match field.as_str() {
            "bfs_order_from_0" => eq(bfs_order(&g, 0), usize_list(v)),
            "dfs_preorder_from_0" => eq(dfs_preorder(&g, 0), usize_list(v)),
            "shortest_path_lengths_from_0" => eq(shortest_path_lengths(&g, 0), node_map(v, n, usize_of)),
            "dijkstra_from_0" => opt_floats(&dijkstra(&g, 0), &node_map(v, n, f64_of)),
            "density" => {
                let (a, e) = (density(&g), f64_of(v));
                if close(a, e) { Ok(()) } else { Err(format!("expected {e}, got {a}")) }
            }
            "betweenness_centrality" => floats(&betweenness_centrality(&g, true), &node_map(v, n, f64_of)),
            "closeness_centrality" => floats(&closeness_centrality(&g), &node_map(v, n, f64_of)),
            "degree_centrality" => floats(&degree_centrality(&g), &node_map(v, n, f64_of)),
            "eigenvector_centrality" => match eigenvector_for_fixture(&g) {
                Some(x) => floats(&x, &node_map(v, n, f64_of)),
                None => Err("power iteration did not converge".into()),
            },
            "eigenvector_centrality_skipped" => {
                if v.is_string() {
                    Ok(())
                } else {
                    Err("reason must be a string".into())
                }
            }
            "connected_components" => eq(connected_components(&g), nested_list(v)),
            "num_components" => eq(connected_components(&g).len(), usize_of(v)),
            "is_connected" => eq(Value::Bool(connected), v.clone()),
            "strongly_connected_components" => eq(strongly_connected_components(&g), nested_list(v)),
            "num_strongly_connected_components" => eq(strongly_connected_components(&g).len(), usize_of(v)),
            "weakly_connected_components" => eq(weakly_connected_components(&g), nested_list(v)),
            "num_weakly_connected_components" => eq(weakly_connected_components(&g).len(), usize_of(v)),
            "degree" => eq(degree(&g).into_iter().map(Some).collect(), node_map(v, n, usize_of)),
            "in_degree" => eq(in_degree(&g).into_iter().map(Some).collect(), node_map(v, n, usize_of)),
            "out_degree" => eq(out_degree(&g).into_iter().map(Some).collect(), node_map(v, n, usize_of)),
            "articulation_points" => eq(articulation_points(&g), usize_list(v)),
            "bridges" => eq(
                bridges(&g),
                nested_list(v)
                    .into_iter()
                    .map(|p| {
                        assert_eq!(p.len(), 2);
                        (p[0], p[1])
                    })
                    .collect(),
            ),
            "diameter" => eq(diameter(&g), Some(usize_of(v))),
            "algebraic_connectivity" => {
                let e = f64_of(v);
                match algebraic_connectivity(&g) {
                    Some(a) if close(a, e) => Ok(()),
                    a => Err(format!("expected {e:e}, got {a:?}")),
                }
            }
            other => Err(format!("unhandled expected field `{other}`")),
        };
        rep.record(name, field, res);
    }
}

#[test]
fn all_networkx_fixtures() {
    let fixtures = load_all();
    let manifest: Value =
        serde_json::from_str(&std::fs::read_to_string(fixtures_dir().join("manifest.json")).expect("manifest")).expect("manifest json");
    let manifest_total = usize_of(&manifest["total_files"]);
    assert_eq!(fixtures.len(), manifest_total, "fixture count differs from manifest");

    let mut rep = Report::default();
    let mut slow = Vec::new();
    for fx in &fixtures {
        let t = std::time::Instant::now();
        check_fixture(fx, &mut rep);
        if t.elapsed().as_secs_f64() > 1.0 {
            slow.push(format!("{} ({:.1}s)", fx.name, t.elapsed().as_secs_f64()));
        }
    }
    if !slow.is_empty() {
        println!("slow fixtures (>1s): {}", slow.join(", "));
    }

    println!("\n== nc-graph fixture conformance: {} fixtures ==", fixtures.len());
    println!("{:<48} {:>7} {:>7}", "field", "pass", "checked");
    for (field, (pass, total)) in &rep.fields {
        println!("{field:<48} {pass:>7} {total:>7}");
    }
    if !rep.mismatches.is_empty() {
        println!("\n{} mismatch(es):", rep.mismatches.len());
        for m in &rep.mismatches {
            println!("  {m}");
        }
        panic!("{} fixture mismatch(es); see summary above", rep.mismatches.len());
    }
}
