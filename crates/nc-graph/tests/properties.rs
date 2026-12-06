//! Property-based invariants on random small graphs (proptest).

use std::collections::HashSet;

use nc_graph::*;
use proptest::prelude::*;

/// Random graph: (n, directed, edge list with weights in 1..=20).
fn arb_graph(max_n: usize) -> impl Strategy<Value = Graph> {
    (1..=max_n, any::<bool>()).prop_flat_map(|(n, directed)| {
        prop::collection::vec((0..n, 0..n, 1u8..=20), 0..(3 * n + 1))
            .prop_map(move |es| Graph::from_edges(n, directed, es.into_iter().map(|(u, v, w)| (u, v, f64::from(w)))))
    })
}

fn arb_undirected(max_n: usize) -> impl Strategy<Value = Graph> {
    (1..=max_n).prop_flat_map(|n| {
        prop::collection::vec((0..n, 0..n), 0..(2 * n + 1)).prop_map(move |es| Graph::from_edges(n, false, es.into_iter().map(|(u, v)| (u, v, 1.0))))
    })
}

/// Random labelled tree: node i (in a shuffled labelling) attaches to an earlier node.
fn arb_tree(max_n: usize) -> impl Strategy<Value = Graph> {
    (2..=max_n).prop_flat_map(|n| {
        (prop::collection::vec(any::<usize>(), n - 1), Just((0..n).collect::<Vec<usize>>()).prop_shuffle()).prop_map(move |(parents, perm)| {
            let edges = (1..n).map(|i| (perm[i], perm[parents[i - 1] % i], 1.0));
            Graph::from_edges(n, false, edges)
        })
    })
}

fn component_count_without(g: &Graph, skip_node: Option<usize>, skip_edge: Option<(usize, usize)>) -> usize {
    let n = g.node_count();
    let edges = g.edges().filter(|&(u, v, _)| skip_node.is_none_or(|x| u != x && v != x) && skip_edge.is_none_or(|e| e != (u, v)));
    let h = Graph::from_edges(n, false, edges);
    connected_components(&h).len() - usize::from(skip_node.is_some())
}

fn recursive_dfs(g: &Graph, u: usize, seen: &mut [bool], out: &mut Vec<usize>) {
    seen[u] = true;
    out.push(u);
    for &(v, _) in g.neighbors(u) {
        if !seen[v] {
            recursive_dfs(g, v, seen, out);
        }
    }
}

fn all_pairs_hops(g: &Graph) -> Vec<Vec<Option<usize>>> {
    (0..g.node_count()).map(|s| shortest_path_lengths(g, s)).collect()
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 256, failure_persistence: None, ..ProptestConfig::default() })]

    #[test]
    fn tree_cut_structure(g in arb_tree(40)) {
        let n = g.node_count();
        prop_assert_eq!(g.edge_count(), n - 1);
        prop_assert_eq!(connected_components(&g).len(), 1);
        let deg = degree(&g);
        let non_leaves: Vec<usize> = (0..n).filter(|&v| deg[v] >= 2).collect();
        prop_assert_eq!(articulation_points(&g), non_leaves);
        let all_edges: Vec<(usize, usize)> = g.edges().map(|(u, v, _)| (u, v)).collect();
        prop_assert_eq!(bridges(&g), all_edges);
        prop_assert!(diameter(&g).is_some());
        let ac = algebraic_connectivity(&g).unwrap();
        prop_assert!(ac > 0.0);
    }

    #[test]
    fn degree_sums(g in arb_graph(30)) {
        let m = g.edge_count();
        if g.is_directed() {
            prop_assert_eq!(in_degree(&g).iter().sum::<usize>(), m);
            prop_assert_eq!(out_degree(&g).iter().sum::<usize>(), m);
            prop_assert_eq!(degree(&g).iter().sum::<usize>(), 2 * m);
        } else {
            prop_assert_eq!(degree(&g).iter().sum::<usize>(), 2 * m);
        }
    }

    #[test]
    fn star_center_has_max_betweenness(leaves in 2usize..40, center in 0usize..40) {
        let n = leaves + 1;
        let c = center % n;
        let g = Graph::from_edges(n, false, (0..n).filter(|&v| v != c).map(|v| (c, v, 1.0)));
        let bc = betweenness_centrality(&g, true);
        prop_assert!((bc[c] - 1.0).abs() < 1e-12);
        for v in (0..n).filter(|&v| v != c) {
            prop_assert!(bc[v] < bc[c]);
            prop_assert_eq!(bc[v], 0.0);
        }
    }

    #[test]
    fn bfs_triangle_inequality(g in arb_graph(18)) {
        let d = all_pairs_hops(&g);
        let n = g.node_count();
        for s in 0..n {
            for u in 0..n {
                for v in 0..n {
                    if let (Some(su), Some(uv)) = (d[s][u], d[u][v]) {
                        let sv = d[s][v].expect("v reachable via u");
                        prop_assert!(sv <= su + uv);
                    }
                }
            }
            for (u, v, _) in g.edges() {
                if let Some(du) = d[s][u] {
                    prop_assert!(d[s][v].unwrap() <= du + 1);
                }
            }
        }
    }

    #[test]
    fn traversals_cover_reachable_set(g in arb_graph(30)) {
        let reach: HashSet<usize> = shortest_path_lengths(&g, 0)
            .iter().enumerate().filter_map(|(v, d)| d.map(|_| v)).collect();
        let bfs = bfs_order(&g, 0);
        let dfs = dfs_preorder(&g, 0);
        prop_assert_eq!(bfs.iter().copied().collect::<HashSet<_>>(), reach.clone());
        prop_assert_eq!(bfs.len(), reach.len());
        prop_assert_eq!(dfs.len(), reach.len());
        // BFS order is non-decreasing in hop distance.
        let d = shortest_path_lengths(&g, 0);
        prop_assert!(bfs.windows(2).all(|w| d[w[0]] <= d[w[1]]));
        // Iterative DFS equals the textbook recursive algorithm.
        let mut seen = vec![false; g.node_count()];
        let mut rec = Vec::new();
        recursive_dfs(&g, 0, &mut seen, &mut rec);
        prop_assert_eq!(dfs, rec);
    }

    #[test]
    fn cut_vertices_and_edges_match_brute_force(g in arb_undirected(16)) {
        let base = connected_components(&g).len();
        let n = g.node_count();
        let brute_ap: Vec<usize> =
            (0..n).filter(|&v| component_count_without(&g, Some(v), None) > base).collect();
        prop_assert_eq!(articulation_points(&g), brute_ap);
        let brute_br: Vec<(usize, usize)> = g.edges()
            .map(|(u, v, _)| (u, v))
            .filter(|&e| component_count_without(&g, None, Some(e)) > base)
            .collect();
        prop_assert_eq!(bridges(&g), brute_br);
    }

    #[test]
    fn scc_is_mutual_reachability(g in arb_graph(16)) {
        let d = all_pairs_hops(&g);
        let n = g.node_count();
        let mut comp_of = vec![usize::MAX; n];
        for (i, c) in strongly_connected_components(&g).iter().enumerate() {
            for &v in c {
                prop_assert_eq!(comp_of[v], usize::MAX, "node in two SCCs");
                comp_of[v] = i;
            }
        }
        for u in 0..n {
            for v in 0..n {
                let mutual = d[u][v].is_some() && d[v][u].is_some();
                prop_assert_eq!(comp_of[u] == comp_of[v], mutual);
            }
        }
        let wcc = weakly_connected_components(&g).len();
        prop_assert!(wcc <= strongly_connected_components(&g).len());
    }

    #[test]
    fn dijkstra_with_unit_weights_is_bfs(g in arb_graph(30)) {
        let n = g.node_count();
        let unit = Graph::from_edges(n, g.is_directed(), g.edges().map(|(u, v, _)| (u, v, 1.0)));
        let hops = shortest_path_lengths(&unit, 0);
        let dj = dijkstra(&unit, 0);
        for v in 0..n {
            prop_assert_eq!(dj[v], hops[v].map(|h| h as f64));
        }
        // Weighted distances never beat the hop count times the minimum weight (1).
        let wd = dijkstra(&g, 0);
        for v in 0..n {
            prop_assert_eq!(wd[v].is_some(), hops[v].is_some());
            if let (Some(w), Some(h)) = (wd[v], hops[v]) {
                prop_assert!(w >= h as f64);
            }
        }
    }

    #[test]
    fn betweenness_sums_to_interior_path_length(g in arb_graph(16)) {
        // Σ_v raw-betweenness(v) = Σ_{s≠t, t reachable from s} (d(s,t) - 1), over ordered
        // pairs if directed and unordered pairs if undirected.
        let d = all_pairs_hops(&g);
        let mut total = 0usize;
        for row in &d {
            total += row.iter().flatten().filter(|&&x| x > 0).map(|&x| x - 1).sum::<usize>();
        }
        let expect = if g.is_directed() { total as f64 } else { total as f64 / 2.0 };
        let got: f64 = betweenness_centrality(&g, false).iter().sum();
        prop_assert!((got - expect).abs() <= 1e-9 * expect.max(1.0));
    }

    #[test]
    fn eigenvector_is_an_eigenvector(g in arb_undirected(20)) {
        prop_assume!(g.node_count() >= 2 && connected_components(&g).len() == 1);
        if let Some(x) = eigenvector_centrality(&g, 100_000, 1e-14) {
            let n = g.node_count();
            let ax: Vec<f64> = (0..n).map(|u| g.neighbors(u).iter().map(|&(v, _)| x[v]).sum()).collect();
            let lambda: f64 = ax.iter().zip(&x).map(|(a, b)| a * b).sum();
            for i in 0..n {
                prop_assert!((ax[i] - lambda * x[i]).abs() < 1e-6, "residual at {}", i);
                prop_assert!(x[i] > 0.0);
            }
            let norm: f64 = x.iter().map(|v| v * v).sum::<f64>().sqrt();
            prop_assert!((norm - 1.0).abs() < 1e-12);
        }
    }

    #[test]
    fn closeness_and_density_in_range(g in arb_graph(30)) {
        for c in closeness_centrality(&g) {
            prop_assert!((0.0..=1.0 + 1e-12).contains(&c));
        }
        let d = density(&g);
        prop_assert!((0.0..=1.0 + 1e-12).contains(&d));
    }
}

#[test]
fn long_path_does_not_overflow_stack() {
    let n = 200_000;
    let g = Graph::from_edges(n, false, (1..n).map(|v| (v - 1, v, 1.0)));
    assert_eq!(dfs_preorder(&g, 0), (0..n).collect::<Vec<_>>());
    assert_eq!(articulation_points(&g).len(), n - 2);
    assert_eq!(bridges(&g).len(), n - 1);
    assert_eq!(strongly_connected_components(&g).len(), 1);
    let dg = Graph::from_edges(n, true, (1..n).map(|v| (v - 1, v, 1.0)));
    assert_eq!(strongly_connected_components(&dg).len(), n);
}

#[test]
fn closed_forms() {
    // Complete graph K_n: λ2(L) = n; path P_n: λ2 = 2(1 - cos(π/n)); cycle C_n: 2(1 - cos(2π/n)).
    let n = 7;
    let k = Graph::from_edges(n, false, (0..n).flat_map(|u| (u + 1..n).map(move |v| (u, v, 1.0))));
    assert!((algebraic_connectivity(&k).unwrap() - n as f64).abs() < 1e-12);
    assert_eq!(diameter(&k), Some(1));
    assert!((density(&k) - 1.0).abs() < 1e-15);
    let p = Graph::from_edges(n, false, (1..n).map(|v| (v - 1, v, 1.0)));
    let expect = 2.0 * (1.0 - (std::f64::consts::PI / n as f64).cos());
    assert!((algebraic_connectivity(&p).unwrap() - expect).abs() < 1e-12);
    assert_eq!(diameter(&p), Some(n - 1));
    let c = Graph::from_edges(n, false, (0..n).map(|v| (v, (v + 1) % n, 1.0)));
    let expect = 2.0 * (1.0 - (2.0 * std::f64::consts::PI / n as f64).cos());
    assert!((algebraic_connectivity(&c).unwrap() - expect).abs() < 1e-12);
    // Cycle: all eigenvector entries equal 1/sqrt(n).
    let x = eigenvector_centrality(&c, 1000, 1e-14).unwrap();
    assert!(x.iter().all(|v| (v - 1.0 / (n as f64).sqrt()).abs() < 1e-12));
}

#[test]
fn graph_semantics() {
    let mut g = Graph::new(4, false);
    g.add_edge(2, 1, 5.0);
    g.add_edge(1, 2, 3.0); // parallel: keep min weight
    g.add_edge(3, 3, 1.0); // self-loop ignored
    g.add_edge(1, 0, 7.0);
    assert_eq!(g.edge_count(), 2);
    assert_eq!(g.neighbors(1), &[(0, 7.0), (2, 3.0)]);
    assert_eq!(g.edges().collect::<Vec<_>>(), vec![(0, 1, 7.0), (1, 2, 3.0)]);
    let mut d = Graph::new(3, true);
    d.add_edge(0, 1, 2.0);
    d.add_edge(1, 0, 4.0);
    d.add_edge(0, 1, 1.0);
    assert_eq!(d.edge_count(), 2);
    assert_eq!(d.in_neighbors(1), &[(0, 1.0)]);
    assert_eq!(degree_centrality(&d), vec![1.0, 1.0, 0.0]);
    assert_eq!(density(&d), 2.0 / 6.0);
    assert_eq!(diameter(&d), None);
    assert_eq!(algebraic_connectivity(&d), None);
}
