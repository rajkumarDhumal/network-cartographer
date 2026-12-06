//! Classic random-graph models for graph-algorithm validation and negative controls only (plan section 8.1.3).
//! All return undirected edge lists `(u, v)` with `u < v`, sorted, without self-loops or duplicates, and are
//! deterministic given the RNG state.
use std::collections::BTreeSet;

use crate::rng::Rng;

fn norm(u: usize, v: usize) -> (usize, usize) {
    if u < v { (u, v) } else { (v, u) }
}

/// G(n, p): every pair independently with probability p. Expected edges p·n(n−1)/2.
pub fn erdos_renyi(n: usize, p: f64, rng: &mut Rng) -> Vec<(usize, usize)> {
    let mut out = vec![];
    for u in 0..n {
        for v in u + 1..n {
            if rng.bool(p) {
                out.push((u, v));
            }
        }
    }
    out
}

/// Barabási–Albert preferential attachment (NetworkX convention: initial star on m+1 nodes, then each new node
/// attaches to m distinct existing nodes chosen proportionally to degree). Exactly m·(n−m) edges.
/// Returns no edges if m == 0 or m >= n.
pub fn barabasi_albert(n: usize, m: usize, rng: &mut Rng) -> Vec<(usize, usize)> {
    if m == 0 || m >= n {
        return vec![];
    }
    let mut edges: BTreeSet<(usize, usize)> = (1..=m).map(|i| (0, i)).collect();
    // Each node appears once per incident edge.
    let mut repeated: Vec<usize> = edges.iter().flat_map(|&(a, b)| [a, b]).collect();
    for source in m + 1..n {
        let mut targets: BTreeSet<usize> = BTreeSet::new();
        while targets.len() < m {
            targets.insert(*rng.pick(&repeated));
        }
        for &t in &targets {
            edges.insert(norm(source, t));
            repeated.push(t);
            repeated.push(source);
        }
    }
    edges.into_iter().collect()
}

/// Watts–Strogatz small world: ring lattice with k/2 neighbours per side, each lattice edge rewired with
/// probability beta (NetworkX convention: keep u, pick a new w avoiding self-loops and duplicates).
/// Exactly n·(k/2) edges. k is rounded down to even; returns no edges if k == 0 or k >= n.
pub fn watts_strogatz(n: usize, k: usize, beta: f64, rng: &mut Rng) -> Vec<(usize, usize)> {
    let half = k / 2;
    if half == 0 || k >= n {
        return vec![];
    }
    let mut edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut deg = vec![0usize; n];
    for u in 0..n {
        for j in 1..=half {
            if edges.insert(norm(u, (u + j) % n)) {
                deg[u] += 1;
                deg[(u + j) % n] += 1;
            }
        }
    }
    for j in 1..=half {
        for u in 0..n {
            let v = (u + j) % n;
            if !rng.bool(beta) || !edges.contains(&norm(u, v)) || deg[u] >= n - 1 {
                continue;
            }
            let w = loop {
                let w = rng.range(0, n as u64 - 1) as usize;
                if w != u && !edges.contains(&norm(u, w)) {
                    break w;
                }
            };
            edges.remove(&norm(u, v));
            deg[v] -= 1;
            edges.insert(norm(u, w));
            deg[w] += 1;
        }
    }
    edges.into_iter().collect()
}

/// Stochastic block model: nodes numbered block by block; pairs within a block linked with p_in, across with p_out.
pub fn stochastic_block(sizes: &[usize], p_in: f64, p_out: f64, rng: &mut Rng) -> Vec<(usize, usize)> {
    let block: Vec<usize> = sizes.iter().enumerate().flat_map(|(b, &s)| std::iter::repeat_n(b, s)).collect();
    let n = block.len();
    let mut out = vec![];
    for u in 0..n {
        for v in u + 1..n {
            let p = if block[u] == block[v] { p_in } else { p_out };
            if rng.bool(p) {
                out.push((u, v));
            }
        }
    }
    out
}

/// Build an undirected, unit-weight nc-graph [`nc_graph::Graph`] on nodes `0..n` from an edge list.
pub fn to_graph(n: usize, edges: &[(usize, usize)]) -> nc_graph::Graph {
    nc_graph::Graph::from_edges(n, false, edges.iter().map(|&(u, v)| (u, v, 1.0)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn simple(edges: &[(usize, usize)], n: usize) {
        let set: BTreeSet<_> = edges.iter().copied().collect();
        assert_eq!(set.len(), edges.len(), "duplicates");
        assert!(edges.iter().all(|&(u, v)| u < v && v < n), "self-loop/order/range");
        assert!(edges.windows(2).all(|w| w[0] < w[1]), "sorted");
    }

    #[test]
    fn erdos_renyi_edge_count() {
        let (n, p) = (200, 0.05);
        let e = erdos_renyi(n, p, &mut Rng::new(1));
        simple(&e, n);
        let expected = p * (n * (n - 1) / 2) as f64;
        let sd = (expected * (1.0 - p)).sqrt();
        assert!((e.len() as f64 - expected).abs() < 4.0 * sd, "{} vs {expected}", e.len());
        assert_eq!(e, erdos_renyi(n, p, &mut Rng::new(1)));
        assert_ne!(e, erdos_renyi(n, p, &mut Rng::new(2)));
    }

    #[test]
    fn barabasi_albert_edge_count() {
        for (n, m) in [(100, 1), (150, 2), (300, 3)] {
            let e = barabasi_albert(n, m, &mut Rng::new(5));
            simple(&e, n);
            assert_eq!(e.len(), m * (n - m));
            assert_eq!(e, barabasi_albert(n, m, &mut Rng::new(5)));
            // Connected by construction.
            let g = to_graph(n, &e);
            assert_eq!(nc_graph::connected_components(&g).len(), 1);
        }
        assert!(barabasi_albert(3, 3, &mut Rng::new(1)).is_empty());
    }

    #[test]
    fn watts_strogatz_edge_count() {
        for beta in [0.0, 0.1, 0.5, 1.0] {
            let e = watts_strogatz(120, 6, beta, &mut Rng::new(9));
            simple(&e, 120);
            assert_eq!(e.len(), 120 * 3);
        }
        let lattice = watts_strogatz(10, 4, 0.0, &mut Rng::new(1));
        assert!(lattice.contains(&(0, 1)) && lattice.contains(&(0, 2)) && lattice.contains(&(8, 9)) && lattice.contains(&(0, 9)));
        assert_eq!(watts_strogatz(50, 4, 0.2, &mut Rng::new(3)), watts_strogatz(50, 4, 0.2, &mut Rng::new(3)));
    }

    #[test]
    fn stochastic_block_structure() {
        let sizes = [40, 40, 40];
        let e = stochastic_block(&sizes, 0.3, 0.01, &mut Rng::new(4));
        simple(&e, 120);
        let within = e.iter().filter(|&&(u, v)| u / 40 == v / 40).count() as f64;
        let across = e.len() as f64 - within;
        let exp_in = 0.3 * 3.0 * (40.0 * 39.0 / 2.0);
        let exp_out = 0.01 * 3.0 * 1600.0;
        assert!((within - exp_in).abs() < 0.15 * exp_in, "{within} vs {exp_in}");
        assert!((across - exp_out).abs() < 0.6 * exp_out + 5.0, "{across} vs {exp_out}");
        assert_eq!(e, stochastic_block(&sizes, 0.3, 0.01, &mut Rng::new(4)));
    }
}
