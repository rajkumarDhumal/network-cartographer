//! Whole-graph measures: diameter, density, algebraic connectivity.

use std::collections::VecDeque;

use nalgebra::DMatrix;

use crate::Graph;
use crate::paths::{Dir, UNREACHED, bfs_distances};

/// Hop-count diameter (maximum eccentricity), ignoring weights. `None` if the graph is
/// empty or not (strongly, if directed) connected. O(n·(n + m)).
pub fn diameter(g: &Graph) -> Option<usize> {
    let n = g.node_count();
    if n == 0 {
        return None;
    }
    let mut dist = vec![UNREACHED; n];
    let mut queue = VecDeque::with_capacity(n);
    let mut diam = 0;
    for s in 0..n {
        let (reached, _) = bfs_distances(g, s, Dir::Out, &mut dist, &mut queue);
        if reached != n {
            return None;
        }
        diam = diam.max(dist.iter().copied().max().unwrap_or(0));
    }
    Some(diam)
}

/// Edge density: `2m / (n(n-1))` undirected, `m / (n(n-1))` directed; 0 for n ≤ 1.
pub fn density(g: &Graph) -> f64 {
    let n = g.node_count() as f64;
    let m = g.edge_count() as f64;
    if g.node_count() <= 1 {
        return 0.0;
    }
    if g.is_directed() { m / (n * (n - 1.0)) } else { 2.0 * m / (n * (n - 1.0)) }
}

/// Algebraic connectivity (Fiedler value): second-smallest eigenvalue of the unweighted
/// Laplacian `L = D - A`, computed from the dense symmetric eigen-decomposition
/// (nalgebra; eigenvalues only). O(n³) time, O(n²) memory.
///
/// Returns `None` for directed graphs, graphs with fewer than 2 nodes, and disconnected
/// graphs (whose algebraic connectivity is 0 by definition).
pub fn algebraic_connectivity(g: &Graph) -> Option<f64> {
    let n = g.node_count();
    if g.is_directed() || n < 2 || crate::connected_components(g).len() != 1 {
        return None;
    }
    let mut lap = DMatrix::<f64>::zeros(n, n);
    for u in 0..n {
        let nbrs = g.neighbors(u);
        lap[(u, u)] = nbrs.len() as f64;
        for &(v, _) in nbrs {
            lap[(u, v)] = -1.0;
        }
    }
    let mut ev: Vec<f64> = lap.symmetric_eigenvalues().iter().copied().collect();
    ev.sort_unstable_by(f64::total_cmp);
    Some(ev[1])
}
