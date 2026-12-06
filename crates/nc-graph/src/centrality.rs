//! Degree, betweenness (Brandes), closeness and eigenvector (power iteration) centrality.
//!
//! All centralities ignore edge weights (hop-count semantics), matching the fixtures.

use std::collections::VecDeque;

use crate::Graph;
use crate::paths::{Dir, UNREACHED, bfs_distances};

/// Degree of every node. Directed graphs: in-degree + out-degree (NetworkX `DiGraph.degree`).
pub fn degree(g: &Graph) -> Vec<usize> {
    (0..g.node_count()).map(|u| if g.is_directed() { g.neighbors(u).len() + g.in_neighbors(u).len() } else { g.neighbors(u).len() }).collect()
}

/// Out-degree of every node (= degree if undirected).
pub fn out_degree(g: &Graph) -> Vec<usize> {
    (0..g.node_count()).map(|u| g.neighbors(u).len()).collect()
}

/// In-degree of every node (= degree if undirected).
pub fn in_degree(g: &Graph) -> Vec<usize> {
    (0..g.node_count()).map(|u| g.in_neighbors(u).len()).collect()
}

/// NetworkX degree centrality: `degree / (n - 1)`; directed uses `(in + out) / (n - 1)`.
/// A single-node graph gets 1.0 (NetworkX convention).
pub fn degree_centrality(g: &Graph) -> Vec<f64> {
    let n = g.node_count();
    if n <= 1 {
        return vec![1.0; n];
    }
    let s = 1.0 / (n as f64 - 1.0);
    degree(g).into_iter().map(|d| d as f64 * s).collect()
}

/// Unweighted betweenness centrality (Brandes 2001), endpoints excluded.
///
/// For every source s: BFS computing shortest-path counts σ, then back-propagate
/// dependencies δ(v) = Σ_{w: v ∈ pred(w)} σ(v)/σ(w)·(1 + δ(w)) in reverse BFS order.
/// Predecessors are found on the fly (in-neighbours one hop closer to s), so no
/// per-source predecessor lists are allocated. O(n·m) time, O(n + m) memory.
///
/// Normalisation matches NetworkX (`endpoints=False`):
/// * `normalized = true`: divide the ordered-pair sum by `(n-1)(n-2)` for both directed and
///   undirected graphs (no scaling when n ≤ 2);
/// * `normalized = false`: undirected values are halved (each unordered pair was counted
///   twice); directed values are left as is.
pub fn betweenness_centrality(g: &Graph, normalized: bool) -> Vec<f64> {
    let n = g.node_count();
    let mut bc = vec![0.0f64; n];
    let mut dist = vec![UNREACHED; n];
    let mut sigma = vec![0.0f64; n];
    let mut delta = vec![0.0f64; n];
    let mut order: Vec<usize> = Vec::with_capacity(n); // BFS order = non-decreasing distance
    let mut queue = VecDeque::with_capacity(n);

    for s in 0..n {
        // Reset only what the previous source touched.
        for &v in &order {
            dist[v] = UNREACHED;
            sigma[v] = 0.0;
            delta[v] = 0.0;
        }
        order.clear();
        dist[s] = 0;
        sigma[s] = 1.0;
        queue.push_back(s);
        while let Some(v) = queue.pop_front() {
            order.push(v);
            let dv = dist[v];
            for &(w, _) in g.neighbors(v) {
                if dist[w] == UNREACHED {
                    dist[w] = dv + 1;
                    queue.push_back(w);
                }
                if dist[w] == dv + 1 {
                    sigma[w] += sigma[v];
                }
            }
        }
        for &w in order.iter().rev() {
            if w == s {
                continue;
            }
            let coeff = (1.0 + delta[w]) / sigma[w];
            let dw = dist[w];
            for &(v, _) in g.in_neighbors(w) {
                if dist[v] != UNREACHED && dist[v] + 1 == dw {
                    delta[v] += sigma[v] * coeff;
                }
            }
            bc[w] += delta[w];
        }
    }

    let scale = if normalized { (n > 2).then(|| 1.0 / ((n as f64 - 1.0) * (n as f64 - 2.0))) } else { (!g.is_directed()).then_some(0.5) };
    if let Some(s) = scale {
        for b in &mut bc {
            *b *= s;
        }
    }
    bc
}

/// Closeness centrality, NetworkX default (`wf_improved = True`, Wasserman–Faust):
/// `C(u) = (r-1)/Σd · (r-1)/(n-1)` where r is the number of nodes that can reach u
/// (including u) and Σd the sum of their hop distances to u; 0 if nothing else reaches u.
/// Directed graphs use **incoming** distances (BFS on the reversed graph), as NetworkX does.
/// O(n·(n + m)).
pub fn closeness_centrality(g: &Graph) -> Vec<f64> {
    let n = g.node_count();
    let mut dist = vec![UNREACHED; n];
    let mut queue = VecDeque::with_capacity(n);
    (0..n)
        .map(|u| {
            let (reached, total) = bfs_distances(g, u, Dir::In, &mut dist, &mut queue);
            if total > 0 && n > 1 {
                let r = reached as f64 - 1.0;
                let c = r / total as f64;
                c * (r / (n as f64 - 1.0))
            } else {
                0.0
            }
        })
        .collect()
}

/// Eigenvector centrality by power iteration on `A + I`, exactly as NetworkX
/// `eigenvector_centrality` (unweighted): start from the uniform vector 1/n, iterate
/// `x ← (A + I) x` (for directed graphs x(v) accumulates over **in**-edges u → v),
/// L2-normalise, and stop when `Σ|x - x_prev| < n · tol`.
///
/// The `+ I` shift keeps the iteration convergent on bipartite graphs (where A has
/// eigenvalues ±λ_max) without changing the eigenvectors. Returns `None` for an empty
/// graph or if not converged within `max_iter` iterations. O(max_iter · (n + m)).
pub fn eigenvector_centrality(g: &Graph, max_iter: usize, tol: f64) -> Option<Vec<f64>> {
    let n = g.node_count();
    if n == 0 {
        return None;
    }
    let mut x = vec![1.0 / n as f64; n];
    let mut next = vec![0.0f64; n];
    for _ in 0..max_iter {
        next.copy_from_slice(&x);
        for (u, &xu) in x.iter().enumerate() {
            for &(v, _) in g.neighbors(u) {
                next[v] += xu;
            }
        }
        let norm = next.iter().map(|v| v * v).sum::<f64>().sqrt();
        let norm = if norm == 0.0 { 1.0 } else { norm };
        let mut err = 0.0;
        for (nv, &xv) in next.iter_mut().zip(&x) {
            *nv /= norm;
            err += (*nv - xv).abs();
        }
        std::mem::swap(&mut x, &mut next);
        if err < n as f64 * tol {
            return Some(x);
        }
    }
    None
}

/// Brandes betweenness estimated from `pivots` source nodes, chosen deterministically from `seed` and
/// scaled by n / pivots. Matches `betweenness_centrality` when pivots >= n. Used above
/// ≈5,000 nodes (plan v1.1); exact Brandes takes 2.2 s at 5k.
///
/// Pivots are a uniform sample without replacement (partial Fisher–Yates driven by splitmix64), so the
/// estimate is unbiased: every source contributes with probability k/n and is scaled by n/k. With
/// `pivots >= n` every node is a source, visited in index order, so the result is bit-identical to
/// [`betweenness_centrality`]. `pivots == 0` (or an empty graph) yields all zeros. Normalisation and the
/// directed/undirected handling are the same as the exact function. O(k·m) time, O(n + m) memory.
pub fn betweenness_sampled(g: &Graph, pivots: usize, seed: u64, normalized: bool) -> Vec<f64> {
    let n = g.node_count();
    if n == 0 || pivots == 0 {
        return vec![0.0; n];
    }
    let sources: Vec<usize> = if pivots >= n {
        (0..n).collect()
    } else {
        let mut ids: Vec<usize> = (0..n).collect();
        let mut state = seed;
        for i in 0..pivots {
            // Uniform index in i..n (the modulo bias is negligible for n << 2^64).
            let j = i + (splitmix64(&mut state) % (n - i) as u64) as usize;
            ids.swap(i, j);
        }
        ids.truncate(pivots);
        ids.sort_unstable();
        ids
    };
    let k = sources.len();

    let mut bc = vec![0.0f64; n];
    let mut dist = vec![UNREACHED; n];
    let mut sigma = vec![0.0f64; n];
    let mut delta = vec![0.0f64; n];
    let mut order: Vec<usize> = Vec::with_capacity(n);
    let mut queue = VecDeque::with_capacity(n);
    for &s in &sources {
        for &v in &order {
            dist[v] = UNREACHED;
            sigma[v] = 0.0;
            delta[v] = 0.0;
        }
        order.clear();
        dist[s] = 0;
        sigma[s] = 1.0;
        queue.push_back(s);
        while let Some(v) = queue.pop_front() {
            order.push(v);
            let dv = dist[v];
            for &(w, _) in g.neighbors(v) {
                if dist[w] == UNREACHED {
                    dist[w] = dv + 1;
                    queue.push_back(w);
                }
                if dist[w] == dv + 1 {
                    sigma[w] += sigma[v];
                }
            }
        }
        for &w in order.iter().rev() {
            if w == s {
                continue;
            }
            let coeff = (1.0 + delta[w]) / sigma[w];
            let dw = dist[w];
            for &(v, _) in g.in_neighbors(w) {
                if dist[v] != UNREACHED && dist[v] + 1 == dw {
                    delta[v] += sigma[v] * coeff;
                }
            }
            bc[w] += delta[w];
        }
    }

    // Extrapolate the k sources to all n (no-op when every node was a source).
    let extrapolate = if k < n { Some(n as f64 / k as f64) } else { None };
    let norm = if normalized { (n > 2).then(|| 1.0 / ((n as f64 - 1.0) * (n as f64 - 2.0))) } else { (!g.is_directed()).then_some(0.5) };
    if let Some(e) = extrapolate {
        for b in &mut bc {
            *b *= e;
        }
    }
    if let Some(s) = norm {
        for b in &mut bc {
            *b *= s;
        }
    }
    bc
}

/// splitmix64 step (Steele, Lea & Flood 2014): a tiny, well-mixed deterministic generator.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

#[cfg(test)]
mod sampled_tests {
    use super::*;

    fn ba_graph(n: usize, m: usize, seed: u64) -> Graph {
        // Barabási–Albert-like: each new node links to m targets picked proportionally to degree.
        let mut g = Graph::new(n, false);
        let mut ends: Vec<usize> = Vec::new();
        for u in 0..=m {
            for v in 0..u {
                g.add_edge(u, v, 1.0);
                ends.push(u);
                ends.push(v);
            }
        }
        let mut st = seed;
        for u in (m + 1)..n {
            let mut picked: Vec<usize> = Vec::new();
            while picked.len() < m {
                let t = ends[(splitmix64(&mut st) % ends.len() as u64) as usize];
                if !picked.contains(&t) {
                    picked.push(t);
                }
            }
            for t in picked {
                g.add_edge(u, t, 1.0);
                ends.push(u);
                ends.push(t);
            }
        }
        g
    }

    fn ranks(v: &[f64]) -> Vec<f64> {
        let mut idx: Vec<usize> = (0..v.len()).collect();
        idx.sort_by(|&a, &b| v[a].total_cmp(&v[b]));
        let mut r = vec![0.0; v.len()];
        let mut i = 0;
        while i < idx.len() {
            let mut j = i;
            while j + 1 < idx.len() && v[idx[j + 1]] == v[idx[i]] {
                j += 1;
            }
            let avg = (i + j) as f64 / 2.0;
            for &k in &idx[i..=j] {
                r[k] = avg;
            }
            i = j + 1;
        }
        r
    }

    fn spearman(a: &[f64], b: &[f64]) -> f64 {
        let (ra, rb) = (ranks(a), ranks(b));
        let n = ra.len() as f64;
        let (ma, mb) = (ra.iter().sum::<f64>() / n, rb.iter().sum::<f64>() / n);
        let mut cov = 0.0;
        let (mut va, mut vb) = (0.0, 0.0);
        for (x, y) in ra.iter().zip(&rb) {
            cov += (x - ma) * (y - mb);
            va += (x - ma).powi(2);
            vb += (y - mb).powi(2);
        }
        cov / (va.sqrt() * vb.sqrt())
    }

    #[test]
    fn all_pivots_equals_exact() {
        let und = ba_graph(60, 2, 7);
        let mut dir = Graph::new(40, true);
        let mut st = 3u64;
        for _ in 0..120 {
            let u = (splitmix64(&mut st) % 40) as usize;
            let v = (splitmix64(&mut st) % 40) as usize;
            dir.add_edge(u, v, 1.0);
        }
        for g in [&und, &dir] {
            for normalized in [true, false] {
                let exact = betweenness_centrality(g, normalized);
                for pivots in [g.node_count(), g.node_count() + 5, usize::MAX] {
                    assert_eq!(betweenness_sampled(g, pivots, 42, normalized), exact);
                }
            }
        }
    }

    #[test]
    fn deterministic_and_degenerate_inputs() {
        let g = ba_graph(200, 2, 1);
        assert_eq!(betweenness_sampled(&g, 32, 9, true), betweenness_sampled(&g, 32, 9, true));
        assert_ne!(betweenness_sampled(&g, 32, 9, true), betweenness_sampled(&g, 32, 10, true));
        assert_eq!(betweenness_sampled(&g, 0, 9, true), vec![0.0; 200]);
        assert!(betweenness_sampled(&Graph::new(0, false), 8, 1, true).is_empty());
        // A path a-b-c: with one pivot the estimate is still finite and non-negative.
        let p = Graph::from_edges(3, false, [(0, 1, 1.0), (1, 2, 1.0)]);
        let est = betweenness_sampled(&p, 1, 5, true);
        assert!(est.iter().all(|v| v.is_finite() && *v >= 0.0));
        assert_eq!(est[0], 0.0);
        assert_eq!(est[2], 0.0);
    }

    #[test]
    fn unbiased_on_average() {
        // Averaging over many seeds converges to the exact value (unbiased estimator).
        let g = ba_graph(150, 2, 11);
        let exact = betweenness_centrality(&g, true);
        let runs = 200;
        let mut mean = vec![0.0; g.node_count()];
        for seed in 0..runs {
            for (m, v) in mean.iter_mut().zip(betweenness_sampled(&g, 15, seed, true)) {
                *m += v / runs as f64;
            }
        }
        let top = (0..g.node_count()).max_by(|&a, &b| exact[a].total_cmp(&exact[b])).unwrap();
        let rel = (mean[top] - exact[top]).abs() / exact[top];
        assert!(rel < 0.1, "mean {} vs exact {}", mean[top], exact[top]);
    }

    #[test]
    fn rank_correlation_on_ba_2000() {
        let g = ba_graph(2000, 2, 2024);
        let exact = betweenness_centrality(&g, true);
        let est = betweenness_sampled(&g, 256, 0xC0FFEE, true);
        let mut idx: Vec<usize> = (0..g.node_count()).collect();
        idx.sort_by(|&a, &b| exact[b].total_cmp(&exact[a]));
        let top: Vec<usize> = idx[..100].to_vec();
        let ex: Vec<f64> = top.iter().map(|&i| exact[i]).collect();
        let es: Vec<f64> = top.iter().map(|&i| est[i]).collect();
        let rho = spearman(&ex, &es);
        assert!(rho > 0.9, "spearman top-100 = {rho}");
        let all = spearman(&exact, &est);
        assert!(all > 0.9, "spearman all = {all}");
    }
}
