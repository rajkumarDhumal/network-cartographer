//! Adjacency-list graph used by every algorithm in this crate.

use serde::{Deserialize, Serialize};

/// A simple (no self-loops, no parallel edges) graph on nodes `0..n`.
///
/// * Adjacency lists are kept **sorted by neighbour id**, so every traversal that "scans
///   neighbours" does so in ascending id order (the fixture convention).
/// * Adding an edge that already exists keeps the **minimum** weight.
/// * Self-loops are silently ignored.
/// * Directed graphs additionally keep an incoming adjacency list so algorithms that need
///   predecessors (closeness, Brandes back-propagation, weak components) are O(deg).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Graph {
    directed: bool,
    out_adj: Vec<Vec<(usize, f64)>>,
    /// Incoming adjacency; empty `Vec` for undirected graphs (use `out_adj`).
    in_adj: Vec<Vec<(usize, f64)>>,
    edges: usize,
}

/// Insert `(v, w)` into a sorted adjacency list. Returns `true` if a new entry was created;
/// if `v` is already present the smaller weight is kept.
fn upsert(list: &mut Vec<(usize, f64)>, v: usize, w: f64) -> bool {
    match list.binary_search_by_key(&v, |&(x, _)| x) {
        Ok(i) => {
            if w < list[i].1 {
                list[i].1 = w;
            }
            false
        }
        Err(i) => {
            list.insert(i, (v, w));
            true
        }
    }
}

impl Graph {
    /// Empty graph with `n` isolated nodes.
    pub fn new(n: usize, directed: bool) -> Self {
        Self { directed, out_adj: vec![Vec::new(); n], in_adj: if directed { vec![Vec::new(); n] } else { Vec::new() }, edges: 0 }
    }

    /// Build a graph from `(u, v, weight)` triples (see [`Graph::add_edge`]).
    pub fn from_edges<I>(n: usize, directed: bool, edges: I) -> Self
    where
        I: IntoIterator<Item = (usize, usize, f64)>,
    {
        let mut g = Self::new(n, directed);
        for (u, v, w) in edges {
            g.add_edge(u, v, w);
        }
        g
    }

    /// Add edge `u -> v` (or `u -- v` if undirected) with weight `w`.
    ///
    /// Self-loops are ignored; a repeated edge keeps the minimum weight.
    ///
    /// # Panics
    /// If `u` or `v` is not a node, or `w` is negative / not finite (Dijkstra requires
    /// non-negative weights).
    pub fn add_edge(&mut self, u: usize, v: usize, w: f64) {
        let n = self.node_count();
        assert!(u < n && v < n, "edge ({u}, {v}) out of range for {n} nodes");
        assert!(w.is_finite() && w >= 0.0, "edge weight must be finite and >= 0, got {w}");
        if u == v {
            return;
        }
        let new = if self.directed {
            upsert(&mut self.in_adj[v], u, w);
            upsert(&mut self.out_adj[u], v, w)
        } else {
            upsert(&mut self.out_adj[v], u, w);
            upsert(&mut self.out_adj[u], v, w)
        };
        if new {
            self.edges += 1;
        }
    }

    pub fn node_count(&self) -> usize {
        self.out_adj.len()
    }

    /// Number of edges (an undirected edge counts once).
    pub fn edge_count(&self) -> usize {
        self.edges
    }

    pub fn is_directed(&self) -> bool {
        self.directed
    }

    /// Out-neighbours (all neighbours if undirected), sorted by id, with weights.
    pub fn neighbors(&self, u: usize) -> &[(usize, f64)] {
        &self.out_adj[u]
    }

    /// In-neighbours (all neighbours if undirected), sorted by id, with weights.
    pub fn in_neighbors(&self, u: usize) -> &[(usize, f64)] {
        if self.directed { &self.in_adj[u] } else { &self.out_adj[u] }
    }

    /// Edges as `(u, v, w)`; undirected edges are reported once with `u < v`.
    /// Ordered lexicographically.
    pub fn edges(&self) -> impl Iterator<Item = (usize, usize, f64)> + '_ {
        let directed = self.directed;
        self.out_adj.iter().enumerate().flat_map(move |(u, list)| list.iter().filter(move |&&(v, _)| directed || u < v).map(move |&(v, w)| (u, v, w)))
    }

    /// Neighbour ids of the underlying undirected graph (out ∪ in), sorted, deduplicated.
    pub(crate) fn undirected_adjacency(&self) -> Vec<Vec<usize>> {
        (0..self.node_count())
            .map(|u| {
                let mut ids: Vec<usize> = self.out_adj[u].iter().map(|&(v, _)| v).collect();
                if self.directed {
                    ids.extend(self.in_adj[u].iter().map(|&(v, _)| v));
                    ids.sort_unstable();
                    ids.dedup();
                }
                ids
            })
            .collect()
    }
}
