//! `nc-graph` — hand-implemented graph algorithms for Network Cartographer (plan.md M6, §7
//! "Graph theory").
//!
//! Everything works on the small adjacency-list [`Graph`] (nodes `0..n`, sorted adjacency,
//! no self-loops, no parallel edges). Results indexed by node are plain `Vec`s where entry
//! `i` belongs to node `i`. The algorithms are validated against NetworkX golden fixtures
//! (`fixtures/graphs/*.json`) and cross-checked against petgraph / rustworkx-core in the
//! test suite; see the crate README for conventions and tolerances.

mod centrality;
mod components;
mod connectivity;
mod graph;
mod metrics;
mod paths;
mod traversal;

pub use centrality::{
    betweenness_centrality, betweenness_sampled, closeness_centrality, degree, degree_centrality, eigenvector_centrality, in_degree, out_degree,
};
pub use components::{connected_components, strongly_connected_components, weakly_connected_components};
pub use connectivity::{articulation_points, bridges};
pub use graph::Graph;
pub use metrics::{algebraic_connectivity, density, diameter};
pub use paths::{dijkstra, shortest_path_lengths};
pub use traversal::{bfs_order, dfs_preorder};
