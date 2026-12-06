//! Single-source shortest paths: BFS hop counts and Dijkstra.

use std::cmp::Ordering;
use std::collections::{BinaryHeap, VecDeque};

use crate::Graph;

/// Sentinel for "not reached" in internal distance buffers.
pub(crate) const UNREACHED: usize = usize::MAX;

/// Which adjacency a BFS follows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dir {
    /// Out-edges (all edges if undirected).
    Out,
    /// In-edges, i.e. BFS on the reversed graph (same as `Out` if undirected).
    In,
}

/// BFS hop distances from `src` into `dist` (must have length n; overwritten).
/// Returns `(nodes reached including src, sum of distances)`. `queue` is scratch space.
pub(crate) fn bfs_distances(g: &Graph, src: usize, dir: Dir, dist: &mut [usize], queue: &mut VecDeque<usize>) -> (usize, usize) {
    dist.fill(UNREACHED);
    queue.clear();
    dist[src] = 0;
    queue.push_back(src);
    let (mut reached, mut total) = (0usize, 0usize);
    while let Some(u) = queue.pop_front() {
        reached += 1;
        total += dist[u];
        let nbrs = match dir {
            Dir::Out => g.neighbors(u),
            Dir::In => g.in_neighbors(u),
        };
        for &(v, _) in nbrs {
            if dist[v] == UNREACHED {
                dist[v] = dist[u] + 1;
                queue.push_back(v);
            }
        }
    }
    (reached, total)
}

/// Unweighted shortest-path lengths (hop counts) from `src`, following out-edges if the
/// graph is directed. `None` = unreachable. O(n + m).
///
/// # Panics
/// If `src` is not a node.
pub fn shortest_path_lengths(g: &Graph, src: usize) -> Vec<Option<usize>> {
    let n = g.node_count();
    assert!(src < n, "source {src} out of range for {n} nodes");
    let mut dist = vec![UNREACHED; n];
    bfs_distances(g, src, Dir::Out, &mut dist, &mut VecDeque::new());
    dist.into_iter().map(|d| (d != UNREACHED).then_some(d)).collect()
}

/// Min-heap entry ordered by distance (ties broken by node id for determinism).
#[derive(PartialEq)]
struct HeapItem {
    dist: f64,
    node: usize,
}

impl Eq for HeapItem {}

impl Ord for HeapItem {
    fn cmp(&self, other: &Self) -> Ordering {
        // Reversed: BinaryHeap is a max-heap, we want the smallest distance on top.
        other.dist.total_cmp(&self.dist).then_with(|| other.node.cmp(&self.node))
    }
}

impl PartialOrd for HeapItem {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Weighted shortest-path distances from `src` (Dijkstra with a binary heap and lazy
/// deletion), following out-edges if directed. `None` = unreachable. O((n + m) log n).
///
/// # Panics
/// If `src` is not a node.
pub fn dijkstra(g: &Graph, src: usize) -> Vec<Option<f64>> {
    let n = g.node_count();
    assert!(src < n, "source {src} out of range for {n} nodes");
    let mut dist: Vec<Option<f64>> = vec![None; n];
    let mut done = vec![false; n];
    let mut heap = BinaryHeap::new();
    dist[src] = Some(0.0);
    heap.push(HeapItem { dist: 0.0, node: src });
    while let Some(HeapItem { dist: d, node: u }) = heap.pop() {
        if done[u] {
            continue; // stale entry
        }
        done[u] = true;
        for &(v, w) in g.neighbors(u) {
            let nd = d + w;
            if !done[v] && dist[v].is_none_or(|old| nd < old) {
                dist[v] = Some(nd);
                heap.push(HeapItem { dist: nd, node: v });
            }
        }
    }
    dist
}
