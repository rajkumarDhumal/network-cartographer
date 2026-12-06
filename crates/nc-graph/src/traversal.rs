//! Breadth-first and depth-first traversal orders.

use std::collections::VecDeque;

use crate::Graph;

/// BFS visiting order from `src`.
///
/// Nodes are marked visited when **enqueued**; when a node is dequeued its (out-)neighbours
/// are scanned in ascending id order. Only nodes reachable from `src` are listed.
/// O(n + m).
///
/// # Panics
/// If `src` is not a node.
pub fn bfs_order(g: &Graph, src: usize) -> Vec<usize> {
    let n = g.node_count();
    assert!(src < n, "source {src} out of range for {n} nodes");
    let mut seen = vec![false; n];
    let mut order = Vec::new();
    let mut queue = VecDeque::new();
    seen[src] = true;
    queue.push_back(src);
    while let Some(u) = queue.pop_front() {
        order.push(u);
        for &(v, _) in g.neighbors(u) {
            if !seen[v] {
                seen[v] = true;
                queue.push_back(v);
            }
        }
    }
    order
}

/// DFS preorder from `src` with the semantics of the classic **recursive** algorithm:
/// append a node on first visit, then examine its (out-)neighbours in ascending id order
/// and descend immediately into each still-unvisited one.
///
/// Implemented iteratively with an explicit stack of `(node, next-neighbour-index)` frames,
/// which reproduces the recursive order exactly without risking stack overflow on long
/// paths. Only nodes reachable from `src` are listed. O(n + m).
///
/// # Panics
/// If `src` is not a node.
pub fn dfs_preorder(g: &Graph, src: usize) -> Vec<usize> {
    let n = g.node_count();
    assert!(src < n, "source {src} out of range for {n} nodes");
    let mut seen = vec![false; n];
    let mut order = vec![src];
    seen[src] = true;
    let mut stack: Vec<(usize, usize)> = vec![(src, 0)];
    while let Some(frame) = stack.last_mut() {
        let (u, i) = *frame;
        let nbrs = g.neighbors(u);
        if i < nbrs.len() {
            frame.1 += 1;
            let v = nbrs[i].0;
            if !seen[v] {
                seen[v] = true;
                order.push(v);
                stack.push((v, 0));
            }
        } else {
            stack.pop();
        }
    }
    order
}
