//! Cut vertices (articulation points) and cut edges (bridges) via Tarjan's low-link.

use crate::Graph;

struct LowLink {
    articulation: Vec<bool>,
    bridges: Vec<(usize, usize)>,
}

/// One iterative DFS over the underlying undirected graph computing discovery times and
/// low-links. `low[v]` = smallest discovery time reachable from v's DFS subtree using at
/// most one back edge. For tree edge (p, v):
/// * `low[v] >  disc[p]`  ⇔ (p, v) is a bridge;
/// * `low[v] >= disc[p]`  ⇔ p separates v's subtree (p an articulation point unless root);
/// * a DFS root is an articulation point iff it has ≥ 2 DFS children.
///
/// Parallel edges are impossible in [`Graph`], so skipping the parent *node* when looking
/// for back edges is correct.
fn lowlink(g: &Graph) -> LowLink {
    const NONE: usize = usize::MAX;
    let adj = g.undirected_adjacency();
    let n = adj.len();
    let mut disc = vec![NONE; n];
    let mut low = vec![0usize; n];
    let mut articulation = vec![false; n];
    let mut bridges = Vec::new();
    let mut timer = 0usize;
    // Frames: (node, parent, next-neighbour-index).
    let mut stack: Vec<(usize, usize, usize)> = Vec::new();

    for root in 0..n {
        if disc[root] != NONE {
            continue;
        }
        disc[root] = timer;
        low[root] = timer;
        timer += 1;
        let mut root_children = 0usize;
        stack.push((root, NONE, 0));
        while let Some(frame) = stack.last_mut() {
            let (v, parent, i) = *frame;
            if i < adj[v].len() {
                frame.2 += 1;
                let w = adj[v][i];
                if w == parent {
                    continue;
                }
                if disc[w] == NONE {
                    disc[w] = timer;
                    low[w] = timer;
                    timer += 1;
                    if v == root {
                        root_children += 1;
                    }
                    stack.push((w, v, 0));
                } else {
                    low[v] = low[v].min(disc[w]);
                }
            } else {
                stack.pop();
                if parent != NONE {
                    low[parent] = low[parent].min(low[v]);
                    if low[v] > disc[parent] {
                        bridges.push((parent.min(v), parent.max(v)));
                    }
                    if parent != root && low[v] >= disc[parent] {
                        articulation[parent] = true;
                    }
                }
            }
        }
        if root_children >= 2 {
            articulation[root] = true;
        }
    }
    bridges.sort_unstable();
    LowLink { articulation, bridges }
}

/// Articulation points (cut vertices) of the underlying undirected graph, sorted.
/// Tarjan low-link, iterative. O(n + m).
pub fn articulation_points(g: &Graph) -> Vec<usize> {
    lowlink(g).articulation.iter().enumerate().filter_map(|(v, &is_ap)| is_ap.then_some(v)).collect()
}

/// Bridges (cut edges) of the underlying undirected graph as `(min, max)` pairs, sorted.
/// Tarjan low-link, iterative. O(n + m).
pub fn bridges(g: &Graph) -> Vec<(usize, usize)> {
    lowlink(g).bridges
}
