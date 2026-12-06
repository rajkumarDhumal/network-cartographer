//! Connected, weakly connected and strongly connected components.

use crate::Graph;

/// Sort each component, then sort the list by smallest member.
fn canonical(mut comps: Vec<Vec<usize>>) -> Vec<Vec<usize>> {
    for c in &mut comps {
        c.sort_unstable();
    }
    comps.sort_unstable_by_key(|c| c[0]);
    comps
}

/// Connected components of the underlying undirected graph (for a directed graph this is
/// the same as [`weakly_connected_components`]). Each component is sorted ascending and
/// the list is sorted by smallest member. O(n + m).
pub fn connected_components(g: &Graph) -> Vec<Vec<usize>> {
    let n = g.node_count();
    let mut seen = vec![false; n];
    let mut comps = Vec::new();
    let mut stack = Vec::new();
    for s in 0..n {
        if seen[s] {
            continue;
        }
        seen[s] = true;
        stack.push(s);
        let mut comp = Vec::new();
        while let Some(u) = stack.pop() {
            comp.push(u);
            let outs = g.neighbors(u).iter();
            // For undirected graphs in_neighbors == neighbors; skip the duplicate scan.
            let ins = if g.is_directed() { g.in_neighbors(u) } else { &[] }.iter();
            for &(v, _) in outs.chain(ins) {
                if !seen[v] {
                    seen[v] = true;
                    stack.push(v);
                }
            }
        }
        comps.push(comp);
    }
    canonical(comps)
}

/// Weakly connected components (edge directions ignored). Same ordering as
/// [`connected_components`].
pub fn weakly_connected_components(g: &Graph) -> Vec<Vec<usize>> {
    connected_components(g)
}

/// Strongly connected components via Tarjan's algorithm (1972), implemented iteratively
/// with an explicit call stack of `(node, next-neighbour-index)` frames. For an undirected
/// graph this equals [`connected_components`]. Same ordering as [`connected_components`].
/// O(n + m).
pub fn strongly_connected_components(g: &Graph) -> Vec<Vec<usize>> {
    const UNVISITED: usize = usize::MAX;
    let n = g.node_count();
    let mut index = vec![UNVISITED; n];
    let mut low = vec![0usize; n];
    let mut on_stack = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut call: Vec<(usize, usize)> = Vec::new();
    let mut next_index = 0usize;
    let mut comps = Vec::new();

    for root in 0..n {
        if index[root] != UNVISITED {
            continue;
        }
        index[root] = next_index;
        low[root] = next_index;
        next_index += 1;
        tarjan_stack.push(root);
        on_stack[root] = true;
        call.push((root, 0));

        while let Some(frame) = call.last_mut() {
            let (v, i) = *frame;
            let nbrs = g.neighbors(v);
            if i < nbrs.len() {
                frame.1 += 1;
                let w = nbrs[i].0;
                if index[w] == UNVISITED {
                    index[w] = next_index;
                    low[w] = next_index;
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    call.push((w, 0));
                } else if on_stack[w] {
                    low[v] = low[v].min(index[w]);
                }
            } else {
                call.pop();
                if let Some(&(parent, _)) = call.last() {
                    low[parent] = low[parent].min(low[v]);
                }
                if low[v] == index[v] {
                    let mut comp = Vec::new();
                    loop {
                        let w = tarjan_stack.pop().expect("Tarjan stack underflow");
                        on_stack[w] = false;
                        comp.push(w);
                        if w == v {
                            break;
                        }
                    }
                    comps.push(comp);
                }
            }
        }
    }
    canonical(comps)
}
