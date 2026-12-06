//! Robinson–Foulds distance between unrooted trees with labelled leaves and arbitrary (unlabelled or
//! differently named) internal nodes — the topology metric for reconstructed hidden infrastructure (plan §8.3).
//!
//! Each edge of a tree splits the labelled leaf set into two sides (a bipartition). Trivial splits (one side
//! with fewer than 2 labelled leaves) carry no topological information and are dropped; repeated splits (e.g.
//! from a chain of degree-2 nodes) count once. RF = |splits(A) △ splits(B)|.
//!
//! **Normalisation choice.** A tree on n labelled leaves has at most n − 3 non-trivial splits (exactly n − 3 when
//! binary), so RF ≤ 2(n − 3). We always divide by that maximum, `normalized = rf / (2(n − 3))` (0 when n ≤ 3).
//! For binary trees this is the usual normalised RF. For non-binary trees it is *not* rf / (|A| + |B|): an
//! unresolved reconstruction (e.g. a star) that asserts no wrong split scores 0.5 against a binary truth, not 1.0,
//! and the denominator is the same for every reconstruction of the same leaf set, so values stay comparable.
//!
//! Labelled leaves may also appear as internal nodes (a labelled router inside the path); degree-1 nodes that are
//! not labelled are allowed and simply contribute no leaves.
use std::collections::{BTreeMap, BTreeSet};

type Split = Vec<usize>;

fn intern<'a>(ids: &mut BTreeMap<&'a str, usize>, adj: &mut Vec<Vec<usize>>, s: &'a str) -> usize {
    let next = ids.len();
    *ids.entry(s).or_insert_with(|| {
        adj.push(vec![]);
        next
    })
}

fn splits(edges: &[(String, String)], leaves: &[&String], which: &str) -> Result<BTreeSet<Split>, String> {
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    let mut seen_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut adj: Vec<Vec<usize>> = vec![];
    for (u, v) in edges {
        if u == v {
            return Err(format!("tree {which}: self-loop at {u}"));
        }
        let (a, b) = (intern(&mut ids, &mut adj, u), intern(&mut ids, &mut adj, v));
        if !seen_edges.insert((a.min(b), a.max(b))) {
            return Err(format!("tree {which}: duplicate edge {u}–{v}"));
        }
        adj[a].push(b);
        adj[b].push(a);
    }
    if edges.is_empty() {
        // A single-node tree (or nothing) is a tree; more than one leaf without edges is disconnected.
        return if leaves.len() <= 1 { Ok(BTreeSet::new()) } else { Err(format!("tree {which}: no edges but {} leaves", leaves.len())) };
    }
    let mut leaf_at: Vec<Option<usize>> = vec![None; adj.len()];
    for (li, l) in leaves.iter().enumerate() {
        match ids.get(l.as_str()) {
            Some(&i) => leaf_at[i] = Some(li),
            None => return Err(format!("tree {which}: leaf {l} is missing")),
        }
    }
    let n_nodes = adj.len();
    if edges.len() != n_nodes - 1 {
        return Err(format!("tree {which}: {} edges for {n_nodes} nodes (a tree has nodes − 1; cycle or disconnected)", edges.len()));
    }
    // Iterative DFS from node 0: parent and pre-order; also checks connectivity.
    let mut parent = vec![usize::MAX; n_nodes];
    let mut order = Vec::with_capacity(n_nodes);
    let mut visited = vec![false; n_nodes];
    let mut stack = vec![0usize];
    visited[0] = true;
    while let Some(u) = stack.pop() {
        order.push(u);
        for &v in &adj[u] {
            if !visited[v] {
                visited[v] = true;
                parent[v] = u;
                stack.push(v);
            }
        }
    }
    if order.len() != n_nodes {
        return Err(format!("tree {which}: not connected"));
    }
    // Post-order accumulation of the labelled leaves below each node.
    let n = leaves.len();
    let mut below: Vec<Vec<usize>> = vec![vec![]; n_nodes];
    let mut out = BTreeSet::new();
    for &u in order.iter().rev() {
        let mut s = std::mem::take(&mut below[u]);
        if let Some(li) = leaf_at[u] {
            s.push(li);
        }
        s.sort_unstable();
        if u != 0 {
            if s.len() >= 2 && n - s.len() >= 2 {
                // Canonical side: the one without leaf 0.
                let canon = if s.first() == Some(&0) { (0..n).filter(|i| s.binary_search(i).is_err()).collect() } else { s.clone() };
                out.insert(canon);
            }
            let p = parent[u];
            below[p].extend_from_slice(&s);
        }
    }
    Ok(out)
}

/// Robinson–Foulds distance (and normalised value, see module docs) between two unrooted trees given as edge
/// lists over node names. `leaves` are the labelled leaves; both trees must contain all of them.
/// Errors when either input is not a tree (cycle, disconnected, self-loop, duplicate edge) or misses a leaf.
pub fn robinson_foulds(a_edges: &[(String, String)], b_edges: &[(String, String)], leaves: &BTreeSet<String>) -> Result<(usize, f64), String> {
    let lv: Vec<&String> = leaves.iter().collect();
    let sa = splits(a_edges, &lv, "a")?;
    let sb = splits(b_edges, &lv, "b")?;
    let rf = sa.symmetric_difference(&sb).count();
    let n = leaves.len();
    let max = if n > 3 { 2 * (n - 3) } else { 0 };
    Ok((rf, if max == 0 { 0.0 } else { rf as f64 / max as f64 }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::close;

    fn e(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(a, b)| ((*a).to_string(), (*b).to_string())).collect()
    }
    fn lv(s: &[&str]) -> BTreeSet<String> {
        s.iter().map(|x| (*x).to_string()).collect()
    }
    const L5: [&str; 5] = ["A", "B", "C", "D", "E"];

    #[test]
    fn rf_hand_computed() {
        // A = ((A,B),C,(D,E)): splits AB|CDE, ABC|DE.  B = ((A,C),B,(D,E)): splits AC|BDE, ABC|DE.
        // Symmetric difference {AB, AC} → RF 2; n = 5 → max 2(5−3) = 4 → 0.5.
        let a = e(&[("A", "x"), ("B", "x"), ("x", "y"), ("C", "y"), ("y", "z"), ("D", "z"), ("E", "z")]);
        let b = e(&[("A", "p"), ("C", "p"), ("p", "q"), ("B", "q"), ("q", "r"), ("D", "r"), ("E", "r")]);
        let (rf, nrm) = robinson_foulds(&a, &b, &lv(&L5)).unwrap();
        assert_eq!(rf, 2);
        assert!(close(nrm, 0.5));
        // Identical topology, different internal names → 0 (perfect).
        let a2 = e(&[("A", "i1"), ("B", "i1"), ("i1", "i2"), ("C", "i2"), ("i2", "i3"), ("D", "i3"), ("E", "i3")]);
        assert_eq!(robinson_foulds(&a, &a2, &lv(&L5)).unwrap(), (0, 0.0));
    }

    #[test]
    fn rf_all_wrong_star_and_unary() {
        // 6 leaves, binary caterpillars: A = AB|.., ABC|.., ABCD|.. ; B = AC|.., ACE|.., ACEB|..(=DF)
        // Splits A: {AB},{ABC},{EF}(=ABCD complement). Splits B: {AC},{ACE}(≡BDF),{DF}. None shared → RF 6 = 2(6−3) → 1.0.
        let l6 = lv(&["A", "B", "C", "D", "E", "F"]);
        let a = e(&[("A", "1"), ("B", "1"), ("1", "2"), ("C", "2"), ("2", "3"), ("D", "3"), ("3", "4"), ("E", "4"), ("F", "4")]);
        let b = e(&[("A", "1"), ("C", "1"), ("1", "2"), ("E", "2"), ("2", "3"), ("B", "3"), ("3", "4"), ("D", "4"), ("F", "4")]);
        assert_eq!(robinson_foulds(&a, &b, &l6).unwrap(), (6, 1.0));
        // Star (no non-trivial splits) vs the 5-leaf binary tree (2 splits): RF 2, normalised 2/4 = 0.5.
        let star = e(&[("A", "h"), ("B", "h"), ("C", "h"), ("D", "h"), ("E", "h")]);
        let bin = e(&[("A", "x"), ("B", "x"), ("x", "y"), ("C", "y"), ("y", "z"), ("D", "z"), ("E", "z")]);
        let (rf, nrm) = robinson_foulds(&star, &bin, &lv(&L5)).unwrap();
        assert_eq!(rf, 2);
        assert!(close(nrm, 0.5));
        // A degree-2 chain x–m–y produces the same split twice; counted once → still RF 0 vs `bin`.
        let unary = e(&[("A", "x"), ("B", "x"), ("x", "m"), ("m", "y"), ("C", "y"), ("y", "z"), ("D", "z"), ("E", "z")]);
        assert_eq!(robinson_foulds(&unary, &bin, &lv(&L5)).unwrap(), (0, 0.0));
        // n ≤ 3: no non-trivial split exists → (0, 0).
        let t3 = e(&[("A", "h"), ("B", "h"), ("C", "h")]);
        assert_eq!(robinson_foulds(&t3, &t3, &lv(&["A", "B", "C"])).unwrap(), (0, 0.0));
        assert_eq!(robinson_foulds(&[], &[], &BTreeSet::new()).unwrap(), (0, 0.0));
    }

    #[test]
    fn rf_rejects_non_trees() {
        let ok = e(&[("A", "h"), ("B", "h"), ("C", "h"), ("D", "h")]);
        let l4 = lv(&["A", "B", "C", "D"]);
        let cycle = e(&[("A", "h"), ("B", "h"), ("C", "h"), ("D", "h"), ("A", "B")]);
        assert!(robinson_foulds(&cycle, &ok, &l4).is_err());
        // 4 edges, 5 nodes but disconnected with a cycle: A-h, B-h, A-B (cycle) + C-D (separate).
        let disc = e(&[("A", "h"), ("B", "h"), ("A", "B"), ("C", "D")]);
        assert!(robinson_foulds(&ok, &disc, &l4).is_err());
        assert!(robinson_foulds(&e(&[("A", "A")]), &ok, &l4).is_err());
        assert!(robinson_foulds(&e(&[("A", "h"), ("h", "A"), ("B", "h"), ("C", "h"), ("D", "h")]), &ok, &l4).is_err());
        let missing = e(&[("A", "h"), ("B", "h"), ("C", "h")]);
        assert!(robinson_foulds(&missing, &ok, &l4).is_err());
        assert!(robinson_foulds(&[], &ok, &l4).is_err());
    }
}
