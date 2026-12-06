# nc-graph

Graph algorithms for Network Cartographer, written by hand on purpose (see plan.md M6 and
§7 "Graph theory"). Every result is checked against golden NetworkX fixtures
(`fixtures/graphs/*.json`). The test suite also compares results with petgraph and
rustworkx-core, which are only test dependencies.

## Data model

`Graph` has nodes `0..n`. It is either directed or undirected. Each node keeps an
adjacency list `Vec<(neighbour, weight)>`:

- Adjacency lists stay **sorted by neighbour id**, so a traversal always scans
  neighbours in ascending id order.
- Parallel edges are not stored: adding an existing edge again keeps the **minimum**
  weight.
- Self-loops are ignored.
- Weights must be finite and >= 0 (Dijkstra needs this). `add_edge` panics on an invalid
  weight or node id.
- A directed graph also keeps incoming adjacency lists, so `in_neighbors` costs
  O(deg).

Results that have one value per node are returned as a `Vec`: entry `i` belongs to node `i`.

## Algorithms

`n` is the number of nodes and `m` the number of edges.

| Function | Algorithm | Time | Notes |
|---|---|---|---|
| `bfs_order(g, s)` | queue BFS | O(n+m) | A node is marked visited when it is enqueued. Neighbours are scanned in ascending id order. Directed graphs follow out-edges. Only reachable nodes are listed. |
| `dfs_preorder(g, s)` | iterative DFS with an explicit `(node, next-index)` stack | O(n+m) | Gives the same order as the **recursive** algorithm: descend into each unvisited neighbour immediately, in ascending id order. A 200k-node path does not overflow the stack. |
| `connected_components` / `weakly_connected_components` | stack DFS over out ∪ in edges | O(n+m) | Each component is sorted. The list is sorted by each component's smallest node. |
| `strongly_connected_components` | Tarjan 1972, iterative | O(n+m) | Same ordering as above. |
| `shortest_path_lengths(g, s)` | BFS | O(n+m) | Hop counts. `None` means unreachable. |
| `dijkstra(g, s)` | binary heap with lazy deletion | O((n+m) log n) | Weighted. `None` means unreachable. |
| `articulation_points`, `bridges` | Tarjan low-link, iterative (one shared DFS) | O(n+m) | Uses the underlying undirected graph. Results are sorted. Bridges are `(min, max)` pairs. |
| `degree`, `in_degree`, `out_degree` | — | O(n) | For a directed graph, `degree` = in + out (as in NetworkX `DiGraph.degree`). |
| `degree_centrality` | — | O(n) | `deg/(n-1)`; a directed graph uses `(in+out)/(n-1)`. A single node gets 1.0. |
| `betweenness_centrality(g, normalized)` | Brandes 2001, unweighted, endpoints excluded | O(nm) time, O(n+m) memory | Predecessors are found during the back-propagation step, so no lists are kept per source. Normalisation follows NetworkX: `normalized=true` divides by `(n-1)(n-2)` for both directed and undirected graphs; `normalized=false` halves undirected values. |
| `closeness_centrality` | BFS from every node | O(n(n+m)) | NetworkX default `wf_improved=True`. A directed graph uses **incoming** distances (BFS on the reversed graph). |
| `eigenvector_centrality(g, max_iter, tol)` | power iteration on `A + I` | O(iter·(n+m)) | Same as NetworkX: start from 1/n, L2-normalise each step, stop when `Σ\|Δx\| < n·tol`. Returns `None` if it does not converge or the graph is empty. A directed graph sums over in-edges. |
| `diameter` | BFS from every node | O(n(n+m)) | Hop count. `None` if the graph is empty or not (strongly) connected. |
| `density` | — | O(1) | `2m/(n(n-1))` undirected, `m/(n(n-1))` directed, 0 when n ≤ 1. |
| `algebraic_connectivity` | dense Laplacian, `nalgebra` `symmetric_eigenvalues` | O(n³) time, O(n²) memory | The second-smallest eigenvalue of `L = D - A`, unweighted. `None` for directed graphs, n < 2, or a disconnected graph (where the value is 0 by definition). |

All centralities, `diameter` and hop distances **ignore weights**. Only `dijkstra` uses them.

## Fixture conventions and tolerance

The rules are the generator's, in `research/ncresearch/fixtures.py`, and are also recorded
in `fixtures/graphs/manifest.json`:

- BFS and DFS start from node 0. Neighbours are scanned in ascending id order. Only
  reachable nodes are listed.
- Undirected edges are stored as `[min, max(, w)]`. JSON keys that are node ids are
  decimal strings.
- Directed fixtures do not include articulation points, bridges, eigenvector
  centrality, diameter or algebraic connectivity.
- Eigenvector centrality appears only for connected undirected graphs with n ≥ 3. One
  fixture (`barbell_007`, whose leading eigenvalue is nearly degenerate) has
  `eigenvector_centrality_skipped` with a reason instead.
- **Tolerance:** discrete outputs must match exactly. Floats must be within 1e-9
  relative error, with an absolute floor of 1e-12:
  `|a - e| <= max(1e-9·|e|, 1e-12)`.

The eigenvector reference values come from a dense `eigh` of A. NetworkX's stopping
rule limits the size of each step, not the error, and the error is about
`step / (1 - λ₂/λ₁)`. For that reason the fixture test calls `eigenvector_centrality` with
`tol = 1e-16`, which random trees with 200 or 1000 nodes need. It falls back to `1e-15`
when 1e-16 sits below the floating-point noise of the step, which happens on large stars.
Power iteration matches every eigenvector fixture this way, so no dense-eigen fallback is
needed.

## Tests

```powershell
cargo test -p nc-graph                                   # fixtures + oracles + proptests
cargo test -p nc-graph --test fixtures -- --nocapture    # per-field pass table
cargo test -p nc-graph --release -- --ignored --nocapture  # perf budget
```

- `tests/fixtures.rs` checks all fixtures and every `expected` field. It also checks
  that each field the generator rules require is present. It collects all mismatches
  and prints a pass/checked table per field before failing.
- `tests/oracles.rs` compares results on every fixture graph with petgraph (Tarjan SCC,
  articulation points, bridges, Dijkstra, component count) and rustworkx-core
  (articulation points, bridges, betweenness both normalised and raw, closeness).
- `tests/properties.rs` runs proptest invariants:
  - In a tree, the articulation points are the non-leaf nodes and every edge is a bridge.
  - The degree sum is 2|E|.
  - The centre of a star has the largest betweenness (exactly 1.0 when normalised).
  - BFS distances satisfy the triangle inequality.
  - Articulation points and bridges match brute force (remove a node or edge and count
    components).
  - SCCs are exactly the sets of mutually reachable nodes.
  - Dijkstra with unit weights equals BFS.
  - Raw betweenness sums to Σ(d(s,t) − 1).
  - The eigenvector result is an eigenvector of A.
  - The iterative DFS matches the recursive DFS.
  - Closed forms hold for paths, cycles and complete graphs.
- `tests/perf.rs` (`#[ignore]`) times betweenness on a random graph with 5,000 nodes and
  20,000 edges. In release it must finish in under 5 s.

In a debug build the fixture test spends most of its time in the O(n³) dense eigensolver
on the graphs with about 1,000 nodes. Release builds are much faster.

## Regenerating fixtures

```powershell
cd research
uv run python -m ncresearch.fixtures
```

Generation is deterministic from the master seed. It rewrites `fixtures/graphs/*.json`
and `manifest.json`. Run `cargo test -p nc-graph` afterwards. The fixture test also
checks that the number of files equals the manifest's `total_files`.
