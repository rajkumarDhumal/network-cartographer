"""Deterministic NetworkX golden graph fixtures for the Rust graph engine (plan.md §7, §15).

Run from ``research/``::

    uv run python -m ncresearch.fixtures

Writes ``<repo>/fixtures/graphs/<family>_<idx:03d>.json`` plus ``manifest.json``.
Existing ``*.json`` files in that directory are deleted first, so the output set is
exactly what this generator produces.

Conventions (Rust tests must replicate these):

* Node ids are ints ``0..n-1``. Every graph has n >= 2 and contains node 0.
* Undirected edges are written as ``[min(u,v), max(u,v)]`` (``[u, v, w]`` if weighted),
  sorted lexicographically. Directed edges are ``[src, dst(, w)]``. No self loops,
  no parallel edges. Weights are positive integers in 1..20.
* JSON object keys that are node ids are decimal strings (JSON requires string keys),
  emitted in ascending numeric order.
* BFS order (``bfs_order_from_0``): standard queue BFS from node 0. A node is marked
  visited when it is enqueued. When a node is dequeued its neighbours (out-neighbours
  for directed graphs) are scanned in ascending node-id order and every unvisited one is
  marked and enqueued. Only nodes reachable from 0 are listed.
* DFS order (``dfs_preorder_from_0``): recursive DFS preorder from node 0. On visiting a
  node it is appended to the order, then its neighbours (out-neighbours if directed) are
  examined in ascending node-id order and each still-unvisited neighbour is recursed into
  immediately (i.e. the classic recursive algorithm, NOT "push all neighbours onto a
  stack"). Only nodes reachable from 0 are listed. Equals
  ``nx.dfs_preorder_nodes`` on a graph whose adjacency is sorted ascending.
* All centralities, diameter, and hop-count shortest paths ignore weights. Only
  ``dijkstra_from_0`` uses weights.
* Floats are full-precision IEEE-754 doubles (Python ``repr``). Tolerance contract:
  exact match for discrete outputs, <= 1e-9 relative error for float outputs
  (use an absolute floor of 1e-12 for values that are ~0).
"""

from __future__ import annotations

import hashlib
import json
import platform
import random
import sys
from collections import deque
from pathlib import Path
from typing import Any, Callable

import networkx as nx
import numpy as np
import scipy

GENERATOR_VERSION = "1.0.0"
SCHEMA_VERSION = 1
MASTER_SEED = 20261205

REPO_ROOT = Path(__file__).resolve().parents[2]
OUT_DIR = REPO_ROOT / "fixtures" / "graphs"

BFS_RULE = (
    "Queue BFS from node 0; mark visited on enqueue; on dequeue scan neighbours "
    "(out-neighbours if directed) in ascending node-id order, enqueue unvisited. "
    "Only nodes reachable from 0."
)
DFS_RULE = (
    "Recursive DFS preorder from node 0; append node on first visit, then examine "
    "neighbours (out-neighbours if directed) in ascending node-id order and recurse "
    "immediately into each unvisited one. Only nodes reachable from 0."
)
ALGEBRAIC_CONNECTIVITY_METHOD = (
    "numpy.linalg.eigvalsh(dense unweighted Laplacian L = D - A); second-smallest eigenvalue"
)
EIGENVECTOR_METHOD = (
    "numpy.linalg.eigh of dense unweighted adjacency, eigenvector of the largest eigenvalue, "
    "abs() then L2-normalised (same normalisation as NetworkX); cross-checked against "
    "nx.eigenvector_centrality_numpy(max_iter=10000) with max abs diff <= 1e-10 "
    "(ARPACK itself is not bit-reproducible run to run, so it is not the stored value)"
)


# --------------------------------------------------------------------------- seeds


def derive_seed(family: str, idx: int) -> int:
    """Per-graph 32-bit seed derived from MASTER_SEED, family and index (stable across runs)."""
    h = hashlib.sha256(f"{MASTER_SEED}:{family}:{idx}".encode()).hexdigest()
    return int(h[:8], 16)


# --------------------------------------------------------------------------- helpers


def relabel_sorted(g: nx.Graph) -> nx.Graph:
    return nx.convert_node_labels_to_integers(g, ordering="sorted")


def relabel_permuted(g: nx.Graph, rng: random.Random) -> nx.Graph:
    """Relabel to 0..n-1 with a random permutation (so components/structure interleave ids)."""
    nodes = sorted(g.nodes())
    perm = list(range(len(nodes)))
    rng.shuffle(perm)
    mapping = {old: perm[i] for i, old in enumerate(nodes)}
    return nx.relabel_nodes(g, mapping, copy=True)


def add_weights(g: nx.Graph, rng: random.Random) -> None:
    for u, v in sorted(g.edges()):
        g[u][v]["weight"] = rng.randint(1, 20)


def prufer_tree(n: int, rng: random.Random) -> nx.Graph:
    """Uniform random labeled tree via a Prüfer sequence (version-independent)."""
    if n == 2:
        return nx.path_graph(2)
    seq = [rng.randrange(n) for _ in range(n - 2)]
    return nx.from_prufer_sequence(seq)


def disjoint_union_many(parts: list[nx.Graph]) -> nx.Graph:
    g = nx.Graph()
    off = 0
    for p in parts:
        p = relabel_sorted(p)
        g.add_nodes_from(n + off for n in p.nodes())
        g.add_edges_from((u + off, v + off, d) for u, v, d in p.edges(data=True))
        off += p.number_of_nodes()
    return g


# --------------------------------------------------------------------------- traversal


def sorted_adj(g: nx.Graph) -> dict[int, list[int]]:
    if g.is_directed():
        return {u: sorted(g.successors(u)) for u in g.nodes()}
    return {u: sorted(g.neighbors(u)) for u in g.nodes()}


def bfs_order(g: nx.Graph, src: int = 0) -> list[int]:
    adj = sorted_adj(g)
    seen = {src}
    order = []
    q = deque([src])
    while q:
        u = q.popleft()
        order.append(u)
        for v in adj[u]:
            if v not in seen:
                seen.add(v)
                q.append(v)
    return order


def dfs_preorder(g: nx.Graph, src: int = 0) -> list[int]:
    """Iterative equivalent of recursive preorder DFS with ascending neighbour order."""
    adj = sorted_adj(g)
    seen = {src}
    order = [src]
    stack = [(src, iter(adj[src]))]
    while stack:
        u, it = stack[-1]
        for v in it:
            if v not in seen:
                seen.add(v)
                order.append(v)
                stack.append((v, iter(adj[v])))
                break
        else:
            stack.pop()
    return order


# --------------------------------------------------------------------------- expected


def node_dict(d: dict, nodes: list[int], cast: Callable = float) -> dict[str, Any]:
    return {str(n): cast(d[n]) for n in nodes if n in d}


def components_sorted(comps) -> list[list[int]]:
    out = [sorted(c) for c in comps]
    out.sort(key=lambda c: c[0])
    return out


def eigenvector(g: nx.Graph, nodes: list[int]) -> tuple[dict[str, float] | None, str | None]:
    """Stored values come from dense LAPACK eigh (bit-reproducible run to run).

    nx.eigenvector_centrality_numpy uses ARPACK with a random start vector, so its last
    bits vary between runs; it is used only as a cross-check (must agree within 1e-10).
    """
    a = nx.to_numpy_array(g, nodelist=nodes, weight=None)
    w, vecs = np.linalg.eigh(a)
    v = np.abs(vecs[:, int(np.argmax(w))])
    v = v / np.linalg.norm(v)
    rel_gap = float((w[-1] - w[-2]) / w[-1])
    if rel_gap < 1e-6:
        return None, (f"near-degenerate leading eigenvalue (relative gap {rel_gap!r} < 1e-6); "
                      "eigenvector ill-conditioned")
    try:
        ec = nx.eigenvector_centrality_numpy(g, max_iter=10_000)
    except Exception as e:  # noqa: BLE001
        return None, f"nx.eigenvector_centrality_numpy failed: {type(e).__name__}: {e}"
    diff = max(abs(ec[n] - float(v[i])) for i, n in enumerate(nodes))
    if diff > 1e-10:
        return None, "ARPACK vs dense eigh disagree by more than 1e-10"
    return {str(n): float(v[i]) for i, n in enumerate(nodes)}, None


def compute_expected(g: nx.Graph, weighted: bool) -> dict[str, Any]:
    nodes = sorted(g.nodes())
    n = len(nodes)
    exp: dict[str, Any] = {}
    exp["bfs_order_from_0"] = bfs_order(g)
    exp["dfs_preorder_from_0"] = dfs_preorder(g)
    sp = nx.single_source_shortest_path_length(g, 0)
    exp["shortest_path_lengths_from_0"] = node_dict(sp, nodes, int)
    if weighted:
        dj = nx.single_source_dijkstra_path_length(g, 0, weight="weight")
        exp["dijkstra_from_0"] = node_dict(dj, nodes, int)
    exp["density"] = float(nx.density(g))
    exp["betweenness_centrality"] = node_dict(
        nx.betweenness_centrality(g, normalized=True, endpoints=False, weight=None), nodes
    )
    exp["closeness_centrality"] = node_dict(nx.closeness_centrality(g), nodes)
    exp["degree_centrality"] = node_dict(nx.degree_centrality(g), nodes)

    if g.is_directed():
        exp["out_degree"] = node_dict(dict(g.out_degree()), nodes, int)
        exp["in_degree"] = node_dict(dict(g.in_degree()), nodes, int)
        scc = components_sorted(nx.strongly_connected_components(g))
        wcc = components_sorted(nx.weakly_connected_components(g))
        exp["strongly_connected_components"] = scc
        exp["num_strongly_connected_components"] = len(scc)
        exp["weakly_connected_components"] = wcc
        exp["num_weakly_connected_components"] = len(wcc)
        return exp

    comps = components_sorted(nx.connected_components(g))
    connected = len(comps) == 1
    exp["connected_components"] = comps
    exp["num_components"] = len(comps)
    exp["is_connected"] = connected
    exp["degree"] = node_dict(dict(g.degree()), nodes, int)
    exp["articulation_points"] = sorted(nx.articulation_points(g))
    exp["bridges"] = sorted([min(u, v), max(u, v)] for u, v in nx.bridges(g))
    if connected and n >= 3:
        ec, why = eigenvector(g, nodes)
        if ec is not None:
            exp["eigenvector_centrality"] = ec
        else:
            exp["eigenvector_centrality_skipped"] = why
    if connected:
        exp["diameter"] = int(nx.diameter(g))
        lap = nx.laplacian_matrix(g, nodelist=nodes, weight=None).toarray().astype(float)
        ev = np.linalg.eigvalsh(lap)
        exp["algebraic_connectivity"] = float(ev[1])
    return exp


# --------------------------------------------------------------------------- families


def fam_path(idx, rng, seed):
    ns = [2, 3, 4, 5, 6, 8, 10, 15, 20, 50, 100, 200]
    if idx >= len(ns):
        return None
    return nx.path_graph(ns[idx]), {"n": ns[idx]}, False, False


def fam_cycle(idx, rng, seed):
    ns = [3, 4, 5, 6, 7, 8, 10, 16, 25, 50, 100, 200]
    if idx >= len(ns):
        return None
    return nx.cycle_graph(ns[idx]), {"n": ns[idx]}, False, False


def fam_star(idx, rng, seed):
    ks = [1, 2, 3, 4, 5, 9, 19, 49, 99, 199]  # leaves; centre is node 0
    if idx >= len(ks):
        return None
    return nx.star_graph(ks[idx]), {"leaves": ks[idx], "n": ks[idx] + 1}, False, False


def fam_complete(idx, rng, seed):
    ns = [2, 3, 4, 5, 6, 8, 10, 15, 20, 30]
    if idx >= len(ns):
        return None
    return nx.complete_graph(ns[idx]), {"n": ns[idx]}, False, False


def fam_balanced_tree(idx, rng, seed):
    rh = [(2, 1), (2, 2), (2, 3), (2, 4), (2, 5), (2, 6), (2, 7), (3, 1), (3, 2), (3, 3),
          (3, 4), (4, 2), (4, 3), (5, 2), (5, 3), (2, 9)]
    if idx >= len(rh):
        return None
    r, h = rh[idx]
    g = nx.balanced_tree(r, h)
    return g, {"r": r, "h": h, "n": g.number_of_nodes()}, False, False


def fam_grid(idx, rng, seed):
    dims = [(1, 2), (2, 2), (2, 3), (3, 3), (3, 4), (4, 4), (5, 5), (6, 8), (10, 10),
            (12, 15), (20, 20), (30, 30)]
    if idx >= len(dims):
        return None
    m, k = dims[idx]
    g = relabel_sorted(nx.grid_2d_graph(m, k))
    return g, {"rows": m, "cols": k, "n": m * k, "labeling": "row-major (r*cols+c)"}, False, False


def fam_barbell(idx, rng, seed):
    ps = [(3, 0), (3, 1), (3, 2), (4, 0), (4, 3), (5, 5), (6, 2), (10, 10)]
    if idx >= len(ps):
        return None
    m1, m2 = ps[idx]
    g = nx.barbell_graph(m1, m2)
    return g, {"m1": m1, "m2": m2, "n": g.number_of_nodes()}, False, False


def fam_lollipop(idx, rng, seed):
    ps = [(3, 1), (3, 3), (4, 2), (5, 5), (6, 10), (10, 20)]
    if idx >= len(ps):
        return None
    m, k = ps[idx]
    g = nx.lollipop_graph(m, k)
    return g, {"m": m, "n_path": k, "n": g.number_of_nodes()}, False, False


def _small_random_part(rng: random.Random) -> tuple[nx.Graph, str]:
    kind = rng.choice(["path", "cycle", "star", "complete", "tree", "gnp"])
    k = rng.randint(2, 12)
    if kind == "path":
        return nx.path_graph(k), f"path({k})"
    if kind == "cycle":
        k = max(k, 3)
        return nx.cycle_graph(k), f"cycle({k})"
    if kind == "star":
        return nx.star_graph(k - 1), f"star({k - 1})"
    if kind == "complete":
        k = min(k, 7)
        return nx.complete_graph(k), f"complete({k})"
    if kind == "tree":
        return prufer_tree(k, rng), f"prufer_tree({k})"
    s = rng.randrange(2**31)
    return nx.gnp_random_graph(k, 0.4, seed=s), f"gnp({k},0.4,seed={s})"


def fam_disconnected_union(idx, rng, seed):
    if idx >= 12:
        return None
    parts, descr = [], []
    for _ in range(rng.randint(2, 4)):
        p, d = _small_random_part(rng)
        parts.append(p)
        descr.append(d)
    g = disjoint_union_many(parts)
    permuted = idx % 2 == 1
    if permuted:
        g = relabel_permuted(g, rng)
    return g, {"parts": descr, "labels_permuted": permuted, "n": g.number_of_nodes()}, False, False


def fam_isolated_nodes(idx, rng, seed):
    if idx >= 10:
        return None
    base_n = rng.randint(3, 40)
    k_iso = rng.randint(1, 6)
    s = rng.randrange(2**31)
    base = nx.gnp_random_graph(base_n, min(1.0, 3.0 / base_n), seed=s)
    g = disjoint_union_many([base, nx.empty_graph(k_iso)])
    g = relabel_permuted(g, rng)
    if idx in (0, 1):  # force node 0 to be isolated in a couple of cases
        iso = sorted(v for v in g.nodes() if g.degree(v) == 0)
        if iso and iso[0] != 0:
            g = nx.relabel_nodes(g, {0: iso[0], iso[0]: 0}, copy=True)
    params = {"base": f"gnp({base_n},{min(1.0, 3.0 / base_n)!r},seed={s})",
              "isolated_added": k_iso, "n": g.number_of_nodes(), "labels_permuted": True}
    return g, params, False, False


def fam_erdos_renyi(idx, rng, seed):
    cfg = [(10, 0.1), (10, 0.3), (10, 0.6), (20, 0.05), (20, 0.15), (20, 0.3),
           (30, 0.03), (30, 0.1), (40, 0.05), (50, 0.02), (50, 0.05), (50, 0.1),
           (60, 0.2), (80, 0.01), (80, 0.04), (100, 0.01), (100, 0.03), (100, 0.06),
           (150, 0.01), (150, 0.02), (200, 0.005), (200, 0.01), (200, 0.03), (200, 0.08),
           (500, 0.004), (1000, 0.005)]
    if idx >= len(cfg):
        return None
    n, p = cfg[idx]
    g = nx.gnp_random_graph(n, p, seed=seed)
    return g, {"n": n, "p": p, "generator": "nx.gnp_random_graph"}, False, False


def fam_barabasi_albert(idx, rng, seed):
    cfg = [(10, 1), (10, 2), (20, 1), (20, 2), (30, 3), (50, 1), (50, 2), (50, 3),
           (100, 1), (100, 2), (100, 3), (200, 1), (200, 2), (500, 2), (1000, 2)]
    if idx >= len(cfg):
        return None
    n, m = cfg[idx]
    g = nx.barabasi_albert_graph(n, m, seed=seed)
    return g, {"n": n, "m": m, "generator": "nx.barabasi_albert_graph"}, False, False


def fam_watts_strogatz(idx, rng, seed):
    cfg = [(10, 2, 0.0), (10, 4, 0.2), (20, 2, 0.1), (20, 4, 0.0), (20, 4, 0.3),
           (30, 4, 0.1), (50, 2, 0.05), (50, 4, 0.1), (50, 6, 0.5), (100, 4, 0.05),
           (100, 4, 0.2), (100, 6, 1.0), (200, 4, 0.1), (200, 6, 0.3), (500, 4, 0.1)]
    if idx >= len(cfg):
        return None
    n, k, p = cfg[idx]
    g = nx.watts_strogatz_graph(n, k, p, seed=seed)
    return g, {"n": n, "k": k, "p": p, "generator": "nx.watts_strogatz_graph"}, False, False


def fam_sbm(idx, rng, seed):
    cfg = [([5, 5], 0.8, 0.05), ([10, 10], 0.5, 0.02), ([10, 10, 10], 0.4, 0.01),
           ([20, 15, 10], 0.3, 0.02), ([30, 30], 0.2, 0.0), ([25, 25, 25, 25], 0.2, 0.005),
           ([40, 20], 0.15, 0.01), ([50, 50, 50], 0.1, 0.002), ([8, 8, 8, 8], 0.7, 0.03),
           ([100, 100], 0.05, 0.001)]
    if idx >= len(cfg):
        return None
    sizes, pin, pout = cfg[idx]
    probs = [[pin if i == j else pout for j in range(len(sizes))] for i in range(len(sizes))]
    g = nx.stochastic_block_model(sizes, probs, seed=seed)
    g = nx.Graph(g)
    g.graph.clear()
    for v in g.nodes():
        g.nodes[v].clear()
    return g, {"sizes": sizes, "p_in": pin, "p_out": pout, "generator": "nx.stochastic_block_model",
               "n": sum(sizes)}, False, False


def fam_random_weighted(idx, rng, seed):
    if idx >= 20:
        return None
    kinds = ["gnp", "connected_ws", "tree", "grid"]
    kind = kinds[idx % 4]
    n = [6, 10, 15, 20, 30, 40, 50, 80, 100, 150][idx % 10]
    if kind == "gnp":
        p = min(1.0, 4.0 / n)
        g = nx.gnp_random_graph(n, p, seed=seed)
        params = {"base": "gnp", "n": n, "p": p}
    elif kind == "connected_ws":
        g = nx.connected_watts_strogatz_graph(n, 4, 0.2, tries=1000, seed=seed)
        params = {"base": "connected_watts_strogatz", "n": n, "k": 4, "p": 0.2}
    elif kind == "tree":
        g = prufer_tree(n, rng)
        params = {"base": "prufer_tree", "n": n}
    else:
        r = max(2, int(round(n ** 0.5)))
        g = relabel_sorted(nx.grid_2d_graph(r, r))
        # add a few random chords so weighted shortest paths are non-trivial
        for _ in range(r):
            u, v = rng.randrange(r * r), rng.randrange(r * r)
            if u != v:
                g.add_edge(u, v)
        params = {"base": "grid+chords", "rows": r, "cols": r, "chords_attempted": r}
        n = r * r
    add_weights(g, rng)
    params["n"] = g.number_of_nodes()
    params["weights"] = "uniform int 1..20"
    return g, params, True, False


def fam_random_tree(idx, rng, seed):
    ns = [2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 30, 50, 100, 200, 1000]
    if idx >= len(ns):
        return None
    g = prufer_tree(ns[idx], rng)
    return g, {"n": ns[idx], "generator": "uniform Prüfer sequence (random.Random(seed))"}, False, False


def fam_directed(idx, rng, seed):
    if idx >= 20:
        return None
    kind = ["gnp", "cycle", "dag", "gnp_sparse", "two_scc"][idx % 5]
    n = [5, 6, 8, 10, 12, 15, 20, 25, 30, 40][idx % 10]
    if kind == "gnp":
        g = nx.gnp_random_graph(n, 0.25, seed=seed, directed=True)
        params = {"base": "directed gnp", "p": 0.25}
    elif kind == "gnp_sparse":
        g = nx.gnp_random_graph(n, 1.2 / n, seed=seed, directed=True)
        params = {"base": "directed gnp", "p": 1.2 / n}
    elif kind == "cycle":
        g = nx.cycle_graph(n, create_using=nx.DiGraph)
        for _ in range(n // 3):
            u, v = rng.randrange(n), rng.randrange(n)
            if u != v:
                g.add_edge(u, v)
        params = {"base": "directed cycle + random chords", "chords_attempted": n // 3}
    elif kind == "dag":
        g = nx.DiGraph()
        g.add_nodes_from(range(n))
        for u in range(n):
            for v in range(u + 1, n):
                if rng.random() < 0.25:
                    g.add_edge(u, v)
        params = {"base": "random DAG (u<v, p=0.25)"}
    else:
        h = n // 2
        g = nx.DiGraph()
        g.add_nodes_from(range(n))
        for block in (range(0, h), range(h, n)):
            b = list(block)
            for i in range(len(b)):
                g.add_edge(b[i], b[(i + 1) % len(b)])
        g.add_edge(rng.randrange(h), h + rng.randrange(n - h))
        params = {"base": "two directed cycles joined by one arc"}
    weighted = idx >= 10
    if weighted:
        add_weights(g, rng)
        params["weights"] = "uniform int 1..20"
    params["n"] = n
    return g, params, weighted, True


def fam_lan_hierarchy(idx, rng, seed):
    cfg = [  # cores, dist per core-group, access per dist, hosts per access (range), redundant
        (1, 1, 2, (1, 3), False), (1, 2, 2, (2, 4), False), (1, 2, 3, (3, 6), False),
        (1, 3, 3, (2, 8), False), (2, 2, 3, (3, 8), True), (1, 4, 4, (4, 10), False),
        (2, 3, 4, (5, 12), True), (2, 4, 4, (8, 16), True), (1, 6, 5, (10, 20), False),
        (2, 6, 6, (15, 30), True),
    ]
    if idx >= len(cfg):
        return None
    cores, n_dist, n_acc, (hmin, hmax), redundant = cfg[idx]
    g = nx.Graph()
    nxt = 0
    roles: dict[str, list[int]] = {"core": [], "distribution": [], "access": [], "host": []}

    def new(role):
        nonlocal nxt
        v = nxt
        nxt += 1
        g.add_node(v)
        roles[role].append(v)
        return v

    core_ids = [new("core") for _ in range(cores)]
    for i in range(1, len(core_ids)):
        g.add_edge(core_ids[0], core_ids[i])
    for _ in range(n_dist):
        d = new("distribution")
        g.add_edge(core_ids[0], d)
        if redundant and len(core_ids) > 1:
            g.add_edge(core_ids[1], d)  # dual-homed distribution
        for _ in range(n_acc):
            a = new("access")
            g.add_edge(d, a)
            for _ in range(rng.randint(hmin, hmax)):
                h = new("host")
                g.add_edge(a, h)
    params = {"cores": cores, "distribution": n_dist, "access_per_distribution": n_acc,
              "hosts_per_access_range": [hmin, hmax], "dual_homed_distribution": redundant,
              "n": g.number_of_nodes(), "roles": roles,
              "labeling": "BFS creation order: core(s) first, then each distribution "
                          "followed by its access switches and their hosts"}
    return g, params, False, False


FAMILIES: list[tuple[str, Callable]] = [
    ("path", fam_path),
    ("cycle", fam_cycle),
    ("star", fam_star),
    ("complete", fam_complete),
    ("balanced_tree", fam_balanced_tree),
    ("grid", fam_grid),
    ("barbell", fam_barbell),
    ("lollipop", fam_lollipop),
    ("disconnected_union", fam_disconnected_union),
    ("isolated_nodes", fam_isolated_nodes),
    ("erdos_renyi", fam_erdos_renyi),
    ("barabasi_albert", fam_barabasi_albert),
    ("watts_strogatz", fam_watts_strogatz),
    ("sbm", fam_sbm),
    ("random_weighted", fam_random_weighted),
    ("random_tree", fam_random_tree),
    ("directed", fam_directed),
    ("lan_hierarchy", fam_lan_hierarchy),
]


# --------------------------------------------------------------------------- output


def edge_list(g: nx.Graph, weighted: bool) -> list[list[int]]:
    out = []
    for u, v, d in g.edges(data=True):
        if not g.is_directed():
            u, v = min(u, v), max(u, v)
        e = [int(u), int(v)]
        if weighted:
            e.append(int(d["weight"]))
        out.append(e)
    out.sort()
    return out


def validate(g: nx.Graph, name: str) -> None:
    n = g.number_of_nodes()
    assert n >= 2, f"{name}: n={n}"
    assert sorted(g.nodes()) == list(range(n)), f"{name}: nodes not 0..n-1"
    assert nx.number_of_selfloops(g) == 0, f"{name}: self loops"
    assert not g.is_multigraph(), f"{name}: multigraph"


def build_fixture(family: str, idx: int, fn: Callable) -> dict[str, Any] | None:
    seed = derive_seed(family, idx)
    rng = random.Random(seed)
    res = fn(idx, rng, seed)
    if res is None:
        return None
    g, params, weighted, directed = res
    name = f"{family}_{idx:03d}"
    validate(g, name)
    # canonical copy with sorted node insertion and sorted edges
    h = nx.DiGraph() if directed else nx.Graph()
    h.add_nodes_from(range(g.number_of_nodes()))
    for e in edge_list(g, weighted):
        if weighted:
            h.add_edge(e[0], e[1], weight=e[2])
        else:
            h.add_edge(e[0], e[1])
    return {
        "schema_version": SCHEMA_VERSION,
        "name": name,
        "family": family,
        "params": params,
        "seed": seed,
        "directed": directed,
        "weighted": weighted,
        "nodes": list(range(h.number_of_nodes())),
        "edges": edge_list(h, weighted),
        "expected": compute_expected(h, weighted),
    }


def main() -> None:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    for old in OUT_DIR.glob("*.json"):
        old.unlink()
    counts: dict[str, int] = {}
    files: dict[str, str] = {}
    skipped_eigen: list[str] = []
    for family, fn in FAMILIES:
        idx = 0
        while True:
            fx = build_fixture(family, idx, fn)
            if fx is None:
                break
            if "eigenvector_centrality_skipped" in fx["expected"]:
                skipped_eigen.append(fx["name"])
            text = json.dumps(fx, indent=1, ensure_ascii=False) + "\n"
            data = text.encode("utf-8")
            fname = f"{fx['name']}.json"
            (OUT_DIR / fname).write_bytes(data)
            files[fname] = hashlib.sha256(data).hexdigest()
            idx += 1
        counts[family] = idx
        print(f"{family:20s} {idx:4d}")
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "generator": "ncresearch.fixtures",
        "generator_version": GENERATOR_VERSION,
        "master_seed": MASTER_SEED,
        "per_graph_seed": "int(sha256(f'{master_seed}:{family}:{idx}').hexdigest()[:8], 16)",
        "python_version": platform.python_version(),
        "networkx_version": nx.__version__,
        "numpy_version": np.__version__,
        "scipy_version": scipy.__version__,
        "conventions": {
            "bfs_order_from_0": BFS_RULE,
            "dfs_preorder_from_0": DFS_RULE,
            "node_keys": "JSON object keys are decimal node-id strings in ascending numeric order",
            "edges": "undirected [min,max(,w)], directed [src,dst(,w)], sorted lexicographically",
            "weights": "centralities/diameter/hop distances ignore weights; only dijkstra_from_0 uses them",
            "betweenness_centrality": "nx.betweenness_centrality(normalized=True, endpoints=False, weight=None)",
            "closeness_centrality": "nx.closeness_centrality default (wf_improved=True); "
                                    "for directed graphs NetworkX uses incoming distances",
            "eigenvector_centrality": EIGENVECTOR_METHOD + "; only connected undirected graphs with n>=3",
            "algebraic_connectivity": ALGEBRAIC_CONNECTIVITY_METHOD + "; connected undirected only",
            "diameter": "connected undirected only (hop count)",
            "tolerance": "exact for discrete outputs; <=1e-9 relative error for floats "
                         "(absolute floor 1e-12 for values ~0)",
        },
        "total_files": len(files),
        "counts": counts,
        "eigenvector_skipped": skipped_eigen,
        "files": dict(sorted(files.items())),
    }
    (OUT_DIR / "manifest.json").write_bytes(
        (json.dumps(manifest, indent=1, ensure_ascii=False) + "\n").encode("utf-8")
    )
    print(f"total {len(files)} fixtures -> {OUT_DIR}")
    print(f"python {sys.version.split()[0]}, networkx {nx.__version__}, numpy {np.__version__}")


if __name__ == "__main__":
    main()
