# research/ — Network Cartographer research environment

Python (managed by [uv](https://docs.astral.sh/uv/)) for oracles, golden fixtures,
model prototypes, backtests and figures. See `doc/plan.md` §4.2, §7, §15.

## Boundary rule (non-negotiable)

- Python is **research / oracle tooling only**. It is **never** a production runtime
  dependency of the Rust server, the web app, or any shipped artifact.
- Python consumes exported, versioned datasets and produces golden fixtures,
  prototypes, backtests and figures.
- A model or algorithm is promoted to production **only** when it is re-implemented in
  Rust and matches the Python reference on the fixtures within the documented tolerance:
  - **exact** match for discrete outputs (orders, components, articulation points,
    bridges, degrees, hop/integer distances, diameter);
  - **<= 1e-9 relative error** for centralities and other floats (absolute floor 1e-12
    for values that are ~0).

## Setup

Requires `uv` (Windows: `winget install --id astral-sh.uv -e`). uv manages its own
Python 3.12; nothing is installed system-wide.

```powershell
cd research
uv python install 3.12
uv sync              # creates research/.venv with deps + dev group (jupyterlab)
```

## Regenerate graph fixtures

```powershell
cd research
uv run python -m ncresearch.fixtures
```

Output: `fixtures/graphs/<family>_<idx>.json` (idx zero-padded to 3 digits) and
`fixtures/graphs/manifest.json` (generator/networkx/numpy/python versions, master seed,
per-family counts, SHA-256 per file). Generation is deterministic from the master seed
in `ncresearch/fixtures.py`; existing `*.json` in `fixtures/graphs/` are replaced.

Traversal conventions that Rust tests must replicate (also in the manifest):

- **BFS** from node 0: queue; mark visited on enqueue; on dequeue scan neighbours
  (out-neighbours if directed) in ascending node-id order and enqueue unvisited ones.
- **DFS preorder** from node 0: recursive DFS; append on first visit, then examine
  neighbours in ascending node-id order and recurse immediately into each unvisited one.
- Both list only nodes reachable from 0. Centralities, diameter and hop distances
  ignore weights; only `dijkstra_from_0` uses them.

## Notebooks

`research/notebooks/` — Jupyter notebooks (`uv run jupyter lab`). Notebooks are
exploratory; anything a test depends on must live in the `ncresearch` package.
