"""Read an ``nc-lab generate`` dataset and cross-check it with NetworkX (plan section 8, Phase 8).

Usage (from ``research/``)::

    cargo run -p nc-lab -- generate home --seed 7 --out ../data/lab/home-7
    uv run python -m ncresearch.lab_dataset ../data/lab/home-7

What it does:

* loads ``truth.json`` (ground truth), ``devices.csv``, ``links.csv`` and ``observations.jsonl``;
* builds the ground-truth topology as a NetworkX graph and prints its structure
  (components, articulation points, bridges), an independent oracle for the Rust engine;
* compares what the simulated observer *saw* against the truth: per-class visibility
  (devices with at least one positive probe) and observation counts per kind.

Everything here is synthetic: results say nothing about real networks.
"""

from __future__ import annotations

import csv
import json
import sys
from collections import Counter
from pathlib import Path

import networkx as nx


def load(dataset: Path) -> dict:
    truth = json.loads((dataset / "truth.json").read_text(encoding="utf-8"))
    with (dataset / "devices.csv").open(encoding="utf-8", newline="") as f:
        devices = list(csv.DictReader(f))
    with (dataset / "links.csv").open(encoding="utf-8", newline="") as f:
        links = list(csv.DictReader(f))
    observations = [json.loads(line) for line in (dataset / "observations.jsonl").read_text(encoding="utf-8").splitlines() if line.strip()]
    return {"truth": truth, "devices": devices, "links": links, "observations": observations}


def topology(links: list[dict]) -> nx.Graph:
    g = nx.Graph()
    for link in links:
        a, b = link.get("a"), link.get("b")
        if a and b:
            g.add_edge(a, b, kind=link.get("kind", ""))
    return g


def visibility(data: dict) -> dict[str, tuple[int, int]]:
    """class -> (devices seen by at least one positive probe, devices in truth)."""
    ip_to_class = {d["ip"]: d["class"] for d in data["devices"]}
    seen: set[str] = set()
    for env in data["observations"]:
        if env.get("kind") != "probe_result":
            continue
        payload = env.get("payload", {})
        if payload.get("outcome") == "reply" and payload.get("target") in ip_to_class:
            seen.add(payload["target"])
    total = Counter(d["class"] for d in data["devices"])
    hit = Counter(ip_to_class[ip] for ip in seen)
    return {c: (hit.get(c, 0), n) for c, n in sorted(total.items())}


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    data = load(Path(argv[1]))
    g = topology(data["links"])
    print(f"network: {data['truth'].get('name')} ({data['truth'].get('kind')}), seed {data['truth'].get('seed')}")
    print(f"truth topology: {g.number_of_nodes()} nodes, {g.number_of_edges()} links, {nx.number_connected_components(g)} component(s)")
    print(f"  articulation points: {sorted(nx.articulation_points(g))}")
    print(f"  bridges: {len(list(nx.bridges(g)))}")
    print(f"observations: {len(data['observations'])}")
    for kind, n in Counter(e.get("kind") for e in data["observations"]).most_common():
        print(f"  {kind:<24} {n}")
    print("visibility by class (seen / present):")
    for cls, (hit, n) in visibility(data).items():
        print(f"  {cls:<16} {hit}/{n}")
    print("Synthetic data: this says nothing about real networks.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
