# ADR 0001 — Modular monolith in Rust; React UI; PostgreSQL; Python for research only

Status: accepted (2026-12-05)

## Context
One developer, local-first tool, Windows 11 first, Android later (plan §4, §20).

## Decision
- Single Rust process (`nc-server`) serving API + static UI on 127.0.0.1; workspace crates split by responsibility (model / observe / store / api / server); more crates only when a boundary is proven.
- React + TypeScript + Vite UI; Cytoscape.js for graphs; uPlot for time series.
- PostgreSQL 17 without extensions; runtime-checked sqlx queries; migrations embedded and applied at startup.
- Python (uv) only for research, oracles and fixtures — never a runtime dependency.

## Consequences
No microservices, Redis, Neo4j, TimescaleDB or Docker requirement. Storage access goes through `nc-store` so SQLite remains possible for Tauri/Android later.
