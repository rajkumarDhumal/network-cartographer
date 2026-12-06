# Network Cartographer

**A local, evidence-first network observability and topology research tool for Windows.** Network Cartographer gathers measurements available from one computer, builds a time-aware model of the visible network, and shows what each conclusion is based on.

It is designed around one rule: a useful map must say both what it knows and what it cannot see. Observations, inferences, predictions, simulations, and unknowns are kept distinct throughout the product.

```text
                         NETWORK CARTOGRAPHER
     observations             reasoning              exploration
  +----------------+      +----------------+      +----------------+
  | Windows host   | ---> | Rust services  | ---> | Local web UI   |
  | Wi-Fi + LAN    |      | evidence +     |      | maps, history, |
  | authorized     |      | confidence     |      | findings, lab  |
  | probes         |      +-------+--------+      +----------------+
  +----------------+              |
                                  v
                          +---------------+
                          | PostgreSQL    |
                          | local history |
                          +---------------+
```

> **Project status:** active development. The implementation includes the core observation and mapping workflows, presence and inference views, history, enterprise topology experiments, and a synthetic research lab. Several acceptance goals still need validation on authorized real networks. This is not a released or production-certified product.

## What it does

- **Observes the host and visible network:** interfaces, routes, neighbour information, Wi-Fi details, device sightings, service announcements, and supported traffic metadata.
- **Builds a time-aware inventory and graph:** devices, subnets, routers, evidence-backed relationships, changes, and topology hypotheses.
- **Analyzes infrastructure:** Wi-Fi and security findings, upstream and NAT evidence, coverage limits, presence estimates, and enterprise L3 topology.
- **Explains evidence:** facts carry provenance and an epistemic label instead of being presented as certainty.
- **Supports repeatable experiments:** synthetic networks with known ground truth let algorithms be compared against measurable outcomes.
- **Runs locally:** a Rust API and web interface backed by PostgreSQL; Python is used for research and fixture generation only.

## How to read a result

```text
 OBSERVED     directly measured, with its source and time
 INFERRED     a present-state estimate from one or more observations
 PREDICTED    an estimate about a future or not-yet-explored state
 SIMULATED    the result of a what-if experiment, not a live-network fact
 UNKNOWN      unavailable from this vantage point or not supported by evidence
```

The map is a model of the **observer’s vantage point**, not a promise of complete network visibility. Confidence, freshness, and supporting evidence matter; two devices with similar names or identifiers are not automatically treated as the same device.

## Current implementation snapshot

Status summarized from the implementation plan and research results dated **2026-12-06**:

| Area | Current state |
|---|---|
| Host observation, sessions, discovery, inventory, and graph | Implemented in the Rust workspace and local UI |
| Infrastructure, Wi-Fi, security checks, and coverage reporting | Implemented; results depend on Windows permissions, adapter support, and network policy |
| Traffic and passive capture | Own-host and visible broadcast/multicast metadata; visibility is vantage-point limited |
| Presence and topology inference | API, UI, and synthetic-lab workflows are present; some identity and real multi-AP acceptance gates remain open |
| History, changes, and forecasts | Implemented; forecasts are withheld until sufficient history is available |
| Enterprise L3 topology | Implemented and evaluated in the lab; matching against real enterprise documentation awaits an authorized network |
| Research track | Some experiments have go/no-go results; other work requires a wired vantage point or owner-led survey |

See [`doc/plan.md`](doc/plan.md) for scope and acceptance criteria, [`doc/research/phase0_results.md`](doc/research/phase0_results.md) for measured results, and [`doc/adr/`](doc/adr/) for architecture decisions.

## Important visibility limits

An ordinary Wi-Fi client generally cannot see other clients’ unicast application traffic or the internal state of an access point or switch. Client isolation, VLANs, host firewalls, and adapter capabilities can reduce discovery further. Network Cartographer reports these gaps as limits on evidence; it does not claim to reconstruct traffic or topology that the observer cannot measure.

Passive capture is optional and is limited to traffic visible to the local adapter, such as the host’s own traffic and eligible broadcast or multicast frames. It does not provide other clients’ private unicast traffic. Active discovery and diagnostics are bounded by the application’s authorization and rate controls; use them only on networks where you have permission.

## Architecture

```text
 Windows observation APIs / optional Npcap
                    |
                    v
  +-------------------------------------------+
  | Rust workspace                            |
  | model -> observe -> engine / graph -> API |
  |                         |                 |
  |                    PostgreSQL             |
  +-------------------------+-----------------+
                            | REST + SSE
                            v
                  React + TypeScript UI

  Python research tools ---> versioned fixtures / lab comparisons
  (not used by the production server or web app)
```

### Main components

| Path | Responsibility |
|---|---|
| `crates/nc-model` | Shared domain types, evidence labels, capabilities, and observation contracts |
| `crates/nc-observe` | Windows host/network observation and optional packet capture/parsing |
| `crates/nc-engine` | Discovery, identity, inference, presence, history, and analysis workflows |
| `crates/nc-graph` | Graph algorithms, connectivity, paths, and metrics |
| `crates/nc-store` | PostgreSQL persistence, migrations, and data lifecycle |
| `crates/nc-api` | Local REST/SSE API, authentication, and OpenAPI description |
| `crates/nc-server` | Application server and bundled UI hosting |
| `crates/nc-lab` | Synthetic network and experiment support |
| `web/` | React, TypeScript, Vite interface |
| `migrations/` | Database schema migrations |
| `research/` | Python research tools and reproducible fixture generation |
| `fixtures/` | Versioned golden fixtures used by the project |
| `spikes/`, `spikes2/` | Exploratory experiments and their documented results |
| `doc/adr/`, `doc/research/`, `doc/plan.md` | Decisions, research, and implementation plan |

The API exposes workflows for sessions, discovery, inventory, graph evidence, infrastructure, Wi-Fi, findings, coverage, traffic, the lab, presence, inference, history, enterprise topology, surveys, LAN insight, and data deletion. The OpenAPI document is available from the local server at `/api/v1/openapi.json`.

## Requirements

The primary target is Windows 11.

- Rust stable with the MSVC target and Visual Studio 2022 Build Tools (C++ workload)
- Node.js LTS and npm
- PostgreSQL 17 on localhost
- Optional: Npcap for supported passive capture; some capture development workflows also need the Npcap SDK
- Optional: `uv` and Python 3.12 for the research environment

Capabilities depend on the adapter, Windows version and permissions, installed components, and network policy. The app should report unavailable capabilities rather than imply they worked.

## Local setup and run

Create local configuration from the application’s expected settings. Keep credentials and generated local identifiers on this machine; the `config/` local files are ignored by Git.

```powershell
# Build the Rust workspace
cargo build --workspace

# Build the web UI
Push-Location web
npm ci
npm run build
Pop-Location

# Start the local server (PostgreSQL must be available)
cargo run -p nc-server
```

The server listens on loopback at `http://127.0.0.1:7878`. For UI hot reload, leave the Rust server running and start Vite in another terminal:

```powershell
Push-Location web
npm run dev
Pop-Location
```

The development UI is normally at `http://localhost:5173`. Local API authentication uses the development token generated under `config/`; do not commit or share it.

## Checks

```powershell
cargo test --workspace

Push-Location web
npm test -- --run
npm run typecheck
Pop-Location
```

Research environment setup and fixture regeneration instructions are in [`research/README.md`](research/README.md). Research scripts and Python dependencies are not required to run the application.

## Privacy and safety

- The server binds to loopback by default and the application is designed to run without elevation.
- Local database settings, API tokens, generated observer identity, packet captures, and raw local measurement logs should remain untracked.
- Discovery is subject to recorded authorization, scope limits, rate limits, audit records, and a stop control.
- Use active features only on networks you own or are authorized to assess.
- Review [`doc/security/prober_authorization.md`](doc/security/prober_authorization.md) and [ADR 0002](doc/adr/0002-privilege-and-safety-model.md) before enabling active probes.

## License

The workspace declares the MIT license in `Cargo.toml`. A standalone license file is not yet present.
