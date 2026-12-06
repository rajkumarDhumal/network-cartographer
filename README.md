```text
                 .       o                         .
          o-----/ \-----o-----o             o-----'
           \   /   \   /       \           /
            \ /     \ /         \         /
             o-------o-----------o-------o
              \     /             \     /
               \   /               \   /
                o-'                 `-o

        N E T W O R K   C A R T O G R A P H E R
```

**A local network observatory built around evidence, uncertainty, and honest visibility.**

See what your vantage point can reveal. Keep every conclusion tied to how it was learned.

`ACTIVE DEVELOPMENT` · `WINDOWS 11` · `RUST` · `REACT + TYPESCRIPT`

[Overview](#-at-a-glance) · [Capabilities](#-capabilities) · [Architecture](#-architecture) · [Get started](#-get-started) · [Roadmap](doc/plan.md)

---

## 🧭 At a glance

Network Cartographer is a local web application for observing a network from an ordinary Windows computer. It collects measurements the host can access, builds an evidence-backed inventory and topology model, and makes uncertainty visible instead of filling gaps with guesses.

| | |
|---|---|
| **Runs on** | Windows 11, with a local Rust server and React UI |
| **Stores data in** | PostgreSQL on the local machine |
| **Research tools** | Python for experiments and fixtures; never a production dependency |
| **Project state** | Active development; lab results exist, while several real-network acceptance gates remain open |

> [!NOTE]
> This is an evolving research and engineering project, not a released or production-certified product. See the [implementation plan](doc/plan.md) and [measured results](doc/research/phase0_results.md) for current scope and limitations.

## ✨ Capabilities

### Discover and map

- Observe host interfaces, routes, neighbours, connections, and supported Wi-Fi details.
- Discover visible devices and services, then organize sightings into an evidence-backed inventory.
- Build L2/L3 graph views, inspect edge evidence, compare sessions, and track network changes.
- Report coverage limits so an empty view is not mistaken for proof that a device or path does not exist.

### Understand and investigate

- Explore Wi-Fi, infrastructure, DNS and traffic metadata, security findings, and network health.
- Estimate device presence and compare observed counts with available access-point signals.
- Examine topology hypotheses, history, forecasts, and enterprise L3 maps.
- Run synthetic experiments where the ground truth is known and algorithms can be scored.

### Keep evidence visible

| Label | What it means |
|:--|:--|
| **Observed** | Measured directly, with source and time |
| **Inferred** | Estimated about the current network from evidence |
| **Predicted** | Estimated about a future or unexplored state |
| **Simulated** | Produced by a what-if model, not claimed as live network truth |
| **Unknown** | Not available from this vantage point or not supported by evidence |

Every map is a view from the observing computer—not a promise of complete network visibility. Confidence, freshness, provenance, and alternative explanations remain part of the result.

## 🗺️ Architecture

```text
 browser UI (web/) -- REST + SSE over loopback --> nc-server
                                                    |
                         serves UI + API; wires controls and background work
                                                    |
                      +-----------------------------+-------------------+
                      |                             |                   |
                      v                             v                   v
                   nc-api                      nc-observe             nc-lab
                      |                             |                   |
                      |                      Windows APIs, WLAN,       |
                      |                      optional Npcap             |
                      |                             |                   |
                      +--------------+--------------+-------------------+
                                     |                                  |
                                     v                                  |
                                 nc-engine <----------------------------+
                                  /   |   \
                                 /    |    \
                                v     v     v
                         nc-graph  nc-model  nc-store ----> PostgreSQL
```

The runtime sketch shows the main data path. In the source, `nc-server` is the composition root: it hosts the API and UI and supplies control implementations. `nc-api` defines the HTTP/SSE routes and controller interfaces. `nc-engine` derives inventory, graph, inference, and history results; `nc-store` persists the durable records; `nc-model` carries shared contracts.

The crate dependency edges from the Cargo manifests are:

```text
nc-server  -> nc-api, nc-engine, nc-lab, nc-model, nc-observe, nc-store
nc-api     -> nc-engine, nc-model, nc-observe, nc-store
nc-engine  -> nc-graph, nc-model, nc-store
nc-lab     -> nc-engine, nc-graph, nc-model, nc-store
nc-observe -> nc-model
nc-store   -> nc-model
nc-graph   -> standalone graph algorithms
web/       -> nc-server API (HTTP REST + SSE)
```

### Project map

| Location | What lives there |
|:--|:--|
| `crates/nc-model` | Domain types, capabilities, and evidence contracts |
| `crates/nc-observe` | Windows observation and optional capture/parsing |
| `crates/nc-engine` | Discovery, identity, inference, presence, and analysis |
| `crates/nc-graph` | Paths, connectivity, graph metrics, and traversal |
| `crates/nc-store` | PostgreSQL persistence, migrations, and data lifecycle |
| `crates/nc-api` · `crates/nc-server` | Local API, authentication, server, and UI hosting |
| `crates/nc-lab` | Synthetic networks and experiment workflows |
| `web/` | React, TypeScript, and Vite interface |
| `research/` · `fixtures/` | Python research tools and versioned fixtures |
| `doc/` | Plan, architecture decisions, research, and security notes |
| `spikes/` · `spikes2/` | Exploratory experiments and result summaries |

The local OpenAPI description is served at `/api/v1/openapi.json`.

## 📍 Implementation snapshot

Status summarized from the plan and research notes dated **2026-12-06**.

| Area | State |
|:--|:--|
| Host observation, sessions, discovery, inventory, and graph | Implemented in the Rust workspace and UI |
| Infrastructure, Wi-Fi, security findings, and coverage reporting | Implemented; results depend on adapter support, Windows permissions, and network policy |
| Presence, topology inference, history, and forecasts | APIs and views are present; identity and real multi-AP validation remain open |
| Enterprise L3 topology | Lab workflow implemented; validation against real enterprise network documentation remains open |
| Research track | Several workstreams have measured go/no-go results; others need a wired vantage point or owner-led survey |

The synthetic lab is useful for checking algorithms against modeled ground truth. It does not substitute for validating the product on diverse real networks.

## 👁️ Visibility and safety

> [!IMPORTANT]
> An ordinary Wi-Fi client generally cannot see other clients’ unicast application traffic or internal switch/access-point state. Client isolation, VLANs, firewalls, and adapter capabilities can narrow visibility further.

Optional passive capture is limited to frames visible to the local adapter, such as the host’s own traffic and eligible broadcast or multicast traffic. It does not reveal other clients’ private unicast traffic. Active discovery and diagnostics use authorization and rate controls; run them only on networks you own or are authorized to assess.

The application is designed to run unelevated and bind to loopback. Read the [prober authorization model](doc/security/prober_authorization.md) and [ADR 0002](doc/adr/0002-privilege-and-safety-model.md) before enabling active probes.

## 🚀 Get started

### Requirements

- Windows 11
- Rust stable with the MSVC target
- Visual Studio 2022 Build Tools with the C++ workload
- Node.js LTS and npm
- PostgreSQL 17 on localhost
- Optional: Npcap for supported passive capture
- Optional: `uv` and Python 3.12 for research tools

Capabilities vary with the adapter, Windows permissions, installed components, and network policy. The application reports unavailable capabilities rather than treating them as successful observations.

### Build and run

Create local configuration for the PostgreSQL instance first. Keep local credentials and generated identifiers under `config/`; these files are ignored by Git.

```powershell
cargo build --workspace

Push-Location web
npm ci
npm run build
Pop-Location

cargo run -p nc-server
```

Open **http://127.0.0.1:7878**. For UI hot reload, keep the Rust server running and start Vite in a second terminal:

```powershell
Push-Location web
npm run dev
Pop-Location
```

The development UI is normally available at **http://localhost:5173**. The local development token is generated under `config/`; do not commit or share it.

### Run checks

```powershell
cargo test --workspace

Push-Location web
npm test -- --run
npm run typecheck
Pop-Location
```

For research setup and fixture generation, see [`research/README.md`](research/README.md).

## 🔐 Privacy notes

- Local database settings, API tokens, generated observer IDs, packet captures, and raw local measurement logs should remain untracked.
- Discovery follows recorded authorization, bounded scope, rate limits, audit records, and a stop control.
- Python research tools are isolated from the production server and web application.

## 📚 Further reading

| | |
|:--|:--|
| **Roadmap and acceptance gates** | [`doc/plan.md`](doc/plan.md) |
| **Architecture decisions** | [`doc/adr/`](doc/adr/) |
| **Measured implementation results** | [`doc/research/phase0_results.md`](doc/research/phase0_results.md) |
| **Research overview** | [`doc/research/`](doc/research/) |
| **Authorized probing model** | [`doc/security/prober_authorization.md`](doc/security/prober_authorization.md) |

---

<p align="center"><sub>Network Cartographer · Local first · Evidence before certainty</sub></p>
