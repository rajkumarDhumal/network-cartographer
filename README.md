```text
╔═════════╤═════════╤═════════╤═════════╤═════════╤═════════╤═════════╤═════════╤═════════╤═════════╤═╗
║                                                                              you  o                 ║
║  ███╗   ██╗███████╗████████╗██╗    ██╗ ██████╗ ██████╗ ██╗  ██╗                 ╱   ╲               ║
║  ████╗  ██║██╔════╝╚══██╔══╝██║    ██║██╔═══██╗██╔══██╗██║ ██╔╝               ╱       ╲             ║
║  ██╔██╗ ██║█████╗     ██║   ██║ █╗ ██║██║   ██║██████╔╝█████╔╝              o           o           ║
║  ██║╚██╗██║██╔══╝     ██║   ██║███╗██║██║   ██║██╔══██╗██╔═██╗            ╱   ╲       ╱   ╲         ║
║  ██║ ╚████║███████╗   ██║   ╚███╔███╔╝╚██████╔╝██║  ██║██║  ██╗         ╱       ╲   ╱       ╲       ║
║  ╚═╝  ╚═══╝╚══════╝   ╚═╝    ╚══╝╚══╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝       o┄ ┄ ┄ ┄ ┄ ┄O┄ ┄ ┄ ┄ ┄ ┄o     ║
║                                                                         ·       ·   ·       ·       ║
║                                                                           ·   ·       ·   ·         ║
║  you o━━━━━━━━o━━━━━━━━o┄┄┄┄┄┄┄┄o┄┄┄┄┄┄┄┄o   *  *  *                        o           o           ║
║      observed          inferred          unknown                              ·       ·             ║
║                                                                                 ·   ·               ║
║  EVIDENCE-FIRST LOCAL NETWORK OBSERVATORY                                         o ?               ║
║  every conclusion says how it was learned                                                           ║
║                                                                                                     ║
║  ██████╗ █████╗ ██████╗ ████████╗ ██████╗  ██████╗ ██████╗  █████╗ ██████╗ ██╗  ██╗███████╗██████╗  ║
║ ██╔════╝██╔══██╗██╔══██╗╚══██╔══╝██╔═══██╗██╔════╝ ██╔══██╗██╔══██╗██╔══██╗██║  ██║██╔════╝██╔══██╗ ║
║ ██║     ███████║██████╔╝   ██║   ██║   ██║██║  ███╗██████╔╝███████║██████╔╝███████║█████╗  ██████╔╝ ║
║ ██║     ██╔══██║██╔══██╗   ██║   ██║   ██║██║   ██║██╔══██╗██╔══██║██╔═══╝ ██╔══██║██╔══╝  ██╔══██╗ ║
║ ╚██████╗██║  ██║██║  ██║   ██║   ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██║     ██║  ██║███████╗██║  ██║ ║
║  ╚═════╝╚═╝  ╚═╝╚═╝  ╚═╝   ╚═╝    ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═╝     ╚═╝  ╚═╝╚══════╝╚═╝  ╚═╝ ║
║                                                                                                     ║
╚═════════╧═════════╧═════════╧═════════╧═════════╧═════════╧═════════╧═════════╧═════════╧═════════╧═╝
```

Network Cartographer is a local, evidence-first observatory for the network you are standing on. It measures what an ordinary Windows computer can see, builds an inventory and a topology from those measurements, and labels every conclusion with how it was learned. Where the vantage point cannot see, it says **Unknown** instead of guessing.

**Status:** active development, Windows 11, Rust + React/TypeScript + PostgreSQL. Not a released product; read [Status](#status) before trusting any result.

## Contents

- [What it does](#what-it-does)
- [Evidence labels](#evidence-labels)
- [Architecture](#architecture): dependencies, runtime flow, the evidence loop, repository layout
- [Network explanations](#network-explanations): presence from beacons, NAT tiers, enterprise L3 mapping
- [Status](#status)
- [Visibility and safety](#visibility-and-safety): what a Wi-Fi client can see, and the authorization gate
- [Run it](#run-it)
- [Docs](#docs)

## What it does

| Area | Capability |
|:--|:--|
| Observe | Sessions on the connected network: adapter, gateway, DNS, Wi-Fi link, neighbours, and this computer's own connections, with configuration changes tracked. |
| Discover | ARP, mDNS, SSDP, WS-Discovery, NBNS, ICMP and TCP probes, run only inside an owner-granted authorization. Sightings merge into an inventory with reversible identity decisions and fingerprints that show their evidence. |
| Map | L2 and L3 graph views with evidence behind every edge, plus a coverage report that says what the vantage point could not see. |
| Infrastructure | Traceroute, NAT and CGNAT tiers, resolver identity, and ASN data from an offline database (internet lookups are opt-in). |
| Wi-Fi and security | BSS survey, channel load, physical access-point grouping, and defensive findings with remediation. |
| Passive views | Optional Npcap capture of this computer's traffic and of broadcast and multicast frames; local services (devices, roles, ecosystems) inferred from announcements; presence and device counts from the connected access point's beacons when it exposes them. |
| Over time | Change detection, session comparison, and predictions that are stored and later scored. Forecasts stay hidden until they beat a baseline on two weeks of real data. |
| Inference | Topology hypotheses with probabilities and a ranked list of the next measurements worth taking. |
| Rooms | A walk survey turns room-by-room Wi-Fi readings into coverage verdicts and an inferred zone map (a layout of how areas relate, not a floor plan). |
| Scale | Enterprise L3 mapping with subnet inference and what-if analysis; needs an authorization. |
| Lab | Synthetic networks with known ground truth and scored experiments, in the app and as a CLI. |

## Evidence labels

Every fact in the data model carries one of five labels. The same labels appear as coloured pills in the diagrams below.

| Label | Meaning |
|:--|:--|
| **Observed** | Measured directly, with source and time. |
| **Inferred** | Estimated about the present from evidence; carries confidence and alternatives. |
| **Predicted** | About the future or unexplored regions; stored, then scored when the outcome is known. |
| **Simulated** | Produced by a lab or what-if model; never claimed as real network truth. |
| **Unknown** | No basis from this vantage point; shown explicitly. |

A map is a view from one computer, not a promise of complete visibility.

## Architecture

Three diagrams, each answering a different question. Colour marks a role: **teal** observation, **indigo** application crates, **orange** storage, **violet** shared contracts, **green** the web client, **blue** the host system, **amber** authorization.

### 1. Crate dependencies (compile time)

![Dependency map of the eight Rust crates, the web client, Windows APIs and PostgreSQL. nc-server depends on nc-api and nc-lab; nc-api depends on nc-engine and nc-observe; nc-lab depends on nc-engine; nc-engine depends on nc-store and nc-graph; nc-observe and nc-store depend on nc-model.](doc/img/architecture.svg)

*Solid arrows mean "depends on", taken from the `Cargo.toml` files. Dotted arrows are run-time links, not Cargo dependencies.*

How to read it:

- Arrows point at what is depended on, so the upper crate needs the lower one to compile. This is not data flow.
- Only the shortest dependency paths are drawn. For example `nc-server` also depends directly on `nc-engine`; that edge is implied by the path through `nc-api`. The ledger below lists every direct dependency.
- `nc-model` is a direct dependency of six crates (all except `nc-graph`), which is why it sits at the foundation.

```text
EVERY DIRECT DEPENDENCY      ("needs" = depends on)

nc-server   needs  nc-api  nc-engine  nc-lab  nc-model
                   nc-observe  nc-store
nc-api      needs  nc-engine  nc-model  nc-observe
                   nc-store
nc-lab      needs  nc-engine  nc-graph  nc-model
                   nc-store
nc-engine   needs  nc-graph  nc-model  nc-store
nc-observe  needs  nc-model
nc-store    needs  nc-model
nc-graph    needs  (no workspace crate)
nc-model    needs  (no workspace crate)
```

`web/` is not a Cargo crate. It reaches the system only through the local HTTP API.

| Part | Role |
|:--|:--|
| `nc-server` | Composition root. Builds the managers that implement the control interfaces declared in `nc-api`, serves the REST API and the built UI on `127.0.0.1`, and runs the background loops. |
| `nc-api` | The `/api/v1` REST routes, the SSE event stream, token and Host/Origin checks, and the control interfaces `nc-server` implements. |
| `nc-observe` | Windows observation (IP Helper, WLAN, network list), discovery and probe primitives, upstream and security checks, and optional Npcap capture. `wpcap.dll` is loaded at run time, so no Npcap SDK is needed to build. |
| `nc-engine` | Derivations over stored evidence: graph construction, identity and fingerprints, inference, presence, history and forecasts, L3 mapping, survey analysis. No HTTP and no Windows code. |
| `nc-graph` | Graph algorithms: traversal, paths, components, articulation points and bridges, centrality, metrics. |
| `nc-store` | PostgreSQL persistence through sqlx: migrations from `migrations/`, the partitioned observation log, settings and retention. |
| `nc-model` | Shared domain types and evidence contracts, including the five labels. No I/O and no platform code. |
| `nc-lab` | Synthetic network generators, observation simulators and scored experiments, used by the Research Lab screen and by the `nc-lab` CLI. |
| `web/` | React 19, TypeScript and Vite client. REST and SSE only; Cytoscape for graphs, uPlot for charts. |

### 2. Runtime data flow

![Runtime data flow. This computer, a Wi-Fi client, sees its own traffic, broadcast and multicast frames and AP beacons; other clients' unicast traffic and AP or switch internals are Unknown. nc-observe reads and probes, nc-server managers record evidence in nc-store, nc-engine derives results, and nc-api serves them to the web client. Requests and control calls travel back up; active probes pass an authorization gate; the lab feeds simulated data to the engine.](doc/img/flow.svg)

*Solid arrows carry evidence. Dotted arrows carry requests and control. Coloured pills are evidence labels.*

How to read it:

1. **The network.** This computer is a Wi-Fi client, so the view is fixed: it sees its own traffic, broadcast and multicast frames, and access-point beacons. Other clients' unicast traffic and access-point or switch internals stay Unknown.
2. **`nc-observe`** reads OS state, listens, and probes. What it measures enters the system as Observed evidence.
3. **`nc-server` managers** (sessions, discovery, capture, presence, survey, inference) turn readings into evidence records and write them to **`nc-store`**.
4. **`nc-engine`** derives graph, identity, inference and history results from stored evidence, labelled Inferred or Predicted. The lab feeds it synthetic data, labelled Simulated.
5. **`nc-api`** serves the results as JSON and SSE events on `127.0.0.1`, and **`web/`** renders them.

The dotted paths:

- **request:** `web/` asks `nc-api`.
- **control:** `nc-api` calls the control interfaces that `nc-server` managers implement.
- **probes:** before `nc-observe` sends an active probe at another device, the manager must pass the authorization gate: tier, scope, rate limit and expiry. Light measurements of your own gateway do not use it (see [Visibility and safety](#visibility-and-safety)).

### 3. How the evidence loop works

![The evidence loop in three groups. Collect: consent and authorization gate the measurements, which are recorded with source, method and time. Interpret: the engine derives results and every result is labelled Observed, Inferred, Predicted, Simulated or Unknown. Check: predictions are scored against a simple baseline and the lab calibrates the algorithms against known ground truth.](doc/img/mechanism.svg)

*The mechanism behind every screen: measure, record, derive, label, check.*

1. **Collect.** Consent and authorization come first. Measurements are recorded as observations with their source, method and time.
2. **Interpret.** The engine derives results from the stored observations, and every result carries one of the five labels together with its evidence.
3. **Check.** Predictions are stored when they are made and scored when the outcome is known; they stay hidden unless they beat a simple baseline. The lab replays known ground truth to calibrate the algorithms. Lab results guide tuning; nothing adjusts itself at run time.

A gap in the evidence is shown as Unknown, never filled with a guess.

### 4. Where things live

```text
crates/      the eight crates above
web/         the React client (Vite, Vitest)
migrations/  SQL schema, applied by nc-store at startup
config/      local settings and generated files, git-ignored
scripts/     dev.ps1: build, test and run helper
research/    Python oracles and fixture generation (uv)
fixtures/    versioned graph fixtures for cross-checks
doc/         plan, ADRs, research, security notes, figures
spikes/      early feasibility experiments (spikes2/ too)
```

Python is research tooling only; it is never a runtime dependency of the server or the UI.

## Network explanations

Three diagrams show how specific network facts are inferred. Each result carries an evidence label, and none of them is claimed as certain.

### Presence from access-point beacons

![Presence from AP beacons. An AP beacon carrying BSS Load and TIM is read every 2 seconds from the connected access point only, debounced with 2 reads and a 12 second hold, turned into a join or leave event, matched to a device seen in the same window, and summarized as a device count plus a hidden-device estimate. A timeline shows a station count stepping from 4 to 5. The result is Inferred and counts only what the connected access point exposes.](doc/img/presence.svg)

*A beacon becomes a device count only after the change persists.*

- The connected access point's beacon carries **BSS Load** (station count and channel use) and **TIM** (which sleeping stations have buffered frames), when the access point exposes them.
- The monitor reads it every 2 seconds, from the connected access point only.
- A change must persist (2 reads plus a 12 second hold) before it counts as a join or leave, so a single noisy beacon is ignored.
- Events are matched to devices seen in the same window, and the count adds an estimate of devices that never answered.
- The result is **Inferred**, and it covers only what the connected access point exposes.

### NAT tiers from evidence

![NAT tiers from evidence. Three lanes: single NAT, where the router WAN address equals the public address; double NAT, where the router WAN address is private and traceroute shows an extra private hop; and carrier-grade NAT, where the WAN address is in 100.64.0.0/10 and port allocations show small blocks per subscriber. Each is marked Inferred: tiers with confidence, not certainty.](doc/img/nat.svg)

*Three situations, told apart by combining evidence rather than by one test.*

- **Single NAT:** the router's WAN address equals the public address seen from the internet.
- **Double NAT:** the router's WAN address is private, and traceroute shows an extra private hop.
- **Carrier-grade NAT:** the WAN address is in `100.64.0.0/10` and port allocations look like small blocks per subscriber.
- Each answer is a **tier with a confidence**. A single NAT behind an ISP that numbers its own network privately can resemble carrier-grade NAT, so the alternatives are reported alongside the tier.

### Enterprise L3 mapping

![Enterprise L3 mapping pipeline. A route survey with one trace per /16, sampling that tries the likeliest addresses first within a probe budget, tracing of live hosts, subnet inference from the gateway boundary, router resolution from point-to-point mates and names, an L3 graph with articulation points and bridges, and a site to subnet to host tree. A what-if analysis loops back to remove a router. The mapping needs authorization and is validated in the lab only.](doc/img/enterprise.svg)

*The pipeline that turns authorized traces into a routed map.*

- It needs an owner-granted authorization and stays inside private address space.
- A route survey traces once per `/16`, sampling tries the likeliest addresses first, and a hard probe budget is never exceeded.
- Subnets are inferred from the gateway boundary, routers are resolved from point-to-point mates and names, and the result is an L3 graph with articulation points and bridges, summarized as a site, subnet and host tree.
- The what-if analysis removes a router and shows what loses its path. It is **Simulated**.
- Validated in the lab only (0.99 and 0.96 subnet match on the small and large presets). Nothing has been checked against a real enterprise network yet.

## Status

As of 2026-12-06. Details and numbers are in [`doc/research/phase0_results.md`](doc/research/phase0_results.md) and the [plan](doc/plan.md).

**Working in the app, exercised on one home Wi-Fi network with a single access point:**
host observation and sessions, discovery and inventory, the graph and map, infrastructure analysis, Wi-Fi analysis, security findings, passive capture and local services, presence and load, change detection, stored predictions (none scored yet), and the walk survey.

**Validated in the lab only:**

- Enterprise L3 mapping matched 0.99 (small) and 0.96 (large) of subnets on simulated networks, and 0.72 on the hostile preset. Nothing has been checked against a real enterprise network.
- Wired-versus-wireless classification and topology hypotheses were scored on simulated data. Top-3 hypothesis coverage was 0.81 on the home preset and 0.61 on the hard one.
- Change detection on the home preset: median delay 4 minutes and 0.48 false alarms per day. The noisy preset misses the under-1-per-day target at 1.67.
- Walk survey: 0.82 to 0.90 room-verdict accuracy on apartments, depending on noise. Wall counts are rough, and a known bug can split one room into two zones.

**Open:**

- Identity linking across MAC rotation reached an F1 of 0.74 in the lab, below the 0.9 target.
- Multi-access-point attachment has not been tried; the test network has one access point.
- Forecasts need two weeks of real history before they are shown.
- Features that need an owner-granted probe authorization (wired-versus-wireless on real devices, enterprise runs) have not been run live.

**Research results:** timing-based hop counting and tree inference are no-go from a Wi-Fi client because the radio noise is far larger than the signal; both need a wired port. Clock-skew identity does not work for phones. IP-ID activity works only for about a fifth of home devices and is opt-in by design.

**Planned:** hardening for v1.0 (prober authorization tests are done; the rest is in progress) and an Android client.

## Visibility and safety

![Visibility horizon. Three rings around this computer, a Wi-Fi client: heard passively (own traffic, broadcast and multicast, AP beacons), reachable only with an authorization (probes of your own devices, within tier, scope, rate and expiry), and unknown from here (other clients' unicast traffic, AP and switch internals, and the path beyond the gateway and ISP). Device markers use outline style for evidence: solid is Observed, dashed is Inferred, dotted with a question mark is Unknown.](doc/img/visibility.svg)

*What one Wi-Fi client can and cannot see. Outline style on a device shows its evidence: solid Observed, dashed Inferred, dotted Unknown.*

| From this Wi-Fi client | Visibility |
|:--|:--|
| This computer's own traffic | Visible |
| Broadcast and multicast frames, access-point beacons | Visible |
| Other clients' unicast traffic | Not visible (Unknown) |
| Access-point and switch internals | Not visible (Unknown) |

- **One vantage point.** Client isolation, VLANs, firewalls and adapter limits narrow the view further. Passive capture only sees frames that reach this adapter.
- **Authorization.** Probing other devices (discovery sweeps, RTT profiles, service checks, enterprise mapping) needs an owner-granted authorization with a tier, CIDR scope, rate limit and expiry. Requests that are out of scope, expired, revoked, above the granted tier, or aimed at public, carrier-grade NAT or ISP ranges are refused, and each prober has tests for that.
- **Light self-measurements.** Traceroute, gateway and first-hop echoes (the load sensor) and walk-survey gateway pings do not use an authorization. Anything that reaches the internet, including the load sensor, needs the external-lookups consent in Settings.
- **Never.** By design there is no ARP spoofing, man-in-the-middle, deauthentication or credential attack, and no scanning of networks you do not own or are not authorized to assess.
- **Privacy.** Neighbouring networks are counted anonymously and never listed or raised as findings. Activity patterns of personal devices are off unless the owner turns them on. Hardware addresses are redacted in shared views; a full audit of every export path is still open.
- **Local only.** The server binds to loopback, runs unelevated, and requires a bearer token plus Host and Origin checks.

### The authorization gate

![Authorization gate. A probe request (discovery, RTT, service check or enterprise map) passes six checks in order: an authorization exists, it is in force and not expired or revoked, its tier allows the method, the target is inside the granted CIDRs, the target is private address space and never public or ISP ranges, and the request is within the rate limit and budget. Any failed check ends in refused with a reason. A request that passes every check is sent and an audit record is written. Light self-measurements of your own gateway are the only exception.](doc/img/authorization.svg)

*Every active probe passes these checks in order. Any failure is a refusal with a reason; success is written to the audit log.*

Read [`doc/security/prober_authorization.md`](doc/security/prober_authorization.md) and [ADR 0002](doc/adr/0002-privilege-and-safety-model.md) before granting an authorization.

## Run it

**Requirements:** Windows 11; Rust stable with the MSVC target and edition 2024 support; Visual Studio 2022 Build Tools with the C++ workload; Node.js LTS with npm; PostgreSQL 17 on localhost. Optional: Npcap for passive capture; `uv` with Python 3.12 for the research tools.

**Configure.** Create `config/nc.local.toml`. It is git-ignored; keep real values out of version control.

```toml
[postgres]
superuser_password = "<local PostgreSQL password>"
# Optional, with these defaults:
# host = "127.0.0.1"
# port = 5432
# superuser = "postgres"
# database = "network_cartographer"

# [server]
# port = 7878

# [retention]
# months = 12
```

Without a `[postgres]` section that includes `superuser_password`, the server starts without a database and most features are unavailable. On first start it creates the database if needed, applies the migrations, and generates a local API token and observer ID under `config/` (also git-ignored). The UI served by `nc-server` receives the token automatically.

**Build and start.**

```powershell
.\scripts\dev.ps1 run
```

This builds the server, builds the UI if `web/dist` is missing, and starts `nc-server`. The helper may warn that the Npcap SDK is missing; ignore it, because Npcap is loaded at run time (see [ADR 0005](doc/adr/0005-packet-capture-linking.md)). Without the helper:

```powershell
cargo build --workspace
cd web
npm ci
npm run build
cd ..
cargo run -p nc-server
```

Open **http://127.0.0.1:7878**. For UI hot reload, keep the server running and start Vite in `web/` with `npm run dev`; it serves **http://localhost:5173** and proxies `/api` to the server.

**Passive capture** is optional. Install Npcap, turn on the passive-capture consent in Settings, then start capture from the Traffic page.

**Check.**

```powershell
.\scripts\dev.ps1 test
```

This runs the Rust workspace tests (without the slow `nc-graph` oracle suite) and the web tests. `npm run typecheck` in `web/` runs the TypeScript check. With the server running, `npm run gen:api` in `web/` regenerates the API types from `/api/v1/openapi.json`.

**Lab CLI.**

```powershell
cargo run -p nc-lab -- presets
cargo run -p nc-lab -- run <index or name> --out result.json
cargo run -p nc-lab -- generate home --seed 1 --out <dir>
```

The Discovery experiment also needs a separate lab database, set through the `NC_LAB_DB` environment variable. For the research environment, see [`research/README.md`](research/README.md).

## Docs

- [`doc/plan.md`](doc/plan.md): roadmap, phase status and acceptance gates
- [`doc/research/phase0_results.md`](doc/research/phase0_results.md): measured results, including lab-only and no-go findings
- [`doc/research/`](doc/research/): feasibility, novel-technique and predictive-intelligence notes
- [`doc/adr/`](doc/adr/): architecture decisions, including [privilege and safety](doc/adr/0002-privilege-and-safety-model.md), [packet capture linking](doc/adr/0005-packet-capture-linking.md) and [vantage-point coverage](doc/adr/0006-vantage-point-coverage.md)
- [`doc/security/prober_authorization.md`](doc/security/prober_authorization.md): which checks gate each active prober
- [`doc/img/`](doc/img/): the eight diagrams above, as SVG
- [`research/README.md`](research/README.md): the Python research environment

Released under the [MIT License](LICENSE).

Local first. Evidence before certainty.
