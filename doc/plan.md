# Network Cartographer — Implementation Plan

Version 1.1 · 2026-12-05 · Status: **approved (v1.0); v1.1 revised after Phases 0–5 field results**

> **What changed in v1.1** (evidence: [`research/phase0_results.md`](research/phase0_results.md), [ADR 0006](adr/0006-vantage-point-coverage.md)):
> 1. **Passive coverage on Wi-Fi is near zero.** Npcap without admin heard only 2 foreign MACs and 0 ARP. Phase 7 is re-scoped to the observer's own traffic plus broadcast/multicast, and is worth most on wired or mirror ports. Every view must report what this vantage point *cannot* see (new coverage report, Phase 6).
> 2. **Announcements are weak.** On a Public-profile network only one device answered mDNS. Fingerprinting (M3) relies first on active-probe behaviour (reply TTL, open-port profile, HTTP/TLS metadata) plus OUI and names. mDNS/SSDP become enrichment only, and the UI warns on a Public firewall profile.
> 3. **RTT thresholds must be medium-aware.** Wi-Fi jitter swamped a fixed 3 ms rule, so the first NAT rule gave the wrong verdict. Inference uses min-of-N, weighs independent signs, and returns *inconclusive* on a tie. Precision-timing research (R1/R2) needs wired + Npcap timestamps (the Realtek card's are unsupported).
> 4. **UPnP IGD is usually absent** (here and in enterprises), so NAT verdicts top out at *medium*. New evidence source: a **STUN mapping-behaviour test** (RFC 5780-style, two servers, compare mapped ports) in Phase 6.
> 5. **Confidence tiers must be calibrated.** The hand-set 0.95/0.85/0.6/0.3 tiers are checked against lab NAT scenarios in Phase 8. Verdicts are recomputed from stored observations whenever a rule's algorithm version changes.
> 6. **Enterprise arithmetic.** At 50 pps, one method over a /16 takes ≈22 min, and the 4,096-target job cap means 16 jobs. Phase 11 adds job chaining, likeliest-first ordering (gateways .1/.254, then predicted-dense blocks) and sampled betweenness above ≈5k nodes (exact Brandes: 2.2 s at 5k).
> 7. **AP BSS Load station count is a strong signal** (6 reported = 6 found). It becomes a first-class input. Multi-AP environments need per-AP aggregation (Phase 6 Wi-Fi survey, Phase 9).
> 8. **Contracts first.** UI/back-end agents worked best with exact signatures. Graph semantics (e.g. anonymous hops) are explicit fields, never label conventions.
> 9. **Distribution:** `pcap` links `wpcap.lib` at build time, so Npcap is loaded dynamically before release (Phase 7 ADR). A single `scripts/dev.ps1` sets up the toolchain environment.

Inputs: [`plan_prompt.md`](plan_prompt.md), [`research/feasibility_research.md`](research/feasibility_research.md), [`research/novel_techniques.md`](research/novel_techniques.md), [`research/predictive_intelligence.md`](research/predictive_intelligence.md).
Research references are cited as **[F§n]**, **[N§n]**, **[P§n]** for those three documents.

---

## 1. Executive summary

Network Cartographer is a local web application (Rust backend, React frontend, PostgreSQL) that observes a network from an ordinary client laptop. It discovers what is visible, reconstructs what can be reconstructed, and labels every fact with its evidence and confidence. The core idea is not device scanning; it is **calibrated honesty about what can and cannot be known**, backed by mathematics and validated against synthetic ground truth.

Key conclusions from the research phase:

1. **The core product is feasible on Windows 11 without elevation.**
   - Verified on this laptop: interface/route/neighbour tables, change notifications, the Wi-Fi SSID, ICMP traceroute, ARP probing, and per-process connection tables. [F§13]
   - A one-time admin install of Npcap unlocks passive capture.
   - Location consent unlocks BSSID, RSSI and beacon data.
2. **Hard physical limits remain.** No visibility of other clients' unicast traffic, no switch internals, and VLAN-bounded L2 visibility. Client isolation can reduce discovery to "gateway only". These are reported as findings, not failures. [F§0, §4]
3. **The highest-value intelligence is not where the prompt first expected it.**
   - Strongest: upstream/NAT/CGNAT/DNS-resolver inference, an evidence-graded inventory, Wi-Fi analysis, defensive security checks and change detection.
   - Strong on enterprise networks: the L3 routing graph (multi-destination traceroute, subnet inference, alias resolution), which makes graph analytics and resilience analysis genuinely meaningful. [F§15]
   - Weak on LANs: delay tomography of switches, link prediction and heavy reliability theory. These are demoted to a research track or dropped. [F§12]
4. **The synthetic research lab is essential and must model real networks.** Hierarchical home and enterprise generators with realistic delay and Wi-Fi behaviour; ER/BA/WS/SBM models only for testing graph algorithms. [F§12.12]
5. **Stack.**
   - Rust is confirmed. Minimal crate set: `windows`/`windows-sys`, `tokio`, `axum`, `sqlx`, `pcap`, `etherparse`, `mdns-sd`, `hickory`, `petgraph`, `rustworkx-core`, `nalgebra`, `statrs`, `rand_chacha`.
   - React + TypeScript + Vite + Cytoscape.js + uPlot.
   - PostgreSQL with no extensions.
   - Python for research only. No Redis, Neo4j, microservices or Docker requirement.
6. **Effort (one developer, honest).** MVP (Phases 0–6) ≈ **28–40 full-time weeks**; the complete plan (Phases 0–13) ≈ **70–100 full-time weeks**. At ~15 h/week part-time, multiply by ≈2.7.

---

## 2. Feasibility assessment

| Area | Verdict | Basis |
|---|---|---|
| Host network observation (Windows) | ✅ Feasible, unprivileged | IP Helper, NLM, WinRT SSID verified [F§13.1] |
| Wi-Fi details (BSSID, RSSI, beacon IEs) | ✅ With location consent (24H2+) | [F§13.2] |
| Device discovery | ✅ Feasible; coverage depends on network policy | neighbour cache, ARP sweep, mDNS/SSDP/WSD/NBNS, ICMP/TCP [F§11.1] |
| Passive discovery and own-traffic metadata | ✅ With Npcap (one-time admin install) | [F§13.5] |
| Device fingerprinting | ✅ Heuristic and probabilistic; calibration needs a labelled corpus | [F§12.6] |
| Traffic intelligence (other clients) | ❌ Not observable (Wi-Fi/switch physics) | [F§0] |
| Upstream, NAT, DNS intelligence | ✅ Strongest feature | [F§12.4] |
| Enterprise L3 topology | ✅ Feasible (traceroute + subnet inference; alias resolution via Npcap) | [F§15, N§3] |
| LAN switch topology | ⚠️ Research: serialization-delay hop counting, LLDP/BPDU on wired ports | [N§1] |
| Device location | ⚠️ Zone level via AP attachment; room level for some devices | [N§2, 6c] |
| Prediction | ✅ Structural predictions immediately; temporal after ≥2 weeks of history | [P] |
| Wi-Fi sensing of people/rooms (CSI) | ❌ Out of scope (needs CSI hardware; surveillance concerns) | [N§6b, 6d] |
| Android client | ✅ Later phase, with reduced capabilities | [F§9, §11.9] |

**Impossible requirements in the prompt, stated plainly:**
- "Which devices communicate" — unknown, except our own flows and broadcast/multicast intent signals.
- Unique topology reconstruction — generally non-identifiable; we output equivalence classes and candidate hypotheses.
- Physical failure dependencies — the logical model only.

---

## 3. Realistic capabilities and hard limitations

### 3.1 Epistemic model (every fact carries one of these)

| Status | Meaning | UI encoding |
|---|---|---|
| **Observed** | directly measured, with provenance | solid line/node, "O" badge |
| **Inferred** | estimated about the present from evidence, with confidence and alternatives | dashed, opacity ∝ confidence, "I" badge |
| **Predicted** | estimated about the future or unexplored regions; carries horizon, expiry and track record | dotted outline, "P" badge |
| **Simulated** | output of a what-if model (e.g. failure simulation), never a claim about reality | hatched, "S" badge |
| **Unknown** | no basis; explicitly shown (e.g. "≥ 3 devices likely unseen", "isolation suspected") | grey "?" placeholders |

### 3.2 Capability matrix (summary — full detail in [F§3, §13.1, §14])

For every capability the system records: required data, collection method, passive/active, permission, OS limitation, confidence model, and the insufficient-evidence display.

| Capability | Method | P/A | Permission | Limits | Confidence | When insufficient |
|---|---|---|---|---|---|---|
| Interfaces, IP, gateway, DNS, routes | IP Helper | Passive | User | virtual adapters confuse selection | High | "No active interface" |
| SSID | WinRT GetConnectedSsid | Passive | User | — | High | — |
| BSSID/RSSI/channel/BSS list/IEs | WLAN API | Passive | Location consent | 24H2 gating; scan rate | High | "Location permission not granted — Wi-Fi details unavailable" |
| Neighbour cache | GetIpNetTable2 | Passive | User | recent peers only | High (point-in-time) | — |
| ARP-population sweep | SendARP/ResolveIpNetEntry2 | **Active** | User + network authorization | own L2 segment; isolation | High for existence | "No reply ≠ absent" |
| mDNS/SSDP/WSD/NBNS queries | ephemeral-port sockets | Active (light) | User + Discover tier | 3 s firewall window; filtering | High | "Multicast appears filtered" |
| Passive broadcast/multicast | Npcap | Passive | Npcap installed | AP filtering/proxy ARP | High | "Npcap not installed" |
| ICMP/TCP liveness | IcmpSendEcho2, connect() | Active | User + Probe tier | firewalls block ICMP | Medium | "Filtered vs absent unknown" |
| Traceroute | IcmpSendEcho2 + TTL | Active | User | anonymous hops, ECMP | Medium | "*" placeholder hops |
| Device type | rules + tempered naive Bayes | — | — | drift, randomized MACs | Low–medium, calibrated | "Unknown device" + evidence list |
| Own traffic metadata | connection table (+ Npcap flows) | Passive | User (+Npcap) | DoH hides DNS | High | "Partial DNS visibility" |
| Others' traffic | — | — | — | physics | — | always **Unknown** |
| NAT/CGNAT layers | address comparison, traceroute, UPnP, STUN | Active | User (+external opt-in) | — | tiered (very high → medium) | "Inconclusive" |
| Device zone location | AP attachment inference | Active | Location consent | single-AP homes give nothing | Low–medium | "Location unknown (single AP)" |

### 3.3 Hard limitations (product copy, shown in-app)
- Encrypted traffic of other devices is never visible; the app does not attempt to see it.
- Client isolation, VLANs, ACLs and multicast filtering hide devices; the app reports a **visibility profile** per network.
- Randomized MACs make vendor lookup meaningless; identities are probabilistic and reversible.
- Traceroute shows interfaces, not routers or cables.
- Topology hypotheses are logical models, not wiring diagrams.

---

## 4. Recommended technology stack with justification

### 4.1 Decisions

| Layer | Choice | Alternatives considered | Why |
|---|---|---|---|
| Core language | **Rust (stable, MSVC toolchain)** | Go, C#, Python | Win32 access via `windows-rs`, performance for capture and graph work, single binary, learning goal. C# was the main rival (best Windows API ergonomics), but Rust gives better portability (Android via uniffi) and safety. |
| Async/HTTP | **tokio + axum 0.8** | actix-web, warp | axum is tokio-native, has simple SSE support and the largest ecosystem. |
| Win32/WinRT | **`windows-sys`** (C APIs) + **`windows`** (COM/WinRT) | `winapi` (stale) | official Microsoft crates |
| Capture/parse | **`pcap` 2.x** (runtime wpcap.dll loading) + **`etherparse`** | `pnet` (stale, link-time SDK) | no SDK linking pain; zero-copy parsing |
| ICMP | **own thin IcmpSendEcho2 wrapper** | surge-ping (raw sockets → admin), winping (abandoned) | unprivileged and controllable |
| Discovery libs | `mdns-sd`, `socket2`, `hickory-proto/resolver`, `igd-next`, `netdev`, `netstat2` | — | maintained, pure Rust |
| DB access | **sqlx 0.9 (Postgres)** + sqlx migrations | diesel, sea-orm | async, plain SQL, compile-time checked queries (offline mode for CI) |
| Graph | **petgraph 0.8** + **rustworkx-core 0.18** + own implementations | graphrs | petgraph structures; rustworkx centralities and bridges; own code for learning, cross-checked |
| Numerics | **nalgebra** (dense, SymmetricEigen), **statrs**, **rand + rand_chacha** | ndarray-linalg (LAPACK pain on Windows), faer | pure Rust, reproducible seeds |
| API contract | **utoipa** (OpenAPI) → **openapi-typescript** for frontend types | ts-rs | single source of truth, documents the API too |
| Frontend | **React 19 + TypeScript + Vite**, TanStack Query, React Router | Svelte, Vue | ecosystem, requested |
| Graph UI | **Cytoscape.js** (canvas) + `cytoscape-fcose` + `cytoscape-dagre`; compound nodes | Sigma.js, G6, React Flow | compound nodes (subnets/sites), handles thousands of elements; WebGL not needed |
| Charts | **uPlot** (time series), **ECharts** (distributions, heatmaps) | Recharts | performance with long series |
| Realtime | **SSE**, one multiplexed stream per tab; commands over REST | WebSocket | server→client only; HTTP/1.1 6-connection limit on localhost → one stream [F§11.7] |
| Database | **PostgreSQL 17**, native Windows install, no extensions | SQLite, TimescaleDB, Neo4j, AGE | JSONB, partitioning, recursive CTEs, BRIN, strong analytics; storage trait keeps SQLite possible later (Tauri/Android). Timescale/AGE/Neo4j unjustified at this scale. |
| Research | **Python 3.12 via `uv`**: numpy, scipy, pandas, networkx, scikit-learn, matplotlib; PyMC only if needed | permanent Python service | offline experiments, oracles and fixtures; **never a production runtime dependency** |
| Desktop shell | none in v1; **Tauri** later (tray, installer, auto-start) | Electron | Rust-native, small |

### 4.2 Python ↔ Rust boundary
- Python consumes **exported, versioned datasets** (JSONL + `manifest.json` with schema version, seed, generator version), and the Postgres `lab` schema read-only.
- Python produces: **golden fixtures** (NetworkX-computed metrics for 200+ graphs), model prototypes, backtests, figures.
- A model is promoted to production only when re-implemented in Rust and matching the Python reference on fixtures (tolerance documented).
- If a Python service ever becomes necessary (e.g. PyMC posterior sampling at runtime): a local JSON-over-HTTP job interface, `POST /jobs` → poll. Not planned.

---

## 5. High-level system architecture

**Modular monolith**: one Rust process (`nc-server`) serving the API and the frontend's static files, plus a CLI (`nc-lab`) for synthetic experiments. Binds to **127.0.0.1 only**.

```mermaid
flowchart LR
  subgraph Collectors["Platform observation (nc-observe)"]
    W[Windows host APIs<br/>IP Helper · NLM · WLAN · WinRT]
    D[Discovery engine<br/>ARP · mDNS · SSDP · WSD · NBNS · ICMP · TCP]
    C[Capture (optional)<br/>Npcap + etherparse]
    U[Upstream probes<br/>traceroute · STUN · UPnP · DNS whoami]
    X[External data (opt-in)<br/>offline ASN/geo DBs · online lookups]
  end
  subgraph Lab["Synthetic lab (nc-synth)"]
    G[Generators<br/>home · enterprise · ER/BA/WS/SBM]
    S[Observation simulator]
  end
  Collectors -->|ObservationEnvelope| N[Normalizer & validator]
  S -->|same envelope| N
  N --> O[(Append-only evidence store<br/>obs schema)]
  O --> R[Derivation runs<br/>identity · classification · graph · inference · analysis · prediction]
  R --> DV[(Derived store<br/>core/derived schemas, versioned)]
  DV --> API[REST API + SSE<br/>nc-api]
  O --> API
  API --> UI[React UI]
  P[Policy & safety<br/>tiers · authorization · rate limits · audit] --- D
  P --- U
  P --- C
```

**Separation of concerns (prompt §8):**

| # | Concern | Component |
|---|---|---|
| 1 | Platform-specific observation | `nc-observe` (trait `ObservationSource`; `windows/` impl; later Android via ingest API) |
| 2 | Normalization | `nc-model` envelope schema + normalizer |
| 3 | Evidence storage | `obs` schema, append-only |
| 4 | Identification | `nc-engine::identity`, `::classify` |
| 5 | Graph construction | `nc-engine::graph` |
| 6 | Mathematical inference | `nc-engine::infer` |
| 7 | Behaviour analysis | `nc-engine::analysis` (timeseries, anomaly, prediction) |
| 8 | Historical analysis | snapshots + diff in `nc-engine::history` |
| 9 | API | `nc-api` |
| 10 | Visualization | `web/` |

**Core invariant:** raw observations are immutable. Every derived row references an `analysis_run`, which references the algorithm version, parameters, seed and an input window (sessions + an observation-id high-water mark), so it can be reproduced.

**Observation envelope** (platform-independent, also used by Android and the simulator):
`{ schema_version, observation_id (ULID), observer_id, session_id, observed_at, source {collector, version, platform}, method (api|passive_capture|active_probe|external|synthetic|user_assertion), kind, subject_hints {mac?, ip?, name?}, payload (typed per kind), privacy_class }`

---

## 6. Detailed module breakdown

Priority legend: **MVP** = Phases 0–6 · **Post** = after MVP · **Research** = experimental track · **Reject**.

### M1 Network Observation Agent
- **MVP:**
  - interface selection algorithm [F§13.7]
  - addresses/gateway/DNS/routes/neighbours
  - change notifications → session lifecycle and config-change events
  - NLM network category and connectivity
  - SSID (WinRT); WLAN details with location consent
  - connection table + PIDs
  - capability self-check (Npcap present? location granted? firewall profile?)
- **Post:** ETW DNS-Client (if the user joins Performance Log Users), Npcap passive feed.
- **Reject:** DNS cache scraping (admin on this build), monitor mode in the main app.
- **Complexity:** medium (Win32/COM FFI). **Maths:** none. **Deps:** Phase 1.

### M2 Device Discovery
- **MVP:**
  - Observe tier: neighbour cache.
  - Discover tier: mDNS/DNS-SD, SSDP + description XML, WS-Discovery, NBNS, ARP-population sweep (rate-limited).
  - Probe tier: ICMP + TCP connect on a curated port list.
  - Visibility profile: isolation suspected, multicast seen, proxy-ARP artifact ("many IPs → one MAC"), captive portal.
  - Scope limits; audit log.
- **Post:**
  - Npcap passive (ARP intent graph, DHCP, NDP/RA)
  - IPv6 multicast discovery
  - enterprise adaptive sampling [N§6]
  - reverse-DNS sweeps
- **Identity:** observations → identifiers (mac, ip, hostname, mdns name, ssdp udn, nbns name) → **device hypotheses** with reversible links (§10). Never auto-merge on MAC alone across sessions.
- **Maths:** occupancy model for presence; Chao lower bound for unseen devices (Post). **Complexity:** high (many protocols, safety).

### M3 Identification & Fingerprinting
- **MVP:**
  - rule engine over mDNS TXT, SSDP XML, NBNS, hostnames, OUI (globally administered MACs only), reply TTL, open-port profiles
  - **tempered naive Bayes** combining rule outputs into a class distribution
  - evidence list per conclusion
- **Post:**
  - DHCP fingerprints (Npcap)
  - Fingerbank opt-in lookup
  - calibration on a labelled lab corpus (temperature scaling; ECE reported)
  - IoT periodicity detection
- **Reject:** bundling the Nmap OS DB (NPSL), crafted-packet OS detection, JA4+ (licence).
- **Maths:** Bayesian classification, calibration. **Complexity:** medium.

### M4 Traffic Intelligence (own traffic only)
- **MVP:** per-process connections → destinations → ASN/country (offline DB), connection counts and durations, latency samples.
- **Post (Npcap):**
  - flow records (5-tuple windows, bytes, packets)
  - protocol distribution
  - plaintext DNS observations with a DoH caveat
  - broadcast/multicast census
- **Reject:** payload storage, TLS interception.
- The UI always shows three bands: **own traffic** (observed), **broadcast/multicast** (observed), **other clients' unicast** (unknown).

### M5 Infrastructure Intelligence
- **MVP:**
  - ICMP traceroute (interface-level), anonymous-hop placeholders
  - public IP (STUN/HTTPS, opt-in)
  - offline ASN (iptoasn/DB-IP Lite)
  - NAT/CGNAT/double-NAT confidence tiers
  - resolver identity (`o-o.myaddr.l.google.com`, `whoami.ds.akahelp.net`) + DNS interception check
  - UPnP IGD WAN IP
  - gateway profile
- **Post:**
  - multi-destination L3 graph for enterprises
  - TraceNET-style subnet inference, TTL geometry, Record-Route option
  - alias resolution (IP-ID, Npcap)
  - Paris-style flow control
- **Maths:** constraint reasoning, confidence tiers.

### M6 Graph Intelligence Engine
Typed multigraph (see §10 for the node/edge catalogue). Analyses run on **named projections**, never on the raw multigraph:

| Projection | Nodes | Edges | Used for |
|---|---|---|---|
| `l3_connectivity` | observer, gateway, hops/routers, subnets, devices | routes_via, next_hop_observed, member_of_subnet | paths, centrality, articulation points, bridges, resilience |
| `l2_membership` | devices, segment (hyper-node) | member_of_segment | grouping (bipartite, no cliques) |
| `service` | devices, services | advertises | role inference |
| `communication` | observer, endpoints, devices | flow (own), arp_seeks (intent) | own-traffic analysis |
| `hypothesis:k` | incl. hidden nodes | attached_to (inferred) | topology candidates |

- **Implement manually (learning, cross-checked):** BFS, DFS, Dijkstra, connected components, Tarjan articulation points and bridges, Brandes betweenness, closeness, power-iteration eigenvector centrality, Louvain/label propagation, graph diff.
- **Use libraries:** petgraph structures; rustworkx-core as the production fallback and test oracle; NetworkX as the offline oracle.
- **MVP:** model + manual BFS/DFS/Dijkstra/components/articulation/bridges + degree/betweenness + map UI.
- **Post:** communities, temporal graph diff, eigenvector/closeness.

### M7 Topology Reconstruction & Inference
- **MVP (light):** hypothesis data model; NAT-layer hypotheses; "visibility profile" reasoning; equivalence-class display.
- **Post:**
  - wired-vs-wireless probability (RTT features)
  - AP-attachment inference (BSS Load + BSSID hopping)
  - mesh node count
  - occupancy presence
  - Chao lower bound
  - within-network identity linking (Fellegi–Sunter)
  - expected-information-gain probe selection
- **Research:** serialization-delay hop counting, sandwich dispersion, delay-covariance tree inference, IP-ID activity, clock-skew identity. [N§1–5]
- **Reject:** claims of physical switch topology without evidence; link prediction as a feature.

### M8 Behaviour & Anomaly Detection
- **Post:**
  - robust baselines (median/MAD), CUSUM, Beta-Binomial loss, appearance/disappearance events
  - BOCPD on log-RTT quantiles
  - self-roaming suppression
  - false-alarm budget
- No deep learning.

### M9 Reliability & Resilience
- **Post (scaled to value):**
  - home: "single points of failure on your path to the internet"
  - enterprise: articulation points, bridges and what-if node/edge removal on the **L3 projection**
  - Monte Carlo over topology hypotheses
- Everything is labelled **Simulated**.
- **Reject:** heavy reliability theory as a headline feature.

### M10 Historical Intelligence
- **MVP:** sessions, immutable observations, device first/last seen, config change events.
- **Post:** snapshots, session-to-session diff (devices, services, graph, hypotheses), algorithm-version tracking in every view, prediction track records.

### M11 (new) Wi-Fi & Radio Analysis
- **MVP:** BSS list, channels, RSSI, security mode, BSS Load clients/utilization, multi-BSSID → physical-AP grouping, channel recommendation, evil-twin heuristics.
- **Post:** floor-plan import + walk-survey heatmaps, AP placement, device zone overlay [N§6c].

### M12 (new) Defensive Security Checks
- **MVP:**
  - new-device alerts
  - risky exposed services (Telnet, SMBv1 negotiation fingerprint, open admin UIs, UPnP exposure) — **detection only, no exploitation or credential attempts**
  - weak Wi-Fi security
  - certificate expiry on internal HTTPS
- **Post:** rogue DHCP, ARP-spoofing detection (Npcap), DNS interception alerts.

### M13 (new) Prediction [P]
- **Post:**
  - structural: address-plan and naming-convention induction, gap prediction
  - temporal (after ≥ 2 weeks): hour-of-week baselines → ETS/HMM
  - every prediction self-scored

---

## 7. Mathematical foundations and learning roadmap

| Area | Why needed | Modules | Actual problem | Algorithms | Learn first | Validate by |
|---|---|---|---|---|---|---|
| **Graph theory** | represent and analyse evidence | M6, M9, M7 | shortest paths, cut vertices/bridges, centrality on the L3 projection; graph diff over time | BFS/DFS, Dijkstra, Tarjan, Brandes, power iteration, Louvain | Newman *Networks* ch. 6–7, 10–11, 14; Tarjan 1972; Brandes 2001 | NetworkX golden fixtures (≥200 graphs incl. disconnected, weighted, multigraph projections); property tests |
| **Linear algebra** | spectral measures, eigenvector centrality, MDS layouts | M6, M9, N§6c | Laplacian spectrum (algebraic connectivity on enterprise graphs), eigenvector centrality, classical MDS from distances | symmetric eigen (nalgebra), power iteration, sparse when n>2k | Strang *Linear Algebra* ch. 6; spectral graph basics | compare with numpy/scipy; known closed forms (path, cycle, star, complete graphs) |
| **Probability & statistics** | every confidence number | M3, M7, M8, M13 | P(class \| evidence); P(present \| no reply); intervals on loss/latency; unseen-count bounds | naive Bayes (tempered), Beta-Binomial, Wilson intervals, occupancy model, Chao1/log-linear capture–recapture, Fellegi–Sunter | McElreath *Statistical Rethinking*; Gelman BDA3 ch. 1–5 | simulation-based calibration; coverage of intervals in the synthetic lab (90% intervals must cover ≈90%) |
| **Calibration & scoring** | honest confidence | M3, M7, M13 | are 0.8-confidence claims right 80% of the time? | reliability diagrams, ECE, Brier, log score, CRPS, temperature scaling | Guo et al. 2017; Gneiting & Raftery 2007 | held-out labelled corpus; backtests |
| **Information theory** | choose what to measure; quantify ambiguity | M7 | entropy of the hypothesis posterior; expected information gain per probe | Shannon entropy, mutual information, greedy EIG with a cost model | MacKay *ITILA* ch. 2, 8; Cover & Thomas ch. 2 | synthetic lab: does EIG scheduling reach a target posterior with fewer probes than random/round-robin? |
| **Optimization** | fits and estimators | M7, M8, N§1, N§4.2 | lower-envelope regression (min-RTT vs size), clock-skew LP fit, MLE of path-loss models, multi-objective probe scheduling | linear programming, quantile regression, Nelder–Mead / Levenberg–Marquardt, Pareto fronts | Boyd & Vandenberghe ch. 1–4 | recover known parameters from simulated data |
| **Network tomography & inverse problems** | hidden structure from indirect data | M7 (research) | tree from shared-path metrics; identifiability; equivalence classes | additive-metric tree algorithms, sandwich probing, multi-source via BSSID hopping | Castro et al. 2004 survey; Coates 2002; Ni et al. 2010 | Robinson–Foulds/triplet distance vs ground truth across visibility/noise sweeps |
| **Reliability theory** | what-if analysis | M9 | connectivity under node/edge removal; probability of connectivity under hypothesis uncertainty | articulation/bridges, Monte Carlo with CIs | Provan & Ball (overview); MC variance basics | exact enumeration on small graphs vs MC estimate |
| **Time series** | baselines, anomalies, forecasts | M8, M13 | change points in heavy-tailed RTT; availability states; seasonal forecasts | median/MAD, CUSUM, BOCPD, HMM, ETS | Hyndman *FPP3*; Adams & MacKay 2007 | injected change points in synthetic series (detection delay, false-alarm rate); rolling-origin backtests vs seasonal-naive |
| **Signal processing / physics** (research) | extract µs signals from noisy timing; radio models | N§1, §5, §6c | min-filter floors, common-mode differencing, path-loss models | extreme-value reasoning, correlation, GP regression | Lathi *Signals*; indoor propagation (log-distance) | lab switches; walk survey vs known AP positions |

**Learning order (aligned to phases):**
1. Graph algorithms (Phase 4).
2. Probability and Bayesian classification (Phases 3/6).
3. Calibration and scoring (Phase 6).
4. Statistics for intervals and occupancy (Phase 9).
5. Information theory (Phase 9).
6. Time series (Phase 10).
7. Tomography, inverse problems and signal processing (Phase 12).

Linear algebra and optimization are learned just-in-time as their features arrive.

**Anti-decoration rule:** a technique enters the product only if it (a) answers a user-visible question and (b) beats a simpler baseline in the lab.

---

## 8. Synthetic network research environment

### 8.1 Generators
1. **Home generator:**
   - ISP (optional CGNAT) → CPE (optional double NAT) → router/AP (or mesh with wired/wireless backhaul) → optional switches/powerline.
   - 3–40 devices with class profiles: power-save, ICMP policy, mDNS/SSDP chattiness, MAC rotation, schedules.
2. **Enterprise generator:**
   - core/distribution/access layers, sites → buildings → floors, VLANs per role
   - inter-VLAN ACLs, ECMP, ICMP filtering, NAT/proxy egress, AD naming conventions
   - controller-based APs, client isolation on guest SSIDs, template variation
3. **Classic models** (ER, BA, WS, SBM): for **graph-algorithm validation and negative controls only**.

Parameters: nodes, edges/density, community structure, degree distribution, segmentation, failure rate, visibility, noise, routing incompleteness, temporal dynamics.

### 8.2 Observation simulator
Produces the **same `ObservationEnvelope`** as the real agent from a chosen vantage point (Wi-Fi client, wired port, BSSID). Models:
- Visibility rules: L2 boundary, isolation, multicast filtering, proxy ARP, firewall response policies.
- Delay: serialization + propagation + queueing. Heavy-tailed Wi-Fi airtime; power-save delays quantized to beacon intervals; ICMP rate limiting; anonymous hops; ECMP.
- Identity churn: DHCP lease reassignment, MAC rotation.
- Measurement noise, missing observations, timer resolution (e.g. 1 ms vs µs).
- Calibrated against real measurements collected in Phase 0/12 (sim-to-real loop).

### 8.3 Evaluation harness
- **Experiment** = generator config + seed + vantage + visibility + algorithm versions → stored in the `lab` schema; reproducible from the manifest.
- **Metrics:**

| Target | Metrics |
|---|---|
| Discovery | recall vs visibility condition, time-to-discover, false device rate (phantoms) |
| Identity resolution | pairwise P/R/F1, B-cubed |
| Classification | macro-F1, log loss, ECE, reliability diagram |
| Topology (hidden internal nodes) | **Robinson–Foulds**, triplet/quartet distance, edge P/R/F1/FPR/FNR on comparable edges |
| Hypothesis sets | **top-k coverage** (truth in top-k), posterior entropy, log score of truth |
| Intervals | empirical coverage (calibration of 50/90% intervals) |
| Unseen-device estimates | bias and interval coverage vs true count |
| Anomaly detection | detection delay, false alarms per day |
| Prediction | skill score vs seasonal-naive, CRPS, Brier |
| Robustness | metric curves vs missing-data fraction and noise level |
| Cost | probes used, wall time, airtime |

- **Rule:** no algorithm is evaluated only on clean, fully observable networks. Every report includes visibility and noise sweeps.
- **Disclaimer (shown in the lab UI):** synthetic success does not demonstrate real-world reconstruction; only real-network validation with ground truth (owner-provided inventories, LLDP, switch MAC tables) does.

---

## 9. Topology reconstruction research plan

**Questions:**
1. What is identifiable from one Wi-Fi vantage point?
2. How much do additional vantage points (wired ports, BSSIDs) add?
3. Which measurements maximise information per probe?

**Representation:**
- A hypothesis = a graph (with hidden nodes) + parameters + log-likelihood + prior + posterior weight.
- A **hypothesis set** = top-k hypotheses + an **equivalence-class note** ("indistinguishable under available measurements").
- Each inferred edge stores supporting evidence ids, method, confidence, alternatives, timestamp and algorithm version.

**Workstreams and go/no-go gates:**

| # | Workstream | Method | Go/no-go experiment | Gate |
|---|---|---|---|---|
| R1 | Timing substrate | Winsock UDP timestamping, Npcap high-precision timestamps, QPC | measure resolution and jitter floor on Wi-Fi and wired | µs-level floor achievable → R2/R3 continue |
| R2 | Serialization-delay hop counting [N§1.1] | min-RTT vs packet size, gateway differencing | cascaded 1/2/3-switch lab | slope steps ≈11 µs/direction resolved with < 2,000 probes |
| R3 | Wired-port survey [N§1.3–1.4] | LLDP(-MED)/BPDU listening | owner network, several ports | LLDP present on ≥ 50% of ports |
| R4 | AP attachment [N§2.1, 2.3] | BSS Load + BSSID hopping (WlanConnect desired BSSID) | ground truth from AP controller UI or monitor burst | attachment accuracy > 80% on ≥ 3-AP networks |
| R5 | NAT/upstream inference | tiered evidence | 5+ real networks incl. mobile hotspot (CGNAT) | tiers agree with ISP/owner facts |
| R6 | Tree inference from shared-path metrics | additive-metric algorithms on dispersion/covariance | synthetic sweeps, then lab | RF distance better than a random-tree baseline at realistic noise |
| R7 | Active measurement selection | EIG with a cost model | synthetic | ≥ 30% fewer probes than round-robin to reach the same posterior entropy |
| R8 | IP-ID activity and clock-skew identity [N§4] | counter classification, LP skew fit | 24 h on lab devices | skew stable within ±1 ppm; activity correlates with known usage |

Results feed the simulator's noise models (closing the sim-to-real gap). Failed gates are documented as findings, not hidden.

---

## 10. Database schema

PostgreSQL 17. Schemas: **`obs`** (immutable evidence), **`core`** (identities, networks, policy), **`derived`** (versioned outputs), **`lab`** (synthetic, isolated from real data), **`ops`** (audit, jobs). IDs: ULIDs (`uuid` type) unless noted. All timestamps are `timestamptz`.

### 10.1 Entities

| Entity | Purpose | Key fields | Relationships | Indexes | Retention |
|---|---|---|---|---|---|
| `core.observer` | a measuring device (this laptop; later Android) | id, platform, os_version, hostname, app_version | 1:N sessions | — | permanent |
| `core.network` | a network identity ("same network as last week?") | id, label, fingerprint jsonb (gateway MAC, SSID hash, subnet, IPv6 prefix), first/last_seen | 1:N sessions, authorizations | GIN on fingerprint (small) | permanent |
| `core.authorization` | consent record per network | id, network_id, tier (observe/discover/probe), scope_cidrs cidr[], rate_limit, granted_by, statement, granted_at, expires_at, revoked_at | network | (network_id, revoked_at) | permanent (audit) |
| `core.session` | one observation period | id, observer_id, network_id, interface_snapshot_id, tier, started_at, ended_at, collector_versions jsonb, end_reason | → observations | (network_id, started_at), (started_at) | permanent |
| `obs.interface_snapshot` | local interface/config state at a moment | id, session_id, observed_at, if_luid, if_type, name, mac, addrs jsonb, gateways inet[], dns inet[], wlan jsonb (ssid, bssid, rssi, channel, phy, security), category (public/private) | session | (session_id, observed_at) | permanent (small) |
| `obs.observation` | **generic immutable event log** | id bigint identity, observation_ulid, session_id, observer_id, observed_at, ingested_at, kind smallint, method smallint, passive bool, collector, collector_version, payload jsonb, payload_schema smallint, dedup_hash bytea, privacy_class smallint | session; referenced by evidence | **range-partitioned monthly** on observed_at; btree (session_id, kind, observed_at); **BRIN** (observed_at); no GIN on payload by default | default forever; bulky kinds per policy |
| `obs.neighbor_entry` | typed hot path: IP↔MAC sightings | observation_id, ip inet, mac macaddr, state, if_luid | observation | (ip), (mac), partitioned | 90 days raw, rollups permanent |
| `obs.probe_result` | active probe outcomes | observation_id, target inet, method (arp/icmp/tcp/udp/mdns/ssdp/…), port, outcome (reply/timeout/refused/filtered), rtt_ns bigint, ttl, size, ts_source (api/qpc/kernel/hw) | observation | (target, observed_at) | 30 days raw → rollups |
| `obs.traceroute_hop` | per-run hops | run_id, ttl, responder inet null, rtt_ns, icmp_type, flow_id | run → observation | (run_id, ttl), (responder) | permanent |
| `obs.flow_record` | own-traffic metadata | observation_id, start/end, proto, src/dst ip:port, bytes, packets, pid, process_name, direction | observation | (dst_ip), partitioned daily | 30 days raw |
| `obs.dns_event` | plaintext DNS seen/issued | observation_id, qname, qtype, rcode, answers jsonb, resolver, latency_ns, source (own/broadcast) | observation | (qname) | 30 days (sensitive) |
| `obs.wifi_bss` | BSS list rows + parsed IEs | observation_id, bssid, ssid, channel, band, rssi, security, bss_load jsonb, vendor_ies jsonb, raw_ies bytea | observation | (bssid, observed_at) | 90 days raw |
| `core.identifier` | a distinct identifying value | id, kind (mac/ipv4/ipv6/hostname/mdns_name/nbns_name/ssdp_udn/cast_id/clock_skew_sig/…), value, network_scope_id, attributes jsonb (mac_is_random, oui_vendor) | links to devices | unique (kind, value, network_scope_id) | permanent |
| `derived.identifier_sighting` | rollup: when/how seen | identifier_id, session_id, first/last_observed, count, methods smallint[] | rebuildable | (identifier_id, session_id) | rebuildable |
| `core.device` | device **hypothesis** (stable surrogate id) | id, network_id, status (active/merged/split/retired), display_label, created_by_run | identifiers via links | (network_id, status) | permanent |
| `core.device_identifier_link` | reversible identity assertion | id, device_id, identifier_id, valid_during tstzrange, confidence, method, run_id, evidence_ids bigint[], superseded_by, user_confirmed bool | device, identifier, run | GiST (identifier_id, valid_during); (device_id) | permanent |
| `core.identity_decision` | user merge/split/confirm (stored as evidence) | id, action, device_ids, identifier_ids, reason, decided_at | device | — | permanent |
| `derived.device_profile` | class/OS/vendor distribution per run | device_id, run_id, class_dist jsonb, os_dist jsonb, vendor, top_evidence jsonb, calibrated bool | device, run | (device_id, run_id desc) | keep last N runs + snapshot runs |
| `derived.service` | services per device | id, device_id, run_id, proto, port, service_type, name, txt jsonb, first/last_seen, evidence_ids | device | (device_id) | versioned by run |
| `core.algorithm_version` | registry | id, name, semver, git_commit, params_schema jsonb | runs | unique (name, semver) | permanent |
| `derived.analysis_run` | reproducible derivation | id, kind, algorithm_version_id, params jsonb, params_hash, input_spec jsonb (sessions, window, obs high-water id), seed, status, started/ended, metrics jsonb, error | everything derived | (kind, started_at desc), (params_hash) | permanent metadata |
| `derived.graph_snapshot` | a graph projection produced by a run | id, run_id, projection, network_id, as_of, node_count, edge_count | nodes/edges | (network_id, projection, as_of desc) | snapshots permanent; intermediate per policy |
| `derived.graph_node` | node in snapshot | snapshot_id, node_key, kind, ref_type, ref_id, epistemic (observed/inferred/predicted/simulated/unknown), confidence, attrs jsonb | snapshot | PK (snapshot_id, node_key) | with snapshot |
| `derived.graph_edge` | typed edge | snapshot_id, edge_id, src_key, dst_key, kind, directed, epistemic, confidence, weight, valid_during, method, alternatives jsonb, attrs jsonb | snapshot; evidence | (snapshot_id, kind), (snapshot_id, src_key) | with snapshot |
| `derived.edge_evidence` | why an edge exists | snapshot_id, edge_id, observation_id or claim_id, role (supports/contradicts), weight | edge | (snapshot_id, edge_id) | with snapshot |
| `derived.claim` | generic inference result ("subject predicate value") | id, run_id, subject_type, subject_id, predicate, value jsonb, confidence, interval jsonb, method, alternatives jsonb, evidence_ids | run | (subject_type, subject_id, predicate) | versioned |
| `derived.topology_hypothesis` | candidate model | id, run_id, rank, log_likelihood, log_prior, posterior, complexity, graph_snapshot_id, equivalence_note | run, snapshot | (run_id, rank) | permanent for snapshot runs |
| `derived.measurement_recommendation` | next-best probe | id, run_id, spec jsonb, expected_info_gain, cost, status | run | (status) | 30 days |
| `derived.prediction` | predicted quantity/event | id, target_type, target_id, horizon tstzrange, distribution jsonb, run_id, issued_at, expires_at, resolved_at, outcome jsonb, score | run | (target_type, target_id, issued_at desc) | permanent (track record) |
| `derived.change_event` | diffs: device appeared, config changed, anomaly | id, network_id, kind, subject, at, severity, details jsonb, run_id | — | (network_id, at desc) | permanent |
| `derived.timeseries_rollup` | 1-min/1-h aggregates (RTT quantiles, loss, bytes, presence) | series_key, bucket_start, resolution, stats jsonb | — | PK (series_key, resolution, bucket_start); partitioned monthly | permanent |
| `lab.experiment`, `lab.trial`, `lab.ground_truth`, `lab.evaluation` | synthetic experiments | config, seed, generator_version; truth graph (same node/edge shape as derived); metrics + CIs | own schema; mirrors obs/derived tables (`lab.observation`, …) | per table | per experiment |
| `ops.audit_log` | every active action and policy change | id, at, actor, action, target, scope, tier, count, outcome | — | (at) | permanent |
| `ops.job` | background jobs | id, kind, status, progress, payload, error | runs | (status) | 30 days |

### 10.2 Node and edge catalogue (no generic edges)

**Nodes:** `observer`, `interface`, `device`, `identifier`, `gateway`, `access_point` (physical AP), `bss` (BSSID), `segment` (L2 broadcast domain), `subnet`, `router` / `router_interface`, `anonymous_hop`, `dns_resolver`, `external_endpoint`, `asn`, `service`, `hidden_node` (inferred switch/AP/mesh/NAT), `site`/`floor`/`zone` (spatial).

**Edges** (with semantics):

| Edge | Meaning |
|---|---|
| `has_interface` | device → interface |
| `has_identifier` | interface/device → identifier, time-bounded |
| `member_of_segment` | interface → segment (L2 visibility) |
| `member_of_subnet` | interface → subnet |
| `routes_via` | subnet → gateway (routing table) |
| `next_hop_observed` | hop i → hop i+1 (L3 logical, per path set) |
| `resolves_via` | observer → dns_resolver (configured/observed) |
| `egress_resolver` | dns_resolver → resolver egress IP (whoami) |
| `nat_boundary` | inferred, tiered confidence |
| `belongs_to_asn` | external data |
| `flow` | observer ↔ endpoint (own traffic, with stats) |
| `arp_seeks` | Y → X (communication intent) |
| `advertises` | device → service |
| `associated_with` | device → bss (observed own; inferred others) |
| `attached_to` | device → hidden_node (inferred) |
| `same_device_as` | identifier ↔ identifier (identity hypothesis) |
| `alias_of` | router_interface ↔ router_interface (inferred) |
| `located_in` | device/AP → zone (inferred/observed) |

### 10.3 Identity resolution policy
- Identifiers are never deleted or overwritten. Device links are time-bounded (`valid_during`) and **reversible** (`superseded_by`).
- Automatic merge requires **≥ 2 independent strong signals** (e.g. SSDP UDN + mDNS name; clock-skew signature + hostname). The same MAC within a session counts as strong; across sessions it counts as strong only if the MAC is globally administered.
- Randomized MACs never merge across sessions on MAC alone.
- Conflicts (one identifier claimed by two devices in overlapping intervals) produce a **review item**, not a silent choice.
- Fellegi–Sunter weights (Post) replace the hand rules once a labelled corpus exists. B-cubed and pairwise F1 are tracked in the lab.

### 10.4 Volume estimates
- Home: ~10⁴–10⁵ observations/day.
- Enterprise discovery: ~10⁵–10⁶/day during scans.
- RTT samples (50 hosts × 1 per 10 s) ≈ 430k/day → raw kept 30 days, rollups forever.
- Comfortable on a laptop SSD with monthly partitions and BRIN indexes.

---

## 11. API design

- Base `/api/v1`, JSON, bound to `127.0.0.1`.
- **Auth:** a random bearer token generated at first start, stored in the user profile, injected into the served frontend.
- **Origin/Host header checks** (DNS-rebinding protection).
- Errors as **RFC 9457 `application/problem+json`** with `type`, `title`, `detail`, `code`.
- Pagination: cursor (`?cursor=&limit=`). Every derived resource includes `run_id`, `algorithm_version` and `epistemic`.

| Area | Endpoints | Notes |
|---|---|---|
| System | `GET /system/status` (versions, uptime, DB), `GET /system/capabilities` (Npcap, location, firewall profile, privileges, timestamping) | 200 |
| Networks & authorization | `GET /networks`, `GET /networks/{id}`, `POST /networks/{id}/authorizations` {tier, scope_cidrs, statement, expires_at}, `DELETE /authorizations/{id}` | 201 / 204; 422 for scope outside the connected subnets |
| Sessions | `GET /sessions`, `POST /sessions` {tier?} → start, `POST /sessions/{id}/stop`, `GET /sessions/{id}` | 201; **409** if a session is already active; 503 if no usable interface |
| Configuration | `GET /sessions/{id}/config` (interface snapshots, changes) | |
| Discovery | `POST /sessions/{id}/discovery` {methods[], scope?, rate?} → 202 job; `GET /jobs/{id}` | **403** tier not authorized; **429** probe budget exhausted |
| Devices | `GET /devices?network=&status=&q=`, `GET /devices/{id}` (identifiers, profile, evidence, history), `POST /devices/{id}/decisions` {merge/split/confirm/label} | 200 / 201; 409 on conflicting decision |
| Services | `GET /devices/{id}/services`, `GET /services?type=` | |
| Evidence | `GET /evidence/{observation_id}`, `GET /claims/{id}/evidence` | the "why?" button everywhere |
| Traffic (own) | `GET /traffic/summary?session=&window=`, `GET /traffic/flows?...`, `GET /traffic/dns?...` | 503 + problem `capture-unavailable` when Npcap is absent (endpoints degrade, they don't vanish) |
| Infrastructure | `GET /infrastructure/upstream?session=` (NAT tiers, public IP, ASN, resolvers), `POST /infrastructure/traceroute` {targets[]} → 202 | |
| Wi-Fi | `GET /wifi/bss?session=`, `GET /wifi/channels`, `GET /wifi/recommendations` | 412 `location-permission-required` |
| Graph | `GET /graph?network=&projection=&as_of=` (Cytoscape-ready elements + epistemic + confidence), `GET /graph/diff?from=&to=` | |
| Topology inference | `POST /inference/topology` {network, methods, budget} → 202 run; `GET /inference/runs/{id}` (hypotheses, equivalence notes, recommendations) | |
| Analysis | `POST /analysis/{kind}` (centrality, components, communities) → 202 or 200 if cached by params_hash | |
| Reliability | `POST /reliability/simulate` {remove_nodes[], remove_edges[], monte_carlo?} → results labelled `simulated` | |
| History | `GET /history/sessions/compare?a=&b=`, `GET /changes?network=&since=` | |
| Predictions | `GET /predictions?target=`, `GET /predictions/track-record` | |
| Security checks | `GET /security/findings?network=` | |
| Lab | `POST /lab/experiments` → 202, `GET /lab/experiments/{id}`, `GET /lab/experiments/{id}/metrics`, `GET /lab/datasets/{id}/export` | |
| Events | `GET /events?session=` (**SSE**) | |

**SSE event types:**
- `session.state`, `network.changed`, `observation.batch` (counts, not payloads)
- `device.discovered`, `device.updated`, `identity.review_needed`
- `job.progress`, `run.completed`, `change.detected`, `security.finding`
- `capability.changed`

Events carry ids and the client refetches through REST (keeps SSE small). Supports `Last-Event-ID` resume.

**Why SSE over WebSocket:** server→client only, automatic reconnect, plain HTTP. Commands go over REST. One stream per tab avoids the HTTP/1.1 connection limit.

**Status code summary:**

| Code | Used for |
|---|---|
| 200 | OK |
| 201 | created |
| 202 | accepted job/run |
| 204 | deleted |
| 400 | malformed request |
| 401 | missing/invalid token |
| 403 | tier/authorization |
| 404 | not found |
| 409 | conflict |
| 412 | precondition (permission) |
| 422 | validation/scope |
| 429 | budget/rate |
| 500 | internal |
| 503 | capability unavailable |

---

## 12. Frontend structure and workflows

**Principles:** clarity over effects. Every number has a "why?" (evidence drawer). Epistemic badges everywhere (O/I/P/S/?). Uncertainty is shown, not hidden. No animation beyond layout transitions.

| Screen | Contents |
|---|---|
| **Dashboard** | current network + tier + capabilities banner (e.g. "Npcap not installed — passive features off"), connection status, visible device count with an "≥ N likely unseen" interval, key metrics (gateway RTT, loss, DNS latency), recent changes, security findings |
| **Network Map** | Cytoscape logical map; layouts: hierarchical (internet → ISP hops → gateway → subnets → devices) and force (fcose); compound nodes for subnets/sites; edge styles by type and epistemic status; confidence slider ("hide below 0.5"); click → evidence drawer; filters by node/edge kind; "compare with…" overlay |
| **Device Explorer** | table (name, type distribution, vendor, IPs, MAC (randomized badge), first/last seen, services, confidence); device page: identifiers timeline, profile with top evidence and alternatives, services, presence history, identity decisions (merge/split/confirm) |
| **Infrastructure** | upstream path chart, NAT/CGNAT tier card with evidence, resolver identity, ASN/ISP, traceroute runs, (enterprise) L3 graph and subnets |
| **Wi-Fi** | BSS table, channel occupancy chart, physical-AP grouping, recommendations, evil-twin warnings; later floor-plan heatmap |
| **Traffic (own)** | per-app destinations, protocol distribution, DNS (with "partial visibility" note), time series (uPlot) |
| **Topology Intelligence** | hypothesis list (rank, posterior, complexity), side-by-side compare, equivalence notes, recommended next measurements with expected gain and cost |
| **Reliability** | articulation points/bridges on the L3 projection, what-if removal (everything badged "Simulated") |
| **Security** | findings with severity, evidence and remediation text (no exploitation features) |
| **History** | sessions list, compare two sessions (devices ±, services ±, graph diff), change timeline, prediction scoreboard |
| **Research Lab** | experiment builder, ground truth vs reconstruction side by side, metric dashboards (curves vs visibility/noise), dataset export |
| **Settings** | authorizations per network (tiers, scope, expiry), privacy (retention, hashing, personal-device features off by default), external data sources (offline DBs, online opt-ins), capability setup guides (Npcap, location) |

**First-run workflow:**
1. Capability check.
2. Detect network.
3. Choose tier: Observe by default; Discover/Probe require an authorization statement and scope confirmation.
4. Start session.
5. Live map fills in.
6. The evidence drawer teaches what each badge means.

---

## 13. Windows networking implementation considerations

Detail and tests in [F§13]. Essentials:
- **Run unelevated.** Optional one-time admin steps, each unlocking listed features:

| One-time admin step | Unlocks |
|---|---|
| Npcap install **without** `/admin_only` | passive capture and injection of ordinary ARP/LLDP |
| Firewall inbound rule for the app | passive multicast listening (otherwise standard users get auto-created block rules) |
| Join Performance Log Users | ETW DNS-Client |

- **Never needed:** raw sockets (TCP raw send is impossible anyway); DNS cache dump (admin-only on this build — not used).
- **Interface selection** [F§13.7]: best route to a public IP → confirm 802.11, Up, HardwareInterface, has gateway → cross-check with NLM/WLAN GUIDs → handle full-tunnel VPN → re-run on change notifications. Filter the 15+ virtual adapters.
- **Location consent** (24H2+): check `AppCapability.CheckAccess("wiFiControl")`, request via WinRT, deep-link `ms-settings:privacy-location`, throttle WLAN calls (tray icon).
- **Multicast:** send queries from **ephemeral ports**, collect unicast replies inside the firewall's 3-second window; shared well-known ports (5353, 1900, 5355, 3702) via SO_REUSEADDR only when listening is necessary.
- **ICMP:** own `IcmpSendEcho2` wrapper on a blocking pool (or event + RegisterWaitForSingleObject). The API's RTT field may be 1 ms resolution → precision timing via Winsock UDP timestamping or Npcap timestamps (research track).
- **Npcap:** user installs it (no redistribution). The `pcap` crate loads wpcap.dll at runtime; the app feature-detects it. Disable promiscuous mode on Wi-Fi. Never use monitor mode in the main app.
- **DoH:** port-53 capture misses browser DoH → DNS views are labelled "OS-resolver plaintext queries only".
- **Network profile:** unfamiliar networks are Public — expect blocked inbound and quieter discovery.
- **Defender/EDR:** active sweeps can trigger alerts; rate limits and a clear process name help; enterprise use requires IT sign-off.

---

## 14. Security and privacy model

**Operating tiers** (per network, recorded in `core.authorization`):

| Tier | Allowed | Default |
|---|---|---|
| **Observe** | host APIs, neighbour cache, own connections, passive capture (if Npcap) | ✅ all networks |
| **Discover** | multicast/broadcast queries, rate-limited ARP sweep of connected subnets | requires authorization statement |
| **Probe** | ICMP/TCP probes (curated ports), traceroute to internal ranges, enterprise subnet sweeps within declared scope | requires explicit scope + rate |

**Safety controls:**
- Scope is limited to declared CIDRs; scans of public ranges are refused (except traceroute/upstream checks to user-chosen destinations).
- Default rate ≤ 50 probes/s with jitter; per-session probe budget; kill switch (UI + API) stops all active work within 1 s.
- Audit log of every active action.
- OT/ICS mode: passive only.
- No credential use, brute forcing, exploitation, spoofing/MITM, deauthentication, or payload decryption — ever, in any tier.

**Privacy:**
- No payloads stored.
- DNS names and hostnames are treated as sensitive (retention limits; optional hashing/redaction of third-party device names).
- Personal-device features (per-person presence prediction, co-presence grouping, locating personal devices) are **off by default** and need explicit opt-in with a warning about employee-monitoring law.
- External lookups are opt-in, and the UI explains what is disclosed. Offline datasets are preferred.

**Local protection:**
- Postgres listens on localhost only, with a dedicated role and generated password.
- API bound to 127.0.0.1 with a bearer token and Origin/Host checks.
- Rely on BitLocker for disk encryption (recommend it in docs).
- Exports are explicit user actions.

**Legal note in-app:** scanning networks without permission may violate law (e.g. India IT Act s.43/66, US CFAA, UK CMA) and acceptable-use policies. Enterprise use needs IT/security sign-off. [F§11.6]

---

## 15. Testing and benchmarking strategy

| Layer | What | Tools | Acceptance |
|---|---|---|---|
| **Unit** | parsers (mDNS, SSDP XML, NBNS, ICMP, BSS IEs, Ethernet/IP via etherparse), address maths (CIDR, EUI-64, U/L bit), graph algorithms, statistics, confidence calculations | `cargo test`, **proptest**, golden files | ≥ 85% line coverage in `nc-model`/`nc-engine`; all parsers fuzzed (cargo-fuzz) for 1 CPU-hour without crash |
| **Graph correctness** | manual algorithms vs NetworkX fixtures and rustworkx-core | fixture JSON from `research/` | exact match for discrete outputs; ≤ 1e-9 relative error for centralities on 200+ graphs |
| **Statistical** | estimators, intervals, calibration | simulation-based checks | 90% intervals cover 88–92% over 10k simulations |
| **Integration** | collectors on real Windows APIs (gated `#[ignore]` + CI-skip), API + DB with sqlx test DBs, SSE flows | `sqlx::test`, `reqwest` | each endpoint: success + error paths; migrations up from empty and from the previous release |
| **Frontend** | components, data flow, evidence drawer, epistemic encoding | Vitest + Testing Library; Playwright e2e against a seeded backend | key workflows (start session → map → evidence) green |
| **Synthetic** | discovery, identity, classification, topology, anomaly, prediction across visibility/noise sweeps | `nc-lab` + Python notebooks | per-phase metric targets (§17); reports stored |
| **Real-world** | home Wi-Fi; another router brand; mesh; mobile hotspot (CGNAT); guest network with isolation; enterprise (authorized); restricted discovery; VPN active; Wi-Fi + Ethernet | test-protocol checklist + **ground-truth inventory** (owner device list, router DHCP table, AP controller, LLDP) | discovery recall vs ground truth reported per network; zero out-of-scope probes in the audit log |
| **Performance** | node/edge scaling, observation history growth, algorithm time, memory, render | criterion benches, synthetic loads, Playwright traces | see below |

**Performance targets:**

| Measure | Target |
|---|---|
| Graph API, ≤ 2,000 nodes | p95 < 300 ms |
| Betweenness, 5,000 nodes / 20,000 edges | < 5 s |
| Ingest | ≥ 5,000 observations/s sustained |
| Server RSS, idle home session | < 200 MB |
| UI, 2,000 elements | pan/zoom ≥ 30 fps |
| DB query, 90 days of home history | p95 < 500 ms |

---

## 16. Repository structure

Start small; split crates only when a boundary is proven.

```
network-cartographer/
├─ Cargo.toml                # workspace
├─ crates/
│  ├─ nc-model/              # domain types, ObservationEnvelope, epistemic enums, ids (no I/O)
│  ├─ nc-observe/            # ObservationSource trait; windows/ (IP Helper, NLM, WLAN, ICMP); discovery/; capture/ (feature "npcap")
│  ├─ nc-store/              # sqlx repositories, migrations runner, storage traits
│  ├─ nc-engine/             # identity, classify, graph, infer, analysis, history, predict (modules, not crates, at first)
│  ├─ nc-synth/              # generators + observation simulator + evaluation metrics
│  ├─ nc-api/                # axum routes, OpenAPI (utoipa), SSE, auth, problem+json
│  ├─ nc-server/             # binary: config, startup, policy/safety, job runner, static web serving
│  └─ nc-lab/                # binary: run experiments, export datasets
├─ migrations/               # sqlx SQL migrations (numbered)
├─ web/                      # React + TS + Vite app (src/screens, src/graph, src/api (generated types), src/components)
├─ research/                 # Python (uv): pyproject.toml, notebooks/, ncresearch/ (fixtures, backtests, prototypes)
├─ fixtures/                 # golden graph fixtures, parser samples (pcap snippets, mDNS/SSDP payloads)
├─ datasets/                 # small versioned datasets + manifests (large ones gitignored, regenerable from seeds)
├─ config/                   # default config (toml), port lists, rate limits
├─ docs/                     # plan, research/, adr/ (architecture decision records), math/ (derivations), user/
└─ scripts/                  # dev setup (Postgres, Npcap check), CI helpers
```

Responsibilities follow the architecture table (§5). **Rule:** `nc-model` has no dependencies on the others; `nc-engine` doesn't know about HTTP or Windows; platform code lives only in `nc-observe`.
(Note: the current folder is not a git repository — Phase 1 starts with `git init`.)

---

## 17. Detailed phased implementation roadmap

Estimates are **full-time weeks for one developer**, including learning time; × ≈2.7 for 15 h/week part-time. Ranges reflect real uncertainty.

### Phase 0 — Technical spikes (2–3 wks)
- **Objectives:** de-risk the platform assumptions before committing.
- **Tasks:**
  - throwaway Rust spikes: IcmpSendEcho2 TTL + RTT resolution; WinRT SSID and location-consent flow; GetIpNetTable2/SendARP sweep
  - mDNS/SSDP ephemeral-port queries on a Public profile
  - Npcap capture of broadcast/multicast on this Wi-Fi adapter
  - Winsock UDP timestamping availability; WlanConnect desired-BSSID honoured?
  - Postgres install path
- **Outputs:** spike report (pass/fail per item) → updates [F§10]; ADRs 001–005.
- **Acceptance:** every spike has a documented result; any failure has a fallback recorded.
- **Risks:** API surprises on 25H2 builds.

### Phase 1 — Foundations (3–4 wks)
- **Objectives:** runnable skeleton end to end.
- **Tasks:**
  - git init, workspace, CI (fmt, clippy, tests, sqlx offline)
  - Postgres setup script, migrations v1 (core/obs/ops schemas)
  - `nc-model` envelope + epistemic types
  - axum server with token auth, problem+json, OpenAPI, SSE heartbeat
  - Vite React app with generated API types, layout shell, capability banner
  - Python research env (uv) + first NetworkX fixture generator
- **Acceptance:**
  - `nc-server` starts with one command and serves the UI
  - `/system/status` and `/system/capabilities` work
  - SSE reconnects
  - CI green on Windows

### Phase 2 — Host observation & sessions (4–5 wks)
- **Tasks:**
  - interface selection algorithm; IP Helper readers; change notifications → session lifecycle and config-change events
  - NLM category; SSID; WLAN details with consent flow; connection table + PIDs
  - observation ingest pipeline (batching, dedup, partitions)
  - Dashboard v1, session management UI, audit log
- **Tests:** parser and normalizer unit tests; integration on the real laptop (Wi-Fi on/off, VPN on/off, adapter switch).
- **Acceptance:**
  - correct interface chosen in 10/10 scenarios (incl. Hyper-V/WSL/VPN present)
  - network change detected < 3 s
  - session start/stop idempotent (409 on double start)
  - zero elevation required

### Phase 3 — Discovery, identity, safety (5–7 wks)
- **Tasks:**
  - tiers + authorization records + scope enforcement + rate limiter + kill switch
  - neighbour cache, ARP-population sweep, mDNS/DNS-SD, SSDP + XML fetch, WS-Discovery, NBNS, ICMP/TCP probes
  - visibility profile (isolation / multicast / proxy-ARP / captive portal)
  - identifiers + device hypotheses + reversible links + identity review
  - Device Explorer v1
- **Acceptance:**
  - on the home network, recall ≥ 90% of awake devices in the owner's inventory within 5 min (Discover tier)
  - zero probes outside scope (audit-verified)
  - kill switch < 1 s
  - proxy-ARP artifact never produces phantom devices in the test fixture
  - no cross-session merge on a randomized MAC alone

### Phase 4 — Graph engine & map (5–7 wks) → **v0.1 internal alpha**
- **Tasks:**
  - typed graph model, projections, snapshots
  - manual BFS/DFS/Dijkstra/components/articulation/bridges/degree/betweenness + NetworkX fixture tests
  - graph API; Cytoscape map (hierarchical + fcose, compound subnets); evidence drawer; epistemic styling; graph diff (basic)
- **Acceptance:**
  - 200+ fixtures match NetworkX
  - every edge on the map opens ≥ 1 evidence record
  - 2,000-element render ≥ 30 fps
  - graph API p95 < 300 ms

### Phase 5 — Infrastructure intelligence (3–5 wks)
- **Tasks:**
  - ICMP traceroute runner; anonymous-hop placeholders
  - STUN/HTTPS public IP (opt-in); offline ASN DB loader (iptoasn/DB-IP Lite with attribution)
  - UPnP IGD WAN IP; NAT/CGNAT tiers; resolver identity + interception check
  - Infrastructure screen
- **Acceptance:**
  - on ≥ 4 real networks (home, second home, mobile hotspot, a public/guest network) the NAT tier conclusions match known facts
  - each tier shows its evidence
  - no external call without opt-in

### Phase 6 — Fingerprinting, Wi-Fi analysis, security checks (5–7 wks) → **v0.2 MVP release**
- **v1.1 additions:**
  - explicit `anonymous` hop attribute, and the trace target merged into the Internet node
  - DNS-interception false-alarm guard (egress in AS15169 ⇒ forwarder, not interception)
  - STUN mapping-behaviour test feeding the NAT verdict
  - **coverage report** (vantage-point limits: Wi-Fi client isolation, firewall profile, other subnets/VLANs, passive capture)
  - `scripts/dev.ps1`
  - curated port list extended for exposure checks (21, 23, 3389, 5900, 8443)
- **Tasks:**
  - rule engine + tempered naive Bayes, weighted toward active-probe features (TTL, port profile, HTTP/TLS metadata); OUI DB (opt-in download) with U/L-bit handling
  - service/port profiles; BSS list + IE parsing (BSS Load, vendor IEs); physical-AP grouping; channel recommendation
  - evil-twin heuristics; risky-service and weak-security findings; certificate expiry
  - new-device alerts
  - Security and Wi-Fi screens; documentation; installer notes (Postgres, Npcap optional)
- **Acceptance:**
  - device-type top-1 accuracy ≥ 70% on a labelled home+lab corpus (≥ 40 devices), with "unknown" preferred over wrong when confidence < 0.5
  - all findings carry evidence and remediation text
  - MVP checklist (§21) complete

### Phase 7 — Traffic intelligence & passive capture (5–7 wks)
- **v1.1 acceptance restated after the live run:** the OS-table reconciliation is reported, not gated at 95 %. Idle sockets send no packets, so they can't be captured. The live run measured 81–90 % (all misses idle). Also: 0 drops at ~600 pps, payload-free storage verified by test, stop < 1 s with a final flush.
- **v1.1 scope note:** on Wi-Fi this mostly sees the observer's own traffic and broadcast/multicast. Other clients' unicast is labelled *unknown*, never silently absent. Load Npcap dynamically so the app starts without it.
- **Tasks:**
  - Npcap integration (feature-detected); flow aggregation; protocol stats; plaintext DNS
  - passive discovery feed (ARP intent graph, DHCP fingerprints, NDP/RA)
  - per-app view; ARP-spoof and rogue-DHCP detection
  - retention jobs
- **Acceptance:**
  - flows reconcile with the OS connection table within 5%
  - no payload bytes persisted (test asserts)
  - app fully functional without Npcap

### Phase 8 — Synthetic research environment (5–7 wks)
- **Tasks:**
  - home + enterprise generators; classic models
  - observation simulator emitting the envelope
  - `lab` schema, `nc-lab` CLI, evaluation metrics (incl. Robinson–Foulds, B-cubed, ECE, interval coverage)
  - (v1.1) NAT scenarios (single, home double NAT, CGNAT with RFC 1918 / 100.64 / 198.18 numbering, Wi-Fi jitter profiles) to calibrate the NAT confidence tiers
  - **Done 2026-12-05:** the calibration found HIGH over-confident (65 %). The rules were revised (`nat-tiers` 0.2.0: committed accuracy 77 % → 92 %; see phase0_results.md). Tier values stay until real-network validation (R5).
  - dataset export; Research Lab screen; Python notebooks
- **Acceptance:**
  - experiments are bit-reproducible from manifest + seed
  - the real pipeline runs unchanged on simulated observations
  - metrics validated on hand-computed cases

### Phase 9 — Inference v1 (6–9 wks)
- **Tasks:**
  - hypothesis sets + equivalence notes
  - wired-vs-wireless classifier; occupancy presence; Chao/log-linear unseen estimates
  - identity linking (Fellegi–Sunter); AP-attachment inference (BSS Load + BSSID hopping)
  - expected-information-gain recommendations
  - Topology Intelligence screen
- **Acceptance (lab):**
  - 90% intervals for unseen counts cover 85–95%
  - identity pairwise F1 ≥ 0.9 under the rotation scenarios
  - EIG ≥ 30% fewer probes than round-robin
- **Acceptance (real):** attachment accuracy reported vs ground truth on ≥ 1 multi-AP network.
- **(v1.1) Phase 9a: presence and load, from the creative-technique spikes (2026-12-06).**
  - Delivered:
    - **Radio reader:** reads the connected AP's latest beacon every 2 s (BSS Load + TIM). No scan and no transmission.
    - **Presence tracker:** debounced join/leave/rejoin events, then attribution by timing against DHCP and device sightings after a 2-minute delay.
    - **Device count:** AP station count vs devices seen, plus Chao1.
    - **Bufferbloat load sensor:** gateway + first ISP hop at 4 echoes/s, only with internet-diagnostics consent. Rule: 20-min p10 baseline + max(3×MAD, 2 ms), with own-traffic attribution.
    - **CGNAT port-block evidence:** added to the STUN mapping (`nat-tiers` 0.2.1).
    - **Delivery:** `/presence` API and page; presence lab presets.
  - **Phase 9b: done 2026-12-06.** Shipped: `/inference` API, Intelligence screen, 3 new lab experiment kinds. Results are in phase0_results.md.
    - Gates met: count interval coverage (0.885 / 0.908); EIG probe reduction (gain-per-probe ranking, −64 %).
    - Gates not met: identity F1 (0.74); real multi-AP attachment accuracy (no multi-AP network available).
  - **Phase 9b scope as originally planned:**
    - hypothesis sets;
    - wired-vs-wireless classifier;
    - Fellegi–Sunter identity linking;
    - AP attachment;
    - EIG recommendations;
    - Topology Intelligence screen;
    - Chao1 over real sweep rounds (the server currently passes no rounds).

### Phase 10 — Time series, anomaly, history, prediction (5–7 wks)
- **Tasks:**
  - rollups; baselines (median/MAD); CUSUM; Beta-Binomial loss; BOCPD; change events + alert budget
  - session compare; snapshots
  - structural prediction (address plan, naming, gaps); hour-of-week baselines
  - prediction storage and self-scoring
- **Acceptance:**
  - synthetic change points detected with median delay < 5 min and < 1 false alarm/day/network
  - forecasts beat seasonal-naive on ≥ 2 weeks of real data or are hidden
- **Phase 10: done 2026-12-06.** Shipped: `/timeseries`, `/changes`, `/history/compare` and `/predictions`, the History screen, and the ChangeDetection and Forecast lab kinds. Home preset meets the change gate (4 min, 0.48/day); the noisy preset does not (1.67/day). Forecasts stay hidden until 14 days of data. Results are in phase0_results.md.

### Phase 11 — Enterprise scale (6–8 wks)
- **Tasks:**
  - multi-destination L3 graph; TraceNET-style subnet inference; TTL geometry; Record-Route
  - rDNS/AD/PAC mining; adaptive sampling of address space
  - (v1.1) job chaining for > 4,096 targets; likeliest-first probe ordering; sampled betweenness above ≈5k nodes; per-AP BSS Load aggregation
  - alias resolution (IP-ID, Npcap); reliability/what-if on the L3 projection
  - aggregation UI (site → subnet → host)
- **Acceptance:**
  - on an authorized enterprise network, the L3 graph and subnets match IT documentation for ≥ 80% of sampled subnets
  - sweep budget respected
  - IT sign-off documented
- **Phase 11: lab done 2026-12-06.** Shipped: `/enterprise` API and the Enterprise map screen; the L3Topology lab gives subnet match 0.99 / 0.96 (small / large) and 0.72 (hostile), budget always respected. The real-network acceptance (IT docs and sign-off) awaits an authorized enterprise network. Results are in phase0_results.md.

### Phase 12 — Research track (6–10 wks, can interleave after Phase 8)
- **Scope:** R1–R8 (§9): timing substrate, serialization-delay hop counting, wired LLDP/BPDU survey, IP-ID activity, clock skew, tree inference. Optional: floor-plan import + walk-survey radio map [N§6c].
- **Acceptance:** each workstream ends with a written go/no-go result and simulator calibration updates; only "go" results enter the product.
- **Phase 12 status (2026-12-06), feasible workstreams run one at a time:**
  - R1 timing: NO-GO on Wi-Fi (noise 185 µs SD vs an 11 µs step), so R2 is wired-only and deferred.
  - R6 tree inference: NO-GO on Wi-Fi; conditional GO from a wired port with sandwich probes.
  - R8 lab: clock-skew identity NO-GO for phones; IP-ID activity GO on global-counter devices (about 20 % of a home), opt-in and owner-only.
  - Open: R3 (needs a wired port); live R8 (needs the owner's probe authorization); walk-survey (needs the owner present).
  - R4, R5 and R7 are covered by Phases 5, 8 and 9b.
  - Results are in phase0_results.md.

### Phase 12b — Passive LAN insight (added 2026-12-06 at the owner's request)
- **Constraint:** ordinary Wi-Fi client, no router changes, no extra privileges. Only broadcast/multicast announcements are used (mDNS, SSDP, LLMNR, NBNS, WS-Discovery, DHCP, ARP, IPv6 ND, IGMP/MLD). Other devices' unicast traffic (websites, app traffic) is not visible and is never inferred or intercepted.
- **Inferences:**

| # | Inference | From | Example |
|---|---|---|---|
| 1 | Exactly what each device is | mDNS TXT, SSDP headers, DHCP fingerprint | "Samsung QN90 TV, 'Living Room'" instead of "unknown device at .43" |
| 2 | What it does (role) | Services it offers | Casting receiver, AirPlay speaker, printer, NAS share, camera, smart-home hub (HomeKit, Google Home, Alexa, Matter/Thread) |
| 3 | Who uses what | Services sought matched to services offered | "Phone A looks for Chromecast → TV offers it → Phone A casts to the TV" |
| 4 | OS and version hints | SSDP server strings, DHCP options, Windows-only protocols | "Linux 4.9 UPnP stack", "Windows PC", "macOS 14" |
| 5 | Complete address picture | IPv6 neighbour messages, mDNS AAAA | IPv6 addresses linked to IPv4 and MAC; no ghost devices |
| 6 | Smart-home ecosystem map | Hub and ecosystem announcements | "Google Home ecosystem with 4 members and a Thread border router" |
| 7 | Security findings | What devices announce | LLMNR/NetBIOS use (spoofable name lookup); file-share or remote-access services; UPnP IGD on a non-gateway; rogue DHCP/RA (existing) |
| 8 | Network health | Broadcast/multicast volume | Floods or chatty devices wasting Wi-Fi airtime |
| 9 | Device health and activity | When each device chatters | "Printer silent for 3 days", "camera reboots nightly". Phones and computers are off by default (owner setting `personal_activity`) |

- **Build:**
  - capture parsers (offered vs sought services, whitelisted TXT, SSDP M-SEARCH/NOTIFY, WS-Discovery, IGMP/MLD, ND address binding) → per-window `service_census`;
  - `nc-engine` `lan` (labels, merge, roles, ecosystems, links, health, activity, findings);
  - `GET /lan`, and the `personal_activity` setting;
  - the Local services screen.
- **Acceptance:**
  - every live device with announcements gets a model or role;
  - links are labelled Inferred;
  - personal-device activity is hidden unless opted in;
  - no MAC or BSSID appears in shared output;
  - security items appear as findings.
### Phase 13 — Stabilization → **v1.0** (scope set by the owner 2026-12-06: these five categories only)
1. **Security:**
   - a short threat model;
   - review the local API protection (token, Host/Origin checks);
   - keep secrets (dev token, DB password) out of logs and exports;
   - `cargo audit` and `npm audit`;
   - review the unsafe Windows/Npcap code;
   - tests proving every active prober refuses out-of-scope or unauthorized targets.
2. **Known bugs and debt:**
   - the walk-survey zone split;
   - alias merges across sites from stale names;
   - the old clippy warnings;
   - one consistent rustfmt pass;
   - a review of the ignored tests.
3. **Reliability:**
   - presence and capture resume automatically after a server restart;
   - Wi-Fi off, sleep and network changes are handled cleanly;
   - a 24-hour soak test with no memory growth;
   - log rotation.
4. **Performance:** check the §15 targets (API response times, map size, capture CPU); database retention cleanup actually runs.
5. **Data and privacy:** redaction verified in every export; "delete my data" works; database migrations run cleanly from scratch.

Dropped from the original Phase 13: user documentation, release packaging (Tauri), and broad usability passes.
### Phase 14 — Android standalone app (option B: Rust core + reused web UI + native islands; added 2026-12-06)
Starts after Phase 13, so a stable core is ported rather than a moving one. About 11–13 weeks for one developer; real-device testing on the owner's phone is the bottleneck.
- **B0 Setup and spike (1 wk):**
  - Android Studio, NDK, cargo-ndk (aarch64 and x86_64);
  - build `nc-engine` for Android;
  - a JNI hello-world;
  - the bundled React UI in a WebView.
- **B1 Core portability (2 wks):**
  - remove `nc-engine`'s direct `nc-store` dependency (a storage trait);
  - an SQLite backend (sqlx sqlite) with ported migrations;
  - a retention job instead of Postgres partitions.
- **B2 Android observer layer (3 wks):**
  - **Kotlin side, via JNI:** WifiManager scans (throttle-aware: about 4 per 2 min), WifiInfo link stats, LinkProperties (IP, gateway, DNS), multicast lock plus mDNS/SSDP listening, BLE scanning, Wi-Fi RTT, motion sensors.
  - **Rust side:** ICMP ping sockets and TCP connect.
  - **Capability matrix:** Android cannot see the ARP table, passive capture or IGMP, so those parts are labelled Unknown, never guessed.
- **B3 App shell (2 wks):**
  - a foreground service hosting the Rust core;
  - an in-app bridge between the UI and the core (no open localhost port);
  - a permissions flow (nearby Wi-Fi devices / location, Bluetooth, notifications);
  - Doze and battery handling;
  - notifications.
- **B4 UI adaptation (1–2 wks):** responsive layouts for the main pages, mobile navigation, and hiding desktop-only screens (passive capture, enterprise).
- **B5 Native islands (2 wks):**
  - a motion-tracked walk survey (step and heading path → a real layout);
  - Wi-Fi RTT ranging;
  - a BLE unknown-tracker alert;
  - AR room scan later.
- **B6 Test and release (1 wk):**
  - a real-device test matrix;
  - a Play policy review (location justification; no VpnService at first);
  - signing and an internal testing track.
- **Acceptance:**
  - the core analyses match the desktop on the same inputs;
  - every Android-unavailable capability shows as Unknown;
  - no open network port;
  - battery use under 3 %/h while monitoring;
  - the same privacy rules (owner-only, opt-in household features, redaction).
```mermaid
flowchart LR
  P0[0 Spikes] --> P1[1 Foundations] --> P2[2 Host obs] --> P3[3 Discovery] --> P4[4 Graph+Map<br/>v0.1] --> P5[5 Infra] --> P6[6 Fingerprint/WiFi/Security<br/>v0.2 MVP]
  P6 --> P7[7 Traffic/Capture]
  P4 --> P8[8 Synthetic lab]
  P8 --> P9[9 Inference v1]
  P7 --> P10[10 Time series/Prediction]
  P9 --> P10
  P5 --> P11[11 Enterprise scale]
  P9 --> P11
  P8 --> P12[12 Research track]
  P10 --> P13[13 Stabilization v1.0]
  P11 --> P13
  P12 --> P13
```

Note: Phase 8 can start right after Phase 4 if you prefer research first. The order above puts a usable product before deep research.

---

## 18. Time and complexity estimates

| Phase | Full-time weeks | Complexity | Main difficulty |
|---|---|---|---|
| 0 Spikes | 2–3 | M | unknown API behaviour |
| 1 Foundations | 3–4 | M | toolchain and setup |
| 2 Host observation | 4–5 | M–H | Win32/COM FFI |
| 3 Discovery & identity | 5–7 | H | many protocols, safety, identity model |
| 4 Graph & map | 5–7 | H | algorithms + UI |
| 5 Infrastructure | 3–5 | M | edge cases across networks |
| 6 Fingerprint / Wi-Fi / Security | 5–7 | M–H | rule corpus, IE parsing |
| **MVP subtotal** | **27–38** | | ≈ 7–9 months full-time; ≈ 18–24 months part-time |
| 7 Traffic/capture | 5–7 | M–H | Npcap, performance |
| 8 Synthetic lab | 5–7 | H | realistic models |
| 9 Inference v1 | 6–9 | **Very high** | statistics + validation |
| 10 Time series/prediction | 5–7 | H | backtesting discipline |
| 11 Enterprise | 6–8 | H | scale, access to a test network |
| 12 Research | 6–10 | **Very high** | may fail by design |
| 13 Stabilization | 4–6 | M | — |
| **Total** | **≈ 70–100** | | ≈ 1.5–2 years full-time; ≈ 4+ years part-time |

Honest guidance: plan on shipping **v0.2 MVP** first, using it for real, and then letting measured results decide which of Phases 7–12 deserve the time.

---

## 19. Major technical risks and mitigations

| Risk | Likelihood | Impact | Mitigation |
|---|---|---|---|
| Windows API behaviour changes (location gating, DNS cache, firewall) | Medium | High | Phase 0 spikes; capability self-check at runtime; graceful degradation |
| Client isolation/filtering makes discovery look broken | High | Medium | visibility profile as a first-class finding; test on isolated networks early |
| Npcap unavailable/restricted | Medium | Medium | Npcap-free core; feature flags; clear setup guide |
| Inference doesn't beat baselines on real networks | High | Medium | research gates; ship only validated features; publish negative results internally |
| Sim-to-real gap | High | High | calibrate the simulator from real measurements; ground-truth inventories; never claim from simulation alone |
| Timing precision insufficient (1 ms API resolution) | Medium | Medium (research only) | Winsock/Npcap timestamps; wired experiments; drop if gate fails |
| Identity mis-merges | Medium | High | conservative rules, reversible links, review queue, lab F1 tracking |
| Over-scoped project / burnout | High | High | MVP-first, phase gates, cut list (§22), part-time estimates |
| Enterprise testing triggers IDS/NAC | Medium | High | IT sign-off, scoped windows, rate limits, whitelisting |
| Legal/privacy issues (scanning, people tracking) | Low–Medium | High | tiers, authorization records, personal-device features off by default, audit log |
| Postgres operational friction on Windows | Low | Low | setup script; storage traits keep SQLite viable later |
| Licensing (Npcap, Nmap DB, JA4+, data sources) | Low | Medium | user-installed Npcap, no Nmap DB, BSD JA4 only, attribution screen |

---

## 20. Future Android compatibility strategy

**Decisions made now:**
- Platform-independent `ObservationEnvelope` and observer model.
- An ingest endpoint (`POST /api/v1/ingest/observations`, batch, idempotent by observation ULID) designed in Phase 1, used internally first.
- Device identity/evidence models that never assume MAC availability.
- Pure-Rust `nc-model`/`nc-engine` with no Windows dependencies (portable through uniffi/cargo-ndk).

**Android realities** [F§9, §11.9]:
- no `/proc/net` (no ARP table)
- randomized MACs
- `NEARBY_WIFI_DEVICES`; `ACCESS_LOCAL_NETWORK` enforced for apps targeting Android 17
- Wi-Fi scan throttling (4 per 2 min; developer toggle)
- VpnService captures only the phone's own egress traffic
- foreground-service types; Shizuku optional for adb-level APIs

**Reuse vs rebuild:**

| Reuse | Implement independently |
|---|---|
| backend, API, DB, engine, synthetic lab, envelope schema; optionally `nc-model`/`nc-engine` on-device via uniffi | Kotlin observation agent (NsdManager, Wi-Fi scan/RTT, BLE scanning, TCP/ICMP probing, VpnService flows), Android UI, permission flows |

**Android's distinctive value:**
- walk-survey positioning (Wi-Fi RTT + IMU + barometer)
- BLE emitter discovery
- mobile multi-vantage measurements

**Start condition:** web v1.0 validated (Phase 13). No Android tasks before then.

---

## 21. Recommended MVP scope (v0.2 = Phases 0–6)

**In:**
- Unelevated Windows agent: interface/config/route/neighbour observation, change detection, sessions, capability self-check, location-consent flow.
- Discovery tiers with authorization, scope, rate limits, kill switch, audit log; ARP sweep, mDNS, SSDP, WSD, NBNS, ICMP/TCP.
- Visibility profile (isolation / multicast / proxy-ARP / captive portal).
- Device inventory with reversible identity, rule-based + tempered naive-Bayes classification, evidence drawer.
- Graph engine with typed projections, manual core algorithms validated against NetworkX, interactive map with epistemic styling.
- Upstream intelligence: traceroute, NAT/CGNAT tiers, resolver identity + interception check, offline ASN, opt-in public IP.
- Wi-Fi analysis: BSS list, beacon IEs, channel advice, physical-AP grouping, evil-twin heuristics.
- Security findings: new devices, risky services, weak Wi-Fi security, certificate expiry.
- Own connections per process (no Npcap required).

**MVP definition of done:**
- Works on ≥ 5 real networks (incl. isolated guest + mobile hotspot) without crashes.
- Every displayed claim links to evidence.
- Zero out-of-scope probes.
- Performance targets met for home scale.
- Docs explain every limitation shown in the UI.

---

## 22. Features to postpone or reject

**Postponed (with trigger):**

| Feature | Trigger to start |
|---|---|
| Npcap passive capture, flows, DHCP fingerprints | after MVP (Phase 7) |
| Synthetic lab | Phase 8 (may start after Phase 4) |
| Topology hypotheses beyond NAT layers; attachment inference; EIG scheduling | Phase 9, lab-validated |
| Anomaly detection, prediction | Phase 10, after ≥ 2 weeks of history |
| Enterprise L3 graph, alias resolution, adaptive sampling | Phase 11, with an authorized enterprise network |
| Serialization-delay hop counting, LLDP/BPDU survey, IP-ID activity, clock skew | Phase 12 gates |
| Floor-plan import + walk-survey radio map | Phase 12 optional or post-v1 |
| Fingerbank lookups, online ASN/geo | opt-in, post-MVP |
| Tauri desktop packaging | Phase 13 or later |
| Android client | after v1.0 |
| ESP32 / extra-sensor kit, monitor-mode survey bursts | post-v1 research |

**Rejected:**
- ARP/DHCP spoofing, MITM, deauthentication, rogue APs, CAM overflow, DNS cache snooping.
- Credential attacks, exploitation, vulnerability scanning beyond passive exposure detection.
- Payload capture/storage, TLS interception, decryption attempts.
- Monitor mode inside the main app (disconnects; adapter-dependent).
- Raw-socket techniques on Windows; DNS cache scraping (admin-only).
- Nmap OS DB bundling (NPSL); JA4+ (FoxIO licence) in product.
- Deep learning models; LLM features; paid APIs.
- Neo4j, Redis, TimescaleDB, Apache AGE, microservices, Kubernetes, mandatory Docker.
- Link prediction / network completion as product features; heavy reliability theory as a headline feature.
- Wi-Fi CSI people-sensing, through-wall imaging, person tracking by default.
- Presenting inferred topology as physical wiring; presenting synthetic results as real-world proof.

---

*Next step: review this plan. On approval, Phase 0 begins with the spike checklist in §17 and [F§10].*
