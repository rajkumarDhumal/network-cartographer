# Network Cartographer — web frontend

Vite + React + TypeScript. TanStack Query for data, react-router for screens, plain CSS
(`src/styles.css`, light/dark via `prefers-color-scheme`). Cytoscape (+ fcose, dagre) drives the
Network Map; uPlot is installed for later phases.

Run all commands from this `web/` folder. On Windows, if `node`/`npm` are not found, refresh PATH:

```powershell
$env:Path = [Environment]::GetEnvironmentVariable('Path','Machine') + ';' + [Environment]::GetEnvironmentVariable('Path','User')
```

## Setup

```powershell
npm install
```

## Development

Start the backend on `127.0.0.1:7878` first, then:

```powershell
npm run dev        # http://localhost:5173
```

- Requests to `/api/*` are proxied to `http://127.0.0.1:7878`.
- Auth in dev: on startup, `vite.config.ts` reads the bearer token from `../config/dev-token`
  (if it exists) and the proxy adds `Authorization: Bearer <token>` to every proxied request,
  including the SSE stream. If the file is missing, requests go through without the header.
  Restart `npm run dev` after the token changes.
- In production the backend serves the built `index.html` with
  `<meta name="nc-token" content="...">` injected; the client then sends the header itself, and
  uses `/api/v1/events?token=...` for SSE (EventSource cannot set headers). See `src/api/auth.ts`.

## Build

```powershell
npm run build      # tsc -b (type check) + vite build → dist/
npm run preview    # serve dist/ locally
```

## Test

```powershell
npm test -- --run  # vitest, jsdom; omit --run for watch mode
```

## API types

`src/api/types.ts` holds hand-written types for now. Once the backend serves its OpenAPI document:

```powershell
npm run gen:api    # openapi-typescript http://127.0.0.1:7878/api/v1/openapi.json -o src/api/schema.d.ts
```

then migrate `types.ts` to re-export from `schema.d.ts`.

## Sessions (Phase 2)

- Dashboard **Session** card starts/stops an Observe-tier (passive, no probes) session; problems
  such as `session-active` (409) and `db-unavailable` (503) are shown inline.
- `/sessions` lists recent sessions; `/sessions/:id` has tabs (`?tab=connection|changes|neighbors|connections`)
  for the latest interface snapshot (incl. Wi-Fi), configuration-change timeline, neighbour cache
  and this computer's own connections.
- Updates: SSE `session.state`, `network.changed` (also raises a toast) and `observation.batch`
  update the query cache (`src/api/useEvents.ts`). Polling fallbacks: current session every 10 s;
  neighbours/connections every 15 s while the browser tab is visible.

## Discovery, identity, safety (Phase 3)

- **Settings → Networks & authorization** (`/settings`): networks from `GET /networks`; per network an
  "Authorize active discovery" form (tier Discover/Probe, scope CIDRs prefilled with the subnet,
  rate ≤ 200 pps (default 50), expiry (default 24 h), required attestation + optional note → `statement`),
  legal hint, Revoke, history. 422 `scope-invalid` / `statement-required` are shown inline.
- **Dashboard Session card**: tier selector; Discover/Probe are disabled (tooltip) unless the most
  recently seen network has an active authorization covering the tier. 403 `tier-not-authorized`
  is shown inline with a link to Settings.
- **Session → Discovery tab** (`?tab=discovery`): run method groups allowed by the session tier,
  indeterminate progress bar + counts/phase from SSE `job.progress`, run summary, and the
  visibility profile in plain language (`src/features/discovery/visibility.ts`).
- **Kill switch** (`src/features/safety/KillSwitch.tsx`, mounted in the layout): fixed red
  "Stop all active scanning" whenever a tracked job is running → `POST /discovery/stop`. Jobs are
  tracked in the query cache (`src/api/discovery.ts`) from POST responses, SSE `job.progress` /
  `discovery.finished`, and `GET /jobs/{id}` polling every 2 s; the latest job id is kept in
  `localStorage` (`nc.latestJobId`) so a reload still finds a running job.
- **Devices** (`/devices`, `/devices/:id`): search + network filter, randomized-MAC pill, seen-by
  method chips; detail with identifiers (O for mac/ip, I for links with confidence < 1),
  attributes, sightings timeline, editable label. SSE `device.discovered` / `device.updated`
  invalidate the lists/detail.

## Network Map (Phase 4)

`/map` (lazy-loaded chunk with cytoscape + dagre + fcose):

- **Data**: `GET /graph?network_id=&projection=l3_connectivity|service` → `GraphView`; `Rebuild`
  → `POST /graph/rebuild` (fresh snapshot, replaces the cached view). Network defaults to the most
  recently seen one from `GET /networks`. `404` → "No network observed yet" empty state.
  Edge click → `GET /graph/snapshots/{snapshot}/edges/{edge}/evidence`. See `src/api/graph.ts`.
- **Toolbar**: network, projection (L3 connectivity / Services), layout (Hierarchical = dagre
  top→bottom internet → hops → gateway → subnet/AP → devices → services; Force = fcose), confidence
  slider ("hide below X": hides non-observed nodes/edges below X plus edges left dangling; observed
  facts are never hidden), membership edges (default off when subnets are compound parents),
  labels, Rebuild, collapsible legend.
- **Styling** (plan §3.1): fill + shape by node kind; border/line style by epistemic status —
  observed solid, inferred dashed with opacity = confidence (min 0.3), predicted dotted, simulated
  double border / dash-dot edge, unknown grey. Articulation points: thick red outline + tooltip
  ("single point of failure in this logical model"); bridges drawn thicker; arrows on directed edges.
  No animation (layouts run with `animate: false`, fit to view).
- **Drawer**: node → kind, badge + confidence, attributes, metrics (degree, betweenness, articulation),
  link to `/devices/:ref_id`; edge → evidence list ("why is this here?"), "Inferred: alternatives exist".
- **Stats bar**: nodes, edges, components, articulation points, `as_of`, `algorithm_version`,
  elements hidden by filters; backend `notes` as info lines.
- **Live updates**: SSE `device.discovered`, `device.updated`, `discovery.finished`, `network.changed`
  only record a "graph changed" time in the query cache (`markGraphChanged`); the map then shows
  "Graph changed — Refresh" (runs Rebuild). The map never refetches or re-lays out by itself.
- **Large graphs** (≥ 1,500 nodes + edges): labels off by default, `textureOnViewport`,
  `hideEdgesOnViewport`, pixel ratio 1, fcose draft quality.
- **Code**: `src/features/map/` — `elements.ts` (pure `filterView`, `toElements`, `hierarchyEdges`
  hidden rank edges for dagre), `style.ts` (pure `epistemicVisual`, `nodeStyle`, `edgeStyle`,
  `buildStylesheet`), `layouts.ts`, `CytoscapeCanvas.tsx` (mounts cytoscape in a ref'd div,
  destroys on unmount; filter changes add/remove elements and re-run layout only if something
  was added), `MapDrawer.tsx`, `MapLegend.tsx`, `StatsBar.tsx`. Tests use the pure functions,
  a mocked canvas for the page, and headless cytoscape (no renderer) as a smoke test.

## Infrastructure intelligence (Phase 5)

- **Settings → Internet diagnostics** (above Networks): `external_lookups` toggle (`GET`/`PUT /settings`)
  with the disclosure of what contacts public servers (traceroute, Google/Cloudflare STUN,
  Google/Akamai resolver test names, iptoasn.com download — these reveal the public IP; nothing else
  leaves the computer). ASN database card: installed / entries / updated / source, **Download/Update**
  (`POST /settings/asn-database/download` → 202; disabled while lookups are off; "Downloading…" until
  SSE `asn.downloaded`, which reloads settings and raises a toast). Attribution: "IP-to-ASN data:
  iptoasn.com (PDDL)".
- **`/infrastructure`**: network defaults to the most recently seen one (selector if several).
  **Analyze upstream** / **Re-run** → `POST /infrastructure/analyze?network_id=` (202 `{run_id}`);
  disabled with an explanation + Settings link while lookups are off. Progress line from SSE
  `infra.progress` (`phase`); SSE `infra.finished` stores the `UpstreamReport` in the cache, clears
  the run and marks the map stale. Fallback without SSE: the report is polled every 5 s while a run is
  tracked and a report with `at` ≥ run start ends it. `GET /infrastructure?network_id=` 404 → "No
  upstream analysis yet". Problems `external-lookups-disabled` (403, with Settings link) and
  `analysis-running` (409) are shown inline with a hint.
- **Cards**: NAT verdict in plain language + Inferred badge, confidence tier (≥ 0.95 very high,
  ≥ 0.85 high, ≥ 0.6 medium, else low), evidence, alternatives, consequences for CGNAT/double NAT;
  Addresses chain (this computer → gateway → UPnP WAN IP or "router doesn't report it (UPnP off)" →
  public IP with source/server → ISP/ASN) with Observed badges vs "external data" tags; Path table per
  traceroute (TTL, responder or "* (no reply)", address-class chip, RTT min/avg, ASN name, reached);
  DNS (configured vs egress resolvers + ASN, interception none ✓ / suspected ⚠ / unknown, evidence);
  report notes as info lines and the report time.
- **Map**: hop nodes with `attrs.anonymous = "true"` are drawn grey with a dashed border
  (`isAnonymousHop` in `style.ts`; the attribute decides, a label starting with `*` is only the fallback
  when it is absent); the legend has an "Anonymous hop" entry.
- **Code**: `src/api/settings.ts`, `src/api/infrastructure.ts` (queries, run tracking, SSE appliers),
  `src/features/infrastructure/` (`infra.ts` pure text/tier/class mappings, `InfraCards.tsx`),
  `src/features/settings/InternetDiagnostics.tsx`, `src/pages/InfrastructurePage.tsx`.

## Security, Wi-Fi, identification, coverage (Phase 6)

- **`/security`**: open-finding count chips per severity; findings grouped high → info (title, subject
  linking to the device, category, epistemic badge + confidence for inferred ones, evidence,
  remediation, first/last seen, Acknowledge/Reopen → `POST /findings/{id}/status`); status filter
  Active (default: open + acknowledged) / Acknowledged / Resolved / All. **Run security check** →
  `POST /security/check` (202); progress line from SSE `security.progress`, summary from
  `security.finished`; 403 `tier-not-authorized` (Probe tier needed, Settings link) and 409
  `check-running` shown inline. "Services checked" table from `GET /security/checks`.
- **`/wifi`**: **Scan now** (`POST /wifi/scan`, spinner; 503 `wifi-unavailable` inline), connected
  SSID/BSSID/channel/band/RSSI, physical-AP cards (inferred + confidence + evidence), per-band channel
  load bars (plain CSS) with current vs recommended channel and reasons, the BSS table (weak-security
  chip for open/WEP/WPA/TKIP, "(hidden)" SSIDs), Wi-Fi findings and survey notes. SSE `wifi.scanned`
  updates the cache.
- **Devices**: class (icon + label + inferred badge + confidence), vendor, a type filter; device page
  "Identification" (top-5 distribution bars, OS family, rule evidence). Low-confidence results read
  "Unknown (best guess: X, p%)".
- **Dashboard**: Coverage card (`GET /coverage`, ADR 0006: status dot, reason, improve hint per area)
  and an open-findings summary linking to `/security`.
- **Infrastructure**: NAT mapping test card (`report.mapping`); older reports without it say
  "Not run (older report) — Re-run analysis".
- **Settings**: OUI (MAC vendor) database card beside the ASN card (`POST /settings/oui-database/download`,
  SSE `oui.downloaded`).
- **SSE**: `findings.changed` (invalidate + toast when new > 0), `security.progress`,
  `security.finished`, `wifi.scanned`, `oui.downloaded`.
- **Code**: `src/api/security.ts`, `wifi.ts`, `coverage.ts`; `src/features/security/`, `wifi/`,
  `devices/DeviceClass.tsx` + `deviceClasses.ts`, `dashboard/CoverageCard.tsx`,
  `dashboard/FindingsSummaryCard.tsx`; pages `SecurityPage.tsx`, `WifiPage.tsx`.

## Passive capture & traffic (Phase 7)

- **Settings → Passive capture** (below Internet diagnostics): `passive_capture` consent toggle
  (`PUT /settings {passive_capture}`), the disclosure (own adapter; headers of own traffic + other
  devices' broadcast/multicast; never content or other devices' private traffic; needs Npcap) and the
  Npcap status from `GET /capture/status`.
- **`/traffic`**: capture bar (state, interface, packets, bytes, dropped, since; Start/Stop →
  `POST /capture/start|stop`; Start disabled with an explanation without consent or Npcap; problems
  `capture-consent-required` 403, `npcap-unavailable` 503, `capture-running` 409, `db-unavailable` 503
  inline). Period 15 m / 1 h / 6 h / 24 h. Tabs (`?tab=overview|dns|heard`):
  - Overview (`GET /traffic`): the **three bands** are always shown — own traffic and broadcast/multicast
    (observed; "No capture data" instead of zeros on 404) and other devices' private traffic as
    **unknown** with `unknown_band_note` (never a number). `other_unicast` only when > 0 (hub/mirror/bridge).
    Protocol bars (plain CSS), programs, destinations (ASN = external data), flows sortable by bytes,
    "(unknown process)" when the process is not known; reconciliation card (`GET /traffic/reconcile`).
  - DNS (`GET /traffic/dns`, debounced `q`), with the DoH/DoT caveat.
  - Heard on the network (`GET /traffic/broadcast`): senders table and ARP "A asked for B ×n".
- **Dashboard**: Passive capture card (state, packets in the last hour from `GET /traffic?minutes=60`).
- **Devices**: `passive` method chip "Heard passively". **Security**: labels for `arp_spoof`,
  `rogue_dhcp`, `rogue_router_advert`.
- **SSE**: `capture.status` sets the status cache; `traffic.window` invalidates `['traffic', …]`
  queries at most once per 10 s (leading + trailing throttle); passive findings arrive via `findings.changed`.
- **Code**: `src/api/traffic.ts`, `src/features/traffic/` (`traffic.ts` pure helpers, `CaptureBar`,
  `TrafficCards`, `DnsPanel`, `CensusPanel`), `features/settings/PassiveCapture.tsx`,
  `features/dashboard/CaptureCard.tsx`, `pages/TrafficPage.tsx`.

## Research Lab (Phase 8)

- **`/lab`, `/lab/:id`**: everything is **Simulated** (S badge, dashed yellow card borders, no links
  into real devices); the plan §8.3 disclaimer is shown at the top of the page and of every result
  (`ExperimentResult.disclaimer`, falling back to `LAB_DISCLAIMER`).
- **Presets** (`GET /lab/presets`): a card per manifest (name, kind, seed, replicates), **Run** →
  `POST /lab/experiments` (202 `{run_id}`); "Edit manifest" JSON textarea validated client-side
  (`parseManifest`) before POST. Problems `bad-manifest` 400 (detail), `lab-busy` 409,
  `db-unavailable` 503 shown inline on the card.
- **Experiments** (`GET /lab/experiments`): name, kind, status, started/finished, seed, 12-char
  output hash, headline metrics. **Result** (`GET /lab/experiments/{id}`), rendered generically:
  manifest summary, algorithms, hashes, "Re-run to check reproducibility"
  (`POST /lab/experiments/{id}/rerun`), metrics grouped by params (3 decimals, CI, n), a plain-SVG
  reliability diagram from `calibration` (+ ECE from a metric named `ece`), result tables, notes,
  error of failed runs.
- **SSE**: `lab.progress` → progress bar; `lab.finished` → clears it, invalidates lab queries, toast.
  Fallback: list/result poll every 5 s while something is running.
- **Code**: `src/api/lab.ts`, `src/features/lab/` (`lab.ts` pure helpers, `ReliabilityDiagram`,
  `PresetsPanel`, `ExperimentsList`, `ResultView`, `LabParts`), `pages/LabPage.tsx`.

## Layout

```
src/
  api/          auth.ts (token), client.ts (fetch + queries), problem.ts (RFC 9457 ApiProblem),
                sessions.ts (session queries/mutations + cache keys), networks.ts (networks,
                authorizations, tier rules), discovery.ts (jobs store, kill switch, visibility),
                devices.ts, graph.ts (map views, rebuild, edge evidence, stale marker),
                settings.ts (external lookups, ASN database), infrastructure.ts (upstream report, runs),
                useEvents.ts (one EventSource per tab + notices), types.ts
  components/   EpistemicBadge (O/I/P/S/?), LiveIndicator, Notices (toasts), QueryState
  features/     capabilities/ (banner + plain-language messages), dashboard/ (cards),
                sessions/ (SessionCard, snapshot view, timeline, neighbour/connection tables),
                discovery/ (Discovery tab, visibility findings), devices/ (table, method chips),
                safety/ (KillSwitch), settings/ (authorization form + validation, internet diagnostics),
                infrastructure/ (NAT/addresses/path/DNS cards, plain-language mappings),
                map/ (element conversion, styling, layouts, cytoscape canvas, drawer, legend, stats)
  layout/       shell + left nav
  pages/        Dashboard, Sessions, Session, Map, Devices, Device, Infrastructure, Settings, Placeholder ("Coming in Phase N"), NotFound
  routes.ts     nav entries and their target phase (plan §12, §17)
  test/         vitest setup + render/fetch-mock helpers
```
