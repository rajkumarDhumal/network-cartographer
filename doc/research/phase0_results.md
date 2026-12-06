# Phase 0 — spike results (laptop, 2026-12-05)

Machine: Windows 11 build 26200, Realtek RTL8852BE Wi-Fi 6 (PCIe), unelevated process. Network: home Wi-Fi (5 GHz, ch 153), classified **Public** by Windows. Toolchain: Rust 1.100.1 (MSVC), VS 2022 Build Tools 14.44, windows/windows-sys 0.101. Spike code: `spikes/`. MACs redacted.

| # | Item | Result | Notes / consequences |
|---|---|---|---|
| S1 | Egress interface selection | ✅ PASS | GetBestInterfaceEx → Wi-Fi ifIndex 6; ifType 71, HardwareInterface, Native802.11 all true. 41 if-table rows, only 3 hardware → filtering is essential. |
| S1 | Routes / neighbour table | ✅ PASS | 19 routes, 1 default; neighbour cache held only the gateway with a MAC → passive neighbour cache alone is a poor inventory. |
| S2 | SSID without location (WinRT) | ✅ PASS | `GetConnectedSsid` works; capability status = `UserPromptRequired`. |
| S2 | WlanQueryInterface current_connection / RSSI / channel | ✅ PASS (unexpected) | Worked even though `wiFiControl` reports `UserPromptRequired` — BSSID, signal quality, rx/tx rate (866.7 Mb/s), RSSI −45 dBm, channel 153. Gating may depend on the "let desktop apps access location" toggle; re-test on other machines. Design still treats it as optional. |
| S2 | BSS list + beacon IE parsing | ✅ PASS | Only 1 cached BSS entry (no scan triggered). **BSS Load parsed: 6 stations, 6% utilization**; vendor OUIs visible. |
| S3 | Unprivileged ICMP traceroute | ✅ PASS | 9 hops to 8.8.8.8, one anonymous hop. Hop 2–3 in **10.0.0.0/8** and hop 5 in **198.18.0.0/15** → ISP uses private/benchmark space internally; candidate CGNAT/double-NAT evidence for M5 (needs public-IP comparison). |
| S3 | API RTT resolution | ⚠️ as predicted | `RoundTripTime` is integer **ms**; QPC wall-clock gives µs. Gateway RTT over Wi-Fi: min 1.3 ms, p50 2.9 ms, p90 5.0 ms → ms-scale Wi-Fi jitter. |
| S3 | Packet-size slope (serialization idea) | ❌ not measurable over Wi-Fi with user-space timing | min RTT 32 B → 1472 B: 1.51 → 1.85 ms, non-monotonic; noise ≫ µs signal. Confirms R2 must be attempted **wired** and/or with kernel timestamps. |
| S3 | IP Record-Route option | ✅ partial | Works to the gateway (unprivileged, via IcmpSendEcho2 options); dropped upstream (status 11002 to 8.8.8.8). Useful inside LANs/enterprises only. |
| S4 | ARP-population sweep (/24) | ✅ PASS | 5 hosts answered (gateway + 4 clients, 3 with **randomized MACs**) in 51 s at ≤50 starts/s, unprivileged. Cross-check: BSS Load says 6 stations (incl. us) → 5 others vs 4 found → 1 likely asleep/silent → validates beacon station count as an **unseen-device estimate**. Sweep time can be cut by more parallelism (most time = timeouts). |
| S5 | mDNS / SSDP / WS-Discovery multicast from ephemeral port | ❌ 0 replies | Firewall profile allows unicast responses to multicast (default). |
| S5b | Unicast mDNS / SSDP / NBNS to each found host | ❌ 0 replies | UDP replies do reach the app (S7 DNS replies arrived) → devices on this network simply don't answer (phones asleep/no services; router has UPnP/mDNS off). Discovery must not depend on these protocols; they're enrichment where present. Re-test on a richer network (printers/TVs). |
| S6 | Passive broadcast/multicast census (Npcap 1.90, non-restricted) | ✅ capture works unelevated; ⚠️ little to hear | 60 s on home Wi-Fi: 37.8k frames, almost all own traffic; only **2 foreign MACs** (router + 1 randomized), **0 ARP requests from other hosts**, 1 SSDP, 5 ICMPv6 ND/MLD, 5 DNS. AP forwards little broadcast → passive discovery is weak here; active discovery (S4/Phase 3) is the workhorse. 32k "unparsed" = own frames truncated by snaplen 256 failing strict parsing → use etherparse lax slicing in Phase 7. |
| S7 | Interface timestamp capabilities | ❌ | `GetInterface{Supported,Active}TimestampCapabilities` → error 23 → Realtek Wi-Fi driver doesn't support NDIS timestamping. |
| S7 | Winsock RX timestamps (SIO_TIMESTAMPING) | ❌ effectively | ioctl accepted, control message delivered, but timestamp value = **0** (no driver support). Fallback for R1: Npcap host high-precision timestamps (test in S6), or a wired NIC that supports timestamping. |
| — | WlanConnect desired-BSSID pinning | ⏳ not run | Single AP at home → not testable here anyway; needs a multi-AP network. |

## Corrections to research notes
- **`pcap` crate does link `wpcap.lib` at build time** (LNK1181 without it). The claim of runtime-only loading was wrong. Builds need the **Npcap SDK** (`Lib/x64` on `LIB`; installed at `C:\Users\Rajkumar\code\tools\npcap-sdk`). Production option: load `wpcap.dll` dynamically ourselves (`libloading`) so the binary starts without Npcap and without the SDK — decide in Phase 7 (ADR).
- WLAN current-connection opcodes worked without explicit location consent on this machine (see S2).

## Decisions taken from Phase 0
1. Discovery core = ARP-population sweep + neighbour cache + ICMP/TCP; mDNS/SSDP/WSD/NBNS are enrichment.
2. BSS Load station count becomes a first-class "expected device count" signal for unseen-device estimates (home networks with a single AP).
3. Precision-timing research (R1/R2) moves to wired Ethernet and Npcap timestamps; not on the MVP path.
4. Traceroute evidence of private/benchmark ranges upstream feeds the NAT-tier logic (confirm with STUN/HTTPS public IP in Phase 5).

## Phase 5 live run (2026-12-05, external lookups enabled by the user)
| Check | Result |
|---|---|
| ASN database | iptoasn ip2asn-v4 downloaded and loaded: 459,655 ranges (~25 s). |
| Full analysis | Traceroute ×2 → STUN → UPnP → DNS → ASN → NAT in ~13 s. |
| STUN public IP | [redacted public IP], in a regional Indian ISP's AS (no UPnP IGD answer from the router). |
| Traceroutes | Both reached their targets (8.8.8.8 in 9 hops, 1.1.1.1 in 5). Hops after the gateway: 10.x.x, 10.127.x, an anonymous hop, 198.18/15 benchmark range, then public. |
| DNS | Configured resolver = gateway; Google and Akamai agree on the ISP resolver's egress. A direct query to 8.8.8.8 was answered by Google itself → **no interception**. |
| NAT verdict | First rule gave double NAT 0.6 (single 3 ms cut-off; hop 2 was +2.4 ms over Wi-Fi). Revised to weigh independent signs (two private /16s and benchmark hops → carrier; <1.5 ms delta, a single private hop and 192.168/16 → home; a tie → inconclusive). Result: **CGNAT, medium (0.6)**, with double NAT kept as an alternative. |
| Map | Gateway → hop chain → Internet with `next_hop_observed` edges; 14 nodes / 17 edges. |

## Phase 6 live run (2026-12-05, plan v1.1)
| Check | Result |
|---|---|
| Wi-Fi survey | 13 BSSes (2.4 + 5 GHz) in 3.6 s, location consent not needed. The home AP's 5 GHz and 2.4 GHz radios were grouped as one physical AP (BSSIDs differ in the last nibble), so the 2.4 GHz current channel is known without being connected on it. |
| Channel advice | 5 GHz: 153 → 165 (one weak neighbour on 153 at −85 dBm). 2.4 GHz: 1 → 11. |
| Wi-Fi findings | Own AP only: TKIP still allowed (medium), WPS on (low), no PMF (info), on both radios. **Change after live run:** neighbours' weak networks (8 of 13 still offer TKIP) were first raised as findings. They are now shown in the survey table only; findings are about the owner's network. |
| Discovery (probe tier) | 6 hosts, 642 probes. Coverage: local subnet *visible* (matches AP BSS Load count). |
| Fingerprinting | Gateway → router 0.95 (OUI vendor from the IEEE registry, 40,633 entries). Android phone → 0.68 (name). Three randomized-MAC devices with ICMP only → **Unknown** (best guess phone 0.33); an Intel-OUI device without ICMP reply → Unknown (computer 0.41). As designed, it abstains rather than guessing (ADR 0006). |
| Security check | 3 services on the router in < 1 s at ≤ 10 pps. FTP open (medium). Admin UI over plain HTTP via a 302 → /admin/login.asp (low). HTTPS handshake fails: the router's old TLS stack (Boa 0.93) offers nothing rustls supports, so its certificate is a **coverage gap**, not a finding. |
| Kill switch | Also cancels running security checks. |

## Phase 7 live run (2026-12-05, Wi-Fi client only; no wired/mirror port available)
| Check | Result |
|---|---|
| Npcap loading | wpcap.dll loaded at runtime from `System32\Npcap` (absolute path, no SDK at build time). Version "Npcap 1.90 (libpcap 1.10.7)". Non-promiscuous, snaplen 2048. |
| Consent gate | `POST /capture/start` → 403 `capture-consent-required` until the user's `passive_capture` setting is on. |
| Volume | 2.5 min: 93,585 packets / 112.6 MB, **0 dropped**. Summary query over 5 windows: 102 ms. |
| Bands | own unicast 93,570 (99.98 %); broadcast/multicast 15; other clients' unicast **0**, as ADR 0006 predicted for a Wi-Fi station. |
| Per-app | Joined by (proto, local port) from the OS table: 76/105 top flows attributed. Steam download (≈114 MB from Fastly/Amazon CDN/Valve), browser, Claude, OneDrive. The rest are closed sockets, IPv6 or UDP without an owner row. |
| DNS | 31 plaintext lookups in 2.5 min, 4–5 ms latency, names joined to remotes (e.g. Steam CDN hostnames). DoH/DoT invisible by design. |
| Broadcast census | Very quiet: in 30 min only 2 senders (DHCPv6), a handful of ARP/IGMP frames, and no mDNS/SSDP heard. The AP forwards little multicast. Passive discovery on this network adds almost nothing beyond active discovery. |
| Reconciliation | OS → capture: 81–90 %. All misses are idle long-lived sockets (push/telemetry channels) that sent no packet during the capture, so the original "within 5 %" criterion compares against connections that are invisible by definition. **Acceptance restated** (plan v1.1): every captured TCP flow whose socket is open is attributable, and misses are listed with the idle-socket explanation. |
| Stop / final flush | Stop in 175 ms; the partial last window is stored. |
| Payload | None stored: the parser output has no payload field (tested with planted markers). |

## Phase 8 lab results (2026-12-05, synthetic: success here does not demonstrate real-world reconstruction)
| Check | Result |
|---|---|
| Reproducibility | Same manifest and seed ⇒ identical `output_hash`: re-run in the server, the CLI vs the server, and the discovery experiment that replays through the real store into a separate lab database. Dataset export is byte-identical. Own xoshiro256** RNG and a simulated clock; no wall time or OS randomness enters a run. |
| Graph validation | nc-graph articulation points (Tarjan) vs brute-force removal on ER/BA/WS/SBM, 5×150 nodes each: **3,000/3,000 nodes agree**. |
| NAT calibration v1.1 rules | 4,800 runs (6 scenarios × 4 jitter profiles × 200). Committed accuracy 77.1 %. **HIGH 0.85 was over-confident: 65.5 % observed.** Cause: "UPnP private WAN ⇒ double NAT" is always wrong for CGNAT on RFC 1918 / 198.18. The "private ISP hops ⇒ CGNAT" rule was 0 % on an ISP that only numbers its routers privately (308 cases). LOW 0.3 was never used for a committed verdict. |
| NAT rules v0.2.0 (applied) | Changes: the UPnP-private branch weighs path signs; the STUN mapping (port preservation, EIM/EDM, pooling) separates CGNAT from "ISP routers privately numbered" (otherwise inconclusive). Results: committed accuracy **91.7 %**, HIGH **99.3 %**, MEDIUM **87.0 %**, single-NAT-with-private-ISP 46 % → 75 %. Cost: abstention 14 % → 21 %. The tiers are now under-confident in simulation. They are **not** raised: base rates are assumptions, and raising them needs real-network validation (plan R5). |
| Fingerprinting | 60 simulated homes, 1,148 devices. Committed precision **0.99**, coverage 0.44, macro-F1 0.58. Phones 87 % "unknown" (randomized MAC, no ports), matching the live network. Under-confident (ECE 0.27): the abstention threshold costs coverage, not correctness. |
| Discovery replay | Recall: clean 0.97, sleepy 0.68, multicast filtered 0.98, client isolation 0.06 (only the gateway, as designed), lossy + Public profile 0.92. Identity pairwise/B-cubed F1 = 1.00 (no MAC rotation inside a 15-min scan). Every graph edge carries evidence. **Open:** 0.9–2.1 % "phantom" devices under loss/Public profile. They carry MACs the truth does not own; to investigate. |

## Creative-technique spikes (2026-12-05, `spikes2/`; details in `spikes2/results/`)
| # | Idea | Verdict | Key evidence |
|---|---|---|---|
| X1 | Router DNS cache (RD=0) as a household activity sensor | **FAILS** | The router forwards RD=0 to the ISP's shared resolver: the cache seen is ISP-wide, not this household's. RD=1 timing is too noisy and self-polluting. |
| X2 | NAT port allocation as an "odometer" of household connections | **FAILS** (new CGNAT fingerprint) | Random ports within a fixed ≈445-port block per subscriber; a 50-connection event was lost in ±230 noise. ⇒ Port-block allocation is a CGNAT signature, and ≈145 subscribers share a public IP (upper estimate). The public IP rotated between sessions. |
| X3 | Bufferbloat as a household traffic sensor | **WORKS for link-saturating traffic** | ISP-hop − gateway delay: baseline 0.47 ms; a 90 Mbit/s download peaked at 9 ms; a multi-connection update reached ~500 ms. A 2 ms floor + 3×MAD rule gave 0 false alarms in ~15 quiet min. Needs a 10–30 min baseline and this computer's own byte counters subtracted. |
| X4 | Beacon TIM bitmap via the Windows WLAN API | **WORKS** (driver-dependent) | The connected BSS's entry is the live beacon (median age 1 ms): TIM in 120/120 samples. 4 distinct AIDs = the AP's station count. Sleeping stations with buffered traffic are visible without monitor mode. |
| X5 | BSS Load station count tracks joins/leaves | **WORKS for timing** (1 owner-confirmed event) | 4 → 3 at 22:26:40; the owner confirmed an Android phone left at that time. Randomized MAC, never probed, invisible to the neighbour table. A 12 h passive watcher + capture is logging arrivals. Identity linking across MAC rotation is still partial. |

Productize in Phase 9: X4 + X5 (presence/count of *all* associated devices, incl. phones), X3 (household load events), the X2 port-block CGNAT evidence rule and the subscriber-sharing estimate. Drop X1 (at most an opt-in "resolver leaks cache state" note).

Open caveat: DNS "suspected interception" can be a false alarm when the home router simply forwards to Google Public DNS (same egress). Check the egress ASN (AS15169) before raising it.

## Phase 9a: presence, device count, load, port block (2026-12-06; live on the owner's network + lab)

**Live run:** the monitor ran with passive capture on. This is a short window, not a validation.

| Signal | Result |
|---|---|
| Radio reader (connected AP, every 2 s, no scan) | Beacon TIM present in 60/60 samples; BSS Load present; entry age 4–86 ms. AP reports **5 stations**, up from 3 the previous night, so the roommate is probably back. TIM AIDs seen: {1, 2, 4}. |
| Device count | 5 associated (Observed), 1 other device seen in 15 min, **≈3 Wi-Fi stations silent to every probe and to passive listening** (Inferred). |
| Port-block CGNAT evidence (`nat-tiers` 0.2.1) | 16 fresh sockets mapped to public ports 57547–57973 on one public IP: random within a **~483-port block**, so **≤ ~133 subscribers per public IP**. Consistent with spike X2 (~445). NAT verdict stays CGNAT MEDIUM 0.6. |
| Load sensor | Tonight's quiet queue level is 1.3–1.75 ms (p95 3.1 ms), higher than the spike's 0.5 ms. `load-queue` 0.1.0 used a p10 baseline, which came out at 0.08 ms, so it **false-alarmed on a 3 ms blip**. 0.2.0 uses a median baseline and requires 5 s; a regression test replays this profile and stays quiet. The first-hop discovery probe sometimes goes unanswered, so the server now retries 3 times, then falls back to the last traceroute's hop. |

**Lab** (`presence-household` / `presence-noisy`, 20 homes × 24 h, 2 s reads; noise includes count glitches, probe-response entries, stale or missing BSS Load, AID reuse, and 3–12 s transient associations).

| Metric | 0.1.0 household | **0.2.0 household** | 0.1.0 noisy | **0.2.0 noisy** |
|---|---|---|---|---|
| Join precision / recall | 0.84 / 1.00 | **0.95 / 0.98** | 0.31 / 0.995 | **0.78 / 0.97** |
| Leave precision / recall | 0.84 / 1.00 | **0.95 / 0.98** | 0.31 / 0.997 | **0.77 / 0.97** |
| Rejoin precision / recall | 0.93 / 1.00 | **0.97 / 0.94** | 0.30 / 0.96 | **0.89 / 0.91** |
| False events per day | 6.05 | **1.55** | 129.8 | **16.9** |
| Median detection latency | 3.0 s | 13.0 s (12 s hold) | 4.5 s | 14.4 s |
| Attribution accuracy / coverage | 0.90 / 0.65 | 0.90 / 0.65 | 0.68 / 0.60 | 0.69 / 0.59 |
| Calibration error (ECE) | 0.215 | **0.111** | 0.529 | **0.125** |
| Device-count 90 % interval coverage | 0.82 | 1.00 (too wide) | 0.72 | 1.00 (too wide) |
| Join AID-hint recall | 0.20 | 0.20 | 0.17 | 0.17 |

Changes in 0.2.0, from the lab:
- **Hold:** nearly all false events were short up/down pairs (failed logins, roaming bounces). A confirmed change is now held for 12 s and dropped if the count returns.
- **Confidence:** base confidence lowered from 0.9 to 0.7; a single supporting sighting raises it (×1.25), several candidates lower it (×0.9).
- **Device-count bound:** the upper end of the range now adds the AP count, devices seen and the Chao1 hidden estimate. Wired and Wi-Fi devices add up; the old max-based bound always fell below the truth.
- **AID bug fix:** a reused AID that reappears after the hint window counts as new.

**Open:**
- **Count interval now over-covers.** Narrow it once wired/Wi-Fi classification exists (Phase 9b).
- **AID hint recall is 0.2.** Fill `aids_added` for up to ~60 s after a join.
- **Several-candidate attributions are weak.** Prefer DHCP sightings and add a margin rule.
- **Chao1 is not fed by the server.** It gets no real sweep rounds yet.
- **Arrival validation.** Validate arrivals against an owner-confirmed return.

## Phase 9b: inference v1 (2026-12-06; lab + first live run)

**Lab** (all simulated: the simulators are our own models, so validate against real captures):

| Workstream | Result | Plan gate |
|---|---|---|
| **Wired vs wireless** (`medium-rtt` 0.1.0, interleaved gateway/device echoes) | `medium-home` committed accuracy **0.983**, coverage 0.76, ECE 0.027; `medium-busy` 0.972 / 0.69. No Wi-Fi device was committed as wired. Main failure: wired devices behind a mesh satellite with wireless backhaul (16 %). RTT alone can't detect that hop. | n/a |
| **Identity linking** (`identity-fs` 0.1.0, Fellegi–Sunter + EM) | Pairwise F1 **0.736** on rotation, 0.423 on hard. Precision 0.99 / 0.93, recall 0.59 / 0.27. Pairs that share a distinctive name: recall 0.91–0.97. Unnamed Android phones: 0.07–0.18. | **F1 ≥ 0.9 NOT met.** Needs behavioural fields (arrival patterns, probe-request/IE fingerprints). The current preset is harsher than today's OS defaults. |
| **Topology hypotheses** (`hypotheses-home` 0.1.0, 4 upstream × 6 LAN shapes) | Top-3 coverage **0.81** (home) / 0.61 (hard); top-1 0.58 / 0.38; ECE over all 24 hypotheses 0.006. Weakest case: single NAT with a privately numbered ISP (looks like CGNAT). | n/a (top-k tracked) |
| **EIG recommendations** (`eig-greedy` 0.1.0) | Gain per cost: cost **−59 %** vs round-robin, probes −29 %. Gain per probe: probes **−64 %**. The lab samples outcomes from the engine's own likelihood tables, so it validates the policy, not the outcome models. | **≥ 30 % fewer probes: met with the gain-per-probe ranking.** The server ranks by gain per cost, which saves 59 % of cost. |
| **Unseen-count 90 % interval** (presence 0.3.0: Chao2, log-normal) | Coverage **0.885** (household) / **0.908** (noisy). Before: 0.82 (max-based) → 1.00 (sum-based). Intervals are wide (~4 devices). | **85–95 % met** |
| **AP attachment** | Implemented: radios grouped into physical APs, BSS Load summed. | **Real gate (multi-AP network) not run:** only one AP is available. |

**First live run** (`POST /inference/run`, owner network). The probe authorization had expired, so RTT profiles were skipped.
- **Hypotheses:** top is **CGNAT · one router-AP, all clients on Wi-Fi (p = 0.64)**, then CGNAT · router-AP + wired devices (0.17), then single NAT with a privately numbered ISP (0.05). Entropy 1.92 bits.
- **Equivalence notes:**
  - switch vs router LAN ports;
  - where silent devices attach;
  - single-NAT-private-ISP vs double NAT;
  - extra AP vs repeater.
- **Unseen devices:**
  - 4 stations associated, 1 other device seen in 15 min, so **≈2 silent Wi-Fi stations**.
  - Chao2 over 2 real discovery runs: 6 devices seen, all in both runs, so ≈0 missed by every sweep.
- **Attachment:** single AP, so location is unknown.
- **Recommendations:** the largest gains need the owner: the router's attached-devices list (0.54 bits) and checking cables (0.50 bits). The cheapest is a Wi-Fi rescan, which is low value from the same spot.
- **Identity:** no link proposals; there is not enough rotation history yet.

**Open:**
- Re-run with a valid probe authorization to get live wired/wireless estimates.
- Add behavioural identity fields.
- Penalise repeated Wi-Fi scans from the same spot in EIG.
- Measure attachment accuracy on a multi-AP network.
- Decide the EIG gate metric (cost vs probes).

## Phase 10: time series, change detection, history, prediction (2026-12-06; lab + live)

**Lab** (all simulated):

| Workstream | Result | Plan gate |
|---|---|---|
| **Change detection, `changepoint-home`** (20 networks × 3 days; CUSUM + Beta-Binomial, BOCPD for change time and confidence; context suppression for roaming, own traffic and warm-up) | Recall **0.98**, median delay **4 min** (p90 4–9), false alarms **0.48/day/network** (worst network 1.0). Per series: hop loss 3 min / 0.13 per day, queue 4 min / 0.17, rtt 4 min / 0.17, stations 4 min / 0.02. Context suppression correct for 213/213 roam and own-traffic changes. Confidence ECE 0.08. | **Met** (< 5 min, < 1/day) |
| **Change detection, `changepoint-noisy`** (noise ×2, 4 % spikes, 12 transients/day) | Median delay 4 min, but **1.67 false alarms/day**. Queue/RTT recall drops to 0.57 / 0.43 (shifts under 2σ of the noise). Most false alarms are bursts of 4 min or more that revert, giving an up/down pair. | Not met on the deliberately harsh preset |
| **Forecasts, `forecast-weekly`** (hour-of-week quantiles vs seasonal-naive, last 14 days) | Skill vs seasonal-naive 0.13 (stable) / 0.23 (regime shift) / 0.47 (no season); p10–p90 coverage 0.80 / 0.79 / 0.52. With only 10 days of history: 720/720 hidden, as required. The one-week backtest behind the hide rule is noisy: 21 of 31 hidden stable origins would have won. | Hide rule works; the real-data gate needs ≥ 2 weeks of live data |
| **Structural prediction** (`structural-predict` 0.1.0) and **session compare** (`history-diff` 0.1.0) | 11 unit tests; predictions scored by Brier against a uniform baseline. | n/a |

**Live** (owner network, about 3.5 h of per-minute data since 2026-12-05 19:55Z):
- **Series:** 5 per-minute series, about 211 points each (queue, hop loss, stations, utilisation, own bytes).
- **Change events (5):**
  - **Shown:** radio utilisation dropped 5.9 → 0.7 % at 22:03Z.
  - **Suppressed for own traffic:** the queue and own-bytes drops at 22:03–22:04Z, when this laptop's download ended.
  - **Suppressed during warm-up:** stations 5 → 4 at 20:29Z (the presence Leave seen at the time) and a queue rise at 20:14Z.
- **Device appearances:** 6 events, from the first discovery.
- **Alert budget:** 5/day, 0 used today.
- **Structural predictions (4, stored and waiting to be scored):**
  - DHCP pool ≈ .20–.49 (p = 0.86, against a uniform 0.12);
  - no new device outside the pool within 7 days (p = 0.03);
  - the next new device is a phone (32 %);
  - the next IP falls in the free pool addresses.
- **Temporal forecasts:** hidden, with 0.5 days of history so far.

**Gaps:**
- The noisy preset's false-alarm rate is too high: two-sided burst pairs need a revert check.
- The forecast gate can only be judged after 14 days of live data.
- The alert budget of 5/day may hide real changes on busy networks (the lab used 10/day).

## Phase 12 R1: timing substrate (2026-12-06)

Details: `spikes2/results/r1_timing.md`. Tool: `spikes2/src/bin/r1_timing.rs`. Raw data: `spikes2/results/r1_raw/`, `spikes2/results/r1_timing.json`.

**Method:**
- Clocks: QPC and precise-system-time resolution, read cost, and back-to-back jitter.
- Capabilities: `GetInterface*TimestampCapabilities` per adapter. Npcap: `pcap_list_tstamp_types` and `pcap_set_tstamp_precision(NANO)`.
- SIO_TIMESTAMPING: tried on UDP sockets, as a loopback echo and as Wi-Fi TX to the gateway's udp/9.
- RTT: ICMP echo to 127.0.0.1 and to the default gateway only, interleaved 64 B / 1,400 B, ≤ 20/s, in 50-probe-per-size batches. Each probe was timed three ways on the same packet:
  - IcmpSendEcho2's ms RTT;
  - QPC around the call;
  - Npcap request→reply timestamps (BPF `icmp and host <target>`, snaplen 128, own probes only).
- Probe totals: 1,440 to the gateway; 1,000 on loopback.
- Setup: Wi-Fi only (RTL8852BE, 866.7 Mbit/s link), unelevated.

| Quantity | Result |
|---|---|
| QPC | 10 MHz → **100 ns** tick, 25 ns per read; GetSystemTimePreciseAsFileTime also 100 ns |
| Npcap tstamp types | `host` (default), `host_hiprec_unsynced`, `host_lowprec`. **No adapter (hardware) type.** Nano precision accepted. Packet timestamps on a **100 ns** grid (`host_lowprec` ≈ 1 ms: unusable) |
| SIO_TIMESTAMPING | **Unsupported.** Wi-Fi capability query rc 23, GbE rc 50 (not supported). The ioctl is accepted, but RX `SO_TIMESTAMP` is always 0 and `SO_TIMESTAMP_ID` gives WSAEINVAL, so no TX timestamps |
| IcmpSendEcho2 RTT | 1 ms resolution (loopback always 0): useless for µs work |
| Loopback, Npcap RTT 64 B | min 45.5, p1 52, p5 70, p50 82, p95 108 µs; batch-min SD **9.7 µs** |
| Loopback, QPC around API | min 202, p50 502, p95 2,234 µs; batch-min SD 78 µs |
| Gateway, Npcap RTT 64 B | min 1,021, p1 1,214, p5 1,571, p50 2,869, p95 7,912 µs; batch-min SD **185 µs** (range 552 µs over 12 batches) |
| Gateway, Npcap RTT 1,400 B | min 1,050, p1 1,434, p5 1,736, p50 3,368, p95 8,527 µs; batch-min SD 170 µs |
| Gateway, QPC around API 64 B | min 1,347, p50 3,401, p95 9,142 µs (≈ 270–430 µs host-API overhead over Npcap) |
| Size slope, gateway (Npcap) | pooled Δmin +28.6 µs (21 ns/B RTT; ≈ 25 µs expected for airtime at 866 Mbit/s), but per-batch Δmin SD **221 µs**, median Δ +500 µs. Δ-of-mins SD 283 / 161 / **90 µs** at 50 / 200 / 400 probes per size |
| Size slope, loopback (Npcap) | Δmin +3.6 µs; per-batch Δmin SD 8 µs; Δ-of-mins SD ≈ 7–12 µs at 25–200 per size |

**R1 gate ("µs-level floor achievable"):**
- **Met for the timestamp substrate on the host:** 100 ns Npcap/QPC timestamps and a host-only noise floor of ≈ 5–10 µs.
- **Not met on Wi-Fi:** a floor of ≈ 100–200 µs per batch minimum, drifting about 500 µs within a minute.

**R2 on Wi-Fi: NO-GO.**
- One hidden 1 Gb/s switch adds ≈ 22.5 µs RTT for 64→1,472 B, so resolving it needs a Δ-of-mins SD of ≈ 7.5 µs.
- With 800 probes (400/size) we got 90 µs: 12× too large.
- Extrapolation gives ≈ 10⁴ probes (optimistic 1/k scaling) to ≈ 10⁵ probes (1/√k), against the gate of < 2,000.
- The non-stationary floor means even that may not converge.
- Wi-Fi contention, power-save and aggregation scheduling dominate, and the Wi-Fi slope term cannot be cancelled to µs accuracy by gateway differencing.

**Wired: unmeasurable here** (no cable or port; the GbE NIC reports no timestamp capability).
- The loopback-Npcap floor suggests that over a wired port with Npcap `host` timestamps the host adds only ≈ 7–12 µs of Δ-of-mins SD.
- On that basis, R2's 22.5 µs step is plausibly resolvable in a few hundred probes per size.
- NIC interrupt moderation (20–200 µs) is the unmeasured risk: disable it or verify that the minimum survives.

**Decisions:**
- R2 continues only as a wired-port lab experiment, with Npcap timestamps (never IcmpSendEcho2 or QPC around the API).
- R3 (LLDP/BPDU) does not depend on timing and is unaffected.
- The simulator's Wi-Fi RTT noise model gets: min ≈ 1.0 ms, p50 ≈ 3 ms, p95 ≈ 8 ms, min-of-50 SD ≈ 180 µs, slow floor drift ≈ ±250 µs per minute.

## Phase 12 R6: tree inference from shared-path metrics (2026-12-06)

Details: `spikes2/results/r6_tree.md`. Tool: `spikes2/src/bin/r6_tree.rs` (purely synthetic, sends no traffic, 218 s, deterministic seeds). Sweep data: `spikes2/results/r6_tree.json`; full tables: `spikes2/results/r6_tree_stdout.md`.

**Method:**
- Simulator: 32 random home/SOHO L2 trees (24 eval + 8 for threshold calibration), 6–30 devices.
  - Topology: AP radio, mesh satellites with wireless backhaul, cascaded 1 G / 100 M switches.
  - Queueing: per-direction fluid queues with burst cross-traffic (idle / low / med / high), tail-drop loss.
  - Wireless: client access delay and power save.
  - Observer access noise: drawn from R1's measured Npcap RTT samples (loopback, wired = loopback + assumed NIC moderation, R1 Wi-Fi, Wi-Fi × 3), with a swept fraction ρ ∈ {0, 0.5, 0.9} common to one back-to-back burst.
- Measurements at ≤ 20 pps:
  - back-to-back stripes (gateway + all devices), giving delay covariance (raw and gateway-differenced) and loss correlation;
  - sandwich probes (64 / 1,500 / 64 B) per pair, giving dispersion.
  - n = 100 to 5,000 samples per pair.
- Algorithms:
  - Rooted Neighbor-Joining with threshold (Ni et al. 2011);
  - binary average-linkage ALT/DBT with edge pruning (Duffield et al.).
  - Both use per-pair z-tests, κ chosen on the calibration trees.
- Scoring:
  - normalised RF as in `nc-lab` `metrics/trees.rs`;
  - split recall and precision;
  - "same switch / same radio" pair F1.
  - Baselines: random binary tree and star.

| Observer noise | Traffic | Best metric | nRF @1k / 5k samples per pair (star 0.126) | Split recall @5k | Probes / time @ 20 pps (N≈16.5) |
|---|---|---|---|---|---|
| R1 Wi-Fi, ρ 0.5 | idle | any | 0.126 / 0.126 (no signal) | 0.04 | – |
| R1 Wi-Fi, ρ 0.5 | med | cov_gw | 0.124 / 0.130 | 0.13 | 87.5 k / 1.2 h |
| R1 Wi-Fi, ρ 0.9 | med | cov_gw | 0.122 / 0.120 | 0.27 | 87.5 k / 1.2 h |
| R1 Wi-Fi, ρ 0.5 | high | cov_gw (ALT) | 0.107 / 0.105 | 0.28 | 87.5 k / 1.2 h |
| R1 Wi-Fi, ρ 0.5 | any | sandwich | ≈ 0.126 / 0.118–0.13 | 0.05–0.10 | 2.3 M / 32 h |
| R1 Wi-Fi, ρ 0.5 | med / high | loss (congestion drops) | 0.110 / 0.102; 0.085 / 0.085 | 0.22 / 0.40 | 87.5 k / 1.2 h |
| wired (Npcap) | idle | sandwich (ALT) | 0.074 / **0.053** | 0.51 (precision 1.0) | 0.46 M / 6.4 h @1k |
| wired (Npcap) | med | cov_gw (ALT) / sandwich (ALT) | 0.126 / 0.079; 0.075 / 0.064 | 0.48; 0.49 | 1.2 h; 6.4–32 h |
| noise-free oracle | – | cov / sandwich | 0.068–0.077 / 0.058 | – | – |

- Probes needed per true hidden edge at z = 3 (median), from R1 Wi-Fi:
  - covariance: 1.2·10⁷ stripes ≈ 3,300 h at medium load; ∞ when idle, since 56 % of edges carry no queueing signal;
  - sandwich: 6.6·10⁵ per pair ≈ 7,900 h.
- From a wired port, sandwich needs ≈ 1.5·10³ per pair, ≈ 14 h for all pairs without adaptive selection.

**R6 gate (beats random-tree baseline at realistic noise): literally met, substantively NO-GO on Wi-Fi.**
- **The literal gate is vacuous.** Every method beats the random binary tree (nRF 0.619) on 24/24 trees, but so does the trivial star tree (0.126): home trees are shallow, with on average 3.3 hidden splits.
- **Judged against the star at R1 Wi-Fi noise and realistic ρ = 0.5, covariance and sandwich do not help.**
  - Medium traffic: Δ nRF +0.004 ± 0.004 at 5,000 stripes.
  - Idle: nothing.
  - High load: only marginal (−0.02).
- **Why:** the observer's own access noise is shared by every pair and so adds only a constant to all covariances, which is no bias. But it sets the estimator's per-sample SD at ≈ σ_wifi² ≈ 10⁷ µs², against ≈ 10⁴ µs² of shared queueing variance on a loaded gigabit switch link.
  - Gateway differencing removes only the truly common part: no gain at ρ = 0.5, about 3× at ρ = 0.9, which is still far short.
  - Sandwich spacing (≈ 11.5 µs per shared gigabit hop) sits under ≈ 2 ms of independent per-reply noise, the same failure as R2 on Wi-Fi.
- **Loss correlation** helps only where internal links drop percent-level traffic under congestion, which is unusual at home. We do not count it as a product signal.
- **Wired observer:** a conditional GO for sandwich + ALT, pending a lab test. It works even on idle networks: 0 losses vs the star on 24 trees, same-parent F1 0.81 vs 0.48, SOHO recall 0.73. But it costs about 3·N(N−1)/2 × 1,000 packets (6 h at N = 16).

**Decisions:**
- No shared-path probing for the Wi-Fi observer. The R6 Wi-Fi result is final unless R1-style measurement shows ρ ≫ 0.9; even ρ = 0.9 does not pass.
- Conditional GO for wired: an opt-in "deep wired survey" (sandwich + ALT, κ ≈ 3–4) is worth a lab experiment once a wired port exists (same prerequisite as R2).
  - It would emit "likely same switch" pair hypotheses and a wired sub-tree as an extra "shared-path" likelihood term in `nc-engine` hypotheses (LAN shapes with a wired segment, switch membership).
  - Before it can ship:
    - R7 adaptive pair selection must cut the N² cost;
    - NIC interrupt moderation and switch cut-through must be checked, since both erase the µs signal.
- Simulator calibration: the wired/Wi-Fi noise profiles and the TXOP-serialisation / A-MPDU assumptions used here are recorded in `spikes2/results/r6_tree.md` §1.

## Phase 11: enterprise scale (2026-12-06; lab only)

**Shipped:**
- **Engine:** `nc-engine` l3 (traces, TraceNET boundary mode, point-to-point subnets, L3 graph with exact or sampled betweenness, what-if, site → subnet → host tree, the pipeline), alias (MIDAR-style IP-ID, /31 mates, names), hints (rDNS, PAC, AD), sampling (focus regions, empirical-Bayes block priors, job chaining at 4,096), and `nc-graph` `betweenness_sampled`.
- **Lab:** `nc-lab` routed-enterprise simulator plus the `L3Topology` experiment (presets `l3-enterprise-small`, `l3-enterprise-large`, `l3-hostile`).
- **API and UI:** `/enterprise` API and the Enterprise map screen.

**Safety:**
- Live runs need the owner's active Probe-tier authorization.
- Every target must lie inside its scope and inside RFC 1918 space; CGNAT, ISP and public ranges are refused even if authorized.
- Probes go through the authorization's rate limiter (≤ 50 pps) and a hard budget.

| Lab metric | small | large (30 sites, 5 regions) | hostile |
|---|---|---|---|
| **Subnet match** (exact CIDR) | **0.989** | **0.960** | 0.717 |
| Transit /31 recall | 0.66 | 0.84 | 0.28 |
| Alias precision / recall | 0.93 / 0.79 | 0.81 / 0.86 | 0.62 / 0.35 |
| Router / link recall (responsive) | 1.00 / 0.81 | 1.00 / 0.98 | 1.00 / 1.00 |
| Host recall | 0.88 | 0.64 | 0.67 |
| Live-host 90 % interval covers truth | 1.0 | 1.0 | 1.0 |
| Within budget | 1.0 | 1.0 | 1.0 |

The first integrated run scored **0.000** on every preset:
- the blind gateway round over 10/8 used about 95 % of the budget;
- the pivots were gateway addresses;
- TraceNET stopped at /26–/29 on sparse LANs.

Fixed with:
- a route survey (one trace per /16) and focus regions;
- empirical-Bayes priors;
- non-gateway pivots;
- TraceNET boundary mode (silence = no evidence; /24 convention unless contradicted).

**Gate status:**
- **Lab gate met:** ≥ 80 % subnet match on small and large, and the budget is respected.
- **The plan's real gate is not run:** ≥ 80 % against IT documentation on an authorized enterprise network, plus IT sign-off. That needs an enterprise network.
- **Live check:** POST /enterprise/run on the home network is refused (403) because there is no active authorization.

**Weaknesses:**
- **Hostile preset:** sites behind anonymous distribution routers are missed.
- **Alias precision:** drops with stale PTR names, because a single name match can merge across sites.
- **Unusual LAN sizes:** the /24 convention gets only ±1 matches on /23 or /25 LANs.
- **Live IP-ID aliasing:** unavailable, because IcmpSendEcho2 hides IP-IDs.
- **PAC and AD hints:** parsed, but not gathered live yet.

## Phase 12 R8 (lab): IP-ID activity and clock-skew identity (2026-12-06)

Details: `spikes2/results/r8_skew.md`. Tool: `spikes2/src/bin/r8_skew.rs` (purely synthetic, sends no traffic, 33 s, deterministic seeds, `--quick` ≈ 10 s). Data: `spikes2/results/r8_skew.json`; full tables: `spikes2/results/r8_skew_stdout.md`. Observer noise: R1's measured Wi-Fi RTT samples (one-way = ½ excess + 500 µs + OU floor drift σ 150 µs) and 100 ns host timestamps.

**Method A (clock skew):**
- **Devices:** 120 simulated devices × 3 days.
  - Crystal skew N(0, 20 ppm); temperature coefficient |kT| U(0.1, 1) ppm/°C.
  - Diurnal temperature plus heating episodes (phones +3–10 °C).
- **Five clock disciplines:**
  - raw crystal;
  - NTP frequency-disciplined (modern Linux TCP timestamps / chrony hosts);
  - SNTP step every 1 h or 24 h;
  - SNTP slew every 1 h.
- **Remote clock rates:** 10 / 100 / 1000 Hz (ICMP timestamp = 1 kHz). Probe rates 1 / 0.1 / 1/60 pps; windows 10 min – 24 h.
- **Estimators:** Kohno LP upper bound (exact upper-hull solution), least squares, and segmented LP (step/slew detection on block maxima).
- **Metrics:**
  - error vs the true window skew;
  - same-device day-to-day |Δŝ|;
  - identity gain β (slope of ŝ on the crystal skew);
  - AUC same vs different device (same model σ_dev = 3 ppm);
  - Fellegi–Sunter m/u bins and F1 on a linker model calibrated to Phase 9b (P 0.99 / R 0.59 → F1 0.734).

**Method B (IP-ID):**
- **Counter types:** global (lwIP), global-non-DF (FreeBSD), per-destination (Windows ≥ 8), Linux hashed buckets with random jiffies increments (HZ 100–1000), random (XNU), zero.
- **Population:** 106 devices × 24 h; six usage archetypes with idle/light/heavy states; IPv6 share 0–80 % in half the households.
- **Probing:** ICMP echo at 0.1–1 pps, 3 % loss.
- **Analysis:** counter classifier (with a KS uniformity test for Linux's random increments); naive, predictive and adaptive-rate unwrap; Spearman vs all packets sent; 3-state accuracy.

| Question | Result |
|---|---|
| Skew measurement error (raw clock, Wi-Fi) | 1 kHz, 1 pps: p90 **1.0 ppm @ 10 min, 0.16 @ 1 h, 0.21 @ 6 h**. 0.1 pps: 0.24 ppm @ 1 h. 10 Hz needs ≥ 1 h at 1 pps (0.38 ppm); at 0.1 pps × 10 min, p90 33 ppm. Wired: 0.08 ppm @ 10 min. LP beats LS on coarse clocks; LS fails on stepped clocks |
| Day-to-day stability (1 kHz, 1 pps, LP-seg) | Crystal-carrying clocks (raw / step / slew): p90 **2.2–2.9 ppm**, only **54–65 % within ±1 ppm** at 1–24 h. NTP frequency-disciplined: p90 0.3–1.4 ppm, but β = 0 |
| Driver | Temperature coefficient: p90 at 24 h is 0.91 ppm (92 % ≤ 1 ppm) for \|kT\| < 0.3, vs 2.58 ppm for \|kT\| > 0.7. An uncalibrated observer clock (0.5 ppm/day) adds ≈ +0.3–0.5 ppm, so the observer must self-calibrate against the router/NTP |
| NTP effects | Frequency discipline **removes identity** (β 0.00, AUC 0.52). Steps or slews corrupt LP/LS (error p50 14 ppm, β 0), but **segmented LP recovers the skew** (error 0.03 ppm, β 1.00) at 1 kHz; not at 10 Hz |
| Distinguishing power | Household mix AUC **0.93**; same model (σ_dev 3 ppm) **0.79–0.81**; σ_dev 1 ppm → 0.68, 10 ppm → 0.93 |
| F1 uplift (Phase 9b linker, 0.734) | Skew field worth ≤ ~3.3 bits. F1 **0.80** if every record had a skew; 0.77 at 50 %; **0.742–0.751** with realistic phone availability (0–25 %). NTP-disciplined clocks: +0.00 |
| IP-ID classification (30 min) | Correct ≥ 46/48 global and 23–24/24 Linux at every rate. 3/96 Linux cases mis-called global. Without the random-increment test, **every Linux/Android device would look like a busy global counter** (≈ HZ/2 pps) |
| IP-ID activity (true global, classified global) | Per-device Spearman median **0.98–0.99** (p10 0.78 @ 0.1 pps, 0.89–0.91 @ ≥ 0.2 pps); pooled 0.92–0.96; 3-state accuracy **0.92 @ 0.1 pps, 0.95 @ ≥ 0.2 pps** |
| Wrap (4–9 kpps bulk) | At 0.1 pps, ρ drops to 0.41 and predictive unwrap is harmful. **Adaptive probe rate** (halve the interval on steps > 16 k): error 0.000 at a mean 0.165 pps |
| Share of home devices with a usable global counter | **≈ 20 %** (11–29 %) of a 20-device home: 72 % cheap lwIP plugs/bulbs, plus some printers, consoles and appliances. Phones, Macs, Windows 10/11, TVs, speakers and routers: ≈ 0 (Linux hashed + random, XNU random/zero, Windows per-bucket; Mixon et al. 2024 taxonomy; Klein 2019; Salutari et al. 2018: 18 % global on Internet hosts) |

**R8 gate A (skew stable within ±1 ppm at ≤ 1 pps): NO-GO for the product use (phone identity).**
- **Measurement works:** ≤ 0.2 ppm at 1 h, 1 pps, 1 kHz, even on Wi-Fi.
- **The gate fails in our model** because the device's own temperature drift (~0.1–1 ppm/°C) moves the skew by 2–3 ppm between days.
- Whether real devices pass depends almost entirely on the unmeasured kT and thermal-history distribution. That is the assumption that matters, together with clock discipline.
- **NTP: frequency discipline matters, stepping doesn't.**
  - Frequency-disciplined clocks (modern Linux TCP timestamps via CLOCK_MONOTONIC; ntpd/chrony ICMP timestamps) carry no identity, even though they are "stable".
  - Stepped or slewed clocks keep the identity if fitted per segment.
- **It does not fix Phase 9b.** The failing class (unnamed rotating-MAC phones) mostly exposes no remote clock: no listening TCP port; iOS ICMP-timestamp behaviour unknown; Android only under the unverified hypothesis that it answers ICMP timestamp from a stepped realtime clock. The realistic uplift is +0.01 F1 (0.742–0.751). The ceiling with universal availability is 0.80, still below the 0.9 gate.

**R8 gate B (activity correlates with usage): GO on applicable devices, narrow scope.**
- Spearman ≫ 0.7 and 3-state accuracy 0.92–0.95 at 0.1–0.2 pps.
- But it applies to ≈ 1 in 5 home devices, mostly smart plugs/bulbs. Phones, PCs and TVs are out.

**Decisions:**
- **Do not add a skew field to `identity-fs` now.** Revisit only if a live test shows that Android phones answer ICMP timestamps from a stepped clock **and** that day-to-day |Δŝ| ≤ 1 ppm.
- **IP-ID:**
  - Keep `nc-engine` counter classification. It is already used for alias resolution; add the Linux random-increment (uniform over [0, Δt·HZ]) test before any activity use.
  - Activity inference is behaviour inference. Ship only as an **opt-in, owner-only, aggregated** coarse state (idle/light/heavy), or as an IoT health/anomaly signal: off by default, short retention, no per-person timelines.
  - Probe at ≤ 0.2 pps, adaptive up to 1 pps during bulk transfers.
- **Live 24 h validation (needs owner probe authorization, not granted):**
  - Devices: 1 chrony Linux host, the router, 1 lwIP/ESP device, 1 Android phone, 1 iPhone, a printer.
  - Clock skew: ICMP timestamp, plus TCP SYN to already-open ports, at 1 pps for 24 h, then 0.1 pps for 3 days (≈ 86 k probes per device per day at 1 pps). The observer stays plugged in and self-calibrates against the router/NTP.
  - IP-ID: ICMP echo at 0.2 pps for 24 h, with a usage diary on 2–3 global-counter devices.
  - Measure: real kT/thermal effects on day-to-day |Δŝ|, Android skew across MAC rotation, classifier accuracy on real stacks, and the false-global rate.

## Phase 12 (optional): walk survey (2026-12-06; lab + first live spots)

**Shipped:** `/surveys` API and the Walk survey screen. Three modes: room labels, grid sketch, continuous walk. Floor-plan import was left out on purpose.

**Engine** (`walk-survey` 0.1.0):
- per-room verdicts;
- the inferred zone map (UPGMA clustering of fingerprints, MDS + SMACOF layout, wall estimates);
- an IDW heatmap.

Neighbours' networks are stored only as keyed hashes and used as anonymous landmarks.

**Lab** (simulated homes with known walls; low / mid / high noise):

| | verdict accuracy | zone ARI (random ≈ 0) | wall MAE |
|---|---|---|---|
| apartment, room labels | 0.90 / 0.88 / 0.85 | 0.73 / 0.62 / 0.61 | 1.1 / 1.2 / 1.3 |
| apartment, grid (heatmap RMSE 4.4–5.7 dB vs 13 for a constant) | 0.85 / 0.83 / 0.82 | 0.72 / 0.63 / 0.56 | 1.4–1.6 |
| house, 2 floors (mesh node in half the homes) | 0.86 / 0.80 / 0.76 | 0.71 / 0.67 / 0.59 | 2.0–2.1 (floors read 2–3 walls low) |

**Targets:**
- Verdict accuracy ≥ 0.85: met for apartments only.
- Zone recovery: clearly above random.
- Wall MAE ≤ 1: not met. Wall counts are rough and shown as ±1.

**Live** (3 spots at one desk):
- −46 dBm on 5 GHz, 867 Mbit/s, gateway 2.7–4.4 ms, 0 % loss → **Good**.
- 13–23 neighbouring networks heard, stored as hashes only.
- **Bug found:** the 3 same-room spots split into 2 zones. One scan heard 10 more weak neighbours, and an unheard network counts as −95 dBm, which inflates the distance. Fix: compare only networks heard reliably in both spots, or weight by `seen/scans`.

## Phase 12b: passive LAN insight (2026-12-06; live)

**Shipped:**
- capture parsers: mDNS offered vs sought services with whitelisted TXT, SSDP NOTIFY/M-SEARCH/200, WS-Discovery, IGMP/MLD joins, IPv6 ND address binding, LLMNR/NBNS client use;
- a per-window `service_census`;
- `nc-engine` `lan`: 190 labelled service types, roles, ecosystems, who-uses-whom links, chatter health, activity patterns and findings;
- `GET /lan` and the `personal_activity` setting (default off);
- the Local services screen.

**Tests:** 167 observer tests, 16 engine tests and 226 web tests pass.

**Live, after 2 minutes (4 windows):**
- 3 devices heard: the router (IPv6 linked), a phone looking for casting receivers, and a Windows PC.
- The Windows PC uses **LLMNR**, which is spoofable name resolution. It was raised as a security note and finding, with the fix.
- Personal-device activity is hidden (2 devices), as designed.
- Chatter health is "ok" at 0.5 packets/s.
- Fixed during the check: Windows' random GUID mDNS names were shown as device names. Opaque identifier names are now filtered out.

**Limits:** only broadcast/multicast is visible, so no browsing or app traffic of other devices. Bonjour sleep proxies can credit services to the proxy. Activity hours are in UTC.