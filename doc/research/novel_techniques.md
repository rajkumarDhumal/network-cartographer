# Network Cartographer — Breaking the "Still Limited" Walls

Research brainstorm, 2026-12-05. Companion to `feasibility_research.md` (§15 lists the limits attacked here).
Goal: for each limit, find **every legitimate physical, electronic, mathematical or protocol-level footprint** that could reveal the hidden information — inventing new combinations where no existing tool does it.

Ground rules kept:
- Owner permission ✔. No decryption, no credential use, no spoofing/MITM, no disruption.
- Every idea gets: **physics/maths basis → what it reveals → feasibility tier → how to validate (go/no-go)**.
- Novelty claims are "to our knowledge" — we found no existing tool doing the combination, not proof none exists.

Feasibility tiers:
- **T0** — laptop only, normal Wi-Fi connection, unelevated.
- **T1** — laptop + one-time admin install (Npcap) and/or location permission.
- **T2** — owner *cooperation without credentials*: plug into a wired port, connect to chosen APs, walk around the building, run a tiny agent on a machine the owner provides.
- **T3** — cheap extra sensor (≈$5 ESP32, ≈$15 USB Wi-Fi adapter) or booting the same laptop from a Linux USB.
- **Wall** — provably impossible, or excluded on ethics.

---

## 0. The governing principle: the footprint law

> A hidden component can be inferred **only if it changes something we can measure**: timing, packet size behaviour, TTL, counters, radio signal strength, protocol announcements, or the behaviour of shared services.
> If two candidate topologies produce **identical probability distributions** for every measurement we can make, then no algorithm can ever tell them apart (posterior ratio = prior ratio forever).

Consequences:
1. The engine must be a **unified Bayesian evidence model**: hypotheses H (topologies, attachments, identities); every technique below contributes a likelihood P(observation | H).
2. Before running an experiment, compute whether it **can** separate the hypotheses (expected information gain / Fisher information > 0). If not, report an **equivalence class** ("these 3 topologies are indistinguishable with available measurements") — that is an honest, novel output in itself.
3. "Inventing new ways" = finding new footprints. Below are ~30.

---

## 1. Wall: switches and physical cabling are invisible

### 1.1 Serialization-delay hop counting ("VPS inverted") — T0/T1, strongest physics idea
**Physics.** A store-and-forward switch must receive the whole frame before forwarding it, adding a delay of size/capacity: **8 ns per byte at 1 Gb/s** (80 ns/B at 100 Mb/s). Queueing noise is **one-sided** (always ≥ 0), so the *minimum* RTT over many probes converges to the deterministic floor:

  min-RTT(s) ≈ a + s · Σᵢ (1/Cᵢ)   (summed over every store-and-forward hop, both directions for echo)

The **slope** with packet size s counts and weights the hidden store-and-forward hops.
- One extra 1 Gb/s switch, echo 64 B → 1472 B: ≈ 11.3 µs per direction ≈ **22.5 µs per RTT**. At 100 Mb/s: ≈ 225 µs.
- Prasad, Dovrolis & Mah (INFOCOM 2003) showed L2 store-and-forward devices **corrupt** pathchar-style capacity estimates. We turn that bug into the signal: per-target slope differences reveal **how many hidden L2 hops lie on the non-shared part of the path**.
- Cut-through switches add a size-independent ~1–3 µs → invisible to the slope (an honest identifiability limit).

**Removing our own Wi-Fi hop.** Its slope (≈ 1/PHY-rate) is common to every target if probes are **interleaved** (target, gateway, target, …) → subtract the gateway's slope. Rate adaptation changes the PHY rate → stratify by the PHY rate reported by the WLAN API, or do it over wired (T2).

**Timing precision needed (µs).**
- `IcmpSendEcho` RTT resolution is likely 1 ms → unusable.
- Use **Winsock UDP timestamping** (`SIO_TIMESTAMPING`, software or NIC-hardware RX/TX timestamps, Windows build 20348+), or **Npcap high-precision timestamps**. Probe = UDP to a closed port → ICMP port-unreachable reply (Windows surfaces it as `WSAECONNRESET` on UDP sockets *(verify)*). Only the forward slope is measured because the reply is small. Or ICMP echo of varying size via Npcap.

**Statistics.** Lower-envelope regression (quantile regression at τ≈0.01, or min per size bin + linear fit). Sample count from extreme-value reasoning: if a probe lands within ε of the floor with probability p, n ≈ ln(δ)/ln(1−p) probes give confidence 1−δ.

**Reveals.** Number and capacity class of hidden switches per host → hosts grouped by "L2 depth" → feeds tree inference.
**Go/no-go.** A lab with 1 → 2 → 3 cascaded unmanaged switches (owner's spare gear, wired laptop first, then Wi-Fi). Success = slope steps of ≈ 11 µs/direction resolved with < 2,000 probes.
**Novelty.** To our knowledge there's no published LAN tool that counts L2 switches this way.

### 1.2 Sandwich / packet-pair dispersion over a wired port — T1/T2
Two large back-to-back frames to hosts i and j: their spacing grows only on **shared** store-and-forward links → shared-path length → logical tree (Coates et al. sandwich probes). Feasible mainly from a **wired** port with kernel timestamps; on Wi-Fi, aggregation (A-MPDU) destroys spacing.

### 1.3 LLDP / CDP listening on a wired port — T1 + T2
Enterprise access switches advertise **LLDP** every ~30 s: system name, port ID/description, management IP, capabilities; LLDP-MED adds the native/voice VLAN. LLDP-MED TLVs are sent only after the switch hears an LLDP-MED endpoint → the laptop can **announce itself** with a standard LLDP-MED frame via Npcap (normal endpoint behaviour, like an IP phone).
**Reveals.** "You are on switch `B2-F3-ACC-07`, port `Gi1/0/14`, VLAN 120" — direct, high confidence.
**Port-hopping survey.** Plug in at several wall ports → each gives (switch, port, VLAN, management IP) → access-layer map + switch management IPs (which traceroute/rDNS then connect into the L3 graph).

### 1.4 Spanning-tree BPDUs — T1 + T2
If the edge port doesn't filter BPDUs, the switch sends them out: **root bridge ID, root path cost, sender bridge ID, port ID**. Root path cost ÷ per-link cost (e.g. 4 for 1 Gb/s in 802.1D-2004; 20,000 in RSTP long mode) ≈ **hop count to the root bridge**. Several ports surveyed → bridge-tree depths.
Often suppressed on edge ports *(verify on the target network)*.

### 1.5 Cable length by time-domain reflectometry — T2, opportunistic
Physics: a pulse reflects at the far end or an impedance mismatch; signal speed in Cat5e/6 ≈ 0.64–0.7 c ≈ **5 ns/m**. Many PHYs (Realtek/Intel) implement cable diagnostics exposed by vendor utilities *(no standard Windows API; driver-dependent)*. Reveals distance to the switch port (± a few metres) → room-to-wiring-closet distance.

### 1.6 MAC-address arithmetic — T0/T1
Vendors allocate consecutive MACs per chassis: router SVIs, AP radios and BSSIDs (multi-SSID: base MAC + small offset), switch management interfaces.
**Maths.** Cluster MACs by (OUI, numeric distance < k, co-occurrence) → "these 6 BSSIDs + this gateway MAC belong to one physical box". A gateway MAC adjacent to a BSSID suggests the router is also the AP (home); far apart suggests separate controller/AP (enterprise).

### 1.7 IP Record-Route & Timestamp options — T0
Windows `ping -r` / `ping -s` show that `IcmpSendEcho` accepts IP options (`IP_OPTION_INFORMATION.OptionsData`), unprivileged. **Record Route** collects up to 9 interface addresses **including the return path** — these are *different* interfaces from traceroute's → free alias hints (same router, two addresses) and reverse-path visibility. Often filtered on the internet; frequently allowed inside enterprises *(verify)*.

---

## 2. Wall: Wi-Fi infrastructure and "which client sits on which AP"

### 2.1 Beacon information-element mining — T1 (location permission)
`WlanGetNetworkBssList` returns each BSS's **raw IE blob** (`ulIeOffset`/`ulIeSize`) — every beacon field, no monitor mode needed:
- **BSS Load element**: station count per BSSID + channel utilization (0–255 = % busy). → Clients per AP and airtime load **without seeing any traffic**. (A BYU study found station count correlates weakly with utilization → model both.)
- Vendor IEs: many enterprise APs embed the **AP name** (often encodes building/floor) *(Cisco/Aruba specifics: verify with captures)*.
- Multiple-BSSID element, 802.11k/v/r capabilities, EasyMesh/mesh IEs, RSN (security), HT/VHT/HE capabilities (AP generation and model class).
- Combined with 1.6 → physical-AP inventory with load.

### 2.2 Walk-survey radio mapping (physical AP positions) — T1 + T2
**Physics.** Log-distance path loss: RSSI(d) = P₀ − 10·n·log₁₀(d) + X, with X ~ N(0, σ²) shadowing (n ≈ 2–4 indoors, σ ≈ 4–8 dB).
**Procedure.** Walk the floor and tap your position on a floor plan in the UI (or note timestamps) while the app logs RSSI for every BSSID.
**Maths.** Nonlinear least squares / maximum likelihood for each AP position + (P₀, n); better a **Gaussian-process RSSI field** or a **particle filter** giving **uncertainty ellipses**. Walls are handled with multi-wall models or a learned per-zone n.
**Reveals.** The physical layout of APs on the floor plan — a genuine piece of *physical* topology from a normal client.
**Limits.** Scan throttling (Windows rescans every few seconds); ±3–8 m accuracy typical. (Android's 802.11mc Wi-Fi RTT/FTM could give ~1–2 m later.)

### 2.3 BSSID hopping = many vantage points from one laptop — T1 + T2
`WlanConnect` accepts a **desired BSSID list** (`pDesiredBssidList`) → associate deliberately with AP₁, AP₂, … in turn *(verify the driver honours it)*.
- From each AP, measure min-RTT/slope (1.1) and dispersion to every target. A wireless client on **the same AP** has the path air→AP→air; on a different AP it is air→AP₁→wire→AP₂→air (extra wired hops + a different air leg).
- **Maths.** Each association is a different *source* → **multi-source tomography** (Rabbat et al.), which a single vantage point cannot do, becomes possible — sources separated in **time instead of space** (assumes the topology is quasi-static during the survey).
- **Reveals.** Client→AP attachment probabilities; wired vs wireless backhaul of mesh nodes; which APs share a switch.
- **Novelty.** To our knowledge, nobody has used deliberate BSSID hopping as a multi-source tomography design.

### 2.4 Duty-cycled monitor mode ("survey bursts") — T3, or T1 on supporting chipsets
802.11 **MAC headers are never encrypted**: addr1/addr2/addr3 show **which client MAC is talking to which BSSID**, plus frame sizes, timing, retries and RSSI per station. Payload stays encrypted and is never touched.
- Windows: monitor mode disassociates you → run explicit, user-started "radio survey" bursts (channel-hop a few seconds each, then reconnect). Works only on adapters that support it (check the laptop's chipset); alternatively **boot the same laptop from a Linux USB** (`iw` monitor mode) for a survey session, or use a ≈$15 USB adapter.
- **Reveals.** Direct client↔AP attachment (ground truth instead of inference), per-station airtime, roaming events.
- Legitimate with owner permission — this is what Wireless IDS products do. Store aggregates; hash station MACs.

### 2.5 ESP32 sensor motes — T3
≈$5 boards in promiscuous mode capture management/data headers + RSSI (forum reports: frame-type mislabels on some IDF versions, loss at high rates, own-MAC frames not delivered). Several motes = **distributed passive sensors** → multi-point RSSI localization of APs and clients + attachment tables, streamed to the app over the normal network. An optional "sensor kit" extension.

---

## 3. Wall: other VLANs and subnets (no L2 view)

### 3.1 Subnet inference around traceroute hops (TraceNET-style) — T0
Tozal & Saraç (IMC 2010): probe addresses adjacent to each hop interface → recover the **full subnet** (mask, member interfaces) on every traversed link. Uses ICMP probes only.

### 3.2 TTL geometry ("hop-distance coordinates") — T0
Every reply carries a remaining TTL; normalizing by the nearest initial TTL (64/128/255) gives **hop distance** with no traceroute per host.
- Hop-distance vectors measured from several vantage points (wired ports, BSSIDs, VPN egress) → **graph multilateration**: place each host relative to known routers (a discrete analogue of GPS trilateration).
- Cheap: one probe per host per vantage point.

### 3.3 Mining shared infrastructure services — T0
Legitimate client queries that enterprises answer for every user:
- **Reverse DNS sweeps**: in Active Directory networks every domain machine registers itself through DDNS → PTR names for every IP, often with a naming convention (site-building-role-number) → a parsed, structured inventory.
- **AD DNS SRV records** (`_ldap._tcp.dc._msdcs.<domain>`, `_sites`): domain controllers and **AD site names**, which map to physical sites.
- **WPAD / PAC file** (`wpad.<domain>/wpad.dat`): PAC logic often **lists internal subnets** (`isInNet(...)`) and proxies — a free subnet map.
- DHCP-provided options (domain, NTP, WPAD, TFTP for phones), **IPv6 RAs** per VLAN (prefixes), NTP servers, internal resolvers (split-horizon detection).

### 3.4 Router alias resolution → router-level graph — T1
With Npcap capture, read the **IP-ID** of replies from candidate interfaces; MIDAR's Monotonic Bounds Test (Keys et al. 2013) decides whether two interfaces share one counter, i.e. one router. Add Record-Route pairs (1.7), common TTL distances, and rDNS naming. Result: interfaces collapse into routers → a **real router-level enterprise graph**, where centrality, articulation points, bridges and failure simulation become meaningful.

---

## 4. Wall: other devices' traffic (without seeing or decrypting it)

### 4.1 IP-ID velocity = another host's packet rate — T1
Hosts with a **global IP-ID counter** stamp every outgoing packet (to anyone) with the next value. Ping such a host every Δt and the counter's advance is the number of packets it sent to everyone → **an activity time series for that device without observing its traffic** (Chen et al. used this to infer server traffic; reported for Windows-style counters, printers and IoT; Linux moved to per-destination counters).
- **Maths.** Unwrap mod 2¹⁶; Kalman filter / Poisson rate estimation; first classify the counter type (global / per-destination / random) per the 2024 IPID taxonomy (Mixon et al.) — only global counters leak.
- **Reveals.** Busy/idle patterns, burst events, "which device is active now", shared-activity correlation between devices (cross-correlate rate series → devices used together).
- Ethics: measurement only, no spoofed packets (unlike idle *scanning*). Owner-permitted.

### 4.2 Clock-skew device fingerprints (electronics!) — T1
Every device's quartz oscillator deviates by a unique few **ppm**. TCP timestamps (or ICMP timestamp replies) expose the sender's clock → the skew is estimated as the slope of the lower bound of the (local time, remote time) offsets via **linear programming** (Moon et al. 1999; Kohno, Broido & claffy 2005).
- **Reveals.** A *physical* identity that **survives MAC randomization, IP changes and OS reinstalls** → links "new" devices to old ones; detects two IPs on one machine (identical skew = same box: alias resolution for hosts); TSval since boot → uptime and reboot events.
- Caveat: temperature dependence (~0.1 ppm/°C); needs minutes to hours of samples; only hosts with TCP timestamps and an open port.

### 4.3 Measuring other people's load through shared queues — T0
Available-bandwidth estimation (pathChirp, Spruce, TOPP) + BSS Load channel utilization (2.1) → **aggregate cross-traffic** on the AP and uplink over time, without seeing a single foreign packet.

### 4.4 Broadcast-domain "intent graph" — T1
Every ARP request "who-has X tell Y" seen via Npcap = Y is about to talk to X. Aggregated over days → the **popularity of servers/printers/gateways** and the communication structure on the VLAN, purely passively. Add mDNS queries (who looks for which service) and SSDP M-SEARCH.

### 4.5 The legitimate full-visibility answer: owner-provided mirror — T2
If the owner can give a **SPAN/mirror port** or flow export (NetFlow/IPFIX/sFlow) — standard for every network detection product — the app ingests it as just another observation source. This is not "normal connection", but it's the right answer when real traffic visibility is required, **and the best ground truth for validating everything above**.

---

## 5. Wall: timing buried in Wi-Fi jitter — signal-processing toolbox

| Technique | Origin | Use here |
|---|---|---|
| **Minimum / low-quantile estimators** | extreme-value theory; noise is one-sided | floors for 1.1, 2.3 |
| **Common-mode rejection** | differential amplifier | interleave target with reference (gateway) back-to-back so they share the same air slot / A-MPDU → subtract |
| **Lock-in / spread-spectrum correlation** | lock-in amplifier, CDMA | modulate a *tiny* probe load with a pseudo-random m-sequence of length N, correlate delays on other targets → processing gain ≈ N; detects **shared queues** (powerline, mesh backhaul, WAN) at very low intrusiveness |
| **Kernel / NIC hardware timestamps** | PTP (IEEE 1588) | Winsock UDP timestamping, Npcap high-precision; removes user-space scheduler jitter |
| **Kalman / state-space filtering** | control theory | track drifting baselines (PHY rate changes, clock skew) |
| **Matched filtering on beacon-quantized delays** | radar | detect power-save devices by ~102.4 ms beacon-interval comb structure in RTT histograms |
| **Go wired for precision experiments** | — | Ethernet removes the dominant noise source |

---

## 6. Wall: enterprise scale

- **Bayesian group testing / adaptive sampling** of address space: probe a random sample of each /24, keep a Beta posterior on occupancy, and fully sweep only subnets whose occupancy is credibly > 0 → orders of magnitude fewer probes on sparse /16s.
- **Good–Turing / Chao estimates** of unseen hosts per subnet from sample frequencies.
- **Stratification** by DHCP scopes, rDNS conventions and PAC-file subnets (3.3).
- **Expected-information-gain scheduler** across all techniques with a cost model (probes, airtime, intrusiveness) → multi-objective (Pareto) choice of the next measurement.
- **Graph summarization**: quotient graphs (site → subnet → host), hierarchical layouts, lazy expansion.

---

## 6b. Wi-Fi sensing: mapping rooms and people from radio signals

What the research demos (through-wall imaging, Wi-Fi "DensePose" pose estimation, room mapping) actually use:
- **Channel State Information (CSI)**: per-subcarrier amplitude and phase for every received frame, at hundreds of samples per second, often from **several antennas**.
- CSI comes only from specific chips and firmware: the Intel 5300 Linux CSI tool, Atheros CSI tool, Nexmon on Broadcom (Raspberry Pi), and **ESP32 (CSI API in ESP-IDF)**. **Ordinary Windows laptop drivers do not expose CSI.**
- Standardization: IEEE 802.11bf "WLAN Sensing" (task group formed 2020; final publication status *unverified*) aims to make sensing a standard feature in future chips.

Physics limits:
- Range resolution ≈ c / (2B): 20 MHz → 7.5 m, 80 MHz → 1.9 m, 160 MHz → 0.94 m. Room geometry needs wide bandwidth **and** antenna arrays (angle resolution) → that's why high-quality imaging uses mmWave (802.11ad/ay, 60 GHz) or custom radars.
- RSSI (all a laptop gets) is one number per scan, updated every few seconds → no imaging.

| Goal | Laptop only (T0/T1) | + ESP32 CSI motes (T3) | Research hardware |
|---|---|---|---|
| Where the APs are on the floor plan | ✅ walk-survey RSSI (2.2), ±3–8 m | ✅ better (multi-point) | — |
| Which room am I in | ✅ RSSI fingerprinting after a calibration walk | ✅ | — |
| Is someone moving in a room (presence/motion) | ⚠️ weak (slow RSSI updates) | ✅ well demonstrated (CSI variance) | — |
| Breathing, gestures, people counting | ❌ | ⚠️ research-grade | ✅ |
| Room shape / wall map / through-wall images, body pose | ❌ | ❌ (single antenna, 20–40 MHz) | ⚠️ multi-antenna CSI or mmWave radar, lab conditions |

Ethics: sensing people's movement or presence through walls is **surveillance of people**, not network mapping → excluded by default; at most an opt-in research module with explicit consent from everyone sensed.
Plan impact: keep the **AP/radio map** (walk survey) as a feature; treat ESP32 CSI motion sensing as an optional far-future research extension; room imaging is out of scope.

## 6c. Building the room / floor map with a phone only (no root, no plugs)

Layered approach — geometry from the phone's other sensors, Wi-Fi as the overlay:
1. **Import an existing floor plan** (photo/PDF; enterprises usually have them) and set scale with two known points. Cheapest and most accurate. *Recommended default.*
2. **Walk traces → rough floor plan**: IMU dead reckoning + Wi-Fi RTT (+ barometer for floors) produce trajectories; walked area = free space, never-crossed areas = walls/furniture; doorways = narrow passages between regions. Crowdsourced indoor-mapping research (CrowdInside 2012, Walkie-Markie 2012, Jigsaw 2014 — *from memory, verify*) built floor plans this way. Wall hints also from **sharp RSSI discontinuities** (wall attenuation 3–15 dB). Accuracy: rough, metres.
3. **Phone camera AR (ARCore)**: plane detection + Depth API on supported phones → walls, floor, doors at cm-level pose accuracy; Wi-Fi readings anchored to precise positions → accurate heatmaps. Phone-only, no root. Best quality.
4. **Acoustic echo ranging** (speaker chirp + microphone echoes → wall distances; BatMapper, MobiSys 2017 — *verify*): research-grade.

Overlays on whichever map: AP positions (RTT/RSSI), signal-strength heatmaps per AP/band, dead zones, channel utilization, device zones (AP attachment), Wi-Fi Direct/BLE emitter positions, wired wall ports (LLDP survey).
Pure Wi-Fi (no camera/IMU) cannot produce room geometry beyond coarse hints (see 6b).

**Without walking (phone(s) stationary):**
- **Import floor plan** — no walking at all.
- **Stand in one spot and rotate the camera (ARCore)** → geometry of *that* room only.
- **Logical room map from device names**: smart-home/enterprise names ("Kitchen speaker", "Living-Room-TV", `PRN-B2-F3-04`) → list of rooms/floors and which devices are in them (no geometry).
- **Several stationary phones (old spares)**: pairwise distances via Wi-Fi Aware/NAN ranging + RTT to APs → **multidimensional scaling (MDS / stress majorization)** → relative 2D layout of phones and APs (up to rotation/reflection). **Excess path loss** = measured RSSI − free-space prediction at the RTT distance → number of walls between each pair (≈3–15 dB per wall) → cluster nodes into **rooms** (room membership graph, not wall coordinates). *Novel combination; verify.*
- **Acoustic reverberation**: RT60 decay time + Sabine's formula (RT60 ≈ 0.161·V/A) → rough **room volume** from one stationary phone (absorption A must be assumed → coarse).
- Cannot do: geometric multi-room wall map from a single stationary phone with radio alone.

## 6d. Reviewed external references (user-supplied, 2026-12-05)

- **RuView** (github.com/ruvnet/RuView, MIT, very active): Rust/Python/TS Wi-Fi **CSI sensing** platform (presence, breathing/heart rate, "camera-free pose", "RF fingerprinting identifies rooms"). Requires **ESP32-S3/C6 CSI nodes or research NICs (Intel 5300 / Atheros)**; its own README: *"Consumer WiFi laptops provide RSSI-only presence detection."* Its own numbers: MM-Fi offline pose benchmark ~83% torso-PCK@20, but **live single-ESP32 pose PCK@20 ≈ 2.5–3%**; single-antenna ESP32 CSI "does not carry the fine-grained spatial information"; many catalog features are unvalidated claims. Takeaways: confirms §6b (CSI needs extra hardware; laptop = coarse RSSI only); useful as a reference for ESP32 CSI firmware and Rust DSP pipeline if we ever add the T3 sensing extension; it's people-sensing (privacy), not network mapping.
- **Mappedin — "High-accuracy WiFi indoor positioning (2026 guide)"** (vendor blog, Jul 2026, unsourced figures): RSSI typical **5–10 m**; fingerprinting sub-2 m in controlled research; **Wi-Fi RTT (802.11mc) 1–2 m** in optimized setups, needs compatible APs/handsets (Android). Positions the **user's own device**; Mappedin **consumes existing floor plans** and does not build maps from Wi-Fi. Calibration/surveys are ongoing operational cost. Consistent with our numbers.
- **Farrell, McAuley, Doyle — "WiFi Imaging: Generating Building Maps Using Passively Obtained WiFi Signal Strengths"**, IPIN-WiP 2021, CEUR Vol-3097 paper 32 (work-in-progress): algorithm that **jointly estimates walls/obstructions and the measurement positions** from many RSSI readings, **without a deliberate mapping walk and without extra sensors**. Inputs: sets of RSSI measurements, **known router (AP) positions**, and a **bounding box**. Evaluated on a synthetic dataset of 500 floor plans (PyLayers simulation) and rooms of a real building; real data collected with a Samsung phone (Android 10) running a custom app. Accuracy figures not extracted (PDF text unreadable here — read the paper directly). Relevance: closest published method to "room map without walking" — but readings must still come from *somewhere in the building* (devices moving naturally / passive collection), and AP positions must be known. Candidate algorithm for our radio-map layer; reproduce in the synthetic lab first.

## 7. Hard walls (provably impossible or excluded)

| Wall | Why |
|---|---|
| Reading other clients' Wi-Fi payloads | WPA2/WPA3 per-client keys: cryptography, not physics, blocks it. Excluded anyway. |
| Seeing unicast on other switch ports | Electrons never reach our port (switch forwarding). Only a mirror port (4.5) solves it legitimately. |
| Switch configs / MAC tables without credentials | Not exposed. (SNMP read-only from the owner = T2 ground truth, optional.) |
| Cut-through switches and silent unmanaged switches | Footprint below measurement resolution, or none at all → **non-identifiable**; report as equivalence classes. |
| Cable routes through walls | No observable footprint beyond TDR length. |
| **Excluded on ethics even if technically possible**: ARP/DHCP spoofing (MITM), deauthentication, CAM-table overflow, rogue APs, DNS cache snooping of other users' lookups, password/credential attacks, banner-based vulnerability exploitation. | Disruptive or invasive; contrary to the project's principles even with owner permission. |

---

## 8. What becomes possible (synthesis)

| Previously "limited" | New best approach | Tier | Expected confidence |
|---|---|---|---|
| Hidden switches | Serialization-slope hop counting (1.1) + LLDP/BPDU on wired ports (1.3–1.4) | T1–T2 | Wired: medium–high; Wi-Fi: research |
| Client↔AP attachment | BSS Load + BSSID hopping (2.1, 2.3); monitor bursts or ESP32 for ground truth (2.4–2.5) | T1–T3 | Medium → high with T3 |
| Physical AP locations | Walk-survey RSSI mapping with GP/particle filter (2.2) | T1–T2 | ±3–8 m |
| Other VLANs | TraceNET subnets + TTL geometry + rDNS/AD/PAC mining + alias resolution (3.x) | T0–T1 | High for L3 structure |
| Others' activity | IP-ID velocity + cross-traffic estimation + ARP intent graph (4.1, 4.3, 4.4) | T0–T1 | Medium (global-counter hosts only) |
| Device identity across randomization | Clock-skew fingerprint (4.2) + names/UUIDs | T1 | Medium–high for TCP-timestamp hosts |
| Timing noise | Min-filter + common-mode differencing + lock-in correlation + kernel timestamps (5) | T0–T1 | Turns µs signals from impossible into testable |
| Scale | Bayesian adaptive sampling + info-gain scheduling (6) | T0 | High efficiency gains |

### Research programme (go/no-go experiments, in order)
1. **Timing substrate**: Winsock UDP timestamping and Npcap high-precision timestamps on this laptop — measured resolution and jitter floor (wired and Wi-Fi).
2. **Switch-count lab**: 1/2/3 cascaded switches → is the slope step detectable? (1.1)
3. **Wired-port survey** on the owner's network: LLDP/BPDU presence (1.3–1.4).
4. **BSSID pinning** via `WlanConnect` honoured? Attachment inference vs monitor-burst ground truth (2.3 vs 2.4).
5. **Beacon IE census**: BSS Load / vendor AP-name IE prevalence on the target network (2.1).
6. **IP-ID counter census**: what fraction of hosts expose global counters (4.1); clock-skew stability over 24 h (4.2).
7. **Record-Route** allowed inside the enterprise? (1.7)
Each experiment's result goes into the synthetic generator as a calibrated noise/behaviour model, so simulation and reality converge.

---

## Sources
- Prasad, Dovrolis, Mah — VPS and L2 store-and-forward effects: https://faculty.cc.gatech.edu/~dovrolis/Courses/8803_F03/ravi.pdf ; Dovrolis on e2e list: https://mailman.postel.org/pipermail/end2end-interest/2003-May/003082.html
- Winsock timestamping: https://learn.microsoft.com/en-us/windows/win32/winsock/winsock-timestamping ; Packet timestamping: https://learn.microsoft.com/en-us/windows/win32/iphlp/packet-timestamping ; HW timestamp caps: https://learn.microsoft.com/windows/win32/api/iphlpapi/ns-iphlpapi-interface_hardware_timestamp_capabilities ; NDIS timestamping: https://learn.microsoft.com/en-us/windows-hardware/drivers/network/overview-of-ndis-packet-timestamping
- WLAN_BSS_ENTRY (IE blob): https://learn.microsoft.com/windows/win32/api/wlanapi/ns-wlanapi-wlan_bss_entry ; WLAN_CONNECTION_PARAMETERS (desired BSSID list): https://learn.microsoft.com/en-us/windows/win32/api/wlanapi/ns-wlanapi-wlan_connection_parameters ; OID desired BSSID list: https://learn.microsoft.com/de-de/windows-hardware/drivers/network/oid-dot11-desired-bssid-list
- BSS Load channel utilization (kernel patch): https://patchwork.kernel.org/project/linux-wireless/patch/20240216135047.b771830d9b12.If5885d651cb0114711ee1f6c1cb8fe31a69bf0a7@changeid/mbox ; BYU classroom Wi-Fi study: https://scholarsarchive.byu.edu/etd/10917
- Kohno, Broido, claffy — Remote physical device fingerprinting: https://www.caida.org/catalog/papers/2005_fingerprinting/KohnoBroidoClaffy05-devicefingerprinting.pdf
- IP-ID side channels: Chen et al.: https://www.cs.purdue.edu/homes/ribeirob/pdf/Chen04_IPID.pdf ; IPID taxonomy 2024: https://arxiv.org/html/2406.06483v2 ; UMass: https://web.cs.umass.edu/publication/docs/2004/UM-CS-2004-092.pdf
- MIDAR alias resolution: https://www.caida.org/catalog/papers/2013_alias_resolution_midar/alias_resolution_midar.pdf
- TraceNET: https://www-old.caida.org/workshops/isma/1102/slides/aims1102_ksarac_mtozal.pdf ; "Misleading stars": https://arxiv.org/pdf/1105.5236
- LLDP: https://wiki.wireshark.org/LinkLayerDiscoveryProtocol ; Meraki LLDP: https://documentation.meraki.com/Platform_Management/Product_Information/Compatibility_and_Firmware/Compatibility_Overviews/LLDP_Support_on_Cisco_Meraki_Products ; LLDP-MED behaviour: https://documentation.extremenetworks.com/exos_22.2/GUID-AF2F3B5E-6046-4DAB-812A-A00DA206755A.shtml
- ESP32 sniffer mode: https://docs.espressif.com/projects/esp-idf/en/stable/esp32s3/api-guides/wifi-driver/wifi-modes.html ; limitation reports: https://esp32.com/viewtopic.php?p=155723
- Multi-source tomography: https://www.tsp.ece.mcgill.ca/Networks/projects/pdf/rabbat_JSAC06.pdf ; sandwich probes: https://people.cs.rutgers.edu/~rmartin/teaching/spring03/cs553/readings/coates01.pdf
