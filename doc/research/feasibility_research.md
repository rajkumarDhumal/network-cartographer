# Network Cartographer — Feasibility Research Notes

Status: working reference for planning (`doc/plan_prompt.md`). Collected 2026-12-05.
Convention: **Verdict** = Works / Works with caveats / Needs admin / Not possible / Research-risk.
Items marked *(unverified)* must be confirmed in the Phase 0 technical spike before design depends on them.

---

## 0. Headline conclusions (read this first)

1. **An ordinary Wi-Fi client cannot see other clients' unicast traffic.** In managed mode the Wi-Fi hardware filters frames and delivers only unicast addressed to us plus broadcast/multicast. Seeing other clients needs monitor mode, which on Windows *disconnects you from the network* and is unsupported on many adapters. → Traffic intelligence = **own traffic + broadcast/multicast only**. Monitor mode is rejected for the project.
2. **Windows 11 24H2 gates Wi-Fi details (BSSID, SSID, signal) behind Location permission** for desktop apps. `WlanQueryInterface(wlan_intf_opcode_current_connection)` returns `ERROR_ACCESS_DENIED` without it; netsh is affected too. → Wi-Fi metadata is an *optional* observation with a clear "permission missing" state.
3. **Raw sockets need admin and cannot send TCP at all** on client Windows (since XP SP2). → No SYN scans, no crafted-packet OS fingerprinting, no Paris/TCP traceroute via raw sockets. Nmap works around this by injecting at Ethernet level via Npcap — possible but we postpone it.
4. **ICMP echo with per-request TTL works without admin** via `IcmpSendEcho2`/`IcmpSendEcho2Ex` (that's how `tracert` works). → Ping sweep and ICMP traceroute are feasible unprivileged.
5. **Npcap**: free edition is fine for personal use (≤5 systems) but **cannot be redistributed** — the user must install it themselves. If installed *without* "restrict to administrators", non-admin capture works (security trade-off: any local process can sniff). Capture is therefore an **optional** module.
6. **Client isolation / proxy ARP / multicast-to-unicast** on many APs (Meraki has proxy ARP on by default; Aruba converts ARP to unicast) remove the broadcast signals passive discovery depends on. Expect discovery coverage to vary from "almost everything" (home router) to "only the gateway" (guest/enterprise network). The UI must report *visibility conditions*, not just results.
7. **Topology tomography from delay covariance is real literature but built for tree networks with a controlled source and many receivers**. From one Wi-Fi client, the shared airtime of the AP likely dominates delay variance. Treat LAN-internal hierarchy inference as **research-risk**, validated first in synthetic experiments and then honestly tested on a known home network.
8. **Graph algorithms are low-risk**: petgraph 0.8.3 has `articulation_points`, `bridges`, `page_rank`, dijkstra/bellman-ford/floyd-warshall, SCCs, min spanning tree, maximal cliques; `rustworkx-core` 0.18.1 adds betweenness/closeness/degree/eigenvector/katz centrality, bridges, chain decomposition, core number, Stoer–Wagner min cut. No community detection in either → implement Louvain/label propagation manually (learning item). Implement BFS/DFS/Dijkstra/Brandes/Tarjan manually too, and cross-check against these crates and NetworkX.
9. **Frontend scale is a non-issue**: Cytoscape.js canvas comfortably renders thousands of elements; LAN graphs here are tens to hundreds of nodes. Experimental WebGL renderer (3.31+) exists but isn't needed.
10. **Android is much more restricted than Windows**: no `/proc/net` (ARP table) since Android 10, packet capture only of own traffic via VpnService (egress only), local network permission becomes enforced for apps targeting Android 17. Confirms Android as a later, reduced-capability observer.

---

## 1. Windows observation capabilities

| Capability | Mechanism | Privilege | Verdict | Notes |
|---|---|---|---|---|
| Interfaces, IPs, gateways, DNS servers | `GetAdaptersAddresses` (IP Helper) | User | Works | Filter virtual adapters (Hyper-V vEthernet, WSL, VPN, Npcap loopback). |
| Routing table | `GetIpForwardTable2` | User | Works | |
| ARP / NDP neighbor cache | `GetIpNetTable2` | User | Works | Only hosts we recently talked to (or that ARP'd us). Not an inventory. |
| Active ARP resolve | `ResolveIpNetEntry2` / `SendARP` | User *(verify)* | Works with caveats | Active; sends ARP request. Good discovery primitive on the local /24. |
| Change notifications | `NotifyIpInterfaceChange`, `NotifyRouteChange2`, `NotifyUnicastIpAddressChange` | User | Works | Drives session start/stop & config-change events. |
| Connectivity / network identity | Network List Manager (`INetworkListManager`) | User | Works | Gives network profile (Public/Private), connectivity events. |
| Wi-Fi SSID/BSSID/RSSI/channel | `wlanapi` `WlanQueryInterface`, `WlanGetNetworkBssList` | User **+ Location permission (24H2+)** | Works with caveats | Without location: `ERROR_ACCESS_DENIED`. Microsoft suggests `WlanConnectionProfileDetails.GetConnectedSsid` for SSID only — whether that is ungated is *(unverified)*. |
| ICMP echo / TTL-limited echo | `IcmpSendEcho2(Ex)`, `Icmp6SendEcho2` | User | Works | Per-request TTL via `IP_OPTION_INFORMATION`. Rust: `winping`, `ftr` crates use it (ftr with Tokio). Avoid `SetIpTTL` (privileged, global). |
| Raw IP sockets | `SOCK_RAW` | **Admin** | Not for us | TCP over raw sockets *never* allowed on client Windows; spoofed-source UDP dropped. |
| TCP connect probes | normal sockets | User | Works | Active; only on authorized networks. |
| Per-process connections | `GetExtendedTcpTable`/`GetExtendedUdpTable` (`*_OWNER_PID`) | User | Works with caveats | Whether non-elevated sees all PIDs / can resolve all process names *(unverified)* — expect protected processes to fail `OpenProcess`. |
| DNS query observation | Npcap capture of UDP/53; ETW DNS-Client provider | Capture: Npcap; ETW: likely admin *(unverified)* | Works with caveats | **DoH/DoT (browsers, Win11 DoH) hides queries** from port-53 capture. Present as "partial DNS visibility". |
| Packet capture | Npcap + `pcap` crate | User if Npcap unrestricted; else admin | Works with caveats | User must install Npcap (no redistribution). Build: Npcap SDK `Lib/x64` on `LIB` env var. |
| Monitor mode / raw 802.11 | Npcap install option | Admin + adapter support | **Rejected** | Disassociates from network on Windows; many adapters unsupported. |

### Windows Firewall
- Unfamiliar networks are usually **Public** profile. Default Windows behaviour allows **unicast responses to our multicast/broadcast for 3 seconds**, then blocks (configurable; STIG hardening disables it on Public). → mDNS/SSDP active queries: send from an **ephemeral port** and collect replies within the window; still check against the firewall setting and report if blocked.
- First bind of a listening socket triggers a firewall prompt; design to avoid inbound listeners except localhost API.

### mDNS / multicast listeners
- Windows `Dnscache` already listens on UDP 5353. UDP allows multiple listeners using `SO_REUSEADDR` (Windows semantics: "forcibly bind", behaviour for all sockets "indeterminate").
- Mozilla's experience on Windows 10: directed (unicast) responses to 5353 were not delivered to their reuse socket → use a **dedicated query socket on an ephemeral port**.
- Alternative: passively read multicast via **Npcap** (no binding conflicts) when installed.

Sources: [MS Wi-Fi access location changes](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wi-fi-access-location-changes), [NetSetMan 24H2 report](https://www.netsetman.com/support/viewtopic.php?id=1414), [Catchpoint 24H2](https://docs.catchpoint.com/docs/endpoint-wifi-reporting-on-win11-24h2), [MS raw sockets](https://learn.microsoft.com/en-us/windows/win32/winsock/tcp-ip-raw-sockets-2), [Michael Howard: raw sockets XP SP2](https://learn.microsoft.com/en-us/archive/blogs/michael_howard/a-little-more-info-on-raw-sockets-and-windows-xp-sp2), [IcmpSendEcho2Ex](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2ex), [winping](https://docs.rs/crate/winping/latest/source/src/pinger.rs), [ftr windows backend](https://docs.rs/crate/ftr/0.7.0/source/src/socket/windows.rs), [GetExtendedTcpTable](https://learn.microsoft.com/windows/win32/api/iphlpapi/nf-iphlpapi-getextendedtcptable), [MS mDNS in the enterprise](https://techcommunity.microsoft.com/blog/networkingblog/mdns-in-the-enterprise/3275777), [Mozilla bug 1286636](https://bugzilla.mozilla.org/show_bug.cgi?id=1286636), [SO_REUSEADDR/EXCLUSIVEADDRUSE](https://msdn.microsoft.com/en-us/library/ms740621), [Firewall unicast response API](https://learn.microsoft.com/en-us/windows/win32/api/netfw/nf-netfw-inetfwpolicy2-get_unicastresponsestomulticastbroadcastdisabled), [STIG unicast response](https://stigviewer.com/stig/windows_8/2012-11-21/finding/WN08-FW-000023).

---

## 2. Npcap & packet capture

- Install options: WinPcap API-compatible mode; **"Restrict Npcap driver's access to Administrators only"** (ACL to SYSTEM+Admins); **"Support raw 802.11 traffic (and monitor mode)"** (off by default).
- Managed mode on Wi-Fi: Npcap supplies **Ethernet-framed** packets only — own unicast + broadcast/multicast the AP forwards.
- Promiscuous mode on 802.11 "often does not work in practice".
- License: free edition — up to 5 systems, **no external redistribution**; OEM redistribution license is commercial (tens of thousands USD). Open-source projects: tell users to download Npcap themselves.
- Rust: `pcap` crate 2.5.0 — **CORRECTED by Phase 0 test: it links `wpcap.lib` at build time** (LNK1181 without the Npcap SDK `Lib/x64` on `LIB`). The "runtime dynamic loading" claim from report C was wrong. Production option: load `wpcap.dll` ourselves via `libloading`. `capture-stream` feature gives a Tokio stream. See `phase0_results.md`.
- Design consequence: capture module is **feature-detected at runtime**; app degrades gracefully (status: "Packet capture unavailable — Npcap not installed / restricted to admins").

Sources: [Npcap guide](https://npcap.com/guide/npcap-users-guide.html), [Npcap license](https://raw.githubusercontent.com/nmap/npcap/master/LICENSE), [Npcap OEM](https://npcap.com/oem/redist), [Wireshark WLAN capture](https://wiki.wireshark.org/CaptureSetup/WLAN), [secwiki Npcap Wi-Fi adapters](https://secwiki.org/w/Npcap/WiFi_adapters), [Wireshark capture privileges](https://wiki.wireshark.org/CaptureSetup/CapturePrivileges/), [pcap crate](https://docs.rs/crate/pcap/latest), [Wireshark dev: monitor mode disassociates on Windows](https://lists.wireshark.org/archives/wireshark-dev/201610/msg00017.html).

---

## 3. What a Wi-Fi client can observe — Observed / Inferred / Unknown

| Information | Category | How | Passive/Active | Confidence |
|---|---|---|---|---|
| Own interface config, IP, subnet, gateway, DNS servers, routes | Observed | IP Helper | Passive | High |
| SSID/BSSID/RSSI/channel | Observed (if location permitted) | WLAN API | Passive | High |
| Neighbor IP↔MAC (hosts we talk to) | Observed | `GetIpNetTable2` | Passive | High (point-in-time) |
| Other hosts announcing themselves (ARP requests, mDNS, SSDP NOTIFY, LLMNR, NBNS, DHCP broadcasts, IPv6 RA/NS) | Observed | Npcap capture | Passive | High for existence; depends on AP filtering |
| Hosts answering ARP/ICMP/TCP probes | Observed | Active probes | Active (authorized only) | High existence; absence ≠ non-existence |
| Who wants to talk to whom (ARP "who-has X tell Y") | Observed (intent) | Capture | Passive | Medium — reveals intent, not completed communication |
| Other clients' unicast conversations | **Unknown** | — | — | Not observable |
| Device type / OS | Inferred | OUI, DHCP fp, mDNS/SSDP, hostname, TTL | Mixed | Low–medium; must be calibrated |
| Same physical device behind multiple IPs/MACs | Inferred | identity resolution | — | Low–medium |
| Wired vs wireless attachment | Inferred | RTT variance (Wi-Fi power save rounds RTT to beacon interval) | Active | Medium for power-save devices; weak otherwise |
| Switch/AP hierarchy inside LAN | Inferred (research) | delay covariance tomography | Active | Low; identifiability-limited |
| Upstream L3 hops (interfaces, not routers) | Observed (partially) | ICMP traceroute | Active | Medium; anonymous hops, ECMP false links |
| NAT layers / CGNAT | Inferred | private hops in traceroute, RFC 6598 range, UPnP WAN IP vs STUN public IP | Active | Medium; single mismatch = hint, not proof |
| Recursive resolver egress | Observed (via third party) | `o-o.myaddr.l.google.com` TXT, `whoami.ds.akahelp.net` | Active, external | High |
| Public IP, ASN, ISP | Observed via external data | STUN/HTTPS echo, Team Cymru / offline datasets | Active external | High for ASN; geolocation approximate |
| Physical cabling, switch ports, VLAN internals | **Unknown** | — | — | Not observable |
| Total number of devices (incl. unseen) | Inferred | capture–recapture across discovery methods | — | Low–medium, wide CI, lower-bound biased |

---

## 4. Wi-Fi infrastructure behaviours that limit discovery

- **Client isolation**: blocks peer-to-peer; only gateway/configured servers reachable (Aruba). Meraki: available for bridge-mode SSIDs, off by default. Not standardized (AirSnitch, NDSS 2026) → behaviour varies.
- **Proxy ARP**: AP answers ARP for associated clients (Meraki default on) → passive ARP sniffing sees fewer client broadcasts; active ARP still gets answers (from AP on behalf of clients).
- **ARP → unicast conversion** (Aruba broadcast filtering) and **Directed Multicast Service** → broadcast/multicast no longer reaches us.
- **Broadcast suppression** from wired side; DHCP and ARP usually exempt.
- Implication: build a **visibility profile** per network (isolation suspected? multicast seen? ARP from others seen?) and show discovery completeness estimates conditioned on it.

Sources: [Meraki broadcast suppression](https://documentation.meraki.com/MR/WiFi_Basics_and_Best_Practices/Broadcast_Suppression_and_Control_Technologies), [Meraki client isolation](https://documentation.meraki.com/MR/Operate_and_Maintain/How_Tos/Firewall_and_Traffic_Shaping/Wireless_Client_Isolation), [Aruba client isolation](https://arubanetworking.hpe.com/techdocs/central/latest/content/nms/access-points/cfg/networks/client-isolation.htm), [Aruba ARP unicast conversion](https://arubanetworking.hpe.com/techdocs/aos/aos10/design/bc-mc/arp-unicast-conv/), [RFC 9119 multicast on 802.11](https://datatracker.ietf.org/doc/rfc9119/), [AirSnitch NDSS'26](https://www.cs.ucr.edu/%7Ezhiyunq/pub/ndss26_airsnitch.pdf).

---

## 5. Device identity & fingerprinting

### MAC randomization
- **Apple iOS 18 / macOS 15**: Private Wi-Fi Address modes Off / **Fixed** (default on WPA2/WPA3) / **Rotating** (default on open, WEP, WPA, captive-portal networks).
- **Android**: randomized per SSID by default; Android 12+ uses non-persistent randomization in some situations.
- **Windows 10/11**: random hardware addresses — per-SSID stable by default; daily rotation optional.
- Locally-administered bit set → OUI vendor lookup is meaningless; must display "randomized MAC — vendor unknown".
- Consequence: within one session MACs are mostly stable; across sessions on open/public networks Apple devices rotate → **never auto-merge across sessions on MAC alone**; identity links are reversible hypotheses.

### DHCP fingerprinting
- Option 55 (Parameter Request List — set *and order*) is the main discriminant; option 60 (vendor class) and 12 (hostname) add signal. DHCPv6 equivalent: ORO (option 6).
- Fingerbank is the reference DB (API key). Cisco: option 55 "not a perfect solution". Usable only when we see other clients' DHCP broadcasts (needs capture, no isolation) — or our own.

### Other signals
- mDNS service types and TXT (e.g. `_device-info._tcp` `model=`), SSDP `SERVER` header and description XML (`manufacturer`, `modelName`), NetBIOS names, hostname patterns, IP TTL of replies (64/128/255 initial).

Sources: [Apple Wi-Fi privacy](https://support.apple.com/guide/security/secb9cb3140c), [IETF MADINAS OS practices](https://github.com/ietf-wg-madinas/draft-ietf-madinas-mac-address-randomization/blob/main/OS-current-practices.md), [RFC 9724](https://wiki.ietf.org/en/group/madinas/RFC9724), [presence detection paper](https://arxiv.org/pdf/2207.04706), [ManageEngine option 55](https://www.manageengine.com/dns-dhcp-ipam/blog/decoding-devices-with-dhcp-fingerprinting-for-smart-ip-address-assignment.html), [EfficientIP DHCP fingerprinting](https://efficientip.com/glossary/dhcp-fingerprinting/), [YAF DHCP plugin](https://tools.netsa.cert.org/yaf/yafdhcp.html), [dhcp0f](https://www.github.com/inverse-inc/dhcp0f/blob/master/dhcp0f.pl).

---

## 6. Upstream infrastructure

### Traceroute
- Windows: ICMP-echo traceroute (TTL per request) — unprivileged.
- Classic traceroute + load balancing → **missed paths and false links** (false links appear when post-balancer paths are ≥2 hops before converging or uneven). CAIDA measured ~0.76% false links in ICMP graphs, 2.71% UDP.
- Paris traceroute keeps flow headers constant; MDA enumerates all load-balanced paths. For ICMP echo, the flow identifier includes ICMP id/checksum — controlling it needs crafted packets *(we cannot with IcmpSendEcho; unverified whether its identifier is stable per handle)*. → Represent traceroute graph as **interface-level, per-run paths**, mark possible ECMP ambiguity, don't merge into "router" nodes without alias resolution (postponed).
- Anonymous hops (`*`) stay as distinct placeholder nodes unless constraints justify merging (research item).

### NAT / CGNAT
- WAN address in **100.64.0.0/10** (RFC 6598) → strong CGNAT signal; RFC1918 hop beyond gateway → upstream NAT (could be double home NAT).
- UPnP IGD `GetExternalIPAddress` WAN IP vs STUN/HTTPS-observed public IP: mismatch = upstream NAT hint. STUN only reveals the outermost mapping.
- Revelio (CAIDA) combined UPnP + STUN + TTL hairpin tests.

### DNS resolver identification
- `o-o.myaddr.l.google.com` TXT → resolver egress IP (+ ECS info).
- `whoami.akamai.net` being decommissioned → use `whoami.ds.akahelp.net`; `whoami.v4.powerdns.org` / `.v6.`.
- Reveals the actual upstream recursive resolver even when configured DNS is the router's forwarder.

### IP → ASN / geo (optional external)
- Team Cymru IP-to-ASN: free (DNS/whois/HTTPS), not for geolocation; good for one-off lookups. Rust crate `cymrust`.
- Offline datasets: **DB-IP Lite** (CC BY 4.0, monthly, CSV/MMDB), **IPinfo Lite** (CC BY-SA 4.0), **IPLocate** (CC BY-SA 4.0), IP2Location LITE. iptoasn.com (from BGP tables; license *unverified*). MaxMind GeoLite2 needs account + EULA *(details unverified)*.
- Prefer **offline datasets** by default (no third-party sees our lookups); online lookups opt-in.

Sources: [Viger et al. traceroute artifacts](https://arxiv.org/pdf/0904.2733), [CAIDA crooked paths](https://www-old.caida.org/~mjl/pubs/crooked.pdf), [MDA-Lite](https://arxiv.org/pdf/1809.10070), [Multipath tracing with Paris traceroute](https://hal.archives-ouvertes.fr/hal-01097558), [Cloudflare CGN detection](https://blog.cloudflare.com/detecting-cgn-to-reduce-collateral-damage/), [APNIC NAT traversal & CGNAT](https://blog.apnic.net/2022/05/03/how-nat-traversal-works-concerning-cgnats/), [CAIDA detecting CGN](https://www.caida.org/catalog/media/2016_detecting_cgn_isp_aims/detecting_cgn_isp_aims.pdf), [Akamai whoami](https://www.akamai.com/blog/developers/introducing-new-whoami-tool-dns-resolver-information), [PowerDNS useful names](https://powerdns.org/useful-names/), [Team Cymru IP-ASN](https://team-cymru.com/ip-asn-mapping), [cymrust](https://docs.rs/crate/cymrust/0.4.1/source/README.md), [DB-IP ASN lite](https://db-ip.com/db/download/ip-to-asn-lite), [IPinfo Lite](https://ipinfo.io/developers/ipinfo-lite-database), [IPLocate free DBs](https://iplocate.io/free-databases), [APNIC ipasn.net](https://blog.apnic.net/2026/02/09/from-the-stupid-dns-tricks-department-ipasn-net/).

---

## 7. Inference / mathematics feasibility (initial)

### Network tomography (topology from delay correlation)
- Core idea: probes to receivers *i, j* that share links have correlated delays; covariance ∝ shared-path variance → pairwise "shared path" metric → tree reconstruction (pair highest-covariance receivers, merge, repeat).
- Unicast variant: Coates/Castro/Nowak **sandwich probes**; TSP probing (Alberta thesis) combines sandwich + traceroute ideas.
- Identifiability: works for trees; logical (not physical) tree; relative shared-path lengths suffice (triple-wise probing robust to cross-traffic, Sensors 2019). Phylogenetic additive-metric methods apply (polynomial time).
- **Risk for us**: literature assumes a controlled source and many receivers along a tree with independent link delays. On a home Wi-Fi LAN the AP's shared airtime + per-device power save dominate variance → signal for "which hosts share a switch/mesh node" may be swamped. Must be tested in synthetic env with realistic Wi-Fi delay models, then on a known home network.
- Evaluation of reconstructed trees with unlabeled hidden nodes: Robinson–Foulds / quartet distance (from phylogenetics) — better than raw edge P/R.

### Wired vs wireless classification
- Smartphone/power-save RTT is inflated and unstable; sleeping devices' RTT is "rounded up to the nearest beacon interval"; chipset-dependent (CoNEXT'16). → Feature: RTT quantiles/variance, multimodality at ~100 ms (beacon interval 102.4 ms) → probabilistic "wireless power-save device" label. Wired devices: sub-ms stable RTTs. Medium confidence; not proof.

Sources: [Sensors 2019 identifiability](https://pmc.ncbi.nlm.nih.gov/articles/PMC6806598), [Coates et al. 2001](https://people.cs.rutgers.edu/~rmartin/teaching/spring03/cs553/readings/coates01.pdf), [Generalized network tomography](https://arxiv.org/pdf/1207.2530), [Princeton tomography reading](https://www.cs.princeton.edu/courses/archive/fall10/cos561/papers/Tomography03.pdf), [UAlberta TSP thesis](https://era.library.ualberta.ca/items/aa784e2d-b8f2-4775-a37b-3545e5f8e50f/download/93f7a7f1-3596-4dab-a06d-147b5ef487e1), [CoNEXT'16 Wi-Fi measurement](https://lakmalrupasinghe.github.io/papers/CoNEXT16_WiFiMeasure.pdf), [Power save RTT rounding](https://www.engineering.iastate.edu/~daji/papers/2015tvt.pdf).

---

## 8. Software stack findings (initial)

- **Graph**: `rustworkx-core` (re-exports petgraph): `betweenness_centrality` (Brandes, parallel threshold), `eigenvector_centrality` (power iteration; `None` if no convergence), `connectivity::articulation_points`, `connected_components`, `chain_decomposition`. Bridges *(unverified)*.
- **Frontend graph**: Cytoscape.js handles thousands of elements on canvas; 3.31 added experimental WebGL (3.2k nodes/68k edges: 3→10 FPS). Our scale (≤ few hundred nodes) → canvas is enough.
- **Capture**: `pcap` crate + Npcap SDK (see §2).
- **ICMP**: `winping` / `ftr` approach (IcmpSendEcho2) instead of raw-socket ping crates.

Sources: [rustworkx-core centrality](https://docs.rs/rustworkx-core/0.17.1/rustworkx_core/centrality), [rustworkx-core](https://docs.rs/rustworkx-core/), [Cytoscape WebGL preview](https://blog.js.cytoscape.org/2025/01/13/webgl-preview/).

---

## 9. Android (future phase) constraints

- Android 10+: apps **cannot read `/proc/net`** → no ARP table; `ip neigh` via exec unreliable *(unverified)*.
- Randomized MAC by default; hardware MAC only for device-owner/enterprise.
- Android 13+: `NEARBY_WIFI_DEVICES` for Wi-Fi APIs.
- **Local network permission**: opt-in in Android 16; enforced for apps targeting Android 17 (API 37) — `ACCESS_LOCAL_NETWORK` runtime permission; `NsdManager` (out-of-process) not affected during opt-in.
- Packet capture without root: **VpnService** only — own device, egress-initiated connections only, one VPN at a time (PCAPdroid).
- → Android observer = Wi-Fi info, NSD (mDNS), ICMP/TCP probes (with permission), own-traffic metadata via VpnService. Native Kotlin agent; reuse Rust core (schemas/inference) via uniffi if worthwhile.
- **Android as a positioning/survey device (localization add-on, from knowledge — verify per device):**
  - **Wi-Fi RTT (802.11mc FTM)**, Android 9+: ~1–2 m ranging to **APs that support FTM responder** (many enterprise APs do; many home routers don't). Can't range to ordinary client devices.
  - **IMU step counting / pedestrian dead reckoning + barometer (floor changes)** → the phone tracks its own position during a walk survey → automates the RSSI walk-survey (no manual tapping on the floor plan).
  - **BLE scanning** (BLUETOOTH_SCAN): RSSI of **other nearby devices' BLE advertisements** (phones, laptops, watches, earbuds, IoT). This is the main way to "hear" other devices' signals without root. Caveats: BLE addresses randomized; linking a BLE advertiser to a Wi-Fi/IP device is probabilistic.
  - **UWB** (some flagships; Jetpack `core.uwb`): ~10–30 cm ranging, but only to **cooperating UWB peers**.
  - **Wi-Fi Aware (NAN) ranging**: only between devices running a cooperating app.
  - Still impossible without root: hearing other Wi-Fi clients' frames/RSSI. Rooted phones with Nexmon-supported Broadcom chips can do monitor mode/CSI (niche).
  - Wi-Fi scan throttling (4 scans / 2 min foreground) hurts surveys; developer option "Wi-Fi scan throttling" can disable it for testing.
  - Ethics: locating personal devices = tracking people → infrastructure/fixed devices by default; personal devices opt-in only.
- **Non-root workarounds (brainstorm, verify each in an Android spike):**
  | Root would give | Non-root workaround | Quality |
  |---|---|---|
  | ARP table / host list | active probes: TCP connect (RST vs timeout = alive), UDP, `ping` binary via exec / `InetAddress.isReachable`; mDNS (NsdManager + MulticastLock), SSDP, NBNS | good host list, no MACs |
  | Other devices' MACs | NBNS NBSTAT replies (contain MAC for Windows/Samba), mDNS `deviceid=` (AirPlay), SSDP UDN/serials, EUI-64 IPv6 addresses | partial |
  | System-level network info | **Shizuku** (apps use system APIs with adb-shell privileges; started via Wireless debugging on Android 11+, user-granted, revocable); `adb shell dumpsys wifi`/`ip neigh` from the laptop *(shell-uid access on new Android versions unverified)* | medium; hidden APIs may change |
  | Monitor mode / hear other Wi-Fi clients | **External sensor**: ESP32 (promiscuous + CSI) connected via USB-OTG, BLE or Wi-Fi; or USB-OTG Wi-Fi adapter with a **userspace driver** over Android USB Host API (historical precedent: Kismet "Android PCAP" with RTL8187 — verify current feasibility) | good, needs ~$5–15 hardware |
  | Hearing other devices' signal strength | BLE scanning (built in), external ESP32 | good for BLE-advertising devices |
  | Full traffic visibility | owner-provided mirror port / flow export ingested by the backend; VpnService = own traffic only | — |
  | Precise self-position | Wi-Fi RTT + IMU dead reckoning + barometer (no root needed) | good |
- **Phone-only (no root, no plugged hardware) brainstorm:**
  - `ScanResult.getInformationElements()` (API 30+, verify) → beacon IEs incl. **BSS Load station count / channel utilization** per AP, same as laptop.
  - **Wi-Fi Direct / setup-mode beacons**: printers (`DIRECT-xx-<model>`), TVs/Miracast, Chromecast/IoT in setup mode appear in normal scan results **with RSSI** → locatable by walking.
  - **BLE advertisements** of laptops/phones/watches/IoT (Microsoft CDP beacons, Apple Continuity, Google Fast Pair, vendor IoT) → RSSI + coarse device type. Link BLE ↔ Wi-Fi device only probabilistically (co-appearance timing). Privacy-sensitive.
  - **Old spare phones as fixed anchor sensors** (no plugs): each runs the app, scans APs/BLE/Wi-Fi Direct, reports RSSI → multi-point triangulation.
  - **Phone + laptop fusion**: laptop infers device→AP attachment; phone places APs on the floor plan (Wi-Fi RTT + dead reckoning) → device location at AP-zone level.
  - Same probing as laptop (TCP connect, `ping` exec, mDNS/SSDP/NBNS) for host discovery.
  - Remains impossible: hearing other Wi-Fi clients' frames/RSSI.

Sources: [Android 10 privacy changes](https://developer.android.com/about/versions/10/privacy/changes), [Android local network permission](https://developer.android.com/privacy-and-security/local-network-permission), [Wi-Fi permissions](https://developer.android.com/develop/connectivity/wifi/wifi-permissions), [PCAPdroid FAQ](https://emanuele-f.github.io/PCAPdroid/faq), [PCAPdroid](https://github.com/emanuele-f/PCAPdroid).

---

## 10. Open items for Phase 0 spike (must verify on the actual laptop)

Already resolved by live tests on this machine (Windows 11 build 26200, unelevated) — see §13:
- ✅ `GetConnectedSsid` works **without** location permission; `netsh wlan show interfaces` fails without it.
- ✅ `IcmpSendEcho2` with per-request TTL works unelevated (TTL-expired from gateway & carrier hops; reply from 8.8.8.8).
- ✅ `GetExtendedTcpTable` returns PIDs for **all** processes unelevated (full image paths empty for system/other-session processes).
- ✅ `SendARP` works unelevated.
- ❌ `ipconfig /displaydns` (DNS cache) **requires elevation** on this build.

Still open:
1. `WlanQueryInterface` (RSSI/channel/PHY opcodes other than `current_connection`) without location; full behaviour after granting location.
2. Npcap on this laptop's Wi-Fi adapter: which broadcast/multicast frames arrive in managed mode; ARP/DHCP from other clients visible on home network?
3. `IcmpSendEcho2` **RTT resolution** (suspected 1 ms) vs QueryPerformanceCounter timing; ICMP identifier/checksum control for Paris-style flows.
4. mDNS/SSDP/WS-Discovery: ephemeral-port queries within the 3-second unicast window on Public profile.
5. `ResolveIpNetEntry2` unelevated (likely works).
6. Gateway-RTT differencing: does it cancel the laptop's own Wi-Fi jitter?
7. PostgreSQL setup path (EDB installer vs portable zip vs Docker/WSL2).

*(Sections below will be extended with the parallel research reports.)*

---

## 11. Research report A — Discovery, fingerprinting, data sources, legal, frontend, DB, Android, similar tools

### 11.0 Reconciliation note (important)
- "Non-admin" in the project prompt refers to the **network** (no router credentials), not to the laptop. The user owns the laptop, so **one-time admin installs (Npcap driver, PostgreSQL service) are acceptable**; the *running app* should still run unelevated. Npcap installed without "admin-only" restriction → non-admin capture at runtime.
- Still design every capability to degrade gracefully when Npcap is absent (useful for other users and for Android parity).

### 11.1 Discovery methods ranked by information per unit of intrusiveness
1. **Read OS neighbour cache** (`GetIpNetTable2`) — zero traffic.
2. **mDNS/DNS-SD enumeration** (`_services._dns-sd._udp.local` → PTR/SRV/TXT) — highest information yield. Query from ephemeral port ("legacy unicast") so replies pass firewall.
3. **SSDP M-SEARCH + fetch description XML** (`friendlyName`, `manufacturer`, `modelName`, `modelNumber`, `UDN`).
4. **ARP-population sweep of the /24** — send a UDP datagram/connect attempt per IP, OS ARPs, then read neighbour cache (bettercap `net.probe` pattern). Most reliable "is it there", catches ping-blocking hosts.
5. **NBNS NBSTAT, WS-Discovery** (printers, Windows hosts).
6. **Targeted TCP connects** only on already-found hosts. Suggested list: 22, 53, 80, 443, 445, 554, 631, 1900/5000, 8008/8009 (Cast), 8080, 9100, 49000 (TR-064), 62078 (iOS lockdown).
- ICMP echo: many hosts don't reply (Windows' ICMPv4-In echo rule off by default, esp. Public profile; sleeping phones). TTL gives rough OS family hint (64/128/255).
- IPv6: RA reveals prefix/router/RDNSS; `ping ff02::1` then read neighbour cache *(Windows behaviour unverified)*.
- DHCP passive (opt 12/55/60/61) needs capture and AP not filtering; Apple drops option 12 on rotating private address (anecdotal).
- LLDP/CDP: practically absent on Wi-Fi. SNMP: excluded.

**Rich mDNS TXT** *(protocol knowledge, verify)*: `_device-info._tcp` `model=` (e.g. `MacBookPro18,3`); `_airplay`/`_raop` `model=`, `deviceid=` (often real MAC even under randomization!); `_googlecast._tcp` `md=`, `fn=`, `id=`; `_hap._tcp` `md=`, `ci=` (category); `_ipp`/`_printer` `ty=`, `product=`; `_companion-link`, `_spotify-connect`, `_smb`.

### 11.2 Wi-Fi realities
- Client isolation = main failure mode (guest/hotel/enterprise). Meraki NAT-mode SSIDs: isolation on and cannot be disabled → only gateway visible.
- **Proxy-ARP artifact**: some gateways answer ARP for every IP with their own MAC → detect "many IPs, one MAC" and flag; don't create phantom devices.
- Multicast-to-unicast (Meraki default), Aruba ARP optimization, UniFi mDNS gateway → services from other VLANs may appear via reflectors.
- Enterprise subnets /20–/16 → enforce scope caps on sweeps.
- **Captive portal detection** (HTTP 302) → pause discovery until login.
- Mesh (eero/Deco/Orbi): satellites = separate IPs with same OUI; possible double NAT behind ISP router.
- Router services: dnsmasq DNS forwarder, web UI 80/443, UPnP IGD, TR-064 on 49000.
- **Typical device counts**: US households ≈17 connected devices (Parks Associates 2023–2026, 17.8 in Q1 2026); older academic HomeNet Profiler: <12 devices in 4/5 homes. → Expect **5–40 nodes at home**, "gateway only" on isolated networks.

### 11.3 MAC randomization (2024–2026)
- iOS 18/macOS 15: Off/Fixed/**Rotating (~every 2 weeks)**; Fixed default on WPA2/3, Rotating on open/weak.
- Android 10+: per-network persistent random MAC; Android 12+ non-persistent options (suggestion API, open-network overlay, dev option).
- Windows 11: per-network On/Off/Change daily; default disputed → check on the machine.
- U/L bit (0x02 of first octet; 2nd hex digit 2/6/A/E) → label "randomized", not "unknown vendor".
- RFC 9724 (Mar 2025) & RFC 9797 (Jun 2025), MADINAS WG concluded.
- OUI data: IEEE `oui.csv`/`mam.csv`/`oui36.csv` free download (redistribution terms unclear → download at runtime); Wireshark `manuf` is GPL-2.0+.
- **Identity key must be composite**: MAC + mDNS hostname/`deviceid` + SSDP UDN + Cast `id` + NetBIOS name, with confidence.

### 11.4 Fingerprinting resources & licences
| Resource | Licence/access | Usable? |
|---|---|---|
| Fingerbank | Free cloud API 300 req/h with key; DB is paid | Opt-in enrichment only (sends fingerprints to 3rd party) |
| p0f v3 | LGPL-2.1 | Needs capture; only sees SYN/SYN-ACK of connections to/from us → limited |
| Nmap OS DB | NPSL — reading/including nmap-os-db makes derivative work | **Don't bundle**; optionally shell out to user-installed nmap and parse XML |
| JA3 / JA4 (TLS client) | BSD-3 | OK — but only fingerprints **our own** apps |
| JA4+ (JA4S/H/X/SSH/T) | FoxIO License 1.1 (no monetization) | Avoid or keep non-commercial |
| Satori | licence unverified | check before use |
| mDNS TXT, SSDP XML, HTTP Server/title, TLS cert CN, NBNS, TTL | first-party | **Primary basis — own rules** |

### 11.5 External data sources
| Source | Cost/limits | Licence | Privacy |
|---|---|---|---|
| Team Cymru IP→ASN (DNS/whois/bulk) | Free; ~4h refresh | free service; not geo | sends IPs |
| iptoasn.com `ip2asn-combined.tsv` (hourly) | Free download | PDDL (per mirrors, unconfirmed) | offline |
| IPinfo Lite (country+ASN) | Free token | CC BY-SA 4.0, attribution | offline possible |
| DB-IP Lite (country/city/ASN, monthly) | Free, no account | CC BY 4.0, attribution | offline |
| MaxMind GeoLite2 | Free, **account + licence key**; delete old versions within 30 days | custom EULA | offline; account ties to you |
| RouteViews/CAIDA pfx2as | Free | CAIDA AUP (unverified) | offline |
| RIPEstat Data API | Free; register >1000 req/day; `sourceapp=`; 429s per endpoint | site terms | sends IPs |
| PeeringDB API | Free; rate-limited anon | AUP | low |
| bgp.tools | whois/bulk table.jsonl; identifying UA | site terms | sends IPs |
| STUN (`stun.l.google.com:19302`, `stun.cloudflare.com:3478`), ipify, icanhazip | Free | — | reveals public IP (inherent) |
| Resolver ID: `o-o.myaddr.l.google.com` TXT, `whoami.ds.akahelp.net` TXT, `whoami.v4.powerdns.org` | Free | — | reveals resolver/ECS |
→ **Default offline** (iptoasn + DB-IP Lite or IPinfo Lite) with attribution screen; online lookups behind a "discloses your IP" consent toggle, cached.

### 11.6 Legal / ethical (factual, not legal advice)
- **US CFAA**: "without authorization"; no federal law explicitly bans port scanning; Van Buren (2021) narrowed "exceeds authorized access".
- **UK CMA 1990 s.1**: port scanning "could meet that description" (Rapid7).
- **India IT Act 2000**: **s.43(a)** (civil) access "without permission of the owner"; **s.66** criminal if dishonest/fraudulent (up to 3 years and/or fine). "Access" defined broadly ("instructing or communicating with … resources"). → Probing others' devices without permission is arguably covered.
- Public Wi-Fi AUPs often forbid scanning/monitoring.
- **Built-in safeguards**: per-network consent gate (SSID+BSSID+subnet, "I own / have permission"); passive default on unknown networks; scope = connected subnet only, cap > /24, refuse public ranges, never scan beyond gateway; rate limit (≤50 probes/s, jitter); small port list, no vuln probes; no spoofing/deauth/credentials; audit log of every active action; kill switch.
- **Three-tier mode**: **Observe** (neighbour cache + own traffic + passive capture) → **Discover** (multicast queries + gentle sweep, after consent) → **Probe** (TCP connects, per-network opt-in).

### 11.7 Frontend
- **Cytoscape.js** canvas + **fcose** (compound-aware) + **dagre** (hierarchical upstream view); compound nodes for subnets/VLANs/mesh groups. WebGL renderer (3.31) experimental, not needed.
- Alternatives: Sigma.js+graphology (WebGL, huge graphs, no compounds), vis-network (physics struggles >1–2k), React Flow (editable diagrams <500 nodes), AntV G6 v5 (combos, thinner English docs).
- Time series: **uPlot** (live, 100k+ points) or ECharts; Recharts slows >10k points.
- **SSE caveat**: HTTP/1.1 limits ~6 connections per origin; browsers do HTTP/2 only over TLS → localhost uses HTTP/1.1 → use **one multiplexed SSE stream per tab** (commands go over REST).

### 11.8 Database
- Postgres install on Windows needs admin (EDB installer / Docker+WSL2 ~1–2 GB RAM); portable zip binaries + `initdb`/`pg_ctl` as user possible *(availability for PG17/18 unverified)*.
- JSONB: GIN `jsonb_path_ops` for containment; promote hot fields to columns; expression indexes.
- Time series: declarative range partitioning (day/week) + drop partitions for retention; **BRIN** on timestamp for append-only.
- TimescaleDB: Windows still supported self-hosted — but unnecessary. Apache AGE: **no official Windows support** → avoid. Neo4j: only justified for 100k+ edge pattern queries → no.
- Recursive CTEs (PG14+ `CYCLE`/`SEARCH`) fine for graphs of thousands of nodes.
- **Counter-recommendation from research**: SQLite (+ optional DuckDB analytics) is simpler for a single-user local app and portable to Android. → Decision point for the plan: keep PostgreSQL (user preference; richer analytics, partitioning, learning value) behind a storage abstraction; revisit SQLite for Tauri/Android packaging.

### 11.9 Android (future) — additions
- Android 17 (API 37) `ACCESS_LOCAL_NETWORK` covers TCP/UDP unicast, multicast, broadcast, mDNS/SSDP sockets **and NsdManager**; exemptions: local DNS port 53, IPs obtained via NsdManager picker. Blocked TCP times out, blocked UDP → EPERM. Apps targeting <37 get implicit grant.
- Wi-Fi scan throttling: 4 `startScan()` / 2 min foreground; 1 / 30 min background (all apps). Only relevant for BSSID survey.
- Android 14+ foreground service types required (`connectedDevice`, `dataSync`; Android 15 time-limits dataSync — unverified).
- Shared code: Rust core via **uniffi + cargo-ndk** → favours keeping discovery/fingerprint rules as portable data/Rust core.

### 11.10 Similar tools & positioning
- Fing (proprietary cloud recognition DB; "block device" reportedly ARP spoofing), nmap/Zenmap (NPSL; radial traceroute topology), NetDisco (SNMP/LLDP enterprise), Home Assistant netdisco (Python mDNS/SSDP patterns), Wireshark (GPL-2), ntopng (GPLv3 + commercial), Zeek (BSD, Linux-centric), Advanced/Angry IP Scanner (sweeps, no graph), NetBrain (commercial, credentials), **bettercap** (useful sweep-then-read-ARP pattern; **avoid** its spoofing/deauth), IoT Inspector (uses ARP spoofing — **avoid technique**), PCAPdroid, BISmark/HomeNet Profiler research.
- **Gap we fill**: none combine an evidence-graded, provenance-tracked graph + consent-gated non-admin discovery + offline upstream/ASN/resolver context + explicit uncertainty. Differentiate on explainability, not recognition-DB size.

Sources (report A): [Meraki isolation](https://documentation.meraki.com/MR/Design_and_Configure/Firewall_and_Traffic_Shaping/Wireless_Client_Isolation), [Meraki M2U](https://documentation.meraki.com/MR/Other_Topics/Multicast-Unicast_Conversion), [Parks Associates](https://www.parksassociates.com/blogs/home-systems-and-controls/the-connected-home-has-entered-its-replacement-era), [HomeNet Profiler](https://hal.sorbonne-universite.fr/hal-00835033v1/document), [Apple 102509](https://support.apple.com/en-nz/102509), [AOSP MAC randomization](https://source.android.com/docs/core/connect/wifi-mac-randomization-behavior), [RFC 9797](https://www.rfc-editor.org/rfc/rfc9797.html), [Wireshark manuf data](https://www.wireshark.org/download/automated/data/), [Fingerbank license](https://www.fingerbank.org/license), [NPSL annotated](https://nmap.org/npsl/npsl-annotated.html), [FoxIO JA4](https://github.com/FoxIO-LLC/ja4), [ip-location-db mirrors](https://github.com/sapics/ip-location-db), [DB-IP lite](https://db-ip.com/db/lite.php), [GeoLite2 EULA](https://www.maxmind.com/en/geolite2/eula), [RIPEstat API](https://stat.ripe.net/docs/data_api), [Nmap legal issues](https://nmap.org/book/legal-issues.html), [Rapid7 CMA](https://www.rapid7.com/blog/post/2021/08/12/reforming-the-uks-computer-misuse-act/), [IT Act text](https://incometaxindia.gov.in/Acts/Information%20Technology%20Act,%202000/102120000000005390.htm), [CIS India s.43](https://cis-india.org/internet-governance/resources/section-43-it-act.txt), [MDN EventSource](https://developer.mozilla.org/en-US/docs/Web/API/EventSource), [EventSource over HTTP/1.1](https://textslashplain.com/2019/12/04/the-pitfalls-of-eventsource-over-http-1-1/), [Cytoscape lib comparison](https://github.com/cytoscape/js-graph-lib-comparison/blob/master/README.md), [Timescale platforms](https://www.tigerdata.com/docs/about/latest/supported-platforms), [AGE Windows discussion](https://www.github.com/apache/age/discussions/583), [Android Wi-Fi scan](https://developer.android.com/develop/connectivity/wifi/wifi-scan), [Fing help](https://help.fing.com/hc/en-us/articles/14408571757852).

---

## 12. Research report B — Mathematics, inference & tomography feasibility

### 12.0 Verdict table
| # | Topic | Verdict | Reason |
|---|---|---|---|
| 1 | Unicast tomography (sandwich, packet-pair, additive trees, RJMCMC) | **Research-risk; switch-level infeasible** | Only round-trip ICMP; Wi-Fi jitter (ms) ≫ switch delay (µs); logical tree only |
| 2 | Wired vs wireless / mesh attachment / powerline from RTT | **Wired-vs-wireless feasible (probabilistic); mesh risky; extra switch infeasible** | Wireless/powerline add ms-scale delay+jitter; a switch adds ~10 µs |
| 3 | Traceroute: Paris/MDA/anonymous hops/alias resolution | **Basic feasible; Paris-style probably; MDA partial; alias resolution infeasible** without raw sockets | Windows ICMP API gives hop address + TTL, not reply IP-ID |
| 4 | NAT/CGNAT/double-NAT, resolver identity | **Feasible — strongest MVP item** | cheap, clear confidence tiers |
| 5 | Capture–recapture, occupancy | **Feasible as lower bound; precise counts risky** | dependent methods, tiny open population |
| 6 | Device classification + calibration | **Classifier feasible; calibration claims risky** | no labelled field data; fingerprints drift |
| 7 | Identity resolution under MAC randomization | **Feasible within a network; across rotations risky** | sparse linking signals |
| 8 | Active measurement selection (info gain) | **Feasible heuristic; theory guarantees don't transfer** | greedy IG not adaptive submodular under noise |
| 9 | Link prediction / network completion | **Drop** | LAN = small tree with zero clustering; no meaningful graph |
| 10 | Reliability theory (#P-hard, Fiedler) | **Drop heavy theory; keep SPOF list** | on a tree everything internal is a cut vertex; star Fiedler = 1 |
| 11 | Anomaly / change-point on RTT, loss, availability | **Feasible, mature** | robust stats + CUSUM/BOCPD |
| 12 | Synthetic generation & evaluation | **Feasible; ER/BA/WS/SBM are wrong models** | need hierarchical tree generator with realistic delay/Wi-Fi models |

### 12.1 Tomography — details
- Key works: Coates, Castro, Nowak et al. SIGMETRICS 2002 sandwich probes (small–large–small; spacing of the small pair measures shared path; penalized ML + MCMC); Castro et al. *Statistical Science* 2004 survey; Duffield et al. IEEE T-IT 2002 (multicast loss; **logical tree only**); Ni, Xie, Tatikonda, Yang ToN 2010 additive-metric polynomial algorithms (exponential convergence in #probes); Eriksson et al. INFOCOM 2010 (~94% fewer probes, simulation); Pan et al. Sensors 2019 (cross-traffic biases pairwise estimates → use relative lengths over triples).
- Assumptions: source-controlled probes with receiver-side timing; shared-link queueing comparable to noise; stable tree routing; additive metrics; degree-2 nodes unidentifiable.
- Why it breaks for us:
  - Only RTT. Echo-reply spacing could substitute for receiver spacing only if reverse path doesn't re-space — but the laptop's own Wi-Fi downlink (A-MPDU aggregation, retries, contention) randomizes spacing. *(No paper validates this on LANs.)*
  - **SNR ≈ 0.01 per probe**: 1500 B serializes in ~12 µs @1 Gb/s, ~120 µs @100 Mb/s vs 1–20+ ms Wi-Fi jitter; noise non-stationary.
  - All probes share the laptop's Wi-Fi hop (the root) → no structural info there.
  - **Windows `IcmpSendEcho` `RoundTripTime` likely 1 ms resolution** *(verify)* → must time with `QueryPerformanceCounter` (tens of µs user-space noise). TCP-connect timing is an unprivileged alternative.
  - Power-save responders: beacon-quantized delays (~100 ms+).
  - Many hosts block echo; IoT erratic.
  - Switches/bridged mesh don't decrement TTL → all LAN hosts "0 hops".
- Identifiability: at most a logical tree rooted at the laptop over responsive hosts; a switch with only one responsive host behind it is undetectable; "direct to router" ≡ "switch with silent ports".
- No published validation from a Wi-Fi client inside a home/office LAN.

### 12.2 Wired vs wireless / mesh / powerline
- Literature: Sundaresan, Feamster, Teixeira PAM 2016 (runs **on the gateway**); Sharma et al. arXiv 2311.05499 (Wi-Fi is the bottleneck 100% of the time for >800 Mb/s access); UMass TRs 2011/2013 (25th percentile + entropy features near-perfect wired/wireless separation for Linux; entropy more robust for Windows; OS- and contention-dependent); Wei et al. 2006 passive WLAN detection.
- **No published client-only home topology discovery method found.**
- Stronger non-tomographic evidence for mesh: Wi-Fi BSS list (same SSID, multiple BSSIDs, vendor OUIs) → number of APs/mesh nodes; mesh nodes self-announce via mDNS/SSDP. Neither gives client→node attachment.
- Candidate trick *(core unvalidated assumption)*: **difference host RTT against gateway RTT** to cancel the laptop's own Wi-Fi jitter.

### 12.3 Traceroute
- Paris traceroute (Augustin 2006), MDA (Veitch et al. INFOCOM 2009), MDA-Lite (arXiv 1809.10070), Diamond-Miner (NSDI 2020).
- Anonymous routers: Yao et al. INFOCOM 2003 — minimal-anonymous-node topology intractable; Gunes & Sarac INFOCOM 2008. From a **single source** the upstream path is one chain: a `*` in one trace is one hop; NP-hardness only arises merging many traces. Merge stars at the same position between same known neighbours heuristically.
- Alias resolution (MIDAR — Monotonic Bounds Test on IP-ID; Ally; RadarGun; Mercator via UDP port-unreachable) all need IP-ID or UDP/ICMP-unreachable capture → **infeasible without Npcap/admin**, low value from one vantage.
- Paris-style for ICMP: load balancers hash ICMP checksum/identifier; try holding checksum constant by compensating payload bytes *(verify feasibility with Windows API)*.
- Output = **interface-level path**, not router graph.

### 12.4 NAT/CGNAT/resolver — confidence tiers
- Signals: own address, UPnP IGD WAN address, STUN/HTTPS public address (RFC 5389/8489; RFC 5780 behaviour discovery). NAT Revelio (Lutu et al. PAM 2016) characterizes home first to avoid misattributing a 2nd home NAT to ISP; follow-up across 5,121 vantage points found ~10% of ISPs with some CGN.
- Confidence: UPnP WAN in 100.64/10 → **very high**; public ≠ UPnP WAN → **high**; 100.64/10 hop in traceroute → **high**; RFC1918 hop 2 → **medium** (ISPs number infra privately without NAT); STUN NAT type → **medium** (varies over time/destination).
- Resolver: `o-o.myaddr.l.google.com` TXT / `whoami.ds.akahelp.net`; query 8.8.8.8 directly and compare answering resolver → **transparent DNS interception detection**.

### 12.5 Capture–recapture & occupancy
- Methods: Lincoln–Petersen / Chapman (2 sources), log-linear models with dependence (Fienberg 1972), Chao lower bound, M_t / M_h / M_th, occupancy models (MacKenzie et al. 2002).
- Networking precedent: Zander, Andrew, Armitage (IPv4 address-space usage), CARDCount NDSS 2023 (botnet size; IPs poor identifiers).
- Failure modes: **positive dependence** (all need device awake; mDNS/SSDP favour chatty devices) → 2-source estimates biased **low**; non-closed population; heterogeneous detectability; tiny N (10–80) → wide intervals; ARP sweep already near-complete for awake same-L2 IPv4 hosts; zero-detectability devices (isolated, IPv6-only, other subnet) invisible to any estimator.
- **Better framing: occupancy over repeated scan rounds** (device = site, round = survey, per-method detection probability) → "phone probably present but asleep (P=0.8)". Show Chao/log-linear lower bound as an **interval** with stated assumptions.

### 12.6 Device classification
- Evidence: OUI (useless if randomized); DHCP 55/60/12 (capture only; only at join — renewals unicast to server; Windows DHCP client holds UDP 68); mDNS/SSDP (active, good); hostname patterns; reply TTL; p0f/Nmap need raw packets.
- Accuracy literature: IoT Sentinel (Miettinen ICDCS 2017; ~81.5% over 27 types *(unverified figure)*); Kolcun et al. TMA 2021 — **accuracy degrades up to 40 pp within weeks (12–21 pp avg)**; Fingerbank spoofable (Chalmers thesis).
- Naive Bayes overconfident due to correlated features (OUI/hostname/mDNS encode same vendor) → tempered/shrunk likelihoods or grouped evidence.
- Calibration (Platt, isotonic, temperature scaling; Guo et al. 2017 ECE/reliability diagrams) needs held-out labelled set → build a **curated lab corpus**; user confirmations are biased to easy cases.

### 12.7 Identity resolution
- RFC 9724 (Mar 2025). Within one LAN MACs usually stable days–weeks.
- Linking signals: mDNS hostnames/instance names, DHCP opt 12 (if captured), NetBIOS/LLMNR names, service/port sets, **SSDP UUIDs (often persistent — strong)**. Option 61 usually MAC-derived (rotates); RFC 7217 stable-privacy IPv6 changes per network.
- Method: **Fellegi–Sunter record linkage** (m/u probabilities via EM, thresholds) → transitive closure or correlation clustering. Evaluate with pairwise P/R/F1 and **B-cubed** on synthetic rotation traces.
- Ethics: frame as "same device as earlier on this network", not defeating randomization.

### 12.8 Active measurement selection
- Golovin & Krause JAIR 2011 adaptive submodularity; **plain greedy IG is not adaptive submodular in general**, noisy tests break guarantees; EC² (Golovin, Krause, Ray NIPS 2010) restores them *(verify)*.
- Tomography-specific: arXiv 1212.2310 (multi-source), Qiao et al. 2016 adaptive path selection, Krishnamurthy & Singh (MSR).
- For us: hypothesis space small → exact expected IG cheap; **hard part is the per-probe likelihood model**; trade information vs probe cost (airtime, waking devices).

### 12.9 Link prediction — drop
- Liben-Nowell & Kleinberg 2007, Adamic–Adar, Katz, SBM; Kim & Leskovec SDM 2011 (KronEM). All rely on triadic closure / heavy tails / self-similarity — absent in a 20-node tree. If ever used: PR curves, not AUROC (class imbalance).

### 12.10 Reliability — mostly drop
- #P-hard in general (Valiant 1979; Provan & Ball 1983). On a tree: reliability = product along path; every non-leaf is an articulation point; star Fiedler value = 1.
- Keep: "single points of failure on your path to the Internet" list; **Monte Carlo over topology hypotheses** ("P(NAS shares a switch with TV)").

### 12.11 Time series
- EWMA, robust z (median/MAD), CUSUM, Page–Hinkley, BOCPD (Adams & MacKay 2007, exact for conjugate models), STL (needs weeks).
- RTT: model windowed quantiles (min/median/p95) of **log-RTT**, or Student-t likelihood in BOCPD. Loss: Beta-Binomial per window. Availability: 2-state Markov chain.
- False-alarm control: set CUSUM thresholds by target average run length; multiple-testing correction across devices×metrics; **suppress self-induced changes** (own probing, laptop roaming) — condition on own BSSID/RSSI.
- Benchmark: van den Burg & Williams arXiv 2003.06222 *(verify)*.

### 12.12 Synthetic generation
- ER/BA/WS/SBM unrealistic for LANs (shallow star-of-stars trees, degree capped by port counts, wireless layer). Router-level realism refs: GT-ITM transit-stub (Zegura), HOT critique (Li, Alderson, Doyle, Willinger SIGCOMM 2004).
- **Recommended custom hierarchical sampler**: ISP (optional CGN) → CPE (optional double NAT) → router/AP → random tree of switches / mesh nodes (wired or wireless backhaul) / powerline bridges with degree caps → devices with behaviour profiles (sleep/power-save, ICMP policy, mDNS/SSDP chattiness, MAC rotation) → per-link delay (serialization + propagation + queueing; heavy-tailed Wi-Fi airtime; beacon-quantized PSM; ICMP rate limits).
- Keep ER/BA/WS/SBM only for **graph-algorithm testing** and as negative controls.
- Tools: NetworkX (`random_labeled_tree`, `balanced_tree`, `stochastic_block_model`); ns-3 (802.11; WSL on Windows); Mininet Linux-only, wired-only → not useful.
- **Sim-to-real gap is the real risk** → calibrate generator RTT distributions against a few real homes.
- Metrics: **Robinson–Foulds** (leaves = hosts, internal = hidden devices; bipartition P/R = hidden-structure edge P/R/F1), **quartet** (unrooted) and **triplet** (rooted at laptop/gateway) distances; probabilistic outputs: Brier, **log score** (preferred with few hypotheses), ECE + reliability diagrams.

### 12.13 Learning resources
Free: Barabási *Network Science* (networksciencebook.com); Easley & Kleinberg *Networks, Crowds, and Markets*; [Castro et al. 2004 survey](https://nowak.ece.wisc.edu/StatSci04.pdf); [Gelman BDA3 PDF](https://sites.stat.columbia.edu/gelman/book); MacKay *ITILA* (inference.org.uk/itila); Boyd & Vandenberghe *Convex Optimization*; Murphy *Probabilistic ML* (probml.github.io); McElreath *Statistical Rethinking* lectures (book not free).
Paid: Newman *Networks* 2e; Kolaczyk *Statistical Analysis of Network Data*; Cover & Thomas; MacKenzie *Occupancy Estimation and Modeling*; McCrea & Morgan *Capture–Recapture*.

### 12.14 Consequences for the plan
**MVP / early add-ons (realistic):**
1. Upstream characterization: traceroute (Paris-style if feasible), anonymous-hop merging, NAT/CGNAT/double-NAT with confidence tiers, resolver identity + DNS interception detection.
2. Inventory with honest uncertainty: ARP/ping/TCP/mDNS/SSDP/NetBIOS discovery; tempered naive-Bayes typing; occupancy "present but asleep"; Chao-style lower-bound interval.
3. Wired-vs-wireless probability; mesh-node count from BSS scan + announcements (not tomography).
4. Monitoring: median/MAD, CUSUM, BOCPD on log-RTT quantiles; Beta-Binomial loss; false-alarm budget; self-roaming suppression.
5. **Synthetic hierarchical generator + evaluation harness — build early.**
6. Within-network identity linking (Fellegi–Sunter on names/UUIDs).
7. Expected-information-gain probe selection (heuristic).

**Long-shot research (experimental, labelled):** delay-based clustering by shared attachment point (go/no-go testbed: 2 mesh nodes, 1 powerline pair, 1 unmanaged switch; check Windows timing resolution first); calibrated device-type probabilities (needs labelled corpus; drift); cross-rotation identity linking for silent devices.

**Drop:** switch-level physical topology from timing; router-level alias resolution; link prediction / network completion; reliability theory beyond SPOF + Monte Carlo over hypotheses; ER/BA/WS/SBM as realism models.

**Verify before committing:** (1) Windows ICMP API RTT resolution & IP-ID exposure; (2) Npcap/admin acceptability (changes DHCP fp, p0f, alias resolution, timing); (3) whether gateway-RTT differencing removes laptop Wi-Fi jitter.

Sources (report B): [Coates et al.](https://people.cs.rutgers.edu/~rmartin/teaching/spring03/cs553/readings/coates01.pdf), [Castro 2004](https://nowak.ece.wisc.edu/StatSci04.pdf), [Duffield multicast topology](https://www.hajim.rochester.edu/ece/sites/gmateos/ECE442/Readings/multicast_topology.pdf), [Additive metrics](https://ar5iv.arxiv.org/html/0809.0158), [Ni et al. ToN](https://dblp1.uni-trier.de/rec/journals/ton/NiXTY10.html), [Eriksson INFOCOM 2010](https://dblp.uni-trier.de/rec/conf/infocom/ErikssonDBN10.html), [Sensors 2019](https://pmc.ncbi.nlm.nih.gov/articles/PMC6806598), [Rabbat JSAC06](https://www.tsp.ece.mcgill.ca/Networks/projects/pdf/rabbat_JSAC06.pdf), [Sundaresan PAM16](https://collaborate.princeton.edu/en/publications/home-network-or-access-link-locating-last-mile-downstream-through/), [Sharma 2023](https://arxiv.org/abs/2311.05499), [UMass 2013](https://web.cs.umass.edu/publication/docs/2013/UM-CS-2013-001.pdf), [UMass 2011](https://web.cs.umass.edu/publication/docs/2011/UM-CS-2011-032.pdf), [MDA INFOCOM09](https://paris-traceroute.net/images/infocom2009.pdf), [Diamond-Miner](https://usenix.org/system/files/nsdi20-paper-vermeulen.pdf), [Yao anonymous routers](https://www.nokia.com/bell-labs/publications-and-media/publications/topology-inference-in-the-presence-of-anonymous-routers/), [Gunes & Sarac](https://researchwith.stevens.edu/en/publications/resolving-anonymous-routers-in-internet-topology-measurement-stud/), [MIDAR](https://www.caida.org/catalog/papers/2013_alias_resolution_midar/alias_resolution_midar.pdf), [NAT Revelio](https://users.caida.org/~amogh/papers/revelio-PAM16.pdf), [Big NAT](https://arxiv.org/abs/1704.01296), [Zander capture-recapture](https://findanexpert.unimelb.edu.au/scholarlywork/1373238-estimating-ipv4-address-space-usage-with-capture-recapture), [IoT Sentinel](https://arxiv.org/abs/1611.04880), [Kolcun TMA21](https://arxiv.org/abs/2107.07818), [Guo calibration](https://arxiv.org/abs/1706.04599), [RFC 9724](https://www.rfc-editor.org/info/rfc9724), [Adaptive submodularity](https://arxiv.org/abs/1003.3967), [Active multi-source topology](https://arxiv.org/abs/1212.2310), [Qiao 2016](https://www.ncbi.nlm.nih.gov/pmc/articles/PMC5049780/), [Kim & Leskovec](https://www.osti.gov/biblio/1035599), [BOCPD](https://arxiv.org/abs/0710.3742).

---

## 13. Research report C — Windows APIs & Rust crates (incl. live tests on this laptop)

Tests ran on Windows 11 build 26200 (25H2), unelevated UAC split token. **[tested]** = observed on this machine.

### 13.1 Capability / privilege matrix (authoritative — supersedes §1 where different)
| Capability | API / crate | Privilege | Verdict |
|---|---|---|---|
| Interfaces, routes, neighbour table | GetAdaptersAddresses, GetIpForwardTable2, GetIpNetTable2 (`windows-sys`, `netdev`, `ipconfig`) | User | Works |
| Active ARP/NDP | SendARP **[tested]**, ResolveIpNetEntry2 (likely) | User | Works (blocking → `spawn_blocking`) |
| Change notifications | NotifyIpInterfaceChange, NotifyRouteChange2, NotifyUnicastIpAddressChange, NotifyNetworkConnectivityHintChange (Win10 2004+); NLM INetworkEvents | User | Works |
| SSID | WinRT `WlanConnectionProfileDetails.GetConnectedSsid`; `NetworkInformation.GetInternetConnectionProfile()` | User, **no location [tested]** | Works |
| BSSID / RSSI / scan / BSS list | WlanQueryInterface(current_connection), WlanGetNetworkBssList, WlanScan, WlanGetAvailableNetworkList | **Location consent** | Works with caveats |
| Ping / traceroute | IcmpSendEcho2 / Icmp6SendEcho2 with TTL | User **[tested]** | Works |
| Raw sockets | SOCK_RAW | Admin (raw ICMP socket creation succeeded unelevated but received no replies; TCP/UDP/raw → WSAEACCES) **[tested]** | Don't use |
| TCP connect probing | `socket2`/tokio | User | Works (half-open limit removed since Vista SP2) |
| Connection table + PIDs | GetExtendedTcpTable/UdpTable OWNER_PID (`netstat2`, `listeners`) | User **[tested]** | Works (OWNER_MODULE/service names need admin) |
| Per-connection RTT/bytes | Get/SetPerTcpConnectionEStats | Admin (Set) | Needs admin → postpone |
| ETW DNS-Client / TCPIP | StartTrace/EnableTraceEx2 (`ferrisetw` 1.2.0) | Admin or Performance Log Users | Needs one-time admin (group membership) |
| DNS cache dump | DnsGetCacheDataTable (undocumented), `ipconfig /displaydns` | **Elevation on build 26200 [tested]** | Needs admin → drop |
| Packet capture | Npcap + `pcap` | User if Npcap installed without `/admin_only` | Works with caveats (one-time admin install) |
| Passive multicast listening (mDNS/SSDP/WSD) | `mdns-sd`, `socket2` + SO_REUSEADDR | User; **inbound firewall rule needs admin** | Works with caveats |
| Graph analytics | petgraph 0.8.3, rustworkx-core 0.18.1 | — | Works |

### 13.2 WLAN location gating — precise list
- Gated (ERROR_ACCESS_DENIED without precise-location consent): `WlanGetAvailableNetworkList`, `WlanGetNetworkBssList`, `WlanScan`, `WlanQueryInterface(wlan_intf_opcode_current_connection)`, `WlanRegisterNotification` with MSM source, `Windows.Devices.WiFi`, `NetworkInformation.GetLanIdentifiers` (drops WLAN info). One-time per-app prompt (24H2+) for user-context processes outside System32.
- Not on gated list: `WlanEnumInterfaces` and other `WlanQueryInterface` opcodes (RSSI/channel/PHY likely available *(verify)*); BSSID requires the gated opcode.
- Request/check: `WiFiAdapter.RequestAccessAsync()` / `Geolocator.RequestAccessAsync()`; `AppCapability.CheckAccess("wiFiControl")` (returns UserPromptRequired); `AppCapability.AccessChanged`; deep link `ms-settings:privacy-location`; unpackaged apps also need "Let desktop apps access your location". Each call lights the location tray icon → throttle.

### 13.3 ICMP implementation notes
- IcmpSendEcho2 async: event or APC → `ERROR_IO_PENDING` → `IcmpParseReplies`. With Tokio: `RegisterWaitForSingleObject` on event handle, or synchronous call on `spawn_blocking`.
- Test: TTL=1 → `IP_TTL_EXPIRED_TRANSIT` (11013) from gateway; TTL=3 → carrier hop; TTL=64 → 8.8.8.8 replied.
- No documented local rate limit; routers rate-limit Time Exceeded → missing hops.
- **Write a thin own IcmpSendEcho2 wrapper (~150 lines)**: `winping` abandoned (2020); `ftr` 0.10.0 uses native API but very low adoption; `surge-ping` falls back to raw sockets on Windows (**needs admin — unsuitable**); `tracert`/`trippy-core` likely raw sockets on Windows *(unverified)*.

### 13.4 DNS & DoH
- DNS cache scraping: admin-only on this build (possibly related to a July 2026 DNS privilege fix, CVE-2026-50295 — *unverified link*).
- Windows 11 DNS Client supports DoH; Chromium "secure DNS" auto-upgrade and Firefox TRR bypass the OS resolver → **port-53 capture misses a growing share**. ETW DNS-Client sees OS-resolver queries (incl. Windows DoH) but not browser-internal DoH. mDNS/LLMNR/NBNS remain plaintext.
- → DNS observations must carry a visibility caveat: "OS-resolver plaintext queries only".

### 13.5 Npcap (refined)
- Installer flags: `/winpcap_mode` (default yes), `/admin_only` (NpcapHelper.exe UAC prompt per handle), `/dot11_support`, `/loopback_support` (legacy; current builds capture loopback via `NPF_Loopback`). **Install needs admin.**
- Managed-mode Wi-Fi capture: own unicast + broadcast/multicast (ARP, mDNS, SSDP, DHCP, LLMNR, NBNS) → valuable for passive discovery. Disable promiscuous on Wi-Fi ("failed to set hardware filter"). Monitor mode chipset-dependent; many laptop Intel/Realtek drivers managed-only.
- `pcap_sendpacket` works for whoever can open the device (standard users if not `/admin_only`) — ARP injection possible; we use it only for ordinary ARP requests at most, never spoofing.
- **NPF sits below WFP** → Npcap sees multicast/broadcast regardless of firewall rules *(widely relied upon, not explicitly documented)*. This is the cleanest way around the firewall-blocks-passive-listening problem.

### 13.6 Firewall (refined)
- Standard user, first listen with no rule: **block rules are created whatever the user clicks**; prompt won't reappear until rules deleted. → Unsolicited inbound multicast (mDNS announcements, SSDP NOTIFY, WS-Discovery Hello) blocked for our app unless an admin adds a rule. Unfamiliar networks = Public profile.
- Unicast replies to **our** multicast queries allowed for 3 s → active M-SEARCH, mDNS QU queries, WS-Discovery Probe work without a rule. Responders that reply **by multicast** to 5353 are not covered.
- Ports in use on this machine **[tested]**: UDP 5353 bound by brave & steamwebhelper; 5355 by svchost (Dnscache, LLMNR); 1900 by svchost (SSDP Discovery) on specific addresses; 3702 by fdPHost/FDResPub when running. SO_REUSEADDR sharing works. Prefer ephemeral-port query sockets.

### 13.7 Interface selection algorithm
- This machine lists **17 adapters (`Get-NetAdapter -IncludeHidden`), only 2 hardware**: vEthernet (Hyper-V/WSL/Default Switch), Docker, VPN TAP, Wintun/WireGuard, Wi-Fi Direct virtual, Bluetooth PAN, Teredo/6to4/IP-HTTPS, Kernel Debug.
- Algorithm: (1) `GetBestInterfaceEx`/`GetBestRoute2` toward a public IP → egress if; (2) confirm via GetAdaptersAddresses/GetIfTable2: `IfType == IF_TYPE_IEEE80211 (71)`, `OperStatus == Up`, `HardwareInterface` flag, `PhysicalMediumType == NdisPhysicalMediumNative802_11`, has gateway; (3) cross-check NLM `GetAdapterId` + WlanEnumInterfaces GUIDs; (4) if best route is a full-tunnel VPN, report it but map the LAN via the physical Wi-Fi interface; (5) re-run on NotifyRouteChange2 / NotifyIpInterfaceChange.

### 13.8 Rust crate shortlist (versions as of 2026-12-05)
| Purpose | Crate | Version | Note |
|---|---|---|---|
| Win32 FFI | `windows-sys` | 0.101.0 | raw C APIs, fast compile |
| COM/WinRT (NLM, GetConnectedSsid, AppCapability) | `windows` | 0.101.0 | use alongside windows-sys |
| Capture | `pcap` | 2.5.0 | runtime wpcap.dll loading; `capture-stream` |
| Packet parsing | `etherparse` | 0.21.1 | zero-copy, active |
| Interfaces/gateway | `netdev` | 0.48.1 | successor of `default-net` |
| mDNS | `mdns-sd` | 0.22.1 | pure Rust |
| DNS | `hickory-resolver`/`-proto` | 0.26.4 | resolver-ID queries, parsing |
| Sockets | `socket2` | 0.6.5 | SO_REUSEADDR, multicast joins |
| Connection table | `netstat2` / `listeners` | 0.11.2 / 0.6.1 | wrappers for GetExtendedTcpTable |
| Process info | `sysinfo` | 0.40.5 | exe names |
| UPnP IGD | `igd-next` | 0.18.0 | often disabled on foreign networks |
| STUN | `stunclient` / `stun-rs` | 0.4.2 / 0.1.11 | |
| DB | `sqlx` | 0.9.1 | pure-Rust Postgres driver |
| HTTP/SSE | `axum` + `tokio` | 0.8.9 / 1.54.1 | `axum::response::sse` |
| OpenAPI / TS types | `utoipa` / `ts-rs` | 6.0.0 / 12.0.1 | |
| Graph | `petgraph` / `rustworkx-core` | 0.8.3 / 0.18.1 | |
| Linear algebra | `nalgebra` (SymmetricEigen) or `faer` | 0.35.0 / 0.24.4 | pure Rust; **avoid `ndarray-linalg`** (LAPACK pain on MSVC) |
| Stats | `statrs` | 0.19.1 | |
| RNG | `rand` + `rand_chacha` | 0.10.4 / 0.10.0 | fixed-seed ChaCha for reproducibility (StdRng not stable across versions) |
| ETW (optional) | `ferrisetw` | 1.2.0 | slow-moving |
| Avoid | `pnet` (stale, link-time SDK), `surge-ping` (raw on Windows), `winping` (abandoned), `ndarray-linalg` | | |

Sources (report C): [GetIpNetTable2](https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-getipnettable2), [SetIpNetEntry2](https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-setipnetentry2), [ResolveIpNetEntry2](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-resolveipnetentry2), [NotifyNetworkConnectivityHintChange](https://learn.microsoft.com/windows/win32/api/netioapi/nf-netioapi-notifynetworkconnectivityhintchange), [Wi-Fi location changes](https://learn.microsoft.com/en-us/windows/win32/nativewifi/wi-fi-access-location-changes), [IcmpSendEcho2](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho2), [KB969710 half-open limit](https://mskb.pkisolutions.com/kb/969710), [GetPerTcpConnectionEStats](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getpertcpconnectionestats), [StartTrace](https://learn.microsoft.com/windows/win32/api/evntrace/nf-evntrace-starttracea), [ETW security (Chappell)](https://geoffchappell.com/notes/windows/etw/security.htm), [Windows DoH client](https://learn.microsoft.com/windows-server/networking/dns/doh-client-support), [rust-pcap](https://github.com/rust-pcap/pcap), [surge-ping](https://github.com/kolapapa/surge-ping), [ftr](https://docs.rs/crate/ftr/latest), [petgraph algo](https://docs.rs/petgraph/latest/petgraph/algo/index.html), [rustworkx-core connectivity](https://docs.rs/rustworkx-core/latest/rustworkx_core/connectivity/index.html), [Firewall rules behaviour](https://learn.microsoft.com/windows/security/operating-system-security/network-security/windows-firewall/rules), [MS-GPFAS unicast response](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gpfas/ce0afeb1-d9fb-4e8c-b797-22991ebd6658).

---

## 14. Consolidated feasibility verdicts per module (planning input)

| Module | Verdict | MVP scope | Postpone | Reject |
|---|---|---|---|---|
| 1 Observation agent | **Feasible** | IP Helper tables + notifications, NLM, SSID (WinRT), optional WLAN details w/ location consent, interface selection algo, connection table+PIDs | ETW (needs Perf Log Users), TCP ESTATS | DNS cache scraping, monitor mode |
| 2 Device discovery | **Feasible; coverage network-dependent** | neighbour cache, mDNS/SSDP/WSD/NBNS active queries (ephemeral port), ARP-population sweep (consent), ICMP sweep, optional Npcap passive (ARP/DHCP/mDNS/SSDP/NDP), visibility profile, proxy-ARP artifact detection, captive-portal pause | IPv6 multicast-ping discovery | ARP spoofing / any interception |
| 3 Fingerprinting | **Feasible as heuristic** | own rules over mDNS TXT, SSDP XML, NBNS, hostname, TTL, OUI (non-random MACs only), tempered naive Bayes, evidence list | Fingerbank opt-in, calibration with lab corpus, DHCP fp via Npcap | bundling Nmap OS DB, crafted-packet OS detection |
| 4 Traffic intelligence | **Feasible for own traffic only** | connection table + PIDs, Npcap flow metadata (own + broadcast/multicast), port-53 DNS with DoH caveat, protocol/destination stats | JA4 (own TLS), ETW DNS | payload storage, others' unicast |
| 5 Infrastructure | **Feasible — strongest** | ICMP traceroute (interface-level), anonymous-hop placeholders, public IP (STUN/HTTPS, opt-in), offline ASN, NAT/CGNAT/double-NAT tiers, resolver identity + interception check, UPnP IGD WAN IP | Paris-style flow control, MDA | alias resolution |
| 6 Graph engine | **Feasible, low risk** | typed nodes/edges, membership (hyper)edges for subnets, manual BFS/DFS/Dijkstra/Brandes/Tarjan cross-checked vs petgraph/rustworkx/NetworkX | Louvain on larger graphs | — |
| 7 Topology inference | **Partly feasible** | hypothesis representation, NAT-layer hypotheses, wired-vs-wireless probability, mesh-node count from BSS list, occupancy presence, Chao lower bound, within-network identity linking | delay-covariance tomography (go/no-go testbed), info-gain probe selection | switch-level physical topology claims, link prediction |
| 8 Anomaly detection | **Feasible, mature** | robust z, CUSUM, Beta-Binomial loss, appearance/disappearance events | BOCPD, STL (needs weeks) | deep learning |
| 9 Reliability | **Low value on LANs** | SPOF-on-path-to-Internet list, what-if node removal on graph | Monte Carlo over topology hypotheses | heavy reliability theory as a headline feature |
| 10 History | **Feasible** | immutable observations, snapshots, session diff, algorithm versions | cross-network device linking (privacy) | — |
| Synthetic lab | **Feasible, essential** | hierarchical LAN generator + observation simulator using the same observation schema + RF/triplet/edge-F1/Brier/log-score; ER/BA/WS/SBM for algorithm tests | ns-3 calibration | Mininet (Linux, wired-only) |

### Key decisions surfaced for the plan
1. **Privilege model**: app runs unelevated; optional one-time admin steps (Npcap install without `/admin_only`; optional firewall rule; optional Performance Log Users) each unlock clearly listed features.
2. **Three operating tiers**: Observe (default) → Discover (consent per network) → Probe (opt-in per network).
3. **Database**: PostgreSQL remains viable (one-time admin install acceptable on own laptop; pure-Rust `sqlx`); keep a storage boundary so SQLite is possible later for Tauri/Android. Skip TimescaleDB/AGE/Neo4j/Redis.
4. **Topology tomography = research track** with an explicit go/no-go experiment, not an MVP promise.
5. **Replace ER/BA/WS/SBM-as-realism** with a hierarchical LAN generator; keep the classic models for algorithm validation.
6. **Drop** link prediction and heavy reliability theory as headline features; repurpose effort into upstream/NAT inference, presence/occupancy modelling, and calibration.
7. **Realtime**: one SSE stream per tab (HTTP/1.1 6-connection limit on localhost); commands via REST.

---

## 15. Scenario update (2026-12-05): owner permission + enterprise-scale test networks

User context: has network-owner permission; wants to test on large ("industrial-size") infrastructure using only a normal client connection (no router/switch credentials). User owns the laptop → one-time admin installs (Npcap etc.) acceptable.

### 15.1 What permission changes — and what it doesn't
- **Changes**: legal/ethical gating. Active discovery (sweeps, TCP probes, traceroute to internal subnets, Npcap-based crafted probes) becomes allowed → enable Discover/Probe tiers on those networks.
- **Does not change**: physics and OS limits. Others' unicast traffic still invisible on Wi-Fi; client isolation, VLANs, ACLs, multicast filtering still apply; Windows privilege limits still apply.
- **Owner permission ≠ IT/security sign-off.** On enterprise networks IDS/IPS, NAC and EDR may flag or quarantine the laptop. Get written approval from the IT/security team, agree scope (subnets), time window and rate limits, and ideally have the laptop whitelisted.

### 15.2 Feature feasibility: home vs enterprise (normal client connection)
| Feature | Home | Enterprise | Why it differs |
|---|---|---|---|
| Local config / gateway / DNS / routes | ✅ | ✅ | same |
| L2 discovery (ARP, neighbour cache) | ✅ whole LAN | ⚠️ **own VLAN only** | Wi-Fi clients usually on a separate VLAN from servers/printers/wired users |
| Multicast discovery (mDNS/SSDP) | ✅ rich | ⚠️ often filtered/limited; mDNS gateways may reflect services | enterprise APs suppress multicast |
| Client isolation | rare | ⚠️ common on guest SSIDs; less on corporate SSID | |
| Discovery of other subnets | n/a | ✅ **better** — ICMP/TCP sweeps of routed internal subnets (with permission), subject to inter-VLAN ACLs | routed reachability, no MACs (MAC only visible on own L2) |
| Traceroute / L3 topology | trivial chain | ✅ **much more valuable** — traceroutes to many internal destinations reveal core/distribution routers, subnet gateways, a real multi-path L3 interface graph | |
| Alias resolution, Paris/MDA traceroute | n/a | ✅ **feasible with Npcap** (inject crafted packets via `pcap_sendpacket`, read IP-ID from captured replies) — no longer blocked since admin install is OK | needs Npcap without `/admin_only`; Phase 2+ |
| Graph analytics (centrality, articulation points, bridges, communities) | trivial (star) | ✅ **meaningful** on the inferred L3 router/subnet graph | real hierarchy, redundancy, ECMP |
| Reliability / what-if failures | low value | ✅ **meaningful** on L3 graph (logical-only, not physical) | redundancy visible via ECMP/multiple paths |
| Link prediction | drop | ⚠️ still weak; only as research on L3 graph completion (missing links between observed routers) | |
| Device fingerprinting | ✅ consumer devices announce a lot | ✅ different evidence: TLS certificate CN/issuer, HTTP Server/title, open-port profiles (printers 9100/631, IP phones 5060, cameras 554, APs/controllers), reverse DNS naming conventions (often very informative in enterprises) | |
| DHCP fingerprinting (Npcap) | ✅ if broadcasts visible | ⚠️ own VLAN only (DHCP relayed to server) | |
| Traffic intelligence | own traffic | own traffic only | same limit |
| Delay tomography inside L2 | research-risk | ⚠️ still dominated by own Wi-Fi hop; **test also over wired Ethernet** if a port is available (µs-level timing becomes plausible) | |
| NAT / upstream / resolver identity | ✅ | ✅ (often split-horizon DNS, proxies, internal resolvers, egress firewalls) | |
| Capture–recapture / occupancy | ✅ | ✅ more data, better estimates per subnet | |
| Scale (nodes) | 5–40 | hundreds–thousands of hosts, tens–hundreds of L3 interfaces | Cytoscape canvas OK to a few thousand; need aggregation (collapse subnets into compound nodes) |

### 15.3 Enterprise-specific constraints to design for
- **Scan scale**: a /16 = 65,536 addresses; at 50 probes/s ≈ 22 min per pass. Need scheduling, resumable scans, per-subnet budgets, adaptive rate limiting.
- **ICMP filtered between segments** → combine ICMP + TCP connect (443/22/80) for liveness; record "filtered" vs "no response".
- **802.1X / NAC** may assign different VLAN per user/device; record VLAN context per session (gateway, subnet, DHCP options).
- **Split-horizon DNS, internal resolvers, web proxies (WPAD/PAC)** → infrastructure module must record them.
- **Reverse DNS (PTR) sweeps** of internal ranges are cheap and often reveal naming conventions (site-building-floor-role) — high-value, low-intrusiveness evidence.
- **OT / ICS caution**: if "industrial" includes PLCs/SCADA/OT networks, **active probing can crash fragile devices**. OT segments: passive only, unless the OT owner explicitly approves specific probes.

### 15.4 Consequences for the plan
- Synthetic generator needs an **enterprise template** (core/distribution/access, VLANs, inter-VLAN ACLs, ECMP, ICMP filtering, NAT/proxy egress) in addition to the home template.
- Graph engine & reliability modules gain real value via the **L3 multi-destination traceroute graph** → raise their priority after MVP.
- Npcap-based crafted probing (Paris traceroute, alias resolution via IP-ID) moves from "reject" to **"post-MVP, optional"**.
- Frontend must support **hierarchical aggregation** (site → subnet → hosts) and lazy expansion.
- Add a **scan-scope & rate-limit configuration + audit log** as an MVP feature, not an afterthought.

➡ Techniques for breaking the remaining limits (physics / electronics / maths): see [`novel_techniques.md`](novel_techniques.md).
➡ Pattern-based prediction (temporal, structural, behavioural): see [`predictive_intelligence.md`](predictive_intelligence.md).
