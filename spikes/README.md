# Phase 0 — technical spikes (throwaway)

Purpose: verify platform assumptions from `doc/plan.md` §17 Phase 0 and `doc/research/feasibility_research.md` §10 on the real laptop before production code is written. This is **not** production code; results go into `doc/research/phase0_results.md`.

| Spike | Binary | Active traffic? | Needs |
|---|---|---|---|
| S1 interfaces, routes, neighbours, egress selection | `s1_interfaces` | no | — |
| S2 Wi-Fi: WinRT SSID, location capability, WLAN API, BSS list + beacon IEs | `s2_wifi` | no | location consent for BSSID/BSS list |
| S3 ICMP: TTL traceroute, RTT resolution, size slope, Record-Route | `s3_icmp` | yes (≈450 small ICMP packets) | — |
| S4 ARP-population sweep of the connected subnet (≤ /22, 50 starts/s) | `s4_arp_sweep` | yes (one ARP per address) | owner authorization |
| S5 mDNS / SSDP / WS-Discovery queries from ephemeral ports | `s5_multicast` | yes (≈25 multicast queries) | — |
| S6 passive broadcast/multicast census (no payloads stored) | `s6_capture [seconds]` | no | Npcap (non-admin-restricted) |
| S7 Winsock RX timestamping vs QPC (50 DNS queries to the resolver) | `s7_timestamping` | yes (tiny) | — |

Run: `cargo run --release --bin <name>` from this folder. Not yet covered: WlanConnect desired-BSSID pinning (disconnects Wi-Fi briefly — run manually later).

Privacy: console output contains real MACs/hostnames from your network. Don't commit raw outputs (`results/raw/` is gitignored); the summary report redacts them.
