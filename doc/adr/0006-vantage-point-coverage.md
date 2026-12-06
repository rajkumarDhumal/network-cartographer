# ADR 0006 — Report vantage-point coverage; active-first fingerprinting

Status: accepted (2026-12-05, plan v1.1)

## Context
Field results from Phases 0–5 on a home Wi-Fi network (Public firewall profile):
- Non-admin Npcap capture heard 2 foreign MACs and 0 ARP. Wi-Fi delivers almost no other-client traffic to a station.
- Only one device answered mDNS. Most announcement protocols were silent or filtered.
- The AP's BSS Load reported 6 stations, and active discovery found 6. Active discovery works; passive does not.
- UPnP IGD was not answered by the router. Wi-Fi jitter (several ms) swamped a fixed RTT threshold in the NAT rule.

A tool that silently shows less than exists reads as "the network is small", which is a wrong conclusion presented as fact.

## Decision
1. **Coverage report.** Every network gets a coverage report listing each visibility dimension. Each one is marked `visible`, `partial`, `hidden` or `unknown`, with the evidence behind that status. The dimensions:
   - local subnet
   - other subnets/VLANs
   - other clients' unicast
   - broadcast/multicast
   - announcements
   - upstream path
   - router WAN view
   - radio environment

   The UI shows it next to the map and the device list.
2. **Active-first fingerprinting.** Classification weights the features that worked: reply TTL, open-port profile, HTTP title/server, TLS certificate subject, plus names and OUI (globally administered MACs only). Announcement attributes are strong *when present*, but their absence is not evidence.
3. **Medium-aware timing.** RTT-based rules use min-of-N, weigh independent signs and return *inconclusive* on ties. They never decide on a single fixed millisecond cut-off over Wi-Fi.
4. **Absence ≠ negative.** No UPnP, no mDNS answer or no capture traffic never lowers a device count or confidence by itself. It is recorded as coverage instead.

## Consequences
- Phase 7 passive capture is re-scoped: own traffic and broadcast/multicast on Wi-Fi, full value only on wired or mirror ports.
- The Phase 6 Security/Wi-Fi screens and the dashboard surface coverage.
- New NAT evidence (STUN mapping behaviour) is added because UPnP is usually unavailable.
