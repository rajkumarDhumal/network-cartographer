# ADR 0003 — Discovery core = neighbour cache + ARP-population sweep + ICMP/TCP; service protocols are enrichment

Status: accepted (2026-12-05)

## Context
Phase 0 on a home network: ARP sweep found gateway + 4 clients (3 randomized MACs); mDNS, SSDP, WS-Discovery and NBNS returned **nothing** (multicast and unicast), although UDP replies do reach the app. Beacon BSS Load reported 6 stations (incl. us) → 1 device unseen.

## Decision
- Existence of devices is established by the neighbour cache, rate-limited ARP-population sweep, ICMP and TCP connect probes.
- mDNS / SSDP / WSD / NBNS are optional enrichment for names, models and services where devices answer.
- BSS Load station count is recorded as an "expected device count" signal for unseen-device estimates.

## Consequences
Discovery quality doesn't hinge on chatty consumer devices; device naming may be sparse on phone-only networks and the UI must say so.
