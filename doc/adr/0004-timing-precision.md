# ADR 0004 — Precision timing research moves to wired/Npcap; MVP uses millisecond-class timing

Status: accepted (2026-12-05)

## Context
Phase 0: IcmpSendEcho2's RTT field is integer milliseconds; QPC wall-clock gives µs but Wi-Fi jitter is milliseconds (gateway p50 2.9 ms, p90 5.0 ms). The Realtek Wi-Fi driver has no NDIS timestamping (capabilities error 23; Winsock RX timestamps are 0). Packet-size slope over Wi-Fi was not measurable.

## Decision
- MVP features use QPC wall-clock RTT with robust statistics (minimum/quantiles), never µs claims over Wi-Fi.
- Research workstreams R1/R2 (plan §9) are run over wired Ethernet and/or with Npcap timestamps; capability `timestamping.kernel_rx` is reported to the UI.

## Consequences
Serialization-delay hop counting is not on the MVP path; it remains a gated research item.
