# ADR 0005 — Packet capture: optional feature; load wpcap.dll dynamically in production

Status: accepted (Phase 7, 2026-12-05). Implemented in `nc-observe::capture::ffi` with `libloading`: wpcap.dll is loaded by absolute path from `System32\Npcap` with LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | SEARCH_SYSTEM32. No SDK or `pcap` crate is needed at build time.

## Context
The `pcap` crate links `wpcap.lib` at build time (Phase 0: LNK1181 without the Npcap SDK), so a binary linked this way needs the SDK to build and Npcap to start. Npcap can't be redistributed by us (free licence); many users won't have it.

## Decision (proposed)
- Capture code lives behind a cargo feature in `nc-observe`.
- Production loads `wpcap.dll` at runtime (`libloading`) and reports `npcap.installed=false` gracefully when absent; build machines don't need the SDK.
- Until Phase 7, spikes may use the `pcap` crate with the SDK on `LIB`.

## Consequences
A small FFI surface (pcap_findalldevs, open, next_ex, sendpacket, close) must be maintained by us.
