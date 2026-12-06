# ADR 0002 — Unelevated process, optional one-time admin steps, tiered active discovery

Status: accepted (2026-12-05)

## Context
Phase 0 confirmed the core works unelevated: IP Helper tables, WinRT SSID, WLAN current connection, ICMP TTL traceroute, SendARP sweep, connection tables (plan §13, phase0_results).

## Decision
- The app never requires elevation and warns if run elevated.
- One-time admin steps are optional and each unlocks listed features: Npcap (non-restricted) → passive capture; firewall rule → passive multicast listening; Performance Log Users → ETW.
- Tiers per network: observe (default) / discover / probe; active work needs a recorded authorization (`core.authorization`), stays inside declared CIDRs, is rate-limited (default 50 pps), audited (`ops.audit_log`) and stoppable within 1 s.
- API: loopback bind, bearer token, Host/Origin checks (DNS-rebinding defence), problem+json errors.

## Consequences
Raw sockets, DNS-cache scraping, monitor mode and any spoofing/interception are out of scope.
