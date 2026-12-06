// Pure, plain-language mappings for the Traffic page (plan M4, Phase 7 v1.1; ADR 0006).
import type { Counter, FlowRecord } from '../../api/types';

export const PRIVACY_NOTE =
  'Only packet header metadata (addresses, ports, sizes, times) and DNS names are stored — never the content of any traffic.';

export const DOH_NOTE =
  'Encrypted DNS (DNS over HTTPS or DNS over TLS) is not visible here: only plaintext DNS lookups on port 53 appear in this list.';

/** Shown in the unknown band only when the server sent no summary (no capture data in the period). */
export const UNKNOWN_BAND_FALLBACK =
  "On Wi-Fi the access point delivers only this computer's own traffic and broadcast or multicast. Private traffic between other devices never reaches this adapter, so it cannot be measured from here.";

export const OTHER_UNICAST_EXPLANATION =
  'Private traffic between other devices reached this adapter. That normally only happens on a hub, a mirror (SPAN) port or a bridged adapter.';

export const UNKNOWN_PROCESS = '(unknown process)';

export const UNKNOWN_PROCESS_TITLE =
  'The connection had already closed when its process was looked up, so the program is not known.';

/** FlowRecord.process is null, and AppUsage.process is "(unknown)", when the socket was already closed. */
export function isUnknownProcess(process: string | null): boolean {
  return process === null || process === '(unknown)' || process.trim() === '';
}

export interface ProtocolRow {
  protocol: string;
  packets: number;
  bytes: number;
  /** 0–100 relative to the largest protocol by bytes. */
  width: number;
}

/** by_protocol → rows sorted by bytes (desc), with bar widths. */
export function protocolRows(byProtocol: Record<string, Counter>): ProtocolRow[] {
  const entries = Object.entries(byProtocol).sort(
    (a, b) => b[1].bytes - a[1].bytes || b[1].packets - a[1].packets || a[0].localeCompare(b[0]),
  );
  const max = Math.max(0, ...entries.map(([, c]) => c.bytes));
  return entries.map(([protocol, c]) => ({
    protocol,
    packets: c.packets,
    bytes: c.bytes,
    width: max > 0 ? Math.max(1, Math.round((c.bytes / max) * 100)) : 0,
  }));
}

export type SortDir = 'desc' | 'asc';

export function flowBytes(f: FlowRecord): number {
  return f.bytes_in + f.bytes_out;
}

export function sortFlows(flows: FlowRecord[], dir: SortDir): FlowRecord[] {
  const sign = dir === 'desc' ? -1 : 1;
  return [...flows].sort((a, b) => sign * (flowBytes(a) - flowBytes(b)));
}

/** Upper-cases short DNS/protocol tokens for display: "ipv4/tcp" → "IPv4/TCP". */
export function protocolLabel(p: string): string {
  return p
    .split('/')
    .map((part) => (part.startsWith('ipv') ? `IPv${part.slice(3)}` : part.toUpperCase()))
    .join('/');
}

export function coverageText(pct: number): string {
  if (!Number.isFinite(pct)) return '—';
  return `${pct.toLocaleString(undefined, { maximumFractionDigits: 1 })}%`;
}
