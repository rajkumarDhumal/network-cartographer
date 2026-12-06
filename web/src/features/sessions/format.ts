import { useEffect, useState } from 'react';
import type { Session, SessionTier } from '../../api/types';
import { formatUptime } from '../dashboard/SystemCard';

export const TIER_LABEL: Record<SessionTier, string> = {
  observe: 'Observe',
  discover: 'Discover',
  probe: 'Probe',
};

export const TIER_DESCRIPTION: Record<SessionTier, string> = {
  observe: 'Passive: reads what this computer already knows; sends no probes.',
  discover: 'Active discovery on the local network.',
  probe: 'Active probing of hosts and paths.',
};

export function formatDateTime(iso: string): string {
  const d = new Date(iso);
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString();
}

/** Elapsed time between two instants (ms since epoch or RFC 3339), e.g. "1h 5m". */
export function formatElapsed(fromIso: string, to: number | string): string {
  const end = typeof to === 'number' ? to : new Date(to).getTime();
  const start = new Date(fromIso).getTime();
  if (Number.isNaN(start) || Number.isNaN(end)) return '—';
  return formatUptime((end - start) / 1000);
}

export function sessionDuration(s: Session, now: number): string {
  return formatElapsed(s.started_at, s.ended_at ?? now);
}

/** kbit/s → "866.7 Mbit/s". */
export function formatRate(kbps: number | null): string | null {
  if (kbps === null) return null;
  if (kbps >= 1_000) return `${(kbps / 1_000).toLocaleString(undefined, { maximumFractionDigits: 1 })} Mbit/s`;
  return `${kbps} kbit/s`;
}

/** Common IANA ifType values. */
export function ifTypeLabel(t: number): string {
  switch (t) {
    case 6:
      return 'Ethernet';
    case 71:
      return 'Wi-Fi (802.11)';
    case 24:
      return 'Loopback';
    case 131:
      return 'Tunnel';
    case 243:
    case 244:
      return 'Mobile broadband';
    default:
      return `ifType ${t}`;
  }
}

/** Current time, re-rendering every `intervalMs` (for live durations). */
export function useNow(intervalMs = 1_000): number {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const t = setInterval(() => setNow(Date.now()), intervalMs);
    return () => clearInterval(t);
  }, [intervalMs]);
  return now;
}
