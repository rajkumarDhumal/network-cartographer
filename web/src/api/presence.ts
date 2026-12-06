import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import { ApiProblem } from './problem';
import type { MonitorStatus, PresenceSummary } from './types';

export const presenceKeys = {
  all: ['presence'] as const,
  status: ['presence', 'status'] as const,
  summaries: ['presence', 'summary'] as const,
  summary: (networkId: string, hours: number) => ['presence', 'summary', networkId, hours] as const,
};

/** Periods offered by the Presence page (backend accepts 1–336 hours). */
export const HOURS: { hours: number; label: string }[] = [
  { hours: 1, label: '1 hour' },
  { hours: 6, label: '6 hours' },
  { hours: 24, label: '24 hours' },
  { hours: 72, label: '3 days' },
];

export function presencePath(networkId: string, hours: number): string {
  return `/presence?network_id=${encodeURIComponent(networkId)}&hours=${hours}`;
}

/** GET /presence/status. SSE `monitor.status` keeps it fresh. */
export function useMonitorStatus() {
  return useQuery({
    queryKey: presenceKeys.status,
    queryFn: ({ signal }) => apiFetch<MonitorStatus>('/presence/status', { signal }),
  });
}

/** GET /presence?network_id=&hours= — 404 `not-found` when no network is known. */
export function usePresence(networkId: string | undefined, hours: number) {
  return useQuery({
    queryKey: presenceKeys.summary(networkId ?? '', hours),
    queryFn: ({ signal }) => apiFetch<PresenceSummary>(presencePath(networkId ?? '', hours), { signal }),
    enabled: networkId !== undefined,
    placeholderData: (prev) => prev,
  });
}

/** POST /presence/start → MonitorStatus. Problems: 409 `monitor-running`, 503 `wifi-unavailable`. */
export function useStartMonitor() {
  const qc = useQueryClient();
  return useMutation<MonitorStatus, ApiProblem, void>({
    mutationFn: () => apiFetch<MonitorStatus>('/presence/start', { method: 'POST' }),
    onSuccess: (s) => applyMonitorStatus(qc, s),
    onError: (e) => {
      // Already running: the cached status is stale, refresh it.
      if (e instanceof ApiProblem && e.status === 409) void qc.invalidateQueries({ queryKey: presenceKeys.status });
    },
  });
}

/** POST /presence/stop → MonitorStatus. */
export function useStopMonitor() {
  const qc = useQueryClient();
  return useMutation<MonitorStatus, ApiProblem, void>({
    mutationFn: () => apiFetch<MonitorStatus>('/presence/stop', { method: 'POST' }),
    onSuccess: (s) => applyMonitorStatus(qc, s),
  });
}

/** SSE `monitor.status` (and start/stop responses): replace the cached status. */
export function applyMonitorStatus(qc: QueryClient, status: MonitorStatus) {
  qc.setQueryData(presenceKeys.status, status);
}

/** SSE `presence.event` / `presence.count` / `load.event`: refetch summaries (callers throttle). */
export function invalidatePresence(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: presenceKeys.summaries });
}

/** Minimum time between presence refetches triggered by SSE. */
export const PRESENCE_INVALIDATE_MS = 5_000;

/** "aa:bb:cc:dd:ee:ff" → "aa:bb:cc:xx:xx:xx" (only the vendor prefix is shown). */
export function redactMac(mac: string | null | undefined): string | null {
  if (!mac) return null;
  const parts = mac.split(/[:-]/);
  if (parts.length !== 6) return 'xx:xx:xx:xx:xx:xx';
  return [...parts.slice(0, 3).map((p) => p.toLowerCase()), 'xx', 'xx', 'xx'].join(':');
}
