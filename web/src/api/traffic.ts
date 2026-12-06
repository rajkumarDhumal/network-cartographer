import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type {
  BroadcastCensus,
  CaptureStatus,
  DnsObservation,
  ItemList,
  Reconciliation,
  TrafficSummary,
} from './types';

export const captureKeys = {
  status: ['capture', 'status'] as const,
};

export const trafficKeys = {
  all: ['traffic'] as const,
  summary: (networkId: string, minutes: number) => ['traffic', 'summary', networkId, minutes] as const,
  dns: (networkId: string, minutes: number, q: string) => ['traffic', 'dns', networkId, minutes, q] as const,
  broadcast: (networkId: string, minutes: number) => ['traffic', 'broadcast', networkId, minutes] as const,
  reconcile: ['traffic', 'reconcile'] as const,
};

/** Periods offered by the Traffic page (backend accepts 5–1440 minutes). */
export const PERIODS: { minutes: number; label: string }[] = [
  { minutes: 15, label: '15 min' },
  { minutes: 60, label: '1 hour' },
  { minutes: 360, label: '6 hours' },
  { minutes: 1440, label: '24 hours' },
];

// ---------- capture control ----------

/** GET /capture/status. SSE `capture.status` keeps it fresh; a slow poll covers a missing stream. */
export function useCaptureStatus() {
  return useQuery({
    queryKey: captureKeys.status,
    queryFn: ({ signal }) => apiFetch<CaptureStatus>('/capture/status', { signal }),
    refetchInterval: (q) => (q.state.data?.running ? 15_000 : false),
  });
}

/**
 * POST /capture/start → 200 CaptureStatus.
 * Problems: 403 `capture-consent-required`, 503 `npcap-unavailable`, 409 `capture-running`, 503 `db-unavailable`.
 */
export function useStartCapture() {
  const qc = useQueryClient();
  return useMutation<CaptureStatus, ApiProblem, void>({
    mutationFn: () => apiFetch<CaptureStatus>('/capture/start', { method: 'POST' }),
    onSuccess: (s) => applyCaptureStatus(qc, s),
  });
}

/** POST /capture/stop → 200 CaptureStatus. */
export function useStopCapture() {
  const qc = useQueryClient();
  return useMutation<CaptureStatus, ApiProblem, void>({
    mutationFn: () => apiFetch<CaptureStatus>('/capture/stop', { method: 'POST' }),
    onSuccess: (s) => applyCaptureStatus(qc, s),
  });
}

/** SSE `capture.status` (and start/stop responses): replace the cached status. */
export function applyCaptureStatus(qc: QueryClient, status: CaptureStatus) {
  qc.setQueryData(captureKeys.status, status);
}

// ---------- traffic queries ----------

const enc = encodeURIComponent;

export function trafficPath(networkId: string, minutes: number): string {
  return `/traffic?network_id=${enc(networkId)}&minutes=${minutes}`;
}

export function dnsPath(networkId: string, minutes: number, q: string): string {
  const params = new URLSearchParams({ network_id: networkId, minutes: String(minutes) });
  const term = q.trim();
  if (term) params.set('q', term);
  return `/traffic/dns?${params.toString()}`;
}

/** GET /traffic?network_id=&minutes= — 404 `not-found` when no capture data exists for the period. */
export function useTraffic(networkId: string | undefined, minutes: number) {
  return useQuery({
    queryKey: trafficKeys.summary(networkId ?? '', minutes),
    queryFn: ({ signal }) => apiFetch<TrafficSummary>(trafficPath(networkId ?? '', minutes), { signal }),
    enabled: networkId !== undefined,
  });
}

/** GET /traffic/dns?network_id=&minutes=&q= — newest first, max 500. */
export function useTrafficDns(networkId: string | undefined, minutes: number, q: string) {
  const term = q.trim();
  return useQuery({
    queryKey: trafficKeys.dns(networkId ?? '', minutes, term),
    queryFn: ({ signal }) => apiFetch<ItemList<DnsObservation>>(dnsPath(networkId ?? '', minutes, term), { signal }),
    enabled: networkId !== undefined,
    placeholderData: (prev) => prev,
  });
}

/** GET /traffic/broadcast?network_id=&minutes= — census merged over the period. */
export function useBroadcastCensus(networkId: string | undefined, minutes: number) {
  return useQuery({
    queryKey: trafficKeys.broadcast(networkId ?? '', minutes),
    queryFn: ({ signal }) =>
      apiFetch<BroadcastCensus>(`/traffic/broadcast?network_id=${enc(networkId ?? '')}&minutes=${minutes}`, {
        signal,
      }),
    enabled: networkId !== undefined,
  });
}

/** GET /traffic/reconcile — capture vs the OS connection table. */
export function useReconciliation() {
  return useQuery({
    queryKey: trafficKeys.reconcile,
    queryFn: ({ signal }) => apiFetch<Reconciliation>('/traffic/reconcile', { signal }),
  });
}

/** Minimum time between traffic refetches triggered by SSE `traffic.window`. */
export const TRAFFIC_INVALIDATE_MS = 10_000;

/**
 * Throttle with leading and trailing calls: runs `fn` at most once per `ms`;
 * calls in between collapse into one call at the end of the interval.
 */
export function throttle(fn: () => void, ms: number, now: () => number = Date.now) {
  let last = -Infinity;
  let timer: ReturnType<typeof setTimeout> | null = null;
  const run = () => {
    last = now();
    timer = null;
    fn();
  };
  const call = () => {
    const wait = last + ms - now();
    if (wait <= 0) {
      if (timer !== null) {
        clearTimeout(timer);
        timer = null;
      }
      run();
    } else if (timer === null) {
      timer = setTimeout(run, wait);
    }
  };
  call.cancel = () => {
    if (timer !== null) clearTimeout(timer);
    timer = null;
  };
  return call;
}

/** SSE `traffic.window`: refetch summary, DNS, census and reconciliation (callers throttle). */
export function invalidateTraffic(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: trafficKeys.all });
}

// ---------- formatting ----------

/** 1536 → "1.5 KB" (binary multiples, as on-the-wire sizes usually are). */
export function formatBytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '—';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024;
    i++;
  }
  return i === 0 ? `${v} B` : `${v.toLocaleString(undefined, { maximumFractionDigits: 1 })} ${units[i]}`;
}

export function formatCount(n: number): string {
  return n.toLocaleString();
}
