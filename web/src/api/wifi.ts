import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { WifiReport } from './types';

const enc = encodeURIComponent;

export const wifiKeys = {
  all: ['wifi'] as const,
  reports: ['wifi', 'report'] as const,
  report: (networkId: string) => ['wifi', 'report', networkId] as const,
};

/** GET /wifi?network_id= — 404 `not-found` before the first scan. */
export function useWifiReport(networkId: string | undefined) {
  return useQuery({
    queryKey: wifiKeys.report(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<WifiReport>(`/wifi?network_id=${enc(networkId ?? '')}`, { signal }),
    enabled: networkId !== undefined,
  });
}

/** POST /wifi/scan → 200 WifiReport (up to ~6 s); 503 `wifi-unavailable` without an adapter. */
export function useWifiScan(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<WifiReport, ApiProblem, void>({
    mutationFn: () => apiFetch<WifiReport>('/wifi/scan', { method: 'POST' }),
    onSuccess: (r) => qc.setQueryData(wifiKeys.report(networkId ?? ''), r),
  });
}

/**
 * SSE `wifi.scanned`. The event carries no network id: if exactly one Wi-Fi report is cached,
 * it is replaced directly; otherwise all reports are refetched.
 */
export function applyWifiScanned(qc: QueryClient, report: WifiReport | null) {
  // Ignore the placeholder query used before a network id was known.
  const all = qc
    .getQueryCache()
    .findAll({ queryKey: wifiKeys.reports })
    .filter((q) => q.queryKey[2] !== '');
  // Prefer the report on screen when several networks were viewed.
  const observed = all.filter((q) => q.getObserversCount() > 0);
  const cached = observed.length > 0 ? observed : all;
  if (report && cached.length === 1) {
    qc.setQueryData(cached[0]!.queryKey, report);
    return;
  }
  void qc.invalidateQueries({ queryKey: wifiKeys.reports });
}
