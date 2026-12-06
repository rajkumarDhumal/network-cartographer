import { useQuery, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { CoverageReport } from './types';

const enc = encodeURIComponent;

export const coverageKeys = {
  all: ['coverage'] as const,
  report: (networkId: string) => ['coverage', networkId] as const,
};

/** GET /coverage?network_id= — 404 `not-found` when nothing is known yet. */
export function useCoverage(networkId: string | undefined) {
  return useQuery({
    queryKey: coverageKeys.report(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<CoverageReport>(`/coverage?network_id=${enc(networkId ?? '')}`, { signal }),
    enabled: networkId !== undefined,
  });
}

/** Coverage may change after discovery, upstream analysis, Wi-Fi scans and security checks. */
export function invalidateCoverage(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: coverageKeys.all });
}
