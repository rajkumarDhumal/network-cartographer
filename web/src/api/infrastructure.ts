import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { AnalyzeAccepted, InfraProgressEvent, UpstreamReport } from './types';

const enc = encodeURIComponent;

export const infraKeys = {
  all: ['infrastructure'] as const,
  report: (networkId: string) => ['infrastructure', 'report', networkId] as const,
  /** Local state of the running analysis (from the 202 + SSE `infra.progress`). */
  progress: ['infrastructure', 'progress'] as const,
};

/** A running upstream analysis as tracked by the UI. */
export interface InfraRun {
  run_id: string;
  /** Network the run was started for; null when only known from SSE. */
  network_id: string | null;
  /** Latest `infra.progress` phase; null until the first event. */
  phase: string | null;
  /** Local time (ms) the run was started/first seen. */
  started_at: number;
}

/** GET /infrastructure?network_id= — 404 `not-found` before the first run. */
export function useUpstreamReport(networkId: string | undefined, poll = false) {
  return useQuery({
    queryKey: infraKeys.report(networkId ?? ''),
    queryFn: ({ signal }) =>
      apiFetch<UpstreamReport>(`/infrastructure?network_id=${enc(networkId ?? '')}`, { signal }),
    enabled: networkId !== undefined,
    // Fallback if SSE is down: poll while a run is in progress.
    refetchInterval: poll ? 5_000 : false,
  });
}

/** POST /infrastructure/analyze?network_id= → 202 {run_id}. */
export function useAnalyzeUpstream(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<AnalyzeAccepted, ApiProblem, void>({
    mutationFn: () =>
      apiFetch<AnalyzeAccepted>(`/infrastructure/analyze?network_id=${enc(networkId ?? '')}`, {
        method: 'POST',
      }),
    onSuccess: (r) =>
      setInfraRun(qc, {
        run_id: r.run_id,
        network_id: networkId ?? null,
        phase: null,
        started_at: Date.now(),
      }),
  });
}

export function setInfraRun(qc: QueryClient, run: InfraRun | null) {
  qc.setQueryData<InfraRun | null>(infraKeys.progress, run);
}

export function useInfraRun(): InfraRun | null {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: infraKeys.progress,
    queryFn: () => qc.getQueryData<InfraRun | null>(infraKeys.progress) ?? null,
    initialData: null,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

/** SSE `infra.progress`. */
export function applyInfraProgress(qc: QueryClient, ev: InfraProgressEvent) {
  const cur = qc.getQueryData<InfraRun | null>(infraKeys.progress) ?? null;
  setInfraRun(
    qc,
    cur && cur.run_id === ev.run_id
      ? { ...cur, phase: ev.phase }
      : { run_id: ev.run_id, network_id: null, phase: ev.phase, started_at: Date.now() },
  );
}

/** SSE `infra.finished`: store the report and end the tracked run. */
export function applyInfraFinished(qc: QueryClient, report: UpstreamReport) {
  qc.setQueryData(infraKeys.report(report.network_id), report);
  setInfraRun(qc, null);
}

/**
 * Polling fallback: a report fetched with `at` at/after the run start means the run is over.
 * (1 s slack for rounding of `at`.)
 */
export function reportEndsRun(report: UpstreamReport | undefined, run: InfraRun | null): boolean {
  if (!report || !run) return false;
  if (run.network_id !== null && run.network_id !== report.network_id) return false;
  const at = Date.parse(report.at);
  return Number.isFinite(at) && at >= run.started_at - 1_000;
}
