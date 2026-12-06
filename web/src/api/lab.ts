import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type {
  ExperimentManifest,
  ExperimentResult,
  ExperimentSummary,
  ItemList,
  LabAccepted,
  LabFinishedEvent,
  LabProgressEvent,
} from './types';

const enc = encodeURIComponent;

export const labKeys = {
  all: ['lab'] as const,
  presets: ['lab', 'presets'] as const,
  experiments: ['lab', 'experiments'] as const,
  experiment: (id: string) => ['lab', 'experiment', id] as const,
  /** Local state of the running experiment (202 + SSE `lab.progress`); not invalidated with `all`. */
  run: ['lab-run'] as const,
};

/** Fallback poll while something is running and SSE may be missing. */
export const LAB_POLL_MS = 5_000;

/** GET /lab/presets — built-in manifests. */
export function useLabPresets() {
  return useQuery({
    queryKey: labKeys.presets,
    queryFn: ({ signal }) => apiFetch<ItemList<ExperimentManifest>>('/lab/presets', { signal }),
    staleTime: Infinity,
  });
}

/** GET /lab/experiments — newest first. */
export function useExperiments() {
  return useQuery({
    queryKey: labKeys.experiments,
    queryFn: ({ signal }) => apiFetch<ItemList<ExperimentSummary>>('/lab/experiments', { signal }),
    refetchInterval: (q) => (q.state.data?.items.some((e) => e.status === 'running') ? LAB_POLL_MS : false),
  });
}

/** GET /lab/experiments/{id} — 404 when unknown. */
export function useExperiment(id: string | undefined) {
  return useQuery({
    queryKey: labKeys.experiment(id ?? ''),
    queryFn: ({ signal }) => apiFetch<ExperimentResult>(`/lab/experiments/${enc(id ?? '')}`, { signal }),
    enabled: id !== undefined,
    refetchInterval: (q) => (q.state.data?.status === 'running' ? LAB_POLL_MS : false),
  });
}

/** A running experiment as tracked by the UI. */
export interface LabRun {
  id: string;
  phase: string | null;
  done: number;
  total: number;
}

function startRun(qc: QueryClient, r: LabAccepted) {
  setLabRun(qc, { id: r.run_id, phase: null, done: 0, total: 0 });
  void qc.invalidateQueries({ queryKey: labKeys.experiments });
}

/**
 * POST /lab/experiments → 202 {run_id, status}.
 * Problems: 400 `bad-manifest` (detail says why), 409 `lab-busy`, 503 `db-unavailable`.
 */
export function useRunExperiment() {
  const qc = useQueryClient();
  return useMutation<LabAccepted, ApiProblem, ExperimentManifest>({
    mutationFn: (manifest) =>
      apiFetch<LabAccepted>('/lab/experiments', { method: 'POST', body: JSON.stringify(manifest) }),
    onSuccess: (r) => startRun(qc, r),
  });
}

/** POST /lab/experiments/{id}/rerun → 202 {run_id, status}: same manifest and seed. */
export function useRerunExperiment(id: string) {
  const qc = useQueryClient();
  return useMutation<LabAccepted, ApiProblem, void>({
    mutationFn: () => apiFetch<LabAccepted>(`/lab/experiments/${enc(id)}/rerun`, { method: 'POST' }),
    onSuccess: (r) => startRun(qc, r),
  });
}

export function setLabRun(qc: QueryClient, run: LabRun | null) {
  qc.setQueryData<LabRun | null>(labKeys.run, run);
}

export function useLabRun(): LabRun | null {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: labKeys.run,
    queryFn: () => qc.getQueryData<LabRun | null>(labKeys.run) ?? null,
    initialData: null,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

/** SSE `lab.progress`. */
export function applyLabProgress(qc: QueryClient, ev: LabProgressEvent) {
  setLabRun(qc, { id: ev.id, phase: ev.phase, done: ev.done, total: ev.total });
}

/** Toast for SSE `lab.finished`. */
export function labFinishedNotice(ev: LabFinishedEvent | null): { text: string; href: string } {
  if (!ev) return { text: 'Lab experiment finished (simulated).', href: '/lab' };
  const hash = ev.output_hash ? ` · output ${ev.output_hash.slice(0, 12)}` : '';
  return {
    text: `Lab experiment ${ev.status === 'failed' ? 'failed' : 'finished'} (simulated)${hash}.`,
    href: `/lab/${enc(ev.id)}`,
  };
}

/** SSE `lab.finished` (null = malformed payload): end the run and reload the lab queries. */
export function applyLabFinished(qc: QueryClient, ev: LabFinishedEvent | null) {
  const cur = qc.getQueryData<LabRun | null>(labKeys.run) ?? null;
  if (!ev || !cur || cur.id === ev.id) setLabRun(qc, null);
  void qc.invalidateQueries({ queryKey: labKeys.experiments });
  if (ev) void qc.invalidateQueries({ queryKey: labKeys.experiment(ev.id) });
  else void qc.invalidateQueries({ queryKey: labKeys.all });
}
