import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import { ApiProblem } from './problem';
import type {
  IdentityLink,
  InferenceFinishedEvent,
  InferenceProgressEvent,
  InferenceReport,
  InferenceStarted,
  ReviewState,
} from './types';

const enc = encodeURIComponent;

export const inferenceKeys = {
  all: ['inference'] as const,
  reports: ['inference', 'report'] as const,
  report: (networkId: string) => ['inference', 'report', networkId] as const,
  /** Local state of the running inference (202 + SSE `inference.progress`); not invalidated with `all`. */
  run: ['inference-run'] as const,
};

/** Fallback poll while a run is in progress and SSE may be missing. */
export const INFERENCE_POLL_MS = 5_000;

export function inferencePath(networkId: string): string {
  return `/inference?network_id=${enc(networkId)}`;
}

/** GET /inference?network_id= — 404 `not-found` before the first run. */
export function useInference(networkId: string | undefined) {
  const run = useInferenceRun();
  return useQuery({
    queryKey: inferenceKeys.report(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<InferenceReport>(inferencePath(networkId ?? ''), { signal }),
    enabled: networkId !== undefined,
    placeholderData: (prev) => prev,
    refetchInterval: run ? INFERENCE_POLL_MS : false,
  });
}

/** A running inference as tracked by the UI. */
export interface InferenceRun {
  id: string;
  phase: string | null;
  done: number;
  total: number;
}

export function setInferenceRun(qc: QueryClient, run: InferenceRun | null) {
  qc.setQueryData<InferenceRun | null>(inferenceKeys.run, run);
}

export function useInferenceRun(): InferenceRun | null {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: inferenceKeys.run,
    queryFn: () => qc.getQueryData<InferenceRun | null>(inferenceKeys.run) ?? null,
    initialData: null,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

export interface RunInferenceArgs {
  networkId?: string;
  rttProfiles: boolean;
}

/** POST /inference/run → 202 {run_id, status}. Problems: 409 `inference-running`. */
export function useRunInference() {
  const qc = useQueryClient();
  return useMutation<InferenceStarted, ApiProblem, RunInferenceArgs>({
    mutationFn: ({ networkId, rttProfiles }) =>
      apiFetch<InferenceStarted>('/inference/run', {
        method: 'POST',
        body: JSON.stringify({ network_id: networkId, rtt_profiles: rttProfiles }),
      }),
    onSuccess: (r) => setInferenceRun(qc, { id: r.run_id, phase: null, done: 0, total: 0 }),
  });
}

/** SSE `inference.progress`. */
export function applyInferenceProgress(qc: QueryClient, ev: InferenceProgressEvent) {
  setInferenceRun(qc, { id: ev.run_id, phase: ev.phase, done: ev.done, total: ev.total });
}

/** SSE `inference.finished` (null = malformed payload): end the run and reload the report. */
export function applyInferenceFinished(qc: QueryClient, ev: InferenceFinishedEvent | null) {
  const cur = qc.getQueryData<InferenceRun | null>(inferenceKeys.run) ?? null;
  if (!ev || !cur || cur.id === ev.run_id) setInferenceRun(qc, null);
  void qc.invalidateQueries({ queryKey: inferenceKeys.reports });
}

/** Toast for SSE `inference.finished`. */
export function inferenceFinishedNotice(ev: InferenceFinishedEvent | null): { text: string; href: string } {
  if (ev && !ev.ok) return { text: `Inference failed${ev.error ? `: ${ev.error}` : ''}.`, href: '/intelligence' };
  return { text: 'Topology inference finished.', href: '/intelligence' };
}

export interface ReviewArgs {
  linkId: string;
  decision: ReviewState;
  networkId?: string;
}

function patchLink(qc: QueryClient, networkId: string, linkId: string, review: ReviewState | null, link?: IdentityLink) {
  qc.setQueryData<InferenceReport>(inferenceKeys.report(networkId), (r) =>
    r
      ? { ...r, identity: r.identity.map((l) => (l.id === linkId ? (link ?? { ...l, review }) : l)) }
      : r,
  );
}

/**
 * POST /identity/links/{id}/review {decision, network_id} → IdentityLink.
 * Optimistic: the cached report is patched at once and rolled back on error.
 */
export function useReviewLink(networkId: string) {
  const qc = useQueryClient();
  return useMutation<IdentityLink, ApiProblem, ReviewArgs, { prev: ReviewState | null }>({
    mutationFn: ({ linkId, decision }) =>
      apiFetch<IdentityLink>(`/identity/links/${enc(linkId)}/review`, {
        method: 'POST',
        body: JSON.stringify({ decision, network_id: networkId }),
      }),
    onMutate: async ({ linkId, decision }) => {
      await qc.cancelQueries({ queryKey: inferenceKeys.report(networkId) });
      const report = qc.getQueryData<InferenceReport>(inferenceKeys.report(networkId));
      const prev = report?.identity.find((l) => l.id === linkId)?.review ?? null;
      patchLink(qc, networkId, linkId, decision);
      return { prev };
    },
    onError: (_e, { linkId }, ctx) => patchLink(qc, networkId, linkId, ctx?.prev ?? null),
    onSuccess: (link, { linkId }) => patchLink(qc, networkId, linkId, link.review, link),
  });
}
