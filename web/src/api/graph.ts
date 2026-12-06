import {
  useMutation,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { EdgeEvidence, GraphProjection, GraphView } from './types';

const enc = encodeURIComponent;

export interface GraphQuery {
  /** Undefined = the backend picks the most recent network. */
  networkId?: string;
  projection: GraphProjection;
}

export const graphKeys = {
  all: ['graph'] as const,
  view: (q: GraphQuery) => ['graph', 'view', q.networkId ?? '', q.projection] as const,
  evidence: (snapshotId: string, edgeId: string) =>
    ['graph', 'evidence', snapshotId, edgeId] as const,
  /** Local time (ms) of the last SSE event that may have changed the graph. */
  changedAt: ['graph', 'changed-at'] as const,
};

export function graphQueryString(q: GraphQuery): string {
  const params = new URLSearchParams();
  if (q.networkId) params.set('network_id', q.networkId);
  params.set('projection', q.projection);
  return params.toString();
}

export function useGraph(q: GraphQuery, enabled = true) {
  return useQuery({
    queryKey: graphKeys.view(q),
    queryFn: ({ signal }) => apiFetch<GraphView>(`/graph?${graphQueryString(q)}`, { signal }),
    enabled,
    // The map never refetches by itself (re-layout disorients); SSE marks it stale instead.
    staleTime: Infinity,
  });
}

/** POST /graph/rebuild — forces a fresh snapshot and replaces the cached view. */
export function useRebuildGraph(q: GraphQuery) {
  const qc = useQueryClient();
  return useMutation<GraphView, ApiProblem, void>({
    mutationFn: () => apiFetch<GraphView>(`/graph/rebuild?${graphQueryString(q)}`, { method: 'POST' }),
    onSuccess: (view) => qc.setQueryData(graphKeys.view(q), view),
  });
}

export function useEdgeEvidence(snapshotId: string, edgeId: string) {
  return useQuery({
    queryKey: graphKeys.evidence(snapshotId, edgeId),
    queryFn: ({ signal }) =>
      apiFetch<EdgeEvidence>(
        `/graph/snapshots/${enc(snapshotId)}/edges/${enc(edgeId)}/evidence`,
        { signal },
      ),
    // Snapshots are immutable.
    staleTime: Infinity,
  });
}

/** Called from the SSE handlers (device.*, discovery.finished, network.changed). */
export function markGraphChanged(qc: QueryClient, at = Date.now()) {
  qc.setQueryData<number>(graphKeys.changedAt, at);
}

/** Local time (ms) of the last graph-affecting event; 0 if none. */
export function useGraphChangedAt(): number {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: graphKeys.changedAt,
    queryFn: () => qc.getQueryData<number>(graphKeys.changedAt) ?? 0,
    initialData: 0,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}
