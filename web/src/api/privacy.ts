import { type QueryClient, useMutation, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';

/** The word the user types, and the API's `confirm` value (`DELETE /api/v1/data`). */
export const DELETE_CONFIRM_WORD = 'DELETE';

/** One network, or all collected data. */
export type DeleteScope = { kind: 'network'; networkId: string } | { kind: 'all' };

/** `DeleteDataResult`: rows removed (observations are an estimate for `all`). */
export interface DeleteDataResult {
  scope: 'network' | 'all';
  network_id: string | null;
  networks: number;
  sessions: number;
  observations: number;
  devices: number;
  identifiers: number;
  identifier_links: number;
  identity_decisions: number;
  findings: number;
  authorizations: number;
  graph_snapshots: number;
  analysis_runs: number;
  audit_entries: number;
}

/** SSE `data.deleted` */
export interface DataDeletedEvent {
  scope: 'network' | 'all';
  network_id: string | null;
}

export function deleteDataPath(scope: DeleteScope): string {
  return scope.kind === 'all' ? '/data?all=true' : `/data?network_id=${encodeURIComponent(scope.networkId)}`;
}

/**
 * After a deletion every cached view may hold removed data: reset all queries (cached data is dropped, so no
 * stale copy is shown while refetching) and refetch the ones on screen.
 */
export function applyDataDeleted(qc: QueryClient) {
  void qc.resetQueries();
}

/** DELETE /data with the explicit confirmation body. 409 `data-in-use` while capture, monitor or a session runs. */
export function useDeleteData() {
  const qc = useQueryClient();
  return useMutation<DeleteDataResult, ApiProblem, DeleteScope>({
    mutationFn: (scope) =>
      apiFetch<DeleteDataResult>(deleteDataPath(scope), {
        method: 'DELETE',
        body: JSON.stringify({ confirm: DELETE_CONFIRM_WORD }),
      }),
    onSuccess: () => applyDataDeleted(qc),
  });
}
