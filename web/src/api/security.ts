import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type {
  Finding,
  FindingList,
  FindingStatusFilter,
  ItemList,
  SecurityCheckAccepted,
  SecurityFinishedEvent,
  SecurityProgressEvent,
  ServiceCheck,
} from './types';

const enc = encodeURIComponent;

export const securityKeys = {
  findingsAll: ['findings'] as const,
  findings: (networkId: string, status: FindingStatusFilter) => ['findings', networkId, status] as const,
  checksAll: ['security', 'checks'] as const,
  checks: (networkId: string) => ['security', 'checks', networkId] as const,
  /** Local state of the running check (from the 202 + SSE `security.progress`). */
  run: ['security', 'run'] as const,
  /** Summary of the last finished check (SSE `security.finished`). */
  lastResult: ['security', 'last-result'] as const,
};

/** GET /findings path; `active` omits status (backend default = open + acknowledged). */
export function findingsPath(networkId: string, status: FindingStatusFilter): string {
  const params = new URLSearchParams({ network_id: networkId });
  if (status !== 'active') params.set('status', status);
  return `/findings?${params.toString()}`;
}

export function useFindings(networkId: string | undefined, status: FindingStatusFilter = 'active') {
  return useQuery({
    queryKey: securityKeys.findings(networkId ?? '', status),
    queryFn: ({ signal }) => apiFetch<FindingList>(findingsPath(networkId ?? '', status), { signal }),
    enabled: networkId !== undefined,
  });
}

/** POST /findings/{id}/status — acknowledge or reopen. Lists are refetched (counts change). */
export function useSetFindingStatus() {
  const qc = useQueryClient();
  return useMutation<Finding, ApiProblem, { id: string; status: 'acknowledged' | 'open' }>({
    mutationFn: ({ id, status }) =>
      apiFetch<Finding>(`/findings/${enc(id)}/status`, { method: 'POST', body: JSON.stringify({ status }) }),
    onSuccess: (f) => {
      qc.setQueriesData<FindingList>({ queryKey: securityKeys.findingsAll }, (prev) =>
        prev ? { ...prev, items: prev.items.map((x) => (x.id === f.id ? f : x)) } : prev,
      );
      void qc.invalidateQueries({ queryKey: securityKeys.findingsAll });
    },
  });
}

/** GET /security/checks?network_id= — latest check per ip:port. */
export function useServiceChecks(networkId: string | undefined) {
  return useQuery({
    queryKey: securityKeys.checks(networkId ?? ''),
    queryFn: ({ signal }) =>
      apiFetch<ItemList<ServiceCheck>>(`/security/checks?network_id=${enc(networkId ?? '')}`, { signal }),
    enabled: networkId !== undefined,
  });
}

/** A running security check as tracked by the UI. */
export interface SecurityRun {
  run_id: string;
  network_id: string | null;
  phase: string | null;
  done: number;
  total: number;
  started_at: number;
}

/** POST /security/check?network_id= → 202 {run_id}. */
export function useRunSecurityCheck(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<SecurityCheckAccepted, ApiProblem, void>({
    mutationFn: () =>
      apiFetch<SecurityCheckAccepted>(`/security/check?network_id=${enc(networkId ?? '')}`, { method: 'POST' }),
    onSuccess: (r) =>
      setSecurityRun(qc, {
        run_id: r.run_id,
        network_id: networkId ?? null,
        phase: null,
        done: 0,
        total: 0,
        started_at: Date.now(),
      }),
  });
}

export function setSecurityRun(qc: QueryClient, run: SecurityRun | null) {
  qc.setQueryData<SecurityRun | null>(securityKeys.run, run);
}

function useLocalState<T>(key: readonly unknown[]): T | null {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: key,
    queryFn: () => qc.getQueryData<T | null>(key) ?? null,
    initialData: null,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

export function useSecurityRun(): SecurityRun | null {
  return useLocalState<SecurityRun>(securityKeys.run);
}

export function useLastSecurityResult(): SecurityFinishedEvent | null {
  return useLocalState<SecurityFinishedEvent>(securityKeys.lastResult);
}

/** SSE `security.progress`. */
export function applySecurityProgress(qc: QueryClient, ev: SecurityProgressEvent) {
  const cur = qc.getQueryData<SecurityRun | null>(securityKeys.run) ?? null;
  const base: SecurityRun =
    cur && cur.run_id === ev.run_id
      ? cur
      : { run_id: ev.run_id, network_id: null, phase: null, done: 0, total: 0, started_at: Date.now() };
  setSecurityRun(qc, { ...base, phase: ev.phase, done: ev.done, total: ev.total });
}

/** SSE `security.finished`: end the run, keep its summary, reload findings and checks. */
export function applySecurityFinished(qc: QueryClient, ev: SecurityFinishedEvent | null) {
  setSecurityRun(qc, null);
  if (ev) qc.setQueryData(securityKeys.lastResult, ev);
  void qc.invalidateQueries({ queryKey: securityKeys.findingsAll });
  void qc.invalidateQueries({ queryKey: securityKeys.checksAll });
}

/** SSE `findings.changed`. */
export function applyFindingsChanged(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: securityKeys.findingsAll });
}
