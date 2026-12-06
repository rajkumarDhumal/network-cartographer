import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type {
  AggregateEntry,
  EnterpriseFinishedEvent,
  EnterpriseProgressEvent,
  EnterpriseReport,
  EnterpriseRunRequest,
  EnterpriseStatus,
  WhatIfRequest,
  WhatIfResult,
} from './enterprise.types';
import type { ApiProblem } from './problem';


export const enterpriseKeys = {
  all: ['enterprise'] as const,
  status: (n: string) => ['enterprise', 'status', n] as const,
  statusAll: ['enterprise', 'status'] as const,
  report: (n: string) => ['enterprise', 'report', n] as const,
  tree: (n: string, hosts: boolean) => ['enterprise', 'tree', n, hosts] as const,
};

export const ENTERPRISE_POLL_MS = 5_000;

function qs(networkId: string | undefined, extra: Record<string, string> = {}): string {
  const p = new URLSearchParams(extra);
  if (networkId) p.set('network_id', networkId);
  const s = p.toString();
  return s ? `?${s}` : '';
}

export function useEnterpriseStatus(networkId: string | undefined) {
  return useQuery({
    queryKey: enterpriseKeys.status(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<EnterpriseStatus>(`/enterprise/status${qs(networkId)}`, { signal }),
    enabled: networkId !== undefined,
    // SSE normally drives this; poll while running in case the stream is missing.
    refetchInterval: (q) => (q.state.data?.running ? ENTERPRISE_POLL_MS : false),
  });
}

/** GET /enterprise — 404 until the first run finished. */
export function useEnterpriseReport(networkId: string | undefined) {
  return useQuery({
    queryKey: enterpriseKeys.report(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<EnterpriseReport>(`/enterprise${qs(networkId)}`, { signal }),
    enabled: networkId !== undefined,
    placeholderData: (prev) => prev,
  });
}

/** GET /enterprise/tree?include_hosts= — 404 without a report. */
export function useEnterpriseTree(networkId: string | undefined, includeHosts: boolean, enabled: boolean) {
  return useQuery({
    queryKey: enterpriseKeys.tree(networkId ?? '', includeHosts),
    queryFn: ({ signal }) =>
      apiFetch<AggregateEntry[]>(`/enterprise/tree${qs(networkId, { include_hosts: String(includeHosts) })}`, {
        signal,
      }),
    enabled: enabled && networkId !== undefined,
  });
}

/** POST /enterprise/run → 202 EnterpriseStatus. Problems: 403 (no Probe authorization / out of scope), 409 (running). */
export function useRunEnterprise(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<EnterpriseStatus, ApiProblem, EnterpriseRunRequest>({
    mutationFn: (body) =>
      apiFetch<EnterpriseStatus>(`/enterprise/run${qs(networkId)}`, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: (st) => qc.setQueryData(enterpriseKeys.status(networkId ?? ''), st),
  });
}

/** POST /enterprise/whatif → WhatIfResult (Simulated). */
export function useWhatIf(networkId: string | undefined) {
  return useMutation<WhatIfResult, ApiProblem, WhatIfRequest>({
    mutationFn: (body) =>
      apiFetch<WhatIfResult>(`/enterprise/whatif${qs(networkId)}`, { method: 'POST', body: JSON.stringify(body) }),
  });
}

/** SSE `enterprise.progress`: patches every cached status. */
export function applyEnterpriseProgress(qc: QueryClient, ev: EnterpriseProgressEvent) {
  qc.setQueriesData<EnterpriseStatus>({ queryKey: enterpriseKeys.statusAll }, (s) => ({
    last_report_id: null,
    error: null,
    ...s,
    running: true,
    phase: ev.phase,
    probes_sent: ev.probes_sent,
    max_probes: ev.max_probes,
  }));
}

/** SSE `enterprise.finished`: the run ended; reload status, report and tree. */
export function applyEnterpriseFinished(qc: QueryClient, ev: EnterpriseFinishedEvent | null) {
  qc.setQueriesData<EnterpriseStatus>({ queryKey: enterpriseKeys.statusAll }, (s) =>
    s ? { ...s, running: false, phase: 'done', last_report_id: ev?.report_id ?? s.last_report_id } : s,
  );
  void qc.invalidateQueries({ queryKey: enterpriseKeys.all });
}
