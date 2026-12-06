import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import { captureKeys } from './traffic';
import type { Settings, SettingsUpdate } from './types';

export const settingsKeys = {
  all: ['settings'] as const,
  /** true between a 202 from the ASN download and SSE `asn.downloaded` (local UI state). */
  asnDownloading: ['settings', 'asn-downloading'] as const,
  /** Same for the OUI (MAC vendor) database and SSE `oui.downloaded`. */
  ouiDownloading: ['settings', 'oui-downloading'] as const,
};

export function useSettings() {
  return useQuery({
    queryKey: settingsKeys.all,
    queryFn: ({ signal }) => apiFetch<Settings>('/settings', { signal }),
  });
}

/** PUT /settings — the response replaces the cached settings. */
export function useUpdateSettings() {
  const qc = useQueryClient();
  return useMutation<Settings, ApiProblem, SettingsUpdate>({
    mutationFn: (body) => apiFetch<Settings>('/settings', { method: 'PUT', body: JSON.stringify(body) }),
    onSuccess: (s, body) => {
      qc.setQueryData(settingsKeys.all, s);
      // Capture status carries the consent flag.
      if (body.passive_capture !== undefined) void qc.invalidateQueries({ queryKey: captureKeys.status });
    },
  });
}

/** POST /settings/asn-database/download → 202; completion arrives as SSE `asn.downloaded`. */
export function useDownloadAsnDatabase() {
  const qc = useQueryClient();
  return useMutation<{ status: string }, ApiProblem, void>({
    mutationFn: () => apiFetch<{ status: string }>('/settings/asn-database/download', { method: 'POST' }),
    onSuccess: () => setAsnDownloading(qc, true),
  });
}

export function setAsnDownloading(qc: QueryClient, value: boolean) {
  qc.setQueryData<boolean>(settingsKeys.asnDownloading, value);
}

export function useAsnDownloading(): boolean {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: settingsKeys.asnDownloading,
    queryFn: () => qc.getQueryData<boolean>(settingsKeys.asnDownloading) ?? false,
    initialData: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

/** SSE `asn.downloaded`: clear the flag and reload the database status. */
export function applyAsnDownloaded(qc: QueryClient) {
  setAsnDownloading(qc, false);
  void qc.invalidateQueries({ queryKey: settingsKeys.all, exact: true });
}

/** POST /settings/oui-database/download → 202; completion arrives as SSE `oui.downloaded`. */
export function useDownloadOuiDatabase() {
  const qc = useQueryClient();
  return useMutation<{ status: string }, ApiProblem, void>({
    mutationFn: () => apiFetch<{ status: string }>('/settings/oui-database/download', { method: 'POST' }),
    onSuccess: () => setOuiDownloading(qc, true),
  });
}

export function setOuiDownloading(qc: QueryClient, value: boolean) {
  qc.setQueryData<boolean>(settingsKeys.ouiDownloading, value);
}

export function useOuiDownloading(): boolean {
  const qc = useQueryClient();
  const { data } = useQuery({
    queryKey: settingsKeys.ouiDownloading,
    queryFn: () => qc.getQueryData<boolean>(settingsKeys.ouiDownloading) ?? false,
    initialData: false,
    staleTime: Infinity,
    gcTime: Infinity,
  });
  return data;
}

/** SSE `oui.downloaded`: clear the flag and reload the database status. */
export function applyOuiDownloaded(qc: QueryClient) {
  setOuiDownloading(qc, false);
  void qc.invalidateQueries({ queryKey: settingsKeys.all, exact: true });
}
