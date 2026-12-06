import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { DeviceDetail, DeviceSummary, ItemList } from './types';

const enc = encodeURIComponent;

export interface DeviceFilter {
  network_id?: string;
  q?: string;
}

export const deviceKeys = {
  all: ['devices'] as const,
  lists: ['devices', 'list'] as const,
  list: (f: DeviceFilter) => ['devices', 'list', f.network_id ?? '', f.q ?? ''] as const,
  detail: (id: string) => ['devices', 'by-id', id] as const,
};

export function devicesPath(f: DeviceFilter): string {
  const params = new URLSearchParams();
  if (f.network_id) params.set('network_id', f.network_id);
  if (f.q?.trim()) params.set('q', f.q.trim());
  const qs = params.toString();
  return qs ? `/devices?${qs}` : '/devices';
}

export function useDevices(filter: DeviceFilter) {
  return useQuery({
    queryKey: deviceKeys.list(filter),
    queryFn: ({ signal }) => apiFetch<ItemList<DeviceSummary>>(devicesPath(filter), { signal }),
    placeholderData: keepPreviousData,
  });
}

export function useDevice(id: string) {
  return useQuery({
    queryKey: deviceKeys.detail(id),
    queryFn: ({ signal }) => apiFetch<DeviceDetail>(`/devices/${enc(id)}`, { signal }),
  });
}

/** POST /devices/{id}/label; `null` clears the user label. */
export function useLabelDevice(id: string) {
  const qc = useQueryClient();
  return useMutation<DeviceSummary, ApiProblem, string | null>({
    mutationFn: (label) =>
      apiFetch<DeviceSummary>(`/devices/${enc(id)}/label`, {
        method: 'POST',
        body: JSON.stringify({ label }),
      }),
    onSuccess: (summary) => {
      qc.setQueryData<DeviceDetail>(deviceKeys.detail(id), (prev) =>
        prev ? { ...prev, ...summary } : prev,
      );
      void qc.invalidateQueries({ queryKey: deviceKeys.lists });
    },
  });
}
