import { useQuery } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { LanInsight } from './lan.types';

export const lanKeys = {
  all: ['lan'] as const,
  one: (hours: number, networkId: string) => ['lan', hours, networkId] as const,
};

/** GET /lan — 404 when no capture data yet, 503 when the database is unavailable. */
export function useLan(hours: number, networkId?: string) {
  const q = new URLSearchParams({ hours: String(hours) });
  if (networkId) q.set('network_id', networkId);
  return useQuery({
    queryKey: lanKeys.one(hours, networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<LanInsight>(`/lan?${q.toString()}`, { signal }),
    retry: false,
  });
}
