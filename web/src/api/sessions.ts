import { useMutation, useQuery, useQueryClient, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import { ApiProblem } from './problem';
import type {
  Connection,
  ItemList,
  Neighbor,
  Session,
  SessionConfig,
  SessionList,
  SessionTier,
} from './types';

export const SESSIONS_LIST_LIMIT = 20;

/** Polling fallbacks; SSE (`session.state`, `network.changed`) is the primary update path. */
export const CURRENT_SESSION_POLL_MS = 10_000;
export const HOST_TABLES_POLL_MS = 15_000;

export const sessionKeys = {
  all: ['sessions'] as const,
  current: ['sessions', 'current'] as const,
  list: ['sessions', 'list'] as const,
  config: (id: string) => ['sessions', 'by-id', id, 'config'] as const,
  neighbors: (id: string) => ['sessions', 'by-id', id, 'neighbors'] as const,
  connections: (id: string) => ['sessions', 'by-id', id, 'connections'] as const,
};

const enc = encodeURIComponent;

/** GET /sessions/current, mapping 404 `not-found` to `null` (no active session). */
export async function fetchCurrentSession(signal?: AbortSignal): Promise<Session | null> {
  try {
    return await apiFetch<Session>('/sessions/current', { signal });
  } catch (err) {
    if (err instanceof ApiProblem && err.status === 404) return null;
    throw err;
  }
}

/** Active session or null. Polls as a fallback to SSE `session.state`. */
export function useCurrentSession() {
  return useQuery({
    queryKey: sessionKeys.current,
    queryFn: ({ signal }) => fetchCurrentSession(signal),
    refetchInterval: CURRENT_SESSION_POLL_MS,
  });
}

export function useSessions() {
  return useQuery({
    queryKey: sessionKeys.list,
    queryFn: ({ signal }) =>
      apiFetch<SessionList>(`/sessions?limit=${SESSIONS_LIST_LIMIT}`, { signal }),
  });
}

/** Writes a session into the caches (current + list) after a mutation or SSE event. */
export function applySessionUpdate(queryClient: QueryClient, session: Session): void {
  queryClient.setQueryData<Session | null>(sessionKeys.current, (prev) => {
    if (session.ended_at === null) return session;
    // An ended session clears "current" only if it was the current one.
    return prev && prev.id === session.id ? null : prev;
  });
  queryClient.setQueryData<SessionList>(sessionKeys.list, (prev) => {
    if (!prev) return prev;
    const found = prev.items.some((s) => s.id === session.id);
    return {
      items: found
        ? prev.items.map((s) => (s.id === session.id ? session : s))
        : [session, ...prev.items],
    };
  });
  void queryClient.invalidateQueries({ queryKey: sessionKeys.list });
}

/**
 * POST /sessions {tier}. Discover/Probe need an active authorization on the current network;
 * otherwise the backend answers 403 `tier-not-authorized`.
 */
export function useStartSession() {
  const queryClient = useQueryClient();
  return useMutation<Session, ApiProblem, SessionTier>({
    mutationFn: (tier) =>
      apiFetch<Session>('/sessions', { method: 'POST', body: JSON.stringify({ tier }) }),
    onSuccess: (session) => applySessionUpdate(queryClient, session),
    onError: (err) => {
      // Someone else started one: resync so the card shows it.
      if (err.code === 'session-active') {
        void queryClient.invalidateQueries({ queryKey: sessionKeys.current });
      }
    },
  });
}

export function useStopSession() {
  const queryClient = useQueryClient();
  return useMutation<Session, ApiProblem, string>({
    mutationFn: (id) => apiFetch<Session>(`/sessions/${enc(id)}/stop`, { method: 'POST' }),
    onSuccess: (session) => applySessionUpdate(queryClient, session),
  });
}

export function useSessionConfig(id: string) {
  return useQuery({
    queryKey: sessionKeys.config(id),
    queryFn: ({ signal }) => apiFetch<SessionConfig>(`/sessions/${enc(id)}/config`, { signal }),
  });
}

/** Refetches every 15 s while the tab is visible (TanStack pauses interval refetch when hidden). */
export function useSessionNeighbors(id: string) {
  return useQuery({
    queryKey: sessionKeys.neighbors(id),
    queryFn: ({ signal }) =>
      apiFetch<ItemList<Neighbor>>(`/sessions/${enc(id)}/neighbors`, { signal }),
    refetchInterval: HOST_TABLES_POLL_MS,
    refetchIntervalInBackground: false,
  });
}

export function useSessionConnections(id: string) {
  return useQuery({
    queryKey: sessionKeys.connections(id),
    queryFn: ({ signal }) =>
      apiFetch<ItemList<Connection>>(`/sessions/${enc(id)}/connections`, { signal }),
    refetchInterval: HOST_TABLES_POLL_MS,
    refetchIntervalInBackground: false,
  });
}
