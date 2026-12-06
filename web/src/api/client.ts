import { QueryClient, useQuery } from '@tanstack/react-query';
import { authHeaders } from './auth';
import { networkProblem, parseProblem } from './problem';
import type { Capabilities, SystemStatus } from './types';

export { ApiProblem } from './problem';

const BASE = '/api/v1';

/** fetch wrapper: JSON in/out, auth header, problem+json → ApiProblem. */
export async function apiFetch<T>(path: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set('Accept', 'application/json, application/problem+json');
  for (const [k, v] of Object.entries(authHeaders())) headers.set(k, v);
  if (init.body !== undefined && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json');
  }

  let res: Response;
  try {
    res = await fetch(`${BASE}${path}`, { ...init, headers });
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') throw err;
    throw networkProblem(err);
  }

  if (!res.ok) {
    const text = await res.text().catch(() => '');
    throw parseProblem(res.status, res.statusText, text);
  }
  if (res.status === 204) return undefined as T;
  return (await res.json()) as T;
}

export const queryKeys = {
  status: ['system', 'status'] as const,
  capabilities: ['system', 'capabilities'] as const,
};

export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: {
        staleTime: 10_000,
        refetchOnWindowFocus: false,
        retry: (failureCount, error) => {
          // Don't hammer the backend on client errors; retry transient ones.
          const status = (error as { status?: number }).status ?? 0;
          if (status >= 400 && status < 500) return false;
          return failureCount < 2;
        },
      },
    },
  });
}

export function useSystemStatus() {
  return useQuery({
    queryKey: queryKeys.status,
    queryFn: ({ signal }) => apiFetch<SystemStatus>('/system/status', { signal }),
    refetchInterval: 30_000,
  });
}

export function useCapabilities() {
  return useQuery({
    queryKey: queryKeys.capabilities,
    queryFn: ({ signal }) => apiFetch<Capabilities>('/system/capabilities', { signal }),
  });
}
