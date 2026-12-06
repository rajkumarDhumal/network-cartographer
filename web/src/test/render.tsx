import type { ReactElement } from 'react';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { render } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { vi } from 'vitest';

export function createTestClient(): QueryClient {
  return new QueryClient({
    defaultOptions: { queries: { retry: false }, mutations: { retry: false } },
  });
}

/** Renders with a fresh (or given, e.g. pre-seeded), non-retrying QueryClient and a MemoryRouter. */
export function renderWithProviders(ui: ReactElement, client: QueryClient = createTestClient()) {
  const result = render(
    <QueryClientProvider client={client}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  return { ...result, client };
}

export function jsonResponse(body: unknown, status = 200): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': status >= 400 ? 'application/problem+json' : 'application/json' },
  });
}

export type Route = (method: string, path: string) => Response | undefined;

/** Stubs global fetch; `route` gets the method and the path after /api/v1. Unmatched → 500. */
export function mockFetch(route: Route) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    const path = url.replace(/^.*\/api\/v1/, '');
    const method = (init?.method ?? 'GET').toUpperCase();
    return (
      route(method, path) ??
      jsonResponse({ type: 'about:blank', title: `Unmocked ${method} ${path}`, status: 500 }, 500)
    );
  });
  vi.stubGlobal('fetch', fn);
  return fn;
}
