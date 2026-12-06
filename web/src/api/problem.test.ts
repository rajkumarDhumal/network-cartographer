import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiProblem, apiFetch } from './client';
import { parseProblem } from './problem';

describe('parseProblem', () => {
  it('parses an RFC 9457 problem+json body', () => {
    const p = parseProblem(
      409,
      'Conflict',
      JSON.stringify({
        type: 'https://nc.local/problems/session-active',
        title: 'Session already active',
        status: 409,
        detail: 'Stop session 42 first',
        code: 'session-active',
      }),
    );
    expect(p).toBeInstanceOf(ApiProblem);
    expect(p).toBeInstanceOf(Error);
    expect(p.status).toBe(409);
    expect(p.code).toBe('session-active');
    expect(p.title).toBe('Session already active');
    expect(p.detail).toBe('Stop session 42 first');
    expect(p.type).toBe('https://nc.local/problems/session-active');
    expect(p.message).toBe('Session already active: Stop session 42 first');
  });

  it('fills defaults for a partial problem body', () => {
    const p = parseProblem(503, 'Service Unavailable', JSON.stringify({ code: 'capture-unavailable' }));
    expect(p.type).toBe('about:blank');
    expect(p.title).toBe('Service Unavailable');
    expect(p.status).toBe(503);
    expect(p.code).toBe('capture-unavailable');
  });

  it('handles non-JSON bodies', () => {
    const p = parseProblem(502, 'Bad Gateway', '<html>proxy error</html>');
    expect(p.status).toBe(502);
    expect(p.title).toBe('Bad Gateway');
    expect(p.detail).toContain('proxy error');
    expect(p.code).toBeUndefined();
  });
});

describe('apiFetch', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('throws ApiProblem on a problem+json response', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () =>
        new Response(
          JSON.stringify({ type: 'about:blank', title: 'Unauthorized', status: 401, code: 'bad-token' }),
          { status: 401, statusText: 'Unauthorized', headers: { 'Content-Type': 'application/problem+json' } },
        ),
      ),
    );
    await expect(apiFetch('/system/status')).rejects.toMatchObject({
      name: 'ApiProblem',
      status: 401,
      code: 'bad-token',
    });
  });

  it('returns parsed JSON on success and calls the /api/v1 path', async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify({ ok: 1 }), { status: 200 }));
    vi.stubGlobal('fetch', fetchMock);
    await expect(apiFetch<{ ok: number }>('/system/status')).resolves.toEqual({ ok: 1 });
    expect(fetchMock).toHaveBeenCalledWith('/api/v1/system/status', expect.anything());
  });

  it('wraps network failures as ApiProblem with status 0', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('Failed to fetch'); }));
    await expect(apiFetch('/system/status')).rejects.toMatchObject({ status: 0, code: 'network-error' });
  });
});
