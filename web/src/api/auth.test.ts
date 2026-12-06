import { afterEach, describe, expect, it } from 'vitest';
import { authHeaders, eventsUrl, getToken, resetTokenCache } from './auth';

afterEach(() => {
  document.head.querySelectorAll('meta[name="nc-token"]').forEach((m) => m.remove());
  resetTokenCache();
});

function injectToken(value: string) {
  const meta = document.createElement('meta');
  meta.name = 'nc-token';
  meta.content = value;
  document.head.appendChild(meta);
}

describe('auth', () => {
  it('sends no header and plain SSE URL when no meta token (dev)', () => {
    expect(getToken()).toBeNull();
    expect(authHeaders()).toEqual({});
    expect(eventsUrl()).toBe('/api/v1/events');
  });

  it('uses the injected meta token (production)', () => {
    injectToken('abc+/=');
    expect(getToken()).toBe('abc+/=');
    expect(authHeaders()).toEqual({ Authorization: 'Bearer abc+/=' });
    expect(eventsUrl()).toBe('/api/v1/events?token=abc%2B%2F%3D');
  });
});
