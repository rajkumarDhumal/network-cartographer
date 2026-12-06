// Token handling.
//
// Production: the backend serves index.html with
//   <meta name="nc-token" content="...">
// and the client sends `Authorization: Bearer <token>`.
// Dev: the Vite proxy adds the header itself (from ../config/dev-token), so
// when no meta tag is present the client sends no Authorization header.

const SSE_PATH = '/api/v1/events';

let cached: string | null | undefined;

/** Reads the token from the injected meta tag. Returns null if absent/empty. */
export function getToken(doc: Document | undefined = globalThis.document): string | null {
  if (cached !== undefined) return cached;
  const content = doc?.querySelector('meta[name="nc-token"]')?.getAttribute('content')?.trim();
  cached = content ? content : null;
  return cached;
}

/** Test helper: forget the cached token so the next getToken() re-reads the DOM. */
export function resetTokenCache(): void {
  cached = undefined;
}

/** Headers to add to every REST request. */
export function authHeaders(): Record<string, string> {
  const token = getToken();
  return token ? { Authorization: `Bearer ${token}` } : {};
}

/**
 * EventSource cannot set headers, so the token goes in the query string
 * when known. In dev the proxy supplies the header instead.
 */
export function eventsUrl(token: string | null = getToken()): string {
  return token ? `${SSE_PATH}?token=${encodeURIComponent(token)}` : SSE_PATH;
}
