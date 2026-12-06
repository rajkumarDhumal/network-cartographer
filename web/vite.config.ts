/// <reference types="vitest/config" />
import { existsSync, readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const here = dirname(fileURLToPath(import.meta.url));
const BACKEND = 'http://127.0.0.1:7878';

/**
 * Dev-only: the backend writes its bearer token to ../config/dev-token.
 * The proxy attaches it so the browser app never needs to know it in dev.
 * Missing file is fine (backend may not be running yet / auth disabled).
 */
function readDevToken(): string | null {
  const path = resolve(here, '../config/dev-token');
  try {
    if (!existsSync(path)) return null;
    const token = readFileSync(path, 'utf8').trim();
    return token.length > 0 ? token : null;
  } catch {
    return null;
  }
}

export default defineConfig(({ command }) => {
  const isDevServer = command === 'serve' && !process.env.VITEST;
  const token = isDevServer ? readDevToken() : null;
  if (isDevServer) {
    console.log(
      token
        ? '[nc] dev token loaded from ../config/dev-token; proxy will add Authorization header'
        : '[nc] no ../config/dev-token found; proxying /api without Authorization header',
    );
  }

  return {
    plugins: [react()],
    server: {
      port: 5173,
      strictPort: true,
      proxy: {
        '/api': {
          target: BACKEND,
          changeOrigin: true,
          // SSE must not be buffered; http-proxy streams by default.
          headers: token ? { Authorization: `Bearer ${token}` } : undefined,
        },
      },
    },
    test: {
      environment: 'jsdom',
      globals: false,
      setupFiles: ['./src/test/setup.ts'],
      include: ['src/**/*.test.{ts,tsx}'],
      css: false,
    },
  };
});
