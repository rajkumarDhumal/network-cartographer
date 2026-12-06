import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applySecurityFinished, applySecurityProgress } from '../api/security';
import type { Network } from '../api/types';
import { READ_ONLY_NOTE } from '../features/security/findings';
import { serviceCheck } from '../features/security/fixtures';
import { jsonResponse, mockFetch, renderWithProviders, type Route } from '../test/render';
import { PROBE_TIER_TEXT, SecurityPage } from './SecurityPage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const empty = { items: [], counts: { high: 0, medium: 0, low: 0, info: 0 } };

function routes(post: Route, checks: unknown = { items: [] }): Route {
  return (m, p) => {
    if (p === '/networks') return jsonResponse({ items: [network] });
    if (m === 'GET' && p.startsWith('/findings?')) return jsonResponse(empty);
    if (m === 'GET' && p.startsWith('/security/checks?')) return jsonResponse(checks);
    return post(m, p);
  };
}

const problem = (status: number, code: string, title: string) =>
  jsonResponse({ type: 'about:blank', title, status, code }, status);

afterEach(() => vi.unstubAllGlobals());

describe('SecurityPage', () => {
  it('shows the read-only note, zero counts, the empty state and checked services', async () => {
    mockFetch(routes(() => undefined, { items: [serviceCheck()] }));
    renderWithProviders(<SecurityPage />);
    expect(await screen.findByText(/No open findings/)).toBeInTheDocument();
    expect(screen.getByTestId('read-only-note')).toHaveTextContent(READ_ONLY_NOTE);
    expect(screen.getByTestId('count-high')).toHaveTextContent('0 High');
    expect(await screen.findByText('192.168.1.1:443')).toBeInTheDocument();
  });

  it('403 tier-not-authorized: explains the Probe tier and links to Settings', async () => {
    mockFetch(
      routes((m, p) =>
        m === 'POST' && p === '/security/check?network_id=net-1'
          ? problem(403, 'tier-not-authorized', 'Tier not authorized')
          : undefined,
      ),
    );
    renderWithProviders(<SecurityPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Run security check' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not start the security check: Tier not authorized (tier-not-authorized)');
    expect(within(alert).getByRole('link', { name: 'Authorize it in Settings' })).toHaveAttribute('href', '/settings');
    expect(screen.getByText(PROBE_TIER_TEXT)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run security check' })).toBeEnabled();
  });

  it('409 check-running: shows the wait hint', async () => {
    mockFetch(
      routes((m, p) =>
        m === 'POST' && p.startsWith('/security/check?') ? problem(409, 'check-running', 'Check running') : undefined,
      ),
    );
    renderWithProviders(<SecurityPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Run security check' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('(check-running)');
    expect(alert).toHaveTextContent(/already running/);
    expect(screen.queryByText(PROBE_TIER_TEXT)).toBeNull();
  });

  it('shows progress from security.progress and the summary from security.finished', async () => {
    mockFetch(
      routes((m, p) =>
        m === 'POST' && p === '/security/check?network_id=net-1'
          ? jsonResponse({ run_id: 'run-1', status: 'running' }, 202)
          : undefined,
      ),
    );
    const { client } = renderWithProviders(<SecurityPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Run security check' }));
    expect(await screen.findByRole('button', { name: 'Checking…' })).toBeDisabled();

    applySecurityProgress(client, { run_id: 'run-1', phase: 'tls', done: 3, total: 8 });
    expect(await screen.findByRole('status')).toHaveTextContent('Reading certificates: 3 / 8');

    applySecurityFinished(client, { run_id: 'run-1', checked: 8, findings: 2, new: 1 });
    expect(await screen.findByTestId('last-result')).toHaveTextContent('8 services checked, 2 findings (1 new)');
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button', { name: 'Run security check' })).toBeEnabled();
  });

  it('passes the status filter to the API', async () => {
    const fetchMock = mockFetch(routes(() => undefined));
    renderWithProviders(<SecurityPage />);
    await screen.findByText(/No open findings/);
    fireEvent.change(screen.getByRole('combobox', { name: 'Finding status filter' }), {
      target: { value: 'resolved' },
    });
    expect(await screen.findByText('No findings with this status.')).toBeInTheDocument();
    const paths = fetchMock.mock.calls.map(([u]) => String(u));
    expect(paths.some((u) => u.endsWith('/findings?network_id=net-1'))).toBe(true);
    expect(paths.some((u) => u.endsWith('/findings?network_id=net-1&status=resolved'))).toBe(true);
  });
});
