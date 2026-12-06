import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Authorization, Network, Session } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { SessionCard } from './SessionCard';

const active: Session = {
  id: 's-1',
  network_id: 'n-1',
  tier: 'observe',
  started_at: new Date(Date.now() - 65_000).toISOString(),
  ended_at: null,
  end_reason: null,
  observation_count: 1234,
};

const notFound = () =>
  jsonResponse(
    { type: 'about:blank', title: 'Not Found', status: 404, code: 'not-found', detail: 'No active session' },
    404,
  );

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('SessionCard', () => {
  it('offers to start an Observe session when none is active', async () => {
    mockFetch((m, p) => (m === 'GET' && p === '/sessions/current' ? notFound() : undefined));
    renderWithProviders(<SessionCard />);
    expect(await screen.findByRole('button', { name: 'Start observation' })).toBeEnabled();
    expect(screen.getByText(/sends no probes/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Stop' })).not.toBeInTheDocument();
  });

  it('shows tier, duration, observation count and Stop when active', async () => {
    mockFetch((m, p) => (m === 'GET' && p === '/sessions/current' ? jsonResponse(active) : undefined));
    renderWithProviders(<SessionCard />);
    expect(await screen.findByRole('button', { name: 'Stop' })).toBeInTheDocument();
    expect(screen.getByText('Observe')).toHaveClass('tier-observe');
    expect(screen.getByTestId('observation-count')).toHaveTextContent((1234).toLocaleString());
    expect(screen.getByLabelText('Duration')).toHaveTextContent(/^1m \d+s$/);
    expect(screen.getByRole('link', { name: 'Open session' })).toHaveAttribute('href', '/sessions/s-1');
  });

  it('shows an error when the current session cannot be loaded', async () => {
    mockFetch(() =>
      jsonResponse({ type: 'about:blank', title: 'Internal Server Error', status: 500, detail: 'boom' }, 500),
    );
    renderWithProviders(<SessionCard />);
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Could not load session: Internal Server Error — boom',
    );
  });

  it('shows the problem detail when POST /sessions returns 409 session-active', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/current') return notFound();
      if (m === 'POST' && p === '/sessions')
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Session already active',
            status: 409,
            code: 'session-active',
            detail: 'Stop session s-9 before starting a new one.',
          },
          409,
        );
      return undefined;
    });
    renderWithProviders(<SessionCard />);
    fireEvent.click(await screen.findByRole('button', { name: 'Start observation' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not start session: Session already active');
    expect(alert).toHaveTextContent('Stop session s-9 before starting a new one.');
    expect(alert).toHaveTextContent('(session-active)');

    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(post?.[1]?.body).toBe('{"tier":"observe"}');
  });

  const network = (auth: Network['active_authorization']): Network => ({
    id: 'n-1',
    label: null,
    fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
    first_seen: '2026-12-01T00:00:00Z',
    last_seen: '2026-12-05T10:00:00Z',
    active_authorization: auth,
  });
  const discoverAuth: Authorization = {
    id: 'a-1',
    network_id: 'n-1',
    tier: 'discover',
    scope_cidrs: ['192.168.1.0/24'],
    rate_limit_pps: 50,
    statement: 'mine',
    granted_at: '2026-12-05T09:00:00Z',
    expires_at: null,
    revoked_at: null,
  };

  it('disables Discover/Probe without an authorization on the current network', async () => {
    mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/current') return notFound();
      if (m === 'GET' && p === '/networks') return jsonResponse({ items: [network(null)] });
      return undefined;
    });
    renderWithProviders(<SessionCard />);
    const discover = await screen.findByRole('radio', { name: 'Discover' });
    await waitFor(() => expect(discover.closest('label')).toHaveAttribute('title', expect.stringMatching(/Not authorized on HomeNet/)));
    expect(discover).toBeDisabled();
    expect(screen.getByRole('radio', { name: 'Probe' })).toBeDisabled();
    expect(screen.getByRole('radio', { name: 'Observe' })).toBeChecked();
    expect(screen.getByRole('link', { name: 'Settings' })).toHaveAttribute('href', '/settings');
  });

  it('starts a Discover session when authorized and shows 403 tier-not-authorized with a Settings link', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/current') return notFound();
      if (m === 'GET' && p === '/networks') return jsonResponse({ items: [network(discoverAuth)] });
      if (m === 'POST' && p === '/sessions')
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Tier not authorized',
            status: 403,
            code: 'tier-not-authorized',
            detail: 'Authorization expired.',
          },
          403,
        );
      return undefined;
    });
    renderWithProviders(<SessionCard />);
    const discover = await screen.findByRole('radio', { name: 'Discover' });
    await waitFor(() => expect(discover).toBeEnabled());
    expect(screen.getByRole('radio', { name: 'Probe' })).toBeDisabled();
    fireEvent.click(discover);
    fireEvent.click(screen.getByRole('button', { name: 'Start Discover session' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Tier not authorized — Authorization expired. (tier-not-authorized)');
    expect(within(alert).getByRole('link', { name: 'Authorize it in Settings' })).toHaveAttribute('href', '/settings');
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST');
    expect(post?.[1]?.body).toBe('{"tier":"discover"}');
  });

  it('shows db-unavailable inline when there is no database', async () => {
    mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/current') return notFound();
      if (m === 'POST' && p === '/sessions')
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Database unavailable',
            status: 503,
            code: 'db-unavailable',
            detail: 'Sessions need PostgreSQL.',
          },
          503,
        );
      return undefined;
    });
    renderWithProviders(<SessionCard />);
    fireEvent.click(await screen.findByRole('button', { name: 'Start observation' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(
      'Database unavailable — Sessions need PostgreSQL. (db-unavailable)',
    );
  });
});
