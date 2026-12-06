import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Session, VisibilityProfile } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { DiscoveryPanel, VisibilityFindings } from './DiscoveryPanel';
import { visibilityFindings } from './visibility';

const profile = (over: Partial<VisibilityProfile> = {}): VisibilityProfile => ({
  at: '2026-12-05T10:00:00Z',
  hosts_found: 1,
  ap_reported_stations: null,
  unseen_estimate: null,
  isolation_suspected: false,
  proxy_arp_macs: [],
  announcements_seen: true,
  captive_portal_suspected: false,
  notes: [],
  ...over,
});

const session: Session = {
  id: 's-1',
  network_id: 'n-1',
  tier: 'discover',
  started_at: '2026-12-05T09:00:00Z',
  ended_at: null,
  end_reason: null,
  observation_count: 0,
};

beforeEach(() => localStorage.clear());
afterEach(() => vi.unstubAllGlobals());

describe('visibility profile messages', () => {
  it('explains client isolation using the AP station count', () => {
    const f = visibilityFindings(profile({ isolation_suspected: true, ap_reported_stations: 14, unseen_estimate: 12 }));
    const byId = Object.fromEntries(f.map((x) => [x.id, x]));
    expect(byId.hosts).toEqual({ id: 'hosts', text: '1 host answered discovery.', status: 'observed' });
    expect(byId.isolation?.text).toBe(
      'Only the router answered although the access point reports 14 stations — client isolation is likely.',
    );
    expect(byId.isolation?.status).toBe('inferred');
    expect(byId.unseen?.text).toBe('≥ 12 devices present but not found.');
    expect(byId.unseen?.status).toBe('inferred');
    expect(byId['ap-stations']).toBeUndefined();
  });

  it('reports AP stations, proxy ARP, missing announcements, captive portal and notes', () => {
    const f = visibilityFindings(
      profile({
        hosts_found: 7,
        ap_reported_stations: 9,
        proxy_arp_macs: ['aa:bb:cc:dd:ee:ff'],
        announcements_seen: false,
        captive_portal_suspected: true,
        notes: ['Firewall profile is Public.'],
      }),
    );
    expect(f.map((x) => x.id)).toEqual([
      'hosts',
      'ap-stations',
      'proxy-arp',
      'no-announcements',
      'captive-portal',
      'note-0',
    ]);
    expect(f[0]!.text).toBe('7 hosts answered discovery.');
    expect(f[1]!.text).toBe('The access point reports 9 associated stations.');
    expect(f[5]).toEqual({ id: 'note-0', text: 'Firewall profile is Public.', status: null });
  });

  it('omits a zero unseen estimate', () => {
    expect(visibilityFindings(profile({ unseen_estimate: 0 })).map((x) => x.id)).toEqual(['hosts']);
  });

  it('badges hosts as observed and the estimate as inferred', () => {
    renderWithProviders(<VisibilityFindings profile={profile({ unseen_estimate: 3 })} />);
    const hosts = document.querySelector('[data-finding="hosts"]') as HTMLElement;
    const unseen = document.querySelector('[data-finding="unseen"]') as HTMLElement;
    expect(within(hosts).getByRole('img')).toHaveAttribute('data-status', 'observed');
    expect(within(unseen).getByRole('img')).toHaveAttribute('data-status', 'inferred');
  });
});

describe('DiscoveryPanel', () => {
  it('renders a 409 discovery-running problem with a hint about the kill switch', async () => {
    mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/s-1/visibility')
        return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404, code: 'not-found' }, 404);
      if (m === 'POST' && p === '/sessions/s-1/discovery')
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'Discovery already running',
            status: 409,
            code: 'discovery-running',
            detail: 'Job j-7 is still running.',
          },
          409,
        );
      return undefined;
    });
    renderWithProviders(<DiscoveryPanel sessionId="s-1" session={session} />);
    expect(await screen.findByText(/run discovery first/)).toBeInTheDocument();

    // Probe group is beyond a Discover session's tier.
    expect(screen.getByRole('button', { name: 'Run discovery: ICMP/TCP probes' })).toBeDisabled();
    fireEvent.click(screen.getByRole('button', { name: 'Run discovery: Multicast queries' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(
      'Could not start discovery: Discovery already running — Job j-7 is still running. (discovery-running)',
    );
    expect(alert).toHaveTextContent('Stop all active scanning');
  });

  it('shows progress for the started job', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/sessions/s-1/visibility')
        return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404 }, 404);
      if (m === 'POST' && p === '/sessions/s-1/discovery')
        return jsonResponse(
          {
            job_id: 'j-1',
            session_id: 's-1',
            tier: 'discover',
            methods: ['arp'],
            scope: ['192.168.1.0/24'],
            started_at: '2026-12-05T10:00:00Z',
            finished_at: null,
            probes_sent: 0,
            hosts_found: 0,
            status: 'running',
            error: null,
          },
          202,
        );
      return undefined;
    });
    renderWithProviders(<DiscoveryPanel sessionId="s-1" session={session} />);
    fireEvent.click(screen.getByRole('button', { name: 'Run discovery: ARP sweep' }));
    expect(await screen.findByText('Discovery in progress')).toBeInTheDocument();
    expect(screen.getByLabelText('Discovery progress')).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(([, i]) => i?.method === 'POST');
    expect(post?.[1]?.body).toBe('{"methods":["arp"]}');
  });
});
