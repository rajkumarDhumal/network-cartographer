import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyMonitorStatus, presenceKeys, redactMac } from '../api/presence';
import type { MonitorStatus, Network, PresenceSummary } from '../api/types';
import { niceMax, seriesPath } from '../features/presence/TimeChart';
import { PresenceCard } from '../features/dashboard/PresenceCard';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { LOAD_CONSENT_TEXT } from '../features/presence/PresenceCards';
import { PresencePage } from './PresencePage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const stopped: MonitorStatus = {
  radio_running: false,
  load_running: false,
  since: null,
  radio_interval_ms: 2000,
  beacons_available: true,
  bss_load_available: true,
  load_consent: false,
  notes: [],
};

const running: MonitorStatus = { ...stopped, radio_running: true, since: '2026-12-05T09:00:00Z' };

const summary: PresenceSummary = {
  network_id: 'net-1',
  start: '2026-12-05T09:00:00Z',
  end: '2026-12-05T10:00:00Z',
  monitor: stopped,
  count: {
    at: '2026-12-05T10:00:00Z',
    associated: 7,
    seen_recently: 4,
    passive_only: 1,
    unseen_estimate: 3,
    total_low: 6,
    total_high: 9,
    method: 'bss_load+chao1',
    evidence: ['AP reports 7 stations in BSS Load'],
  },
  events: [
    {
      at: '2026-12-05T09:30:00Z',
      kind: 'join',
      bssid: 'aa:bb:cc:00:00:01',
      stations_before: 6,
      stations_after: 7,
      aids_added: [5],
      aids_removed: [],
      device_id: 'dev-1',
      mac: 'DE:AD:BE:EF:00:42',
      hostname: 'phone',
      epistemic: 'inferred',
      confidence: 0.8,
      evidence: ['DHCP request 3 s after the count rose'],
    },
    {
      at: '2026-12-05T09:10:00Z',
      kind: 'leave',
      bssid: 'aa:bb:cc:00:00:01',
      stations_before: 7,
      stations_after: 6,
      aids_added: [],
      aids_removed: [2],
      device_id: null,
      mac: null,
      hostname: null,
      epistemic: 'inferred',
      confidence: 0.6,
      evidence: [],
    },
  ],
  radio: [
    {
      start: '2026-12-05T09:00:00Z',
      end: '2026-12-05T09:01:00Z',
      bssid: 'aa:bb:cc:00:00:01',
      samples: 30,
      stations_last: 6,
      stations_min: 6,
      stations_max: 6,
      utilization_mean: 12.5,
      utilization_max: 20,
      aid_activity: { '2': 3 },
      tim_samples: 30,
      changes: [],
    },
    {
      start: '2026-12-05T09:30:00Z',
      end: '2026-12-05T09:31:00Z',
      bssid: 'aa:bb:cc:00:00:01',
      samples: 30,
      stations_last: 7,
      stations_min: 6,
      stations_max: 7,
      utilization_mean: null,
      utilization_max: null,
      aid_activity: {},
      tim_samples: 30,
      changes: [{ at: '2026-12-05T09:30:00Z', from: 6, to: 7 }],
    },
  ],
  load: [],
  load_events: [
    {
      start: '2026-12-05T09:40:00Z',
      end: null,
      peak_queue_ms: 180,
      median_queue_ms: 90,
      baseline_ms: 3,
      attribution: 'other_devices',
      confidence: 0.7,
      evidence: ['This computer sent < 50 kB/s during the episode'],
    },
  ],
  notes: ['Station counts include this computer.'],
};

afterEach(() => vi.unstubAllGlobals());

describe('helpers', () => {
  it('redacts MACs to the vendor prefix', () => {
    expect(redactMac('DE:AD:BE:EF:00:42')).toBe('de:ad:be:xx:xx:xx');
    expect(redactMac('de-ad-be-ef-00-42')).toBe('de:ad:be:xx:xx:xx');
    expect(redactMac('garbage')).toBe('xx:xx:xx:xx:xx:xx');
    expect(redactMac(null)).toBeNull();
  });

  it('nice axis maxima and gapped paths', () => {
    expect(niceMax(7)).toBe(10);
    expect(niceMax(130)).toBe(200);
    expect(niceMax(0)).toBe(1);
    const id = (v: number) => v;
    expect(seriesPath([{ t: 0, v: 1 }, { t: 1, v: null }, { t: 2, v: 3 }], id, id)).toBe('M0.0,1.0M2.0,3.0');
    expect(seriesPath([{ t: 0, v: 1 }, { t: 2, v: 3 }], id, id, true)).toBe('M0.0,1.0H2.0V3.0');
  });
});

describe('PresencePage', () => {
  it('renders count, charts, events (MACs redacted, AIDs as hints), load events and the consent note', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/presence/status') return jsonResponse(stopped);
      if (m === 'GET' && p === '/presence?network_id=net-1&hours=24') return jsonResponse(summary);
      return undefined;
    });
    renderWithProviders(<PresencePage />);

    const count = await screen.findByTestId('device-count');
    expect(within(count).getByTestId('count-associated')).toHaveTextContent('7');
    expect(within(count).getByTestId('count-associated').querySelector('[data-status="observed"]')).not.toBeNull();
    expect(within(count).getByTestId('count-total')).toHaveTextContent('6–9');
    expect(within(count).getByTestId('count-total').querySelector('[data-status="inferred"]')).not.toBeNull();
    expect(within(count).getByTestId('count-unseen')).toHaveTextContent('≈ 3');
    expect(count).toHaveTextContent('bss_load+chao1');

    expect(screen.getByTestId('stations-chart')).toBeInTheDocument();
    expect(screen.getByTestId('utilization-chart')).toBeInTheDocument();

    const rows = screen.getAllByTestId('presence-event');
    expect(rows).toHaveLength(2);
    // newest first
    expect(rows[0]).toHaveTextContent('joined');
    expect(rows[0]).toHaveTextContent('phone');
    expect(rows[0]).toHaveTextContent('de:ad:be:xx:xx:xx');
    expect(within(rows[0]!).getByTestId('event-stations')).toHaveTextContent('6 → 7');
    expect(within(rows[0]!).getByTestId('event-aids')).toHaveTextContent('AID +5 (hint, not identity)');
    expect(rows[0]).toHaveTextContent('80%');
    expect(rows[1]).toHaveTextContent('not attributed');
    // Never a full MAC or BSSID anywhere.
    expect(document.body.textContent).not.toMatch(/DE:AD:BE:EF|de:ad:be:ef|aa:bb:cc:00:00:01/i);

    const load = screen.getByTestId('load-event');
    expect(within(load).getByTestId('load-attribution')).toHaveTextContent('Other devices');
    expect(load).toHaveTextContent('ongoing');
    expect(screen.getByTestId('load-consent-off')).toHaveTextContent(LOAD_CONSENT_TEXT);
    expect(screen.getByTestId('presence-note')).toHaveTextContent('Station counts include this computer.');
  });

  it('starts the monitor, and explains a 503 wifi-unavailable problem', async () => {
    let startCalls = 0;
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/presence/status') return jsonResponse(stopped);
      if (m === 'GET' && p.startsWith('/presence?')) return jsonResponse(summary);
      if (m === 'POST' && p === '/presence/start') {
        startCalls++;
        return startCalls === 1
          ? jsonResponse(
              { type: 'about:blank', title: 'No connected Wi-Fi interface', status: 503, code: 'wifi-unavailable' },
              503,
            )
          : jsonResponse(running);
      }
      return undefined;
    });
    renderWithProviders(<PresencePage />);

    fireEvent.click(await screen.findByRole('button', { name: 'Start monitor' }));
    expect(await screen.findByRole('alert')).toHaveTextContent(/No connected Wi-Fi interface.*No usable Wi-Fi adapter/);

    fireEvent.click(screen.getByRole('button', { name: 'Start monitor' }));
    expect(await screen.findByRole('button', { name: 'Stop monitor' })).toBeInTheDocument();
    expect(screen.getByTestId('monitor-state')).toHaveTextContent('monitoring');
  });

  it('shows a 409 monitor-running problem and follows SSE monitor.status', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/presence/status') return jsonResponse(stopped);
      if (m === 'GET' && p.startsWith('/presence?')) return jsonResponse(summary);
      if (m === 'POST' && p === '/presence/start')
        return jsonResponse(
          { type: 'about:blank', title: 'The presence monitor is already running', status: 409, code: 'monitor-running' },
          409,
        );
      return undefined;
    });
    const { client } = renderWithProviders(<PresencePage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Start monitor' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('already running');

    applyMonitorStatus(client, { ...running, load_running: true, load_consent: true });
    await waitFor(() => expect(screen.getByTestId('monitor-state')).toHaveTextContent('monitoring'));
    expect(screen.getByTestId('monitor-load')).toHaveTextContent('on');
    expect(screen.queryByTestId('load-consent-off')).toBeNull();
    expect(client.getQueryData(presenceKeys.status)).toMatchObject({ load_running: true });
  });

  it('changes the period', async () => {
    const fetch = mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/presence/status') return jsonResponse(stopped);
      if (m === 'GET' && p.startsWith('/presence?')) return jsonResponse(summary);
      return undefined;
    });
    renderWithProviders(<PresencePage />);
    await screen.findByTestId('device-count');
    fireEvent.change(screen.getByLabelText('Period'), { target: { value: '72' } });
    await waitFor(() =>
      expect(fetch.mock.calls.some(([u]) => String(u).endsWith('/presence?network_id=net-1&hours=72'))).toBe(true),
    );
  });
});

describe('PresenceCard (dashboard)', () => {
  it('shows associated, total range and the last change', async () => {
    mockFetch((m, p) => {
      if (m === 'GET' && p === '/presence?network_id=net-1&hours=24') return jsonResponse(summary);
      return undefined;
    });
    renderWithProviders(<PresenceCard networkId="net-1" />);
    expect(await screen.findByTestId('presence-card-count')).toHaveTextContent('7 associated');
    expect(screen.getByTestId('presence-card-count')).toHaveTextContent('6–9 total');
    expect(screen.getByTestId('presence-card-last')).toHaveTextContent('joined (6 → 7)');
    expect(screen.getByRole('link', { name: 'Open Presence' })).toHaveAttribute('href', '/presence');
  });
});
