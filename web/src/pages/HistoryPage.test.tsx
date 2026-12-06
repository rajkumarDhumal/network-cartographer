import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { comparePath, resolutionFor } from '../api/history';
import type {
  ChangeList,
  Network,
  PredictionReport,
  SeriesInfo,
  Session,
  SessionDiff,
  TimeSeries,
} from '../api/types';
import { changeNoticeText } from '../api/useEvents';
import { RecentChangesCard } from '../features/dashboard/RecentChangesCard';
import { bandPath, runs } from '../features/history/HistoryChart';
import { kindLabel } from '../features/lab/lab';
import { jsonResponse, mockFetch, renderWithProviders, type Route } from '../test/render';
import { HistoryPage } from './HistoryPage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const now = Date.now();
const iso = (minutesAgo: number) => new Date(now - minutesAgo * 60_000).toISOString();

const seriesInfo: SeriesInfo[] = [
  { key: 'link.queue_ms', title: 'Queue delay', unit: 'ms', resolution_s: 60, first: iso(600), last: iso(1), points: 600 },
  { key: 'radio.stations', title: 'Stations', unit: '', resolution_s: 60, first: iso(600), last: iso(1), points: 600 },
];

const roll = (minutesAgo: number, p50: number) => ({
  start: iso(minutesAgo),
  resolution_s: 300,
  n: 5,
  mean: p50,
  min: p50 - 1,
  max: p50 + 5,
  p50,
  p95: p50 + 4,
});

const queue: TimeSeries = {
  key: 'link.queue_ms',
  title: 'Queue delay',
  unit: 'ms',
  resolution_s: 300,
  points: [roll(60, 3), roll(55, 4), roll(50, 40), roll(45, 38)],
  baseline: [
    { start: iso(60), median: 3, low: 1, high: 8 },
    { start: iso(55), median: 3, low: 1, high: 8 },
  ],
  notes: ['Gap while the laptop slept.'],
};

const changes: ChangeList = {
  events: [
    {
      id: 'c-old',
      series: 'link.queue_ms',
      detector: 'cusum',
      at: iso(120),
      detected_at: iso(119),
      direction: 'down',
      before: 30,
      after: 3,
      confidence: 0.7,
      epistemic: 'inferred',
      suppressed: 'roaming',
      device_id: null,
      evidence: ['BSSID changed from AA:BB:CC:DD:EE:01 to AA:BB:CC:DD:EE:02'],
    },
    {
      id: 'c-new',
      series: 'link.queue_ms',
      detector: 'bocpd',
      at: iso(50),
      detected_at: iso(48),
      direction: 'up',
      before: 3.2,
      after: 40,
      confidence: 0.92,
      epistemic: 'inferred',
      suppressed: null,
      device_id: null,
      evidence: ['Run length posterior collapsed'],
    },
    {
      id: 'c-dev',
      series: 'devices.seen',
      detector: 'appearance',
      at: iso(30),
      detected_at: iso(30),
      direction: 'appeared',
      before: null,
      after: null,
      confidence: 0.99,
      epistemic: 'observed',
      suppressed: 'warmup',
      device_id: 'dev-9',
      evidence: [],
    },
  ],
  budget: { per_day: 5, used_today: 2, suppressed_today: 2 },
};

const sessions: Session[] = [
  { id: 's-3', network_id: 'net-1', tier: 'observe', started_at: '2026-12-05T08:00:00Z', ended_at: null, end_reason: null, observation_count: 3 },
  { id: 's-2', network_id: 'net-1', tier: 'discover', started_at: '2026-12-04T08:00:00Z', ended_at: '2026-12-04T09:00:00Z', end_reason: 'user', observation_count: 9 },
  { id: 's-1', network_id: 'net-1', tier: 'observe', started_at: '2026-12-03T08:00:00Z', ended_at: '2026-12-03T09:00:00Z', end_reason: 'user', observation_count: 4 },
];

const diff = (a: string, b: string): SessionDiff => ({
  a,
  b,
  a_started: '2026-12-04T08:00:00Z',
  b_started: '2026-12-05T08:00:00Z',
  added: [{ device_id: 'dev-new', label: 'DE:AD:BE:EF:00:42', ip: '192.168.1.50' }],
  removed: [{ device_id: 'dev-gone', label: 'printer', ip: null }],
  changed: [{ device_id: 'dev-1', label: 'phone', field: 'ip', before: '192.168.1.10', after: '192.168.1.11' }],
  unchanged: 7,
  config: [{ device_id: '', label: '', field: 'bssid', before: '11:22:33:44:55:66', after: '11:22:33:44:55:77' }],
  notes: ['Session s-3 is still running.'],
});

const prediction = {
  made_at: '2026-12-05T08:00:00Z',
  epistemic: 'predicted' as const,
  evidence: [],
  outcome: null,
  score: null,
  baseline_score: null,
  quantiles: null,
  probability: null,
  hidden: false,
};

const predictions: PredictionReport = {
  network_id: 'net-1',
  at: '2026-12-05T10:00:00Z',
  structural: [
    {
      ...prediction,
      id: 'p-1',
      kind: 'structural',
      target: 'dhcp_pool',
      statement: 'The next new device will get an address in 192.168.1.100–199',
      resolves_at: '2026-12-12T10:00:00Z',
      probability: 0.85,
    },
    {
      ...prediction,
      id: 'p-2',
      kind: 'structural',
      target: 'hostname_pattern',
      statement: 'New devices use the "android-" hostname prefix',
      resolves_at: null,
      probability: 0.6,
      outcome: 'held',
      score: 0.16,
      baseline_score: 0.25,
    },
  ],
  temporal: [
    {
      ...prediction,
      id: 'p-3',
      kind: 'temporal',
      target: 'queue_ms@20',
      statement: 'Queue delay at 20:00 tomorrow',
      resolves_at: '2026-12-06T20:00:00Z',
      quantiles: [2, 5, 30],
      hidden: true,
    },
  ],
  track_record: {
    made: 12,
    scored: 8,
    mean_score: 0.15,
    mean_baseline_score: 0.25,
    skill: 0.4,
    by_target: { dhcp_pool: [5, 0.1], hostname_pattern: [3, null] },
  },
  history_days: 4.5,
  notes: [],
};

function routes(over: Partial<Record<string, () => Response>> = {}): Route {
  return (m, p) => {
    if (m !== 'GET') return undefined;
    if (over[p]) return over[p]!();
    if (p === '/networks') return jsonResponse({ items: [network] });
    if (p === '/timeseries/series?network_id=net-1') return jsonResponse({ items: seriesInfo });
    if (p.startsWith('/timeseries?network_id=net-1&key=link.queue_ms&')) return jsonResponse(queue);
    if (p.startsWith('/timeseries?')) return jsonResponse({ ...queue, key: 'radio.stations', title: 'Stations', unit: '', points: [], baseline: [], notes: [] });
    if (p.startsWith('/changes?network_id=net-1&hours=')) return jsonResponse(changes);
    if (p === '/sessions?limit=20') return jsonResponse({ items: sessions });
    if (p.startsWith('/history/compare?')) {
      const q = new URLSearchParams(p.split('?')[1]);
      return jsonResponse(diff(q.get('a')!, q.get('b')!));
    }
    if (p === '/predictions?network_id=net-1') return jsonResponse(predictions);
    return undefined;
  };
}

afterEach(() => vi.unstubAllGlobals());

describe('helpers', () => {
  it('splits runs at gaps and builds band areas', () => {
    const pts = [{ t: 0 }, { t: 1 }, { t: 10 }];
    expect(runs(pts, 2)).toEqual([[{ t: 0 }, { t: 1 }], [{ t: 10 }]]);
    const id = (v: number) => v;
    expect(bandPath([{ t: 0, lo: 1, hi: 2 }, { t: 1, lo: 1, hi: 3 }], 5, id, id)).toBe('M0.0,2.0L1.0,3.0L1.0,1.0L0.0,1.0Z');
  });

  it('picks a resolution per period and formats change notices', () => {
    expect(resolutionFor(6)).toBe(60);
    expect(resolutionFor(24 * 30)).toBe(10_800);
    expect(changeNoticeText(changes.events[1]!)).toBe('link.queue_ms rose 3.2 → 40');
  });

  it('labels the Phase 10 lab experiments', () => {
    expect(kindLabel('change_detection')).toBe('Change detection');
    expect(kindLabel('forecast')).toBe('Forecast skill');
  });
});

describe('HistoryPage', () => {
  it('renders the chart with baseline and change markers, the timeline, compare and predictions', async () => {
    const fetch = mockFetch(routes());
    renderWithProviders(<HistoryPage />);

    // Series panel
    expect(await screen.findByTestId('history-chart')).toBeInTheDocument();
    expect(screen.getByTestId('baseline-band')).toBeInTheDocument();
    expect(screen.getByTestId('series-note')).toHaveTextContent('Gap while the laptop slept.');
    expect(
      fetch.mock.calls.some(([u]) =>
        String(u).endsWith('/timeseries?network_id=net-1&key=link.queue_ms&hours=24&resolution_s=300'),
      ),
    ).toBe(true);
    const markers = await screen.findAllByTestId('change-marker');
    // Only the two queue-delay changes; the devices.seen one belongs to another series.
    expect(markers).toHaveLength(2);
    const suppressed = markers.find((m) => m.getAttribute('data-suppressed') === 'roaming')!;
    expect(suppressed).toHaveClass('hc-marker-suppressed');
    expect(suppressed.querySelector('title')).toHaveTextContent('not alerted: you moved between access points');
    fireEvent.mouseEnter(suppressed);
    expect(screen.getByTestId('change-marker-tooltip')).toHaveTextContent('Not alerted: you moved between access points');

    // Change timeline: newest first
    expect(screen.getByTestId('alert-budget')).toHaveTextContent('2 of 5 alerts used today');
    const rows = screen.getAllByTestId('change-event');
    expect(rows).toHaveLength(3);
    expect(rows[0]).toHaveTextContent('devices.seen appeared');
    expect(within(rows[0]!).getByTestId('suppressed-badge')).toHaveTextContent('learning baseline');
    expect(within(rows[0]!).getByRole('link', { name: 'device' })).toHaveAttribute('href', '/devices/dev-9');
    expect(rows[1]).toHaveTextContent('Queue delay rose');
    expect(within(rows[1]!).getByTestId('change-values')).toHaveTextContent('3.2 ms → 40 ms');
    expect(rows[1]).toHaveTextContent('Bayesian change point');
    expect(rows[1]).toHaveTextContent('92%');
    expect(rows[1]!.querySelector('[data-status="inferred"]')).not.toBeNull();
    expect(within(rows[1]!).queryByTestId('suppressed-badge')).toBeNull();
    expect(within(rows[2]!).getByTestId('suppressed-badge')).toHaveTextContent('you moved between access points');

    // Session compare: default previous (s-2) vs latest (s-3)
    const result = await screen.findByTestId('compare-result');
    expect(fetch.mock.calls.some(([u]) => String(u).endsWith(comparePath('s-2', 's-3')))).toBe(true);
    expect(within(result).getByTestId('compare-added')).toHaveTextContent('de:ad:be:xx:xx:xx');
    expect(within(result).getByRole('link', { name: 'de:ad:be:xx:xx:xx' })).toHaveAttribute('href', '/devices/dev-new');
    expect(within(result).getByRole('link', { name: 'printer' })).toHaveAttribute('href', '/devices/dev-gone');
    expect(within(result).getByTestId('compare-changed')).toHaveTextContent('192.168.1.10');
    expect(within(result).getByTestId('compare-config')).toHaveTextContent('11:22:33:xx:xx:xx');
    expect(within(result).getByTestId('compare-note')).toHaveTextContent('still running');
    expect(result).toHaveTextContent('7 devices unchanged');

    // Predictions
    const structural = screen.getByTestId('structural-predictions');
    const items = within(structural).getAllByTestId('prediction');
    expect(items[0]).toHaveTextContent('85%');
    expect(items[0]!.querySelector('[data-status="predicted"]')).not.toBeNull();
    expect(within(items[0]!).getByTestId('prediction-status')).toHaveTextContent('pending until');
    expect(within(items[1]!).getByTestId('prediction-status')).toHaveTextContent('Outcome: held');
    expect(within(items[1]!).getByTestId('prediction-status')).toHaveTextContent('score 0.16 (baseline 0.25');
    expect(screen.getByTestId('forecast-warmup')).toHaveTextContent(
      'Forecasts need 2 weeks of history (4.5 days so far)',
    );
    expect(screen.getByTestId('track-made')).toHaveTextContent('12');
    expect(screen.getByTestId('track-scored')).toHaveTextContent('8');
    expect(screen.getByTestId('track-skill')).toHaveTextContent('40%');
    expect(screen.getByTestId('track-targets')).toHaveTextContent('dhcp_pool');

    // Never a full MAC or BSSID anywhere (evidence included once expanded in the DOM).
    expect(document.body.textContent).not.toMatch(/DE:AD:BE:EF|aa:bb:cc:dd|11:22:33:44/i);
  });

  it('shows hidden predictions only behind the toggle', async () => {
    mockFetch(routes());
    renderWithProviders(<HistoryPage />);
    expect(await screen.findByTestId('temporal-predictions-empty')).toBeInTheDocument();
    expect(screen.queryByText('Queue delay at 20:00 tomorrow', { exact: false })).toBeNull();

    fireEvent.click(screen.getByTestId('show-hidden'));
    const temporal = await screen.findByTestId('temporal-predictions');
    expect(temporal).toHaveTextContent('Queue delay at 20:00 tomorrow');
    expect(temporal).toHaveTextContent('did not beat the seasonal baseline');
    expect(within(temporal).getByTestId('prediction-quantiles')).toHaveTextContent('likely 5 (80% range 2 – 30)');

    fireEvent.click(screen.getByTestId('show-hidden'));
    await waitFor(() => expect(screen.queryByTestId('temporal-predictions')).toBeNull());
  });

  it('requests a comparison for the picked sessions and changes period and series', async () => {
    const fetch = mockFetch(routes());
    renderWithProviders(<HistoryPage />);
    await screen.findByTestId('compare-result');

    fireEvent.change(screen.getByLabelText('Earlier session'), { target: { value: 's-1' } });
    await waitFor(() =>
      expect(fetch.mock.calls.some(([u]) => String(u).endsWith('/history/compare?a=s-1&b=s-3'))).toBe(true),
    );
    fireEvent.change(screen.getByLabelText('Later session'), { target: { value: 's-1' } });
    expect(await screen.findByText('Pick two different sessions.')).toBeInTheDocument();

    fireEvent.change(screen.getByLabelText('Period'), { target: { value: String(24 * 7) } });
    await waitFor(() =>
      expect(fetch.mock.calls.some(([u]) => String(u).endsWith('/changes?network_id=net-1&hours=168'))).toBe(true),
    );
    expect(
      fetch.mock.calls.some(([u]) =>
        String(u).endsWith('/timeseries?network_id=net-1&key=link.queue_ms&hours=168&resolution_s=1800'),
      ),
    ).toBe(true);

    fireEvent.change(screen.getByLabelText('Series'), { target: { value: 'radio.stations' } });
    expect(await screen.findByTestId('series-no-points')).toBeInTheDocument();
  });

  it('shows empty states', async () => {
    mockFetch(
      routes({
        '/timeseries/series?network_id=net-1': () => jsonResponse({ items: [] }),
        '/changes?network_id=net-1&hours=24': () =>
          jsonResponse({ events: [], budget: { per_day: 5, used_today: 0, suppressed_today: 0 } }),
        '/sessions?limit=20': () => jsonResponse({ items: [sessions[0]] }),
        '/predictions?network_id=net-1': () =>
          jsonResponse({
            ...predictions,
            structural: [],
            temporal: [],
            track_record: { made: 0, scored: 0, mean_score: null, mean_baseline_score: null, skill: null, by_target: {} },
            history_days: 0,
          }),
      }),
    );
    renderWithProviders(<HistoryPage />);
    expect(await screen.findByTestId('series-empty')).toBeInTheDocument();
    expect(await screen.findByTestId('changes-empty')).toBeInTheDocument();
    expect(screen.getByTestId('alert-budget')).toHaveTextContent('0 of 5 alerts used today');
    expect(await screen.findByTestId('compare-empty')).toHaveTextContent('(1 so far)');
    expect(await screen.findByTestId('structural-predictions-empty')).toBeInTheDocument();
    expect(screen.getByTestId('forecast-warmup')).toHaveTextContent('(0 days so far)');
    expect(screen.getByTestId('track-skill')).toHaveTextContent('not enough scored predictions');
  });

  it('shows "no network" when none is known', async () => {
    mockFetch((m, p) => (p === '/networks' ? jsonResponse({ items: [] }) : routes()(m, p)));
    renderWithProviders(<HistoryPage />);
    expect(await screen.findByText(/No network observed yet/)).toBeInTheDocument();
  });
});

describe('RecentChangesCard (dashboard)', () => {
  it('lists alerted changes only and the budget', async () => {
    mockFetch(routes());
    renderWithProviders(<RecentChangesCard networkId="net-1" />);
    const card = await screen.findByTestId('recent-changes-card');
    await waitFor(() => expect(card).toHaveTextContent('Queue delay rose 3.2 ms → 40 ms'));
    expect(card).not.toHaveTextContent('devices.seen');
    expect(card).toHaveTextContent('2 of 5 alerts used today');
    expect(screen.getByRole('link', { name: 'Open History' })).toHaveAttribute('href', '/history');
  });
});
