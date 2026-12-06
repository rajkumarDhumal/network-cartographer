import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Network } from '../api/types';
import type { SurveyAnalysis, SurveySpot, WalkSurvey } from '../api/survey.types';
import { rectFromDrag } from '../features/survey/survey';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { SurveyPage } from './SurveyPage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'Home', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const survey: WalkSurvey = {
  id: 'sv-1', network_id: 'net-1', name: 'Ground floor', mode: 'room_labels',
  started_at: '2026-12-05T10:00:00Z', finished_at: null,
  grid_w: null, grid_h: null, unit_m: null, rooms: [], router_room: 'Hall', router_x: null, router_y: null,
};

const spot = (id: string, room: string, rssi: number): SurveySpot => ({
  id, survey_id: 'sv-1', at: '2026-12-05T10:01:00Z', room, x: null, y: null, note: null,
  link: {
    connected_bssid: 'aa:bb:cc:dd:ee:ff', band: '5ghz', channel: 36, rssi_dbm: rssi, rx_rate_mbps: 433,
    tx_rate_mbps: 400, gw_rtt_ms: 3.2, gw_rtt_p90_ms: 5, gw_loss: 0, roamed: false,
  },
  heard: [
    { key: 'aa:bb:cc:dd:ee:ff', own: true, band: '5ghz', channel: 36, rssi_dbm: rssi, seen: 3, scans: 3 },
    { key: 'nb:11111111', own: false, band: '2.4ghz', channel: 6, rssi_dbm: -70, seen: 3, scans: 3 },
    { key: 'nb:22222222', own: false, band: '2.4ghz', channel: 11, rssi_dbm: -80, seen: 2, scans: 3 },
  ],
  duration_s: 8, epistemic: 'observed',
});

const analysis: SurveyAnalysis = {
  survey,
  spots: [spot('sp-1', 'Kitchen', -52), spot('sp-2', 'Attic', -83)],
  rooms: [
    { room: 'Kitchen', spots: 1, verdict: 'good', rssi_dbm: -52, rx_rate_mbps: 433, gw_rtt_ms: 3.2, gw_loss: 0, best_band: '5ghz', walls_estimate: 0.2, advice: [], epistemic: 'inferred', evidence: [] },
    { room: 'Attic', spots: 1, verdict: 'dead', rssi_dbm: -83, rx_rate_mbps: 6, gw_rtt_ms: 90, gw_loss: 0.3, best_band: '2.4ghz', walls_estimate: 3.1, advice: ['5 GHz drops here; 2.4 GHz still reaches'], epistemic: 'inferred', evidence: [] },
  ],
  zones: {
    zones: [
      { id: 'zone:0', label: 'Kitchen', spot_ids: ['sp-1'], x: 0, y: 0, verdict: 'good', rssi_dbm: -52, walls_estimate: 0.2, labels: { Kitchen: 1, Hall: 1 }, epistemic: 'inferred' },
      { id: 'zone:1', label: 'Attic', spot_ids: ['sp-2'], x: 4, y: 2, verdict: 'dead', rssi_dbm: -83, walls_estimate: 3.1, labels: { Attic: 1 }, epistemic: 'inferred' },
    ],
    links: [{ a: 'zone:0', b: 'zone:1', distance: 2.5, walls_estimate: 3 }],
    router_zone: 'zone:0', stress: 0.12, epistemic: 'inferred', notes: [],
  },
  heatmap: null,
  summary: ['1 of 2 rooms dead; the router appears to sit at one end'],
  notes: ['Neighbouring networks were used only as anonymous landmarks'],
};

const problem = (status: number, title: string) => jsonResponse({ type: 'about:blank', title, status }, status);

interface Opts {
  list?: WalkSurvey[];
  analysis?: SurveyAnalysis;
  post?: () => Response | Promise<Response>;
  del?: Response;
}

function setup(o: Opts = {}) {
  let a = o.analysis ?? analysis;
  return mockFetch((m, p) => {
    if (p === '/networks') return jsonResponse({ items: [network] });
    if (m === 'GET' && p.startsWith('/surveys/sv-1')) return jsonResponse(a);
    if (m === 'GET' && p.startsWith('/surveys')) return jsonResponse({ items: o.list ?? [] });
    if (m === 'POST' && /^\/surveys\/sv-1\/spots/.test(p))
      return (o.post?.() ?? jsonResponse(spot('sp-3', 'Hall', -60), 201)) as Response;
    if (m === 'POST' && /^\/surveys\/sv-1\/finish/.test(p)) return jsonResponse({ ...survey, finished_at: '2026-12-05T11:00:00Z' });
    if (m === 'POST' && p.startsWith('/surveys')) return jsonResponse(survey, 201);
    if (m === 'DELETE' && p.startsWith('/surveys/sv-1/spots/sp-1')) {
      a = { ...a, spots: a.spots.filter((s) => s.id !== 'sp-1') };
      return o.del ?? new Response(null, { status: 204 });
    }
    return undefined;
  });
}

const posts = (fetch: ReturnType<typeof setup>, re: RegExp) =>
  fetch.mock.calls.filter(([u, i]) => re.test(String(u)) && i?.method === 'POST');

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('SurveyPage', () => {
  it('shows the empty state and the start panel', async () => {
    setup();
    renderWithProviders(<SurveyPage />);
    expect(await screen.findByTestId('survey-empty')).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Start survey' })).toBeEnabled();
    expect(screen.getByLabelText('Survey mode')).toHaveValue('room_labels');
  });

  it('starts a survey with the chosen options and opens it', async () => {
    const fetch = setup();
    renderWithProviders(<SurveyPage />);
    await screen.findByTestId('survey-empty');
    fireEvent.change(screen.getByLabelText('Survey name'), { target: { value: 'Ground floor' } });
    fireEvent.change(screen.getByLabelText('Router room'), { target: { value: 'Hall' } });
    fireEvent.click(screen.getByRole('button', { name: 'Start survey' }));
    expect(await screen.findByTestId('survey-record')).toHaveTextContent('Ground floor');
    const body = JSON.parse(String(posts(fetch, /\/surveys\?/)[0]![1]!.body));
    expect(body).toMatchObject({ name: 'Ground floor', mode: 'room_labels', router_room: 'Hall' });
    expect(body.grid_w).toBeUndefined();
    expect(screen.getByTestId('survey-tips')).toHaveTextContent('Stand still while measuring');
  });

  it('sends grid size, scale and sketched rooms in grid mode', async () => {
    const fetch = setup();
    renderWithProviders(<SurveyPage />);
    await screen.findByTestId('survey-empty');
    fireEvent.change(screen.getByLabelText('Survey mode'), { target: { value: 'grid_sketch' } });
    expect(screen.getByLabelText('Grid width')).toHaveValue(20);
    expect(screen.getByLabelText('Grid height')).toHaveValue(15);
    fireEvent.change(screen.getByLabelText('Metres per unit'), { target: { value: '0.5' } });
    fireEvent.change(screen.getByLabelText('Next room name'), { target: { value: 'Kitchen' } });
    const grid = screen.getByTestId('survey-grid');
    fireEvent.mouseDown(grid, { clientX: 1, clientY: 1 });
    fireEvent.mouseUp(grid, { clientX: 5, clientY: 4 });
    expect(await screen.findByTestId('sketch-room-Kitchen')).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Start survey' }));
    await screen.findByTestId('survey-record');
    const body = JSON.parse(String(posts(fetch, /\/surveys\?/)[0]![1]!.body));
    expect(body).toMatchObject({ mode: 'grid_sketch', grid_w: 20, grid_h: 15, unit_m: 0.5 });
    expect(body.rooms).toEqual([{ name: 'Kitchen', x: 1, y: 1, w: 4, h: 3 }]);
  });

  it('shows a countdown while a spot is being measured, then the reading', async () => {
    let release!: (r: Response) => void;
    const pending = new Promise<Response>((r) => (release = r));
    const fetch = setup({ list: [survey], post: () => pending });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    await screen.findByTestId('survey-record');
    const record = screen.getByRole('button', { name: 'Record here' });
    expect(record).toBeDisabled(); // room required in room-label mode
    fireEvent.change(screen.getByRole('combobox', { name: 'Room name' }), { target: { value: 'Hall' } });
    fireEvent.click(record);
    expect(await screen.findByTestId('survey-measuring')).toHaveTextContent('Hold still… measuring (8 s)');
    expect(screen.getByRole('button', { name: 'Record here' })).toBeDisabled();
    await act(async () => release(jsonResponse(spot('sp-3', 'Hall', -60), 201)));
    await waitFor(() => expect(screen.queryByTestId('survey-measuring')).toBeNull());
    expect(screen.getByTestId('lr-rssi')).toHaveTextContent('-60 dBm');
    expect(screen.getByTestId('lr-band')).toHaveTextContent('5 GHz');
    expect(screen.getByTestId('lr-ping')).toHaveTextContent('3.2 ms');
    expect(screen.getByTestId('last-reading')).toHaveTextContent('aa:bb:cc:xx:xx:xx');
    expect(JSON.parse(String(posts(fetch, /\/surveys\/sv-1\/spots/)[0]![1]!.body))).toMatchObject({ room: 'Hall', seconds: 8 });
  });

  it('renders verdicts, the zone map caption and the neighbour count without foreign keys', async () => {
    setup({ list: [survey] });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    const rooms = await screen.findByTestId('survey-rooms');
    expect(within(screen.getByTestId('room-Kitchen')).getByTestId('verdict-good')).toHaveTextContent('Good');
    expect(within(screen.getByTestId('room-Attic')).getByTestId('verdict-dead')).toHaveTextContent('Dead');
    expect(rooms).toHaveTextContent('5 GHz drops here');
    expect(rooms).toHaveTextContent('~3.1');
    expect(within(rooms).getAllByRole('img', { name: /Inferred/ }).length).toBeGreaterThan(0);
    expect(screen.getByTestId('zonemap-caption')).toHaveTextContent('Inferred layout of how areas relate — not a floor plan');
    expect(screen.getByTestId('zone-zone:0')).toHaveAttribute('data-router', 'true');
    expect(screen.getByTestId('zone-zone:1')).toHaveAttribute('data-verdict', 'dead');
    expect(screen.getByTestId('zone-stress')).toHaveTextContent('0.12');
    expect(screen.getByTestId('zone-merged')).toHaveTextContent('Kitchen + Hall');
    expect(screen.getByTestId('survey-summary')).toHaveTextContent('1 of 2 rooms dead');
    expect(screen.getByTestId('neighbour-count')).toHaveTextContent('2 neighbouring networks used as landmarks');
    expect(document.body.textContent).not.toContain('nb:');
    expect(screen.queryByTestId('survey-heatmap')).toBeNull();
  });

  it('renders the heatmap with hatched empty cells and the Observed/Inferred label', async () => {
    const gridSurvey = { ...survey, mode: 'grid_sketch' as const, grid_w: 4, grid_h: 2, rooms: [{ name: 'Den', x: 0, y: 0, w: 2, h: 2 }] };
    const a: SurveyAnalysis = {
      ...analysis,
      survey: gridSurvey,
      spots: [{ ...spot('sp-1', 'Den', -50), x: 1, y: 1 }],
      heatmap: { cols: 4, rows: 2, cell: 1, rssi_dbm: [-50, -60, null, null, -55, -65, null, -85], method: 'idw p=2, radius 4', epistemic: 'inferred' },
    };
    setup({ list: [gridSurvey], analysis: a });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    const hm = await screen.findByTestId('survey-heatmap');
    expect(hm).toHaveTextContent('Observed at dots, Inferred between');
    expect(within(hm).getByTestId('cell-2-0')).toHaveAttribute('data-rssi', 'none');
    expect(within(hm).getByTestId('cell-2-0')).toHaveAttribute('fill', 'url(#survey-hatch)');
    expect(within(hm).getByTestId('cell-0-0')).toHaveAttribute('data-rssi', '-50');
    expect(within(hm).getByTestId('heat-spot-sp-1')).toBeInTheDocument();
    expect(hm).toHaveTextContent('Den');
  });

  it('continuous walk issues repeated short spots until stopped', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    const fetch = setup({ list: [{ ...survey, mode: 'continuous_walk' }], analysis: { ...analysis, survey: { ...survey, mode: 'continuous_walk' } } });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    await screen.findByTestId('survey-walk');
    fireEvent.click(screen.getByRole('button', { name: 'Now in: Kitchen' }));
    expect(screen.getByTestId('walk-current')).toHaveTextContent('Kitchen');
    fireEvent.click(screen.getByRole('button', { name: 'Start walk' }));
    await waitFor(() => expect(posts(fetch, /\/spots/).length).toBeGreaterThanOrEqual(1));
    for (let i = 0; i < 6; i++) await act(async () => { await vi.advanceTimersByTimeAsync(400); });
    expect(posts(fetch, /\/spots/).length).toBeGreaterThanOrEqual(3);
    expect(JSON.parse(String(posts(fetch, /\/spots/)[0]![1]!.body))).toMatchObject({ room: 'Kitchen', seconds: 3, pings: 2 });
    fireEvent.click(screen.getByRole('button', { name: 'Stop walk' }));
    await act(async () => { await vi.advanceTimersByTimeAsync(400); });
    const n = posts(fetch, /\/spots/).length;
    await act(async () => { await vi.advanceTimersByTimeAsync(2000); });
    expect(posts(fetch, /\/spots/).length).toBe(n);
    expect(screen.getByRole('button', { name: 'Start walk' })).toBeInTheDocument();
  });

  it('deletes a spot', async () => {
    const fetch = setup({ list: [survey] });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    await screen.findByTestId('spot-sp-1');
    fireEvent.click(screen.getByRole('button', { name: 'Delete spot 1' }));
    await waitFor(() => expect(screen.queryByTestId('spot-sp-1')).toBeNull());
    expect(fetch.mock.calls.some(([u, i]) => String(u).includes('/surveys/sv-1/spots/sp-1') && i?.method === 'DELETE')).toBe(true);
    expect(screen.getByTestId('spot-sp-2')).toBeInTheDocument();
  });

  it('explains a 409 (busy) and a 503 (Wi-Fi unavailable)', async () => {
    let status = 409;
    setup({ list: [survey], post: () => problem(status, 'x') });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Open Ground floor' }));
    await screen.findByTestId('survey-record');
    fireEvent.change(screen.getByRole('combobox', { name: 'Room name' }), { target: { value: 'Hall' } });
    fireEvent.click(screen.getByRole('button', { name: 'Record here' }));
    expect(await screen.findByTestId('record-409')).toBeInTheDocument();
    status = 503;
    fireEvent.click(screen.getByRole('button', { name: 'Record here' }));
    expect(await screen.findByTestId('record-503')).toHaveTextContent('Wi-Fi is unavailable');
  });

  it('finishes a survey from the list', async () => {
    const fetch = setup({ list: [survey] });
    renderWithProviders(<SurveyPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Finish Ground floor' }));
    await waitFor(() => expect(posts(fetch, /\/surveys\/sv-1\/finish/)).toHaveLength(1));
  });
});

describe('survey helpers', () => {
  it('normalises drag rectangles and clamps to the grid', () => {
    expect(rectFromDrag({ x: 5.2, y: 4 }, { x: 1, y: 1 }, 20, 15)).toEqual({ x: 1, y: 1, w: 4, h: 3 });
    expect(rectFromDrag({ x: -3, y: 0 }, { x: 99, y: 2 }, 20, 15)).toEqual({ x: 0, y: 0, w: 20, h: 2 });
  });
});
