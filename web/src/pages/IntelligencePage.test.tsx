import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyInferenceFinished, applyInferenceProgress, inferenceKeys } from '../api/inference';
import type { IdentityLink, InferenceReport, Network } from '../api/types';
import { TopHypothesisCard } from '../features/dashboard/TopHypothesisCard';
import { RTT_CHECKBOX_LABEL } from '../features/intelligence/IntelligenceCards';
import {
  EQUIVALENCE_HEADING,
  layoutHypothesis,
  NO_MERGE_NOTE,
  redactBssid,
  redactHw,
  sortRecommendations,
} from '../features/intelligence/intelligence';
import { kindLabel } from '../features/lab/lab';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { IntelligencePage } from './IntelligencePage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const link: IdentityLink = {
  id: 'dev-a~dev-b',
  a_device_id: 'dev-a',
  b_device_id: 'dev-b',
  a_label: 'phone (DE:AD:BE:EF:00:42)',
  b_label: 'phone',
  weight: 7.5,
  probability: 0.93,
  decision: 'link',
  comparisons: [
    { field: 'hostname', agreement: 'agree', weight: 6.2 },
    { field: 'vendor', agreement: 'disagree', weight: -1.1 },
    { field: 'dhcp_fingerprint', agreement: 'missing', weight: 0 },
  ],
  review: null,
  evidence: ['Same DHCP hostname; old MAC de:ad:be:ef:00:42 stopped 2 min before the new one appeared'],
};

const report: InferenceReport = {
  network_id: 'net-1',
  run_id: 'run-1',
  at: '2026-12-05T10:00:00Z',
  hypotheses: {
    hypotheses: [
      {
        id: 'h2',
        rank: 2,
        label: 'Router with a hidden switch',
        description: 'Some wired devices sit behind an unmanaged switch.',
        log_likelihood: -12.4,
        log_prior: -2,
        posterior: 0.3,
        complexity: 2,
        nodes: [
          { key: 'inet', kind: 'internet', label: 'Internet', hidden: false },
          { key: 'r', kind: 'router', label: 'Router', hidden: false },
          { key: 'sw', kind: 'switch', label: 'Switch', hidden: true },
          { key: 'd1', kind: 'device', label: 'nas', hidden: false },
        ],
        edges: [
          { src: 'inet', dst: 'r', kind: 'upstream' },
          { src: 'r', dst: 'sw', kind: 'wired' },
          { src: 'sw', dst: 'd1', kind: 'wired' },
        ],
        supporting: ['nas shows low RTT jitter'],
        contradicting: [],
      },
      {
        id: 'h1',
        rank: 1,
        label: 'Single router with built-in Wi-Fi',
        description: 'Everything hangs off the home router.',
        log_likelihood: -11.1,
        log_prior: -1,
        posterior: 0.7,
        complexity: 0,
        nodes: [
          { key: 'inet', kind: 'internet', label: 'Internet', hidden: false },
          { key: 'nat', kind: 'isp_nat', label: 'ISP NAT', hidden: true },
          { key: 'r', kind: 'router', label: 'Router', hidden: false },
          { key: 'd1', kind: 'device', label: 'nas', hidden: false },
        ],
        edges: [
          { src: 'inet', dst: 'nat', kind: 'upstream' },
          { src: 'nat', dst: 'r', kind: 'upstream' },
          { src: 'r', dst: 'd1', kind: 'wired' },
        ],
        supporting: ['One gateway MAC seen'],
        contradicting: ['nas RTT is a bit high'],
      },
    ],
    entropy_bits: 0.881,
    equivalence_notes: ['A switch and a direct cable look the same from a Wi-Fi client.'],
    algorithm: 'hypothesis-enum v1',
  },
  media: [
    {
      device_id: 'dev-a',
      ip: '192.168.1.20',
      p_wireless: 0.92,
      medium: 'wireless',
      epistemic: 'inferred',
      features: { excess_min_ms: 1.8, excess_iqr_ms: 4.2, spike_rate: 0.12, loss_rate: 0 },
      evidence: ['30 interleaved echoes'],
    },
    {
      device_id: null,
      ip: '192.168.1.30',
      p_wireless: 0.5,
      medium: 'unknown',
      epistemic: 'inferred',
      features: {},
      evidence: [],
    },
  ],
  identity: [link],
  unseen: {
    at: '2026-12-05T10:00:00Z',
    associated: 7,
    seen_recently: 4,
    passive_only: 1,
    unseen_estimate: 3,
    total_low: 6,
    total_high: 9,
    method: 'chao1',
    evidence: [],
  },
  attachment: {
    radios: [
      {
        bssid: 'AA:BB:CC:11:22:30',
        ssid: 'HomeNet',
        channel: 6,
        band: '2.4 GHz',
        physical_ap: 'aa:bb:cc:11:22',
        stations: 5,
        connected: true,
        age_s: 12,
      },
      {
        bssid: 'AA:BB:CC:11:22:31',
        ssid: 'HomeNet',
        channel: 36,
        band: '5 GHz',
        physical_ap: 'aa:bb:cc:11:22',
        stations: 2,
        connected: false,
        age_s: 12,
      },
    ],
    physical_aps: 1,
    stations_by_ap: { 'aa:bb:cc:11:22': 7 },
    single_ap: true,
    note: 'Both radios belong to one box.',
  },
  recommendations: [
    {
      key: 'owner:router_ui',
      title: 'Look at the router admin page',
      description: 'Check the attached-devices list.',
      intrusiveness: 'manual',
      probes: 0,
      seconds: 120,
      expected_gain_bits: 0.8,
      gain_per_cost: 0.1,
      discriminates: ['h1', 'h2'],
      requires: null,
    },
    {
      key: 'rtt_profile:192.168.1.30',
      title: 'RTT profile of 192.168.1.30',
      description: '30 interleaved echoes.',
      intrusiveness: 'light',
      probes: 60,
      seconds: 15,
      expected_gain_bits: 0.5,
      gain_per_cost: 0.5,
      discriminates: ['h1', 'h2'],
      requires: 'probe tier',
    },
  ],
  algorithms: [
    ['fellegi-sunter', '1'],
    ['eig', '1'],
  ],
  notes: ['RTT profiles skipped: no probe authorization.'],
};

const notFound = () =>
  jsonResponse({ type: 'about:blank', title: 'No inference run yet', status: 404, code: 'not-found' }, 404);

afterEach(() => vi.unstubAllGlobals());

describe('intelligence helpers', () => {
  it('redacts MACs and BSSIDs to the first three octets, also in text', () => {
    expect(redactBssid('AA:BB:CC:11:22:33')).toBe('aa:bb:cc:xx:xx:xx');
    expect(redactBssid('aa:bb:cc:11:22')).toBe('aa:bb:cc:xx:xx');
    expect(redactHw('old MAC de-ad-be-ef-00-42 gone')).toBe('old MAC de:ad:be:xx:xx:xx gone');
    expect(redactHw('192.168.1.1 and fe80::1')).toBe('192.168.1.1 and fe80::1');
  });

  it('sorts recommendations by gain per cost and lays out layers top-down', () => {
    expect(sortRecommendations(report.recommendations).map((r) => r.key)).toEqual([
      'rtt_profile:192.168.1.30',
      'owner:router_ui',
    ]);
    const lay = layoutHypothesis(report.hypotheses.hypotheses[1]!);
    const y = Object.fromEntries(lay.nodes.map((n) => [n.key, n.y]));
    expect(y.inet).toBeLessThan(y.nat!);
    expect(y.nat).toBeLessThan(y.r!);
    expect(y.r).toBeLessThan(y.d1!);
    expect(lay.edges).toHaveLength(3);
  });

  it('labels the Phase 9b lab kinds', () => {
    expect(kindLabel('medium')).toBe('Wired vs wireless');
    expect(kindLabel('identity')).toBe('Identity linking');
    expect(kindLabel('topology_inference')).toBe('Topology hypotheses & EIG');
  });
});

describe('IntelligencePage', () => {
  it('renders hypotheses, recommendations, media, identity links and AP attachment', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p === '/inference?network_id=net-1') return jsonResponse(report);
      return undefined;
    });
    renderWithProviders(<IntelligencePage />);

    const hyps = await screen.findAllByTestId('hypothesis');
    // ranked by rank, not array order
    expect(hyps[0]).toHaveTextContent('#1 Single router with built-in Wi-Fi');
    expect(within(hyps[0]!).getByTestId('hyp-posterior')).toHaveTextContent('70%');
    expect(screen.getByTestId('entropy')).toHaveTextContent('uncertainty: 0.88 bits');
    expect(screen.getByTestId('equivalence-notes')).toHaveTextContent(EQUIVALENCE_HEADING);
    expect(screen.getByTestId('inference-algorithms')).toHaveTextContent('fellegi-sunter 1');
    expect(screen.getByTestId('inference-note')).toHaveTextContent('no probe authorization');

    // Selected = top hypothesis; its hidden ISP NAT is drawn as implied.
    const diagram = screen.getByTestId('hyp-diagram');
    expect(diagram.querySelectorAll('[data-hidden="true"]')).toHaveLength(1);
    expect(diagram).toHaveTextContent('implied');
    fireEvent.click(within(hyps[1]!).getByRole('button', { name: /Router with a hidden switch/ }));
    expect(screen.getByTestId('hyp-selected')).toHaveTextContent('#2 Router with a hidden switch');

    // Compare two.
    fireEvent.click(within(hyps[0]!).getByLabelText('Compare'));
    fireEvent.click(within(hyps[1]!).getByLabelText('Compare'));
    const cols = within(screen.getByTestId('hyp-compare')).getAllByTestId('compare-col');
    expect(cols).toHaveLength(2);
    expect(cols[0]).toHaveTextContent('ISP NAT');
    expect(cols[1]).toHaveTextContent('Switch');

    // Recommendations: by gain/cost; manual one flagged as owner action.
    const recs = screen.getAllByTestId('recommendation');
    expect(recs[0]).toHaveTextContent('RTT profile of 192.168.1.30');
    expect(recs[0]).toHaveTextContent('Light probing');
    expect(recs[0]).toHaveTextContent('probe tier');
    expect(within(recs[1]!).getByTestId('owner-action')).toBeInTheDocument();
    expect(recs[1]).toHaveTextContent('Owner action');

    // Media.
    const rows = screen.getAllByTestId('medium-row');
    expect(rows[0]).toHaveTextContent('92%');
    expect(within(rows[0]!).getByTestId('medium')).toHaveTextContent('Wireless');
    expect(within(rows[0]!).getByTestId('medium').querySelector('[data-status="inferred"]')).not.toBeNull();
    expect(within(rows[0]!).getByRole('link', { name: '192.168.1.20' })).toHaveAttribute('href', '/devices/dev-a');
    expect(rows[1]).toHaveTextContent('Undecided');

    // Identity.
    const card = screen.getByTestId('identity-link');
    expect(card).toHaveTextContent('93%');
    const chips = within(card).getAllByTestId('comparison-chip');
    expect(chips.map((c) => c.getAttribute('data-agreement'))).toEqual(['agree', 'disagree', 'missing']);
    expect(screen.getByTestId('no-merge-note')).toHaveTextContent(NO_MERGE_NOTE);

    // Unseen + attachment.
    expect(screen.getByTestId('count-total')).toHaveTextContent('6–9');
    expect(screen.getByTestId('physical-aps')).toHaveTextContent('1');
    expect(screen.getByTestId('single-ap')).toBeInTheDocument();
    expect(screen.getAllByTestId('radio')).toHaveLength(2);
    expect(screen.getByTestId('attachment')).toHaveTextContent('aa:bb:cc:xx:xx:xx');

    // Never a full MAC or BSSID anywhere (including evidence text and labels).
    expect(document.body.textContent).not.toMatch(/de:ad:be:ef|aa:bb:cc:11/i);
  });

  it('shows the empty state with a Run button on 404 and starts a run with the RTT option', async () => {
    const fetch = mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/inference?')) return notFound();
      if (m === 'POST' && p === '/inference/run') return jsonResponse({ run_id: 'run-9', status: 'running' }, 202);
      return undefined;
    });
    const { client } = renderWithProviders(<IntelligencePage />);
    expect(await screen.findByTestId('inference-empty')).toHaveTextContent('No inference run yet');

    fireEvent.click(screen.getByLabelText(RTT_CHECKBOX_LABEL));
    fireEvent.click(screen.getByRole('button', { name: 'Run inference' }));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Running…' })).toBeDisabled());
    const post = fetch.mock.calls.find(([u, i]) => String(u).endsWith('/inference/run') && i?.method === 'POST');
    expect(JSON.parse(String(post![1]!.body))).toEqual({ network_id: 'net-1', rtt_profiles: true });

    applyInferenceProgress(client, { run_id: 'run-9', phase: 'hypotheses', done: 2, total: 5 });
    expect(await screen.findByTestId('inference-progress')).toHaveTextContent('hypotheses (2/5)');
    applyInferenceFinished(client, { run_id: 'run-9', network_id: 'net-1', ok: true });
    await waitFor(() => expect(screen.getByRole('button', { name: 'Run inference' })).toBeEnabled());
    expect(client.getQueryData(inferenceKeys.run)).toBeNull();
  });

  it('explains a 409 inference-running problem', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/inference?')) return notFound();
      if (m === 'POST' && p === '/inference/run')
        return jsonResponse(
          { type: 'about:blank', title: 'An inference run is already in progress', status: 409, code: 'inference-running' },
          409,
        );
      return undefined;
    });
    renderWithProviders(<IntelligencePage />);
    await screen.findByTestId('inference-empty');
    fireEvent.click(screen.getByRole('button', { name: 'Run inference' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('already in progress');
  });

  it('accepts a link optimistically, then undoes it with the opposite decision', async () => {
    const reviews: unknown[] = [];
    const fetch = mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p === '/inference?network_id=net-1') return jsonResponse(report);
      if (m === 'POST' && p === '/identity/links/dev-a~dev-b/review') {
        const body = JSON.parse(String(fetch.mock.calls.at(-1)![1]!.body)) as { decision: 'accepted' | 'rejected' };
        reviews.push(body);
        return jsonResponse({ ...link, review: body.decision });
      }
      return undefined;
    });
    renderWithProviders(<IntelligencePage />);

    fireEvent.click(await screen.findByRole('button', { name: 'Accept' }));
    expect(await screen.findByTestId('link-review')).toHaveTextContent('Accepted');
    await waitFor(() => expect(reviews).toEqual([{ decision: 'accepted', network_id: 'net-1' }]));

    fireEvent.click(screen.getByRole('button', { name: 'Undo' }));
    await waitFor(() => expect(screen.getByTestId('link-review')).toHaveTextContent('Rejected'));
    expect(reviews[1]).toEqual({ decision: 'rejected', network_id: 'net-1' });
  });

  it('rolls back an optimistic review when the server fails', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p === '/inference?network_id=net-1') return jsonResponse(report);
      return undefined; // review → 500
    });
    renderWithProviders(<IntelligencePage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Reject' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('Could not save the review');
    expect(screen.getByRole('button', { name: 'Accept' })).toBeInTheDocument();
  });
});

describe('TopHypothesisCard (dashboard)', () => {
  it('shows the top hypothesis and links to Intelligence', async () => {
    mockFetch((m, p) => {
      if (m === 'GET' && p === '/inference?network_id=net-1') return jsonResponse(report);
      return undefined;
    });
    renderWithProviders(<TopHypothesisCard networkId="net-1" />);
    expect(await screen.findByTestId('top-hypothesis')).toHaveTextContent('Single router with built-in Wi-Fi');
    expect(screen.getByTestId('top-hypothesis')).toHaveTextContent('70%');
    expect(screen.getByRole('link', { name: 'Open Intelligence' })).toHaveAttribute('href', '/intelligence');
  });
});
