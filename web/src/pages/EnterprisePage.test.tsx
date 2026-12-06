import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyEnterpriseFinished, applyEnterpriseProgress, enterpriseKeys } from '../api/enterprise';
import type { AggregateEntry, EnterpriseReport, EnterpriseStatus } from '../api/enterprise.types';
import type { Network } from '../api/types';
import { capGraph, layerLayout } from '../features/enterprise/enterprise';
import { parseTargets } from '../features/enterprise/EnterpriseParts';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { EnterprisePage } from './EnterprisePage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'Corp', subnet: '10.0.0.0/16', gateway: '10.0.0.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const idle: EnterpriseStatus = { running: false, phase: null, probes_sent: 0, max_probes: 0, last_report_id: null, error: null };

const treeBase: AggregateEntry[] = [
  { id: 'site:nyc', parent: null, kind: 'site', label: 'nyc', cidr: null, subnets: 1, hosts: 2, routers: 1, roles: { staff: 2 }, epistemic: 'inferred' },
  { id: 'sn:10.1.0.0/24', parent: 'site:nyc', kind: 'subnet', label: '10.1.0.0/24', cidr: '10.1.0.0/24', subnets: 1, hosts: 2, routers: 0, roles: { staff: 2 }, epistemic: 'inferred' },
];
const treeHosts: AggregateEntry[] = [
  ...treeBase,
  { id: 'host:10.1.0.5', parent: 'sn:10.1.0.0/24', kind: 'host', label: '10.1.0.5', cidr: null, subnets: 0, hosts: 1, routers: 0, roles: {}, epistemic: 'observed' },
];

const report: EnterpriseReport = {
  id: 'rep-1',
  network_id: 'net-1',
  started_at: '2026-12-05T09:00:00Z',
  finished_at: '2026-12-05T10:00:00Z',
  scope: ['10.0.0.0/16'],
  authorization_id: 'auth-1',
  traces: 321,
  sampling: {
    budget: { max_probes: 20000, pps: 100, max_targets_per_job: 4096 },
    probes_sent: 15000,
    blocks_total: 256,
    blocks_probed: 100,
    blocks_skipped: 156,
    hosts_found: 480,
    estimated_hosts: [1200, 900, 1500],
    jobs: [],
    within_budget: true,
  },
  subnets: [
    {
      id: 'sn:10.1.0.0/24', cidr: '10.1.0.0/24', prefix_len: 24, gateway: '10.1.0.1', distance: 3, members: [],
      responsive_hosts: 42, methods: ['trace_net'], confidence: 0.87, epistemic: 'inferred',
      evidence: ['10.1.0.7 replied at ttl 3 and not at ttl 2'], site: 'nyc', role: 'staff',
    },
  ],
  aliases: [
    {
      id: 'rt:10.0.0.1', addresses: ['10.0.0.1', '10.1.0.1'], methods: ['ip_id_monotonic'], confidence: 0.9,
      epistemic: 'inferred', evidence: ['shared counter'], name: 'CORE-RTR-01',
    },
  ],
  graph: {
    nodes: [
      { id: 'observer', kind: 'observer', label: 'observer', addresses: [], site: null, epistemic: 'observed', betweenness: 0, articulation: false, hosts: null },
      { id: 'rt:10.0.0.1', kind: 'router', label: 'CORE-RTR-01', addresses: ['10.0.0.1'], site: 'nyc', epistemic: 'inferred', betweenness: 0.8, articulation: true, hosts: null },
      { id: 'sn:10.1.0.0/24', kind: 'subnet', label: '10.1.0.0/24', addresses: [], site: 'nyc', epistemic: 'inferred', betweenness: 0.1, articulation: false, hosts: 42 },
    ],
    edges: [
      { from: 'observer', to: 'rt:10.0.0.1', kind: 'next_hop', observations: 9, bridge: true, epistemic: 'inferred' },
      { from: 'rt:10.0.0.1', to: 'sn:10.1.0.0/24', kind: 'serves', observations: 3, bridge: true, epistemic: 'inferred' },
    ],
    betweenness_sampled: false,
    pivots: null,
  },
  hints: [],
  tree: treeBase,
  ipid_counters: { '10.0.0.1': 'shared_monotonic', '10.0.0.2': 'random' },
  notes: ['IP-IDs unavailable: passive capture off'],
};

const problem = (status: number, title: string, code?: string) =>
  jsonResponse({ type: 'about:blank', title, status, code }, status);

interface Opts {
  status?: EnterpriseStatus;
  report?: EnterpriseReport | null;
  run?: Response;
  whatif?: Response;
}

function setup(o: Opts = {}) {
  return mockFetch((m, p) => {
    if (p === '/networks') return jsonResponse({ items: [network] });
    if (m === 'GET' && p.startsWith('/enterprise/status')) return jsonResponse(o.status ?? idle);
    if (m === 'GET' && p.startsWith('/enterprise/tree'))
      return o.report === null ? problem(404, 'No report') : jsonResponse(p.includes('include_hosts=true') ? treeHosts : treeBase);
    if (m === 'GET' && p.startsWith('/enterprise'))
      return o.report === null ? problem(404, 'No enterprise report yet', 'not-found') : jsonResponse(o.report ?? report);
    if (m === 'POST' && p.startsWith('/enterprise/run')) return o.run ?? jsonResponse(idle, 202);
    if (m === 'POST' && p.startsWith('/enterprise/whatif')) return o.whatif;
    return undefined;
  });
}

afterEach(() => vi.unstubAllGlobals());

describe('EnterprisePage', () => {
  it('shows the empty state and the Probe-tier note when there is no report', async () => {
    setup({ report: null });
    renderWithProviders(<EnterprisePage />);
    expect(await screen.findByTestId('enterprise-empty')).toBeInTheDocument();
    expect(screen.getByTestId('enterprise-probe-note')).toHaveTextContent(/Probe-tier authorization/);
    expect(screen.getByRole('button', { name: 'Run mapping' })).toBeEnabled();
  });

  it('renders summary, graph, tables and notes for a report', async () => {
    setup();
    renderWithProviders(<EnterprisePage />);
    expect(await screen.findByTestId('sum-subnets')).toHaveTextContent('1');
    expect(screen.getByTestId('sum-probes')).toHaveTextContent('15,000 / 20,000');
    expect(screen.getByTestId('enterprise-summary')).toHaveTextContent('within budget');
    expect(screen.getByTestId('sum-hosts')).toHaveTextContent('1,200');
    expect(screen.getByTestId('enterprise-summary')).toHaveTextContent('90% interval 900–1,500');
    expect(screen.getByTestId('gnode-rt:10.0.0.1')).toHaveAttribute('data-articulation', 'true');
    expect(screen.queryByTestId('betweenness-sampled')).toBeNull();
    expect(screen.getByTestId('enterprise-subnets')).toHaveTextContent('10.1.0.0/24');
    expect(screen.getByTestId('enterprise-aliases')).toHaveTextContent('CORE-RTR-01');
    expect(screen.getByTestId('enterprise-notes')).toHaveTextContent('passive capture off');
    expect(screen.getByTestId('enterprise-ipid')).toHaveTextContent('2 addresses');
  });

  it('loads hosts on demand when a subnet is expanded', async () => {
    const fetch = setup();
    renderWithProviders(<EnterprisePage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Expand nyc' }));
    fireEvent.click(await screen.findByRole('button', { name: 'Expand 10.1.0.0/24' }));
    expect(await screen.findByTestId('tree-host:10.1.0.5')).toBeInTheDocument();
    expect(fetch.mock.calls.some(([u]) => String(u).includes('include_hosts=true'))).toBe(true);
    expect(screen.getByTestId('tree-site:nyc')).toHaveTextContent('staff 2');
  });

  it('shows progress and disables Run while running', async () => {
    setup({ status: { ...idle, running: true, phase: 'tracing', probes_sent: 500, max_probes: 20000 } });
    renderWithProviders(<EnterprisePage />);
    expect(await screen.findByTestId('enterprise-progress')).toHaveTextContent('tracing — 500 / 20,000 probes');
    expect(screen.getByRole('button', { name: 'Running…' })).toBeDisabled();
  });

  it('applies SSE progress and finished events', async () => {
    setup({ report: null });
    const { client } = renderWithProviders(<EnterprisePage />);
    await screen.findByTestId('enterprise-empty');
    applyEnterpriseProgress(client, { phase: 'subnets', probes_sent: 10, max_probes: 100 });
    expect(await screen.findByTestId('enterprise-progress')).toHaveTextContent('inferring subnets — 10 / 100');
    applyEnterpriseFinished(client, { report_id: 'rep-1' });
    await waitFor(() => expect(client.getQueryData<EnterpriseStatus>(enterpriseKeys.status('net-1'))?.running).toBe(false));
  });

  it('posts the run request and explains a 403', async () => {
    const fetch = setup({ report: null, run: problem(403, 'Forbidden', 'tier-not-authorized') });
    renderWithProviders(<EnterprisePage />);
    await screen.findByTestId('enterprise-empty');
    fireEvent.change(screen.getByLabelText('Target CIDRs'), { target: { value: '10.4.0.0/20, 10.5.0.0/24' } });
    fireEvent.click(screen.getByRole('button', { name: 'Run mapping' }));
    expect(await screen.findByTestId('enterprise-403')).toBeInTheDocument();
    const post = fetch.mock.calls.find(([u, i]) => String(u).includes('/enterprise/run') && i?.method === 'POST');
    expect(JSON.parse(String(post![1]!.body))).toMatchObject({ targets: ['10.4.0.0/20', '10.5.0.0/24'], max_probes: 20000 });
  });

  it('explains a 409', async () => {
    setup({ report: null, run: problem(409, 'Conflict') });
    renderWithProviders(<EnterprisePage />);
    await screen.findByTestId('enterprise-empty');
    fireEvent.click(screen.getByRole('button', { name: 'Run mapping' }));
    expect(await screen.findByTestId('enterprise-409')).toBeInTheDocument();
  });

  it('runs a what-if and labels it Simulated', async () => {
    const fetch = setup({
      whatif: jsonResponse({
        request: { remove_nodes: ['rt:10.0.0.1'], remove_edges: [] },
        cut_off: ['sn:10.1.0.0/24'], cut_off_subnets: 1, cut_off_hosts: 42, reachable_share: 0.25,
        new_articulation: ['observer'], epistemic: 'simulated', notes: [],
      }),
    });
    renderWithProviders(<EnterprisePage />);
    fireEvent.click(await screen.findByTestId('gnode-rt:10.0.0.1'));
    expect(screen.getByTestId('whatif-selected')).toHaveTextContent('CORE-RTR-01');
    fireEvent.click(screen.getByRole('button', { name: 'Simulate removal' }));
    const res = await screen.findByTestId('whatif-result');
    expect(within(res).getByTestId('wi-subnets')).toHaveTextContent('1');
    expect(within(res).getByTestId('wi-hosts')).toHaveTextContent('42');
    expect(within(res).getByTestId('wi-share')).toHaveTextContent('25%');
    expect(within(res).getByTestId('wi-articulation')).toHaveTextContent('observer');
    expect(within(res).getAllByRole('img', { name: /Simulated/ }).length).toBeGreaterThan(0);
    const post = fetch.mock.calls.find(([u]) => String(u).includes('/enterprise/whatif'));
    expect(JSON.parse(String(post![1]!.body))).toEqual({ remove_nodes: ['rt:10.0.0.1'], remove_edges: [] });
  });

  it('marks sampled betweenness and caps a large graph', async () => {
    const nodes = Array.from({ length: 700 }, (_, i) => ({
      id: `rt:${i}`, kind: 'router' as const, label: `r${i}`, addresses: [], site: null,
      epistemic: 'inferred' as const, betweenness: i / 700, articulation: false, hosts: null,
    }));
    setup({ report: { ...report, graph: { nodes, edges: [], betweenness_sampled: true, pivots: 64 } } });
    renderWithProviders(<EnterprisePage />);
    expect(await screen.findByTestId('betweenness-sampled')).toBeInTheDocument();
    expect(screen.getByTestId('graph-capped')).toHaveTextContent('top 500 of 700');
  });
});

describe('enterprise helpers', () => {
  it('parses target lists', () => {
    expect(parseTargets(' 10.0.0.0/8,\n192.168.0.0/16  ')).toEqual(['10.0.0.0/8', '192.168.0.0/16']);
    expect(parseTargets('')).toEqual([]);
  });
  it('caps by betweenness keeping the observer, and lays out by depth', () => {
    const g = report.graph;
    const c = capGraph(g, 2);
    expect(c.capped).toBe(true);
    expect(c.nodes.map((n) => n.id)).toEqual(['observer', 'rt:10.0.0.1']);
    expect(c.edges).toHaveLength(1);
    const pos = layerLayout(g.nodes, g.edges, 100, 100);
    expect(pos.get('observer')!.x).toBeLessThan(pos.get('rt:10.0.0.1')!.x);
    expect(pos.get('rt:10.0.0.1')!.x).toBeLessThan(pos.get('sn:10.1.0.0/24')!.x);
  });
});
