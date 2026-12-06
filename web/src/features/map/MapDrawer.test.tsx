import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { EdgeEvidence } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { gEdge, sampleView } from './fixtures';
import { EdgeDrawer, INFERRED_EDGE_NOTE, NodeDrawer } from './MapDrawer';

afterEach(() => vi.unstubAllGlobals());

const view = sampleView();
const nodes = new Map(view.nodes.map((n) => [n.id, n]));

describe('EdgeDrawer', () => {
  it('loads and lists the evidence for an edge', async () => {
    const edge = gEdge({
      id: 'e-me-gw',
      source: 'me',
      target: 'gw',
      kind: 'default_route',
      epistemic: 'inferred',
      confidence: 0.4,
      evidence_count: 2,
    });
    const body: EdgeEvidence = {
      edge,
      evidence: [
        {
          observation_id: 'o1',
          kind: 'route_table',
          method: 'os_routes',
          observed_at: '2026-12-05T09:00:00Z',
          summary: 'Default route 0.0.0.0/0 via 192.168.1.1',
        },
        {
          observation_id: 'o2',
          kind: 'neighbor',
          method: 'neighbor_cache',
          observed_at: '2026-12-05T09:01:00Z',
          summary: '192.168.1.1 is in the neighbour cache',
        },
      ],
    };
    const fetch = mockFetch((method, path) =>
      method === 'GET' && path === '/graph/snapshots/snap-1/edges/e-me-gw/evidence' ? jsonResponse(body) : undefined,
    );
    renderWithProviders(<EdgeDrawer snapshotId="snap-1" edge={edge} nodes={nodes} onClose={() => {}} />);

    expect(await screen.findByText('Default route 0.0.0.0/0 via 192.168.1.1')).toBeInTheDocument();
    expect(screen.getByText('192.168.1.1 is in the neighbour cache')).toBeInTheDocument();
    expect(screen.getByText('route_table')).toBeInTheDocument();
    expect(screen.getByText('neighbor_cache')).toBeInTheDocument();
    expect(document.querySelectorAll('.evidence-item')).toHaveLength(2);
    expect(screen.getByText(INFERRED_EDGE_NOTE)).toBeInTheDocument();
    expect(screen.getByText(/You \(laptop\) → 192\.168\.1\.1/)).toBeInTheDocument();
    expect(fetch).toHaveBeenCalledTimes(1);
  });

  it('shows the API problem when evidence fails', async () => {
    const edge = gEdge({ id: 'x', source: 'gw', target: 'inet', kind: 'default_route' });
    mockFetch(() =>
      jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404, code: 'not-found' }, 404),
    );
    renderWithProviders(<EdgeDrawer snapshotId="snap-1" edge={edge} nodes={nodes} onClose={() => {}} />);
    expect(await screen.findByRole('alert')).toHaveTextContent('not-found');
    expect(screen.queryByText(INFERRED_EDGE_NOTE)).not.toBeInTheDocument();
  });
});

describe('NodeDrawer', () => {
  it('shows kind, status, metrics and the device link', () => {
    const gw = nodes.get('gw')!;
    renderWithProviders(<NodeDrawer node={{ ...gw, attrs: { mac: 'aa:bb:cc:dd:ee:ff' } }} onClose={() => {}} />);
    expect(screen.getByText('Gateway')).toBeInTheDocument();
    expect(screen.getByText('0.667')).toBeInTheDocument();
    expect(screen.getByText('aa:bb:cc:dd:ee:ff')).toBeInTheDocument();
    expect(screen.getByRole('link', { name: 'Open device page' })).toHaveAttribute('href', '/devices/dev-gw');
    expect(screen.getByText(/single point of failure in this logical model/i)).toBeInTheDocument();
    expect(screen.getByRole('img')).toHaveAttribute('data-status', 'observed');
  });
});
