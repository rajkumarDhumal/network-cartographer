import { act, fireEvent, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { EventsProvider } from '../api/useEvents';
import type { GraphView, Network } from '../api/types';
import { sampleView } from '../features/map/fixtures';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { MapPage } from './MapPage';

// Never instantiate the cytoscape renderer in jsdom: stub the canvas, record its props.
const canvasProps = vi.hoisted(() => ({ last: null as null | { elements: unknown[]; resetKey: string; large: boolean } }));
vi.mock('../features/map/CytoscapeCanvas', () => ({
  CytoscapeCanvas: (props: { elements: unknown[]; resetKey: string; large: boolean }) => {
    canvasProps.last = props;
    return <div data-testid="map-canvas">{props.elements.length} elements</div>;
  },
}));

class FakeEventSource {
  static instances: FakeEventSource[] = [];
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSED = 2;
  readyState = 1;
  onopen: (() => void) | null = null;
  onerror: (() => void) | null = null;
  private listeners = new Map<string, ((ev: MessageEvent<string>) => void)[]>();
  constructor(public url: string) {
    FakeEventSource.instances.push(this);
  }
  addEventListener(type: string, fn: (ev: MessageEvent<string>) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), fn]);
  }
  close() {
    this.readyState = 2;
  }
  emit(type: string, data: unknown) {
    const ev = new MessageEvent<string>(type, { data: JSON.stringify(data) });
    for (const fn of this.listeners.get(type) ?? []) fn(ev);
  }
}

const network: Network = {
  id: 'net-1',
  label: 'Home',
  fingerprint: { subnet: '192.168.1.0/24' },
  first_seen: '2026-12-01T00:00:00Z',
  last_seen: '2026-12-05T09:00:00Z',
  active_authorization: null,
};

function routes(view: GraphView, rebuilt: GraphView = view) {
  return mockFetch((method, path) => {
    if (method === 'GET' && path === '/networks') return jsonResponse({ items: [network] });
    if (method === 'GET' && path.startsWith('/graph?')) return jsonResponse(view);
    if (method === 'POST' && path.startsWith('/graph/rebuild?')) return jsonResponse(rebuilt);
    return undefined;
  });
}

beforeEach(() => {
  FakeEventSource.instances = [];
  canvasProps.last = null;
  vi.stubGlobal('EventSource', FakeEventSource);
});
afterEach(() => vi.unstubAllGlobals());

describe('MapPage', () => {
  it('loads the graph for the most recent network with stats and notes', async () => {
    const fetch = routes(sampleView({ notes: ['Client isolation suspected; devices may be missing.'] }));
    renderWithProviders(<MapPage />);
    expect(await screen.findByTestId('map-canvas')).toBeInTheDocument();
    expect(screen.getByText('Client isolation suspected; devices may be missing.')).toBeInTheDocument();
    expect(screen.getByLabelText('Graph statistics')).toHaveTextContent('7 nodes');
    expect(screen.getByLabelText('Graph statistics')).toHaveTextContent('1 articulation point');
    expect(screen.getByLabelText('Graph statistics')).toHaveTextContent('graph-1.0');
    const graphCall = fetch.mock.calls.map((c) => String(c[0])).find((u) => u.includes('/graph?'));
    expect(graphCall).toContain('network_id=net-1');
    expect(graphCall).toContain('projection=l3_connectivity');
    // Compound parents present → membership edges off by default.
    expect(screen.getByLabelText('Membership edges')).not.toBeChecked();
    expect(screen.getByLabelText('Labels')).toBeChecked();
    expect(canvasProps.last?.large).toBe(false);
  });

  it('confidence slider reduces the elements handed to the canvas', async () => {
    routes(sampleView());
    renderWithProviders(<MapPage />);
    await screen.findByTestId('map-canvas');
    const before = canvasProps.last!.elements.length;
    fireEvent.change(screen.getByLabelText('Hide below confidence'), { target: { value: '0.5' } });
    await vi.waitFor(() => expect(canvasProps.last!.elements.length).toBeLessThan(before));
    expect(screen.getByLabelText('Graph statistics')).toHaveTextContent('hidden by filters');
  });

  it('shows an empty state on 404 not-found', async () => {
    mockFetch((_method, path) => {
      if (path === '/networks') return jsonResponse({ items: [] });
      if (path.startsWith('/graph?'))
        return jsonResponse({ type: 'about:blank', title: 'Not Found', status: 404, code: 'not-found' }, 404);
      return undefined;
    });
    renderWithProviders(<MapPage />);
    expect(await screen.findByText(/No network has been observed yet/)).toBeInTheDocument();
  });

  it('marks the graph stale after an SSE event and refreshes only on demand', async () => {
    const fresh = sampleView({ snapshot_id: 'snap-2' });
    const fetch = routes(sampleView(), fresh);
    renderWithProviders(
      <EventsProvider>
        <MapPage />
      </EventsProvider>,
    );
    await screen.findByTestId('map-canvas');
    expect(screen.queryByRole('button', { name: /Graph changed/ })).not.toBeInTheDocument();
    const resetKeyBefore = canvasProps.last!.resetKey;

    await act(async () => {
      await new Promise((r) => setTimeout(r, 5)); // event strictly after the fetch time
      FakeEventSource.instances[0]!.emit('device.discovered', { device_id: 'd9', network_id: 'net-1' });
    });

    const refresh = await screen.findByRole('button', { name: 'Graph changed — Refresh' });
    // No automatic refetch / relayout.
    expect(canvasProps.last!.resetKey).toBe(resetKeyBefore);
    expect(fetch.mock.calls.filter((c) => String(c[0]).includes('/graph')).length).toBe(1);

    fireEvent.click(refresh);
    await vi.waitFor(() => expect(canvasProps.last!.resetKey).toBe('snap-2'));
    expect(screen.queryByRole('button', { name: /Graph changed/ })).not.toBeInTheDocument();
    expect(fetch.mock.calls.some((c) => String(c[0]).includes('/graph/rebuild?'))).toBe(true);
  });
});
