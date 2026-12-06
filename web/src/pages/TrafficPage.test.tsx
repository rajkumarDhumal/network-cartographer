import { act, fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyCaptureStatus } from '../api/traffic';
import type { CaptureStatus, Network, TrafficSummary } from '../api/types';
import {
  UNKNOWN_NOTE,
  captureStatus,
  census,
  dnsObservation,
  reconciliation,
  trafficSummary,
} from '../features/traffic/fixtures';
import { DOH_NOTE, OTHER_UNICAST_EXPLANATION, PRIVACY_NOTE, UNKNOWN_BAND_FALLBACK } from '../features/traffic/traffic';
import { jsonResponse, mockFetch, renderWithProviders, type Route } from '../test/render';
import { TrafficPage } from './TrafficPage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const problem = (status: number, code: string, title: string) =>
  jsonResponse({ type: 'about:blank', title, status, code }, status);

interface Opts {
  status?: CaptureStatus;
  summary?: TrafficSummary | null;
  extra?: Route;
}

function routes({ status = captureStatus(), summary = trafficSummary(), extra }: Opts = {}): Route {
  return (m, p) => {
    const r = extra?.(m, p);
    if (r) return r;
    if (p === '/networks') return jsonResponse({ items: [network] });
    if (m === 'GET' && p === '/capture/status') return jsonResponse(status);
    if (m === 'GET' && p === '/traffic/reconcile') return jsonResponse(reconciliation());
    if (m === 'GET' && p.startsWith('/traffic?'))
      return summary ? jsonResponse(summary) : problem(404, 'not-found', 'Not found');
    return undefined;
  };
}

afterEach(() => vi.unstubAllGlobals());

describe('TrafficPage — bands', () => {
  it('renders the three bands; the unknown band shows the server note and never a number', async () => {
    const fetchMock = mockFetch(routes());
    renderWithProviders(<TrafficPage />);

    const own = await screen.findByTestId('band-own');
    await waitFor(() => expect(within(own).getByTestId('band-value')).toHaveTextContent('4 MB · 5,000 packets'));
    expect(own).toHaveTextContent('Your own traffic');
    expect(within(own).getByRole('img', { name: /Observed/ })).toBeInTheDocument();

    const bc = screen.getByTestId('band-broadcast');
    expect(bc).toHaveTextContent('Broadcast & multicast from the network');
    expect(within(bc).getByTestId('band-value')).toHaveTextContent('30 KB · 300 packets');

    const unknown = screen.getByTestId('band-unknown');
    expect(unknown).toHaveTextContent("Other devices' private traffic");
    expect(unknown).toHaveTextContent('Unknown');
    expect(within(unknown).getByTestId('unknown-band-note')).toHaveTextContent(UNKNOWN_NOTE);
    expect(within(unknown).getByRole('img', { name: /Unknown/ })).toBeInTheDocument();
    expect(within(unknown).queryByTestId('band-value')).toBeNull();
    expect(unknown.textContent).not.toMatch(/\d/);

    // other_unicast = 0 → not shown.
    expect(screen.queryByTestId('band-other-unicast')).toBeNull();
    expect(screen.getByTestId('privacy-note')).toHaveTextContent(PRIVACY_NOTE);
    expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/traffic?network_id=net-1&minutes=60'))).toBe(true);
  });

  it('shows other devices’ unicast only when > 0, with the hub/mirror explanation', async () => {
    const s = trafficSummary();
    s.totals.other_unicast = { packets: 12, bytes: 2048 };
    mockFetch(routes({ summary: s }));
    renderWithProviders(<TrafficPage />);
    const other = await screen.findByTestId('band-other-unicast');
    expect(other).toHaveTextContent('2 KB (12 packets)');
    expect(other).toHaveTextContent(OTHER_UNICAST_EXPLANATION);
    expect(other).toHaveTextContent(/hub, a mirror \(SPAN\) port or a bridged adapter/);
  });

  it('404: still shows all three bands, with no zeros and the fallback note', async () => {
    mockFetch(routes({ summary: null }));
    renderWithProviders(<TrafficPage />);
    expect(await screen.findByTestId('traffic-empty')).toBeInTheDocument();
    expect(screen.getByTestId('band-own')).toHaveTextContent('No capture data in this period.');
    expect(screen.getByTestId('band-broadcast')).toHaveTextContent('No capture data in this period.');
    expect(screen.queryAllByTestId('band-value')).toHaveLength(0);
    const unknown = screen.getByTestId('band-unknown');
    expect(unknown).toHaveTextContent(UNKNOWN_BAND_FALLBACK);
    expect(unknown.textContent).not.toMatch(/\d/);
  });

  it('the period selector changes the request', async () => {
    const fetchMock = mockFetch(routes());
    renderWithProviders(<TrafficPage />);
    await screen.findAllByTestId('band-value');
    fireEvent.change(screen.getByRole('combobox', { name: 'Period' }), { target: { value: '360' } });
    await waitFor(() =>
      expect(fetchMock.mock.calls.some(([u]) => String(u).endsWith('/traffic?network_id=net-1&minutes=360'))).toBe(
        true,
      ),
    );
  });
});

describe('TrafficPage — capture control', () => {
  it.each([
    [403, 'capture-consent-required', 'Consent required', /Passive capture is turned off/, true],
    [503, 'npcap-unavailable', 'Npcap unavailable', /Npcap, the free Windows packet-capture driver/, true],
    [409, 'capture-running', 'Capture running', /already running/, false],
  ])('start %i %s is explained inline', async (status, code, title, hint, settingsLink) => {
    mockFetch(routes({ extra: (m, p) => (m === 'POST' && p === '/capture/start' ? problem(status, code, title) : undefined) }));
    renderWithProviders(<TrafficPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Start capture' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent(`Could not start capture: ${title} (${code})`);
    expect(alert).toHaveTextContent(hint);
    if (settingsLink) {
      expect(within(alert).getByRole('link')).toHaveAttribute('href', '/settings');
    } else {
      expect(within(alert).queryByRole('link')).toBeNull();
    }
  });

  it('start → running status replaces the bar; stop returns it to stopped', async () => {
    const running = captureStatus({
      running: true,
      interface: 'Wi-Fi',
      started_at: '2026-12-05T09:00:00Z',
      packets: 10,
      bytes: 2048,
    });
    mockFetch(
      routes({
        extra: (m, p) => {
          if (m === 'POST' && p === '/capture/start') return jsonResponse(running);
          if (m === 'POST' && p === '/capture/stop') return jsonResponse(captureStatus());
          return undefined;
        },
      }),
    );
    renderWithProviders(<TrafficPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Start capture' }));
    expect(await screen.findByRole('button', { name: 'Stop capture' })).toBeInTheDocument();
    expect(screen.getByTestId('capture-state')).toHaveTextContent('capturing');
    expect(screen.getByTestId('capture-bar')).toHaveTextContent('Wi-Fi');
    fireEvent.click(screen.getByRole('button', { name: 'Stop capture' }));
    expect(await screen.findByRole('button', { name: 'Start capture' })).toBeInTheDocument();
    expect(screen.getByTestId('capture-state')).toHaveTextContent('stopped');
  });

  it('without consent or Npcap: Start is disabled and both are explained', async () => {
    mockFetch(routes({ status: captureStatus({ consent: false, npcap_installed: false, npcap_version: null }) }));
    renderWithProviders(<TrafficPage />);
    expect(await screen.findByRole('button', { name: 'Start capture' })).toBeDisabled();
    const consent = screen.getByTestId('capture-consent-off');
    expect(within(consent).getByRole('link', { name: 'Turn it on in Settings' })).toHaveAttribute('href', '/settings');
    expect(screen.getByTestId('capture-npcap-missing')).toHaveTextContent(/npcap\.com/);
  });

  it('SSE capture.status updates the bar', async () => {
    mockFetch(routes());
    const { client } = renderWithProviders(<TrafficPage />);
    expect(await screen.findByTestId('capture-state')).toHaveTextContent('stopped');
    act(() =>
      applyCaptureStatus(
        client,
        captureStatus({
          running: true,
          interface: 'Wi-Fi',
          started_at: '2026-12-05T09:00:00Z',
          packets: 123456,
          bytes: 1048576,
          dropped: 3,
        }),
      ),
    );
    expect(await screen.findByTestId('capture-packets')).toHaveTextContent((123456).toLocaleString());
    const bar = screen.getByTestId('capture-bar');
    expect(bar).toHaveTextContent('capturing');
    expect(bar).toHaveTextContent('1 MB');
    expect(screen.getByRole('button', { name: 'Stop capture' })).toBeInTheDocument();
  });
});

describe('TrafficPage — tables', () => {
  it('apps table shows "(unknown process)", PIDs, bytes and top remotes', async () => {
    mockFetch(routes());
    renderWithProviders(<TrafficPage />);
    const rows = await screen.findAllByTestId('app-row');
    expect(rows).toHaveLength(2);
    expect(rows[0]).toHaveTextContent('chrome.exe');
    expect(rows[0]).toHaveTextContent('1234, 1240');
    expect(rows[0]).toHaveTextContent('142.250.1.1, 151.101.1.1');
    expect(within(rows[1]!).getByText('(unknown process)')).toHaveClass('muted');
  });

  it('remotes, protocol bars and flows (sorted by bytes, toggleable; unknown process)', async () => {
    mockFetch(routes());
    renderWithProviders(<TrafficPage />);
    const remotes = await screen.findAllByTestId('remote-row');
    expect(remotes[0]).toHaveTextContent('www.google.com');
    expect(remotes[0]).toHaveTextContent('AS15169 GOOGLE - Google LLC');
    expect(remotes[1]).toHaveTextContent('unknown');

    const protos = screen.getAllByTestId('proto-row');
    expect(protos.map((r) => r.firstElementChild?.textContent)).toEqual(['IPv4/TCP', 'IPv4/UDP', 'ARP']);

    let flows = screen.getAllByTestId('flow-row');
    expect(flows.map((r) => r.getAttribute('data-bytes'))).toEqual(['21000', '300', '200']);
    expect(within(flows[2]!).getByText('(unknown process)')).toBeInTheDocument();
    expect(flows[0]).toHaveTextContent('(PID 1234)');

    fireEvent.click(screen.getByRole('button', { name: /Sort by bytes/ }));
    flows = screen.getAllByTestId('flow-row');
    expect(flows.map((r) => r.getAttribute('data-bytes'))).toEqual(['200', '300', '21000']);
  });

  it('reconciliation card shows coverage, matched/total, examples and the note', async () => {
    mockFetch(routes());
    renderWithProviders(<TrafficPage />);
    const card = await screen.findByTestId('reconciliation');
    expect(within(card).getByTestId('reconcile-pct')).toHaveTextContent('97.5%');
    expect(card).toHaveTextContent('(39 of 40)');
    expect(card).toHaveTextContent('192.168.1.10:51000 → 20.1.2.3:443');
    expect(card).toHaveTextContent('Connections idle for the whole period');
  });
});

describe('TrafficPage — DNS and census tabs', () => {
  it('DNS: the DoH note, rows, and search filters the request', async () => {
    const fetchMock = mockFetch(
      routes({
        extra: (m, p) => {
          if (m !== 'GET' || !p.startsWith('/traffic/dns?')) return undefined;
          const q = new URLSearchParams(p.split('?')[1]).get('q');
          return jsonResponse({
            items: q
              ? [dnsObservation({ qname: 'api.github.com', rcode: 'NXDOMAIN', answers: [], latency_ms: null })]
              : [dnsObservation(), dnsObservation({ qname: 'api.github.com', rcode: null })],
          });
        },
      }),
    );
    renderWithProviders(<TrafficPage />);
    fireEvent.click(await screen.findByRole('tab', { name: 'DNS' }));
    expect(await screen.findByTestId('doh-note')).toHaveTextContent(DOH_NOTE);
    expect(await screen.findAllByTestId('dns-row')).toHaveLength(2);
    expect(screen.getAllByTestId('dns-row')[0]).toHaveTextContent('www.example.com');
    expect(screen.getAllByTestId('dns-row')[0]).toHaveTextContent('12.5 ms');
    expect(screen.getAllByTestId('dns-row')[1]).toHaveTextContent('no response seen');

    fireEvent.change(screen.getByRole('searchbox', { name: 'Search DNS names' }), { target: { value: ' github ' } });
    await waitFor(() => expect(screen.getAllByTestId('dns-row')).toHaveLength(1));
    expect(screen.getByText('NXDOMAIN')).toHaveClass('tag-warn');
    const paths = fetchMock.mock.calls.map(([u]) => String(u));
    expect(paths.some((u) => u.endsWith('/traffic/dns?network_id=net-1&minutes=60'))).toBe(true);
    expect(paths.some((u) => u.endsWith('/traffic/dns?network_id=net-1&minutes=60&q=github'))).toBe(true);
  });

  it('Heard on the network: senders and ARP intents', async () => {
    mockFetch(
      routes({
        extra: (m, p) => (m === 'GET' && p.startsWith('/traffic/broadcast?') ? jsonResponse(census) : undefined),
      }),
    );
    renderWithProviders(<TrafficPage />);
    fireEvent.click(await screen.findByRole('tab', { name: 'Heard on the network' }));
    const senders = await screen.findAllByTestId('sender-row');
    expect(senders).toHaveLength(2);
    expect(senders[0]).toHaveTextContent('aa:bb:cc:00:00:02');
    expect(senders[0]).toHaveTextContent('192.168.1.20');
    expect(senders[0]).toHaveTextContent('Living-Room-TV.local');
    expect(within(senders[0]!).getByText('mdns')).toHaveClass('chip');
    expect(senders[0]).toHaveTextContent('42');
    expect(senders[1]).toHaveTextContent('dhcp');
    const intent = screen.getByTestId('arp-intent');
    expect(intent).toHaveTextContent('192.168.1.20 (aa:bb:cc:00:00:02) asked for 192.168.1.1 ×7');
  });

  it('Heard on the network: 404 is an empty state', async () => {
    mockFetch(
      routes({
        extra: (m, p) =>
          m === 'GET' && p.startsWith('/traffic/broadcast?') ? problem(404, 'not-found', 'Not found') : undefined,
      }),
    );
    renderWithProviders(<TrafficPage />);
    fireEvent.click(await screen.findByRole('tab', { name: 'Heard on the network' }));
    expect(await screen.findByText('Nothing heard in this period.')).toBeInTheDocument();
  });
});
