import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyInfraFinished, applyInfraProgress } from '../api/infrastructure';
import type { Network, Settings, UpstreamReport } from '../api/types';
import { InternetDiagnostics } from '../features/settings/InternetDiagnostics';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { InfrastructurePage, LOOKUPS_OFF_TEXT } from './InfrastructurePage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const settingsOn: Settings = {
  external_lookups: true,
  asn_database: { installed: true, source: 'iptoasn.com', updated_at: '2026-12-01T00:00:00Z', entries: 512345 },
  oui_database: { installed: false, source: null, updated_at: null, entries: null },
  passive_capture: false,
};
const settingsOff: Settings = { ...settingsOn, external_lookups: false };

const report: UpstreamReport = {
  at: '2026-12-05T10:00:00Z',
  network_id: 'net-1',
  observer_ip: '192.168.1.20',
  gateway_ip: '192.168.1.1',
  public_ip: { ip: '198.51.100.7', source: 'stun', server: 'stun.l.google.com:19302', at: '2026-12-05T10:00:00Z' },
  upnp_wan_ip: null,
  public_asn: { asn: 64500, name: 'Example ISP', country: 'DE', prefix: '198.51.100.0/24', source: 'iptoasn' },
  traceroutes: [],
  nat: { verdict: 'double_nat', confidence: 0.7, evidence: ['Two private hops before the public one'], alternatives: [] },
  resolver: null,
  mapping: null,
  notes: ['UPnP IGD not found on the gateway.'],
};

const notFound = () =>
  jsonResponse({ type: 'about:blank', title: 'Not found', status: 404, code: 'not-found' }, 404);

afterEach(() => vi.unstubAllGlobals());

describe('InfrastructurePage', () => {
  it('shows the empty state and an enabled Analyze button before the first run', async () => {
    mockFetch((_m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/settings') return jsonResponse(settingsOn);
      if (p.startsWith('/infrastructure?')) return notFound();
      return undefined;
    });
    renderWithProviders(<InfrastructurePage />);
    expect(await screen.findByText(/No upstream analysis yet/)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Analyze upstream' })).toBeEnabled();
  });

  it('disables Analyze with an explanation and a Settings link when lookups are off', async () => {
    mockFetch((_m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/settings') return jsonResponse(settingsOff);
      if (p.startsWith('/infrastructure?')) return notFound();
      return undefined;
    });
    renderWithProviders(<InfrastructurePage />);
    expect(await screen.findByText(new RegExp(LOOKUPS_OFF_TEXT.slice(0, 30)))).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Analyze upstream' })).toBeDisabled();
    expect(screen.getByRole('link', { name: /Settings/ })).toHaveAttribute('href', '/settings');
  });

  it('renders a 403 external-lookups-disabled problem with a link to Settings', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/settings') return jsonResponse(settingsOn);
      if (m === 'GET' && p.startsWith('/infrastructure?')) return notFound();
      if (m === 'POST' && p === '/infrastructure/analyze?network_id=net-1')
        return jsonResponse(
          {
            type: 'about:blank',
            title: 'External lookups disabled',
            status: 403,
            code: 'external-lookups-disabled',
            detail: 'Enable external lookups in settings.',
          },
          403,
        );
      return undefined;
    });
    renderWithProviders(<InfrastructurePage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Analyze upstream' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not start the analysis: External lookups disabled');
    expect(alert).toHaveTextContent('(external-lookups-disabled)');
    expect(alert).toHaveTextContent(/Internet diagnostics are turned off/);
    expect(screen.getByRole('link', { name: 'Enable them in Settings' })).toHaveAttribute('href', '/settings');
  });

  it('shows progress from infra.progress and the report from infra.finished', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/settings') return jsonResponse(settingsOn);
      if (m === 'GET' && p.startsWith('/infrastructure?')) return notFound();
      if (m === 'POST' && p === '/infrastructure/analyze?network_id=net-1')
        return jsonResponse({ run_id: 'run-1', status: 'running' }, 202);
      return undefined;
    });
    const { client } = renderWithProviders(<InfrastructurePage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Analyze upstream' }));
    expect(await screen.findByRole('button', { name: 'Analyzing…' })).toBeDisabled();
    expect(fetchMock.mock.calls.some(([, init]) => init?.method === 'POST')).toBe(true);

    applyInfraProgress(client, { run_id: 'run-1', phase: 'traceroute' });
    expect(await screen.findByRole('status')).toHaveTextContent('Analyzing upstream: traceroute…');

    applyInfraFinished(client, report);
    expect(await screen.findByTestId('nat-verdict')).toHaveTextContent('Two NAT layers');
    expect(screen.getByTestId('nat-tier')).toHaveTextContent('medium');
    expect(screen.queryByRole('status')).toBeNull();
    expect(screen.getByRole('button', { name: 'Re-run' })).toBeEnabled();
    expect(screen.getByText("router doesn't report it (UPnP off)")).toBeInTheDocument();
    expect(screen.getByText('198.51.100.7')).toBeInTheDocument();
    expect(screen.getByText(/stun.l.google.com/)).toBeInTheDocument();
    expect(screen.getByText('UPnP IGD not found on the gateway.')).toBeInTheDocument();
  });
});

describe('settings toggle → analyze button', () => {
  it('sends PUT {external_lookups:false} and the Analyze button becomes disabled', async () => {
    let current = settingsOn;
    const fetchMock = mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (p === '/settings' && m === 'GET') return jsonResponse(current);
      if (p === '/settings' && m === 'PUT') {
        current = settingsOff;
        return jsonResponse(current);
      }
      if (p.startsWith('/infrastructure?')) return notFound();
      return undefined;
    });
    renderWithProviders(
      <>
        <InternetDiagnostics />
        <InfrastructurePage />
      </>,
    );
    const toggle = await screen.findByRole('switch');
    expect(toggle).toBeChecked();
    expect(await screen.findByRole('button', { name: 'Analyze upstream' })).toBeEnabled();

    fireEvent.click(toggle);
    await waitFor(() => expect(screen.getByRole('button', { name: 'Analyze upstream' })).toBeDisabled());
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT');
    expect(put).toBeDefined();
    expect(JSON.parse(String(put![1]!.body))).toEqual({ external_lookups: false });
    expect(screen.getByRole('switch')).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Update' })).toBeDisabled();
  });
});
