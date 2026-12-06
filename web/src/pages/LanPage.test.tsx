import { fireEvent, screen, waitFor, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DeviceInsight, LanInsight } from '../api/lan.types';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { LanPage } from './LanPage';

const T = '2026-12-05T10:00:00Z';
const use = (service_type: string, label: string) => ({ service_type, label, category: 'x', first_seen: T, last_seen: T, windows: 3 });
const dev = (o: Partial<DeviceInsight>): DeviceInsight => ({
  device_id: null, mac: 'aa:bb:cc:00:00:01', ipv4: '192.168.1.10', ipv6: [], names: [], model: null, friendly_name: null,
  manufacturer: null, os_hints: [], offers: [], seeks: [], multicast_groups: [], roles: [], ecosystems: [], personal: false,
  activity: null, packets: 10, first_heard: T, last_heard: T, epistemic: 'inferred', evidence: [], ...o,
});

const tv = dev({
  device_id: 'dev-tv', mac: 'aa:bb:cc:00:00:01', friendly_name: 'Living Room TV', model: 'Chromecast Ultra', manufacturer: 'Google',
  ipv6: ['fe80::1', 'fe80::2'], roles: ['media receiver'], ecosystems: ['Google Home'], offers: [use('_googlecast._tcp', 'Chromecast receiver')],
  os_hints: ['Linux 4.9 (SSDP server)'],
  activity: { hourly: [[T, 5], ['2026-12-05T11:00:00Z', 9]], patterns: ['chatters every 5 min (heartbeat)'], last_heard: T },
});
const phone = dev({ mac: 'aa:bb:cc:00:00:02', names: ['Pat-iPhone'], personal: true, roles: ['casting controller'], seeks: [use('_googlecast._tcp', 'Chromecast receiver')] });
const nas = dev({ mac: 'aa:bb:cc:00:00:03', names: ['nas'], roles: ['file server'], offers: [use('_smb._tcp', 'SMB file sharing')] });

const insight: LanInsight = {
  network_id: 'net-1', at: T, since: '2026-12-04T10:00:00Z', windows: 12,
  devices: [tv, phone, nas],
  links: [{ from: phone.mac, to: tv.mac, service_type: '_googlecast._tcp', label: 'Chromecast receiver', count: 4, last_seen: T, confidence: 0.8, epistemic: 'inferred' }],
  ecosystems: [{ name: 'Google Home', members: [tv.mac], hubs: [tv.mac], evidence: [] }],
  catalogue: [
    { service_type: '_googlecast._tcp', label: 'Chromecast receiver', category: 'casting', sensitive: false, offered_by: 1, sought_by: 1 },
    { service_type: '_smb._tcp', label: 'SMB file sharing', category: 'file_sharing', sensitive: true, offered_by: 1, sought_by: 0 },
  ],
  health: { packets_per_s: 3.5, bytes_per_s: 1200, top_talkers: [[tv.mac, 0.6]], level: 'busy', notes: ['Broadcasts use the slowest Wi-Fi rate and take airtime from everyone.'] },
  personal_activity: false,
  notes: ['LLMNR and NBNS are spoofable name lookups.', 'Coverage covers 12 capture windows.'],
};

const settings = { external_lookups: false, passive_capture: true, personal_activity: false };

function setup(o: { lan?: Response; put?: (body: unknown) => void } = {}) {
  return mockFetch((m, p) => {
    if (p.startsWith('/lan')) return o.lan ?? jsonResponse(insight);
    if (p === '/settings' && m === 'GET') return jsonResponse(settings);
    if (p === '/settings' && m === 'PUT') return jsonResponse({ ...settings, personal_activity: true });
    return undefined;
  });
}
afterEach(() => vi.unstubAllGlobals());

describe('LanPage', () => {
  it('shows guidance when there is no capture data (404)', async () => {
    setup({ lan: jsonResponse({ type: 'about:blank', title: 'none', status: 404 }, 404) });
    renderWithProviders(<LanPage />);
    const empty = await screen.findByTestId('lan-empty');
    expect(empty.textContent).toMatch(/Start passive capture on the Traffic page/);
  });

  it('renders devices, links, ecosystems, catalogue and health', async () => {
    setup();
    renderWithProviders(<LanPage />);
    const card = await screen.findByTestId('lan-device-aa:bb:cc:00:00:01');
    expect(within(card).getByRole('link', { name: /Living Room TV/ }).getAttribute('href')).toBe('/devices/dev-tv');
    expect(card.textContent).toMatch(/Chromecast Ultra · Google/);
    expect(within(card).getByText('media receiver')).toBeTruthy();
    expect(within(card).getByTestId('sparkline')).toBeTruthy();
    fireEvent.click(within(card).getByRole('button', { name: /IPv6 \(2\)/ }));
    expect(within(card).getByText('fe80::2')).toBeTruthy();
    expect(within(screen.getByTestId('lan-device-aa:bb:cc:00:00:03')).getByText('SMB file sharing').getAttribute('data-sensitive')).toBe('true');
    expect(screen.getByTestId('lan-device-aa:bb:cc:00:00:03').textContent).toContain('aa:bb:cc:xx:xx:xx');

    expect(within(screen.getByTestId('links-list')).getByText(/Pat-iPhone → Living Room TV: Chromecast receiver, confidence 80%/)).toBeTruthy();
    expect(screen.getByTestId('links-svg')).toBeTruthy();
    expect(within(screen.getByTestId('eco-Google Home')).getByText(/Hubs: Living Room TV/)).toBeTruthy();
    expect(within(screen.getByTestId('lan-catalogue')).getByText('sensitive')).toBeTruthy();
    expect(screen.getByTestId('health-level').textContent).toBe('busy');
    expect(screen.getByTestId('lan-health').textContent).toMatch(/60%/);
    expect(within(screen.getByTestId('lan-notes')).getByRole('alert').textContent).toMatch(/LLMNR/);
  });

  it('hides activity for personal devices', async () => {
    setup();
    renderWithProviders(<LanPage />);
    const card = await screen.findByTestId('lan-device-aa:bb:cc:00:00:02');
    expect(card.textContent).toContain('Activity hidden (personal device)');
  });

  it('filters by sensitive service, personal and name', async () => {
    setup();
    renderWithProviders(<LanPage />);
    await screen.findByTestId('lan-device-aa:bb:cc:00:00:01');
    fireEvent.click(screen.getByLabelText('Has sensitive service'));
    expect(screen.getByTestId('lan-count').textContent).toMatch(/Showing 1 of 3/);
    fireEvent.click(screen.getByLabelText('Has sensitive service'));
    fireEvent.change(screen.getByLabelText('Device type'), { target: { value: 'personal' } });
    expect(screen.getByTestId('lan-count').textContent).toMatch(/Showing 1 of 3/);
    fireEvent.change(screen.getByLabelText('Device type'), { target: { value: 'all' } });
    fireEvent.change(screen.getByLabelText('Role'), { target: { value: 'file server' } });
    expect(screen.getByTestId('lan-count').textContent).toMatch(/Showing 1 of 3/);
    fireEvent.change(screen.getByLabelText('Role'), { target: { value: '' } });
    fireEvent.change(screen.getByLabelText('Search name'), { target: { value: 'living' } });
    expect(screen.getByTestId('lan-count').textContent).toMatch(/Showing 1 of 3/);
  });

  it('toggle sends PUT /settings', async () => {
    const f = setup();
    renderWithProviders(<LanPage />);
    const box = await screen.findByLabelText('Show activity patterns for phones and computers');
    await waitFor(() => expect((box as HTMLInputElement).disabled).toBe(false));
    fireEvent.click(box);
    await waitFor(() => {
      const put = f.mock.calls.find((c) => c[1]?.method === 'PUT');
      expect(put).toBeTruthy();
      expect(JSON.parse(String(put![1]!.body))).toEqual({ personal_activity: true });
    });
  });

  it('changing the hours selector changes the query', async () => {
    const f = setup();
    renderWithProviders(<LanPage />);
    await screen.findByTestId('lan-devices');
    fireEvent.change(screen.getByLabelText('Time range'), { target: { value: '168' } });
    await waitFor(() => expect(f.mock.calls.some((c) => String(c[0]).includes('/lan?hours=168'))).toBe(true));
    expect(f.mock.calls.some((c) => String(c[0]).includes('/lan?hours=24'))).toBe(true);
  });
});
