import { fireEvent, screen, within } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Network } from '../api/types';
import { applyWifiScanned } from '../api/wifi';
import { wifiReport } from '../features/wifi/fixtures';
import { weakSecurityKind } from '../features/wifi/wifi';
import { jsonResponse, mockFetch, renderWithProviders } from '../test/render';
import { WifiPage } from './WifiPage';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const notFound = () => jsonResponse({ type: 'about:blank', title: 'Not found', status: 404, code: 'not-found' }, 404);

afterEach(() => vi.unstubAllGlobals());

describe('weak security', () => {
  it('flags open, WEP, WPA and TKIP; not OWE or WPA3', () => {
    expect(weakSecurityKind({ security: 'open', ciphers: [] })).toBe('OPEN');
    expect(weakSecurityKind({ security: 'wep', ciphers: [] })).toBe('WEP');
    expect(weakSecurityKind({ security: 'wpa', ciphers: ['tkip'] })).toBe('WPA');
    expect(weakSecurityKind({ security: 'wpa2_personal', ciphers: ['tkip', 'ccmp'] })).toBe('TKIP');
    expect(weakSecurityKind({ security: 'owe', ciphers: ['ccmp'] })).toBeNull();
    expect(weakSecurityKind({ security: 'wpa3_personal', ciphers: ['ccmp'] })).toBeNull();
  });
});

describe('WifiPage', () => {
  it('renders a report: connected header, APs, recommendation, BSS table, findings, notes', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p === '/wifi?network_id=net-1') return jsonResponse(wifiReport);
      return undefined;
    });
    renderWithProviders(<WifiPage />);

    const header = await screen.findByTestId('wifi-connected');
    expect(header).toHaveTextContent('Connected to HomeNet aa:bb:cc:00:00:01 · channel 6 · 2.4 GHz · -48 dBm');

    const aps = screen.getAllByTestId('ap-card');
    expect(aps[0]).toHaveTextContent('connected');
    expect(aps[0]).toHaveTextContent('confidence high (90%)');
    expect(aps[0]).toHaveTextContent('BSSIDs differ only in the last byte');
    expect(within(aps[1]!).queryByText('connected')).toBeNull();

    const rec24 = screen.getByTestId('rec-2.4ghz');
    expect(within(rec24).getByTestId('rec-channel')).toHaveTextContent('1');
    expect(rec24).toHaveTextContent('Current channel: 6');
    expect(rec24).toHaveTextContent('Channel 6 is shared with 2 other networks');
    expect(within(rec24).getAllByRole('listitem').filter((li) => li.classList.contains('chan-row'))).toHaveLength(3);
    expect(screen.getByTestId('rec-5ghz')).toHaveTextContent('keep the current channel');

    const rows = screen.getAllByTestId('bss-row');
    expect(rows).toHaveLength(5);
    expect(rows[0]).toHaveTextContent('connected');
    expect(rows.some((r) => r.textContent?.includes('(hidden)'))).toBe(true);
    const cafe = rows.find((r) => r.textContent?.includes('Cafe'))!;
    expect(within(cafe).getByTestId('weak-security')).toHaveTextContent('weak: OPEN');
    const old = rows.find((r) => r.textContent?.includes('OldRouter'))!;
    expect(within(old).getByTestId('weak-security')).toHaveTextContent('weak: TKIP');
    const home = rows.find((r) => r.textContent?.includes('aa:bb:cc:00:00:01'))!;
    expect(within(home).queryByTestId('weak-security')).toBeNull();

    expect(screen.getByText('OldRouter still allows TKIP')).toBeInTheDocument();
    expect(screen.getByText(/set Wi-Fi security to WPA2-AES/)).toBeInTheDocument();
    expect(screen.getByTestId('survey-note')).toHaveTextContent('Location permission is granted');
  });

  it('shows the empty state before the first scan, and the report after a scan', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/wifi?')) return notFound();
      if (m === 'POST' && p === '/wifi/scan') return jsonResponse(wifiReport);
      return undefined;
    });
    renderWithProviders(<WifiPage />);
    expect(await screen.findByText(/No Wi-Fi scan yet/)).toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Scan now' }));
    expect(await screen.findByTestId('wifi-connected')).toHaveTextContent('HomeNet');
  });

  it('503 wifi-unavailable is explained inline', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/wifi?')) return notFound();
      if (m === 'POST' && p === '/wifi/scan')
        return jsonResponse({ type: 'about:blank', title: 'Wi-Fi unavailable', status: 503, code: 'wifi-unavailable' }, 503);
      return undefined;
    });
    renderWithProviders(<WifiPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Scan now' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not scan: Wi-Fi unavailable (wifi-unavailable)');
    expect(alert).toHaveTextContent(/No usable Wi-Fi adapter/);
  });

  it('SSE wifi.scanned replaces the cached report', async () => {
    mockFetch((m, p) => {
      if (p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/wifi?')) return jsonResponse(wifiReport);
      return undefined;
    });
    const { client } = renderWithProviders(<WifiPage />);
    await screen.findByTestId('wifi-connected');
    applyWifiScanned(client, {
      ...wifiReport,
      survey: { ...wifiReport.survey, notes: ['Cached list only: the OS refused a fresh scan.'] },
    });
    expect(await screen.findByText('Cached list only: the OS refused a fresh scan.')).toBeInTheDocument();
  });
});
