import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyAsnDownloaded, applyOuiDownloaded } from '../../api/settings';
import type { Settings } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import {
  ASN_ATTRIBUTION,
  EXTERNAL_LOOKUPS_DISCLOSURE,
  InternetDiagnostics,
  OUI_ATTRIBUTION,
} from './InternetDiagnostics';

const off: Settings = {
  external_lookups: false,
  asn_database: { installed: false, source: null, updated_at: null, entries: null },
  oui_database: { installed: true, source: 'standards-oui.ieee.org', updated_at: '2026-12-01T00:00:00Z', entries: 38000 },
  passive_capture: false,
};

afterEach(() => vi.unstubAllGlobals());

describe('InternetDiagnostics', () => {
  it('shows the disclosure and attribution; Download is disabled while lookups are off', async () => {
    mockFetch((_m, p) => (p === '/settings' ? jsonResponse(off) : undefined));
    renderWithProviders(<InternetDiagnostics />);
    expect(await screen.findByText(EXTERNAL_LOOKUPS_DISCLOSURE)).toBeInTheDocument();
    expect(screen.getByText(ASN_ATTRIBUTION)).toBeInTheDocument();
    expect(screen.getByText('not installed')).toBeInTheDocument();
    expect(screen.getByRole('switch')).not.toBeChecked();
    expect(screen.getByRole('button', { name: 'Download' })).toBeDisabled();
  });

  it('OUI card: shows status and attribution; Update is disabled while lookups are off', async () => {
    mockFetch((_m, p) => (p === '/settings' ? jsonResponse(off) : undefined));
    renderWithProviders(<InternetDiagnostics />);
    const card = await screen.findByTestId('oui-card');
    expect(card).toHaveTextContent('installed');
    expect(card).toHaveTextContent('38,000');
    expect(screen.getByText(OUI_ATTRIBUTION)).toHaveTextContent(
      'IEEE Registration Authority public listing (or Wireshark manuf fallback)',
    );
    expect(screen.getByRole('button', { name: 'Update OUI database' })).toBeDisabled();
  });

  it('OUI card: download → Downloading… until oui.downloaded; 409 download-running inline', async () => {
    let first = true;
    mockFetch((m, p) => {
      if (p === '/settings' && m === 'GET')
        return jsonResponse({ ...off, external_lookups: true, oui_database: undefined });
      if (p === '/settings/oui-database/download' && m === 'POST') {
        if (first) {
          first = false;
          return jsonResponse({ status: 'downloading' }, 202);
        }
        return jsonResponse({ type: 'about:blank', title: 'Download running', status: 409, code: 'download-running' }, 409);
      }
      return undefined;
    });
    const { client } = renderWithProviders(<InternetDiagnostics />);
    // A backend without the field yet: shown as not installed, Download enabled.
    fireEvent.click(await screen.findByRole('button', { name: 'Download OUI database' }));
    expect(await screen.findByRole('button', { name: 'Downloading OUI database…' })).toBeDisabled();
    // The ASN card is unaffected.
    expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled();

    applyOuiDownloaded(client);
    fireEvent.click(await screen.findByRole('button', { name: 'Download OUI database' }));
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('(download-running)');
    expect(alert).toHaveTextContent(/already in progress/);
  });

  it('toggling on sends PUT and enables Download', async () => {
    const fetchMock = mockFetch((m, p) => {
      if (p === '/settings' && m === 'GET') return jsonResponse(off);
      if (p === '/settings' && m === 'PUT') return jsonResponse({ ...off, external_lookups: true });
      return undefined;
    });
    renderWithProviders(<InternetDiagnostics />);
    fireEvent.click(await screen.findByRole('switch'));
    await waitFor(() => expect(screen.getByRole('button', { name: 'Download' })).toBeEnabled());
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT')!;
    expect(JSON.parse(String(put[1]!.body))).toEqual({ external_lookups: true });
  });

  it('starts the download, shows progress until asn.downloaded, and renders a 403 inline', async () => {
    let first = true;
    mockFetch((m, p) => {
      if (p === '/settings' && m === 'GET') return jsonResponse({ ...off, external_lookups: true });
      if (p === '/settings/asn-database/download' && m === 'POST') {
        if (first) {
          first = false;
          return jsonResponse({ status: 'downloading' }, 202);
        }
        return jsonResponse(
          { type: 'about:blank', title: 'External lookups disabled', status: 403, code: 'external-lookups-disabled' },
          403,
        );
      }
      return undefined;
    });
    const { client } = renderWithProviders(<InternetDiagnostics />);
    fireEvent.click(await screen.findByRole('button', { name: 'Download' }));
    expect(await screen.findByRole('button', { name: 'Downloading…' })).toBeDisabled();

    applyAsnDownloaded(client);
    const btn = await screen.findByRole('button', { name: 'Download' });
    fireEvent.click(btn);
    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Could not start the download: External lookups disabled (external-lookups-disabled)');
    expect(alert).toHaveTextContent(/Enable them in Settings/);
  });
});
