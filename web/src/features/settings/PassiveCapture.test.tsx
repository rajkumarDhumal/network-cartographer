import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Settings } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { captureStatus } from '../traffic/fixtures';
import { PASSIVE_CAPTURE_DISCLOSURE, PassiveCapture } from './PassiveCapture';

const settings: Settings = {
  external_lookups: false,
  asn_database: { installed: false, source: null, updated_at: null, entries: null },
  oui_database: { installed: false, source: null, updated_at: null, entries: null },
  passive_capture: false,
};

afterEach(() => vi.unstubAllGlobals());

describe('PassiveCapture settings', () => {
  it('shows the disclosure and the Npcap status', async () => {
    mockFetch((_m, p) => {
      if (p === '/settings') return jsonResponse(settings);
      if (p === '/capture/status') return jsonResponse(captureStatus({ consent: false }));
      return undefined;
    });
    renderWithProviders(<PassiveCapture />);
    const sw = await screen.findByRole('switch', { name: 'Allow passive capture' });
    expect(sw).not.toBeChecked();
    const disclosure = screen.getByTestId('passive-capture-disclosure');
    for (const line of PASSIVE_CAPTURE_DISCLOSURE) expect(disclosure).toHaveTextContent(line);
    expect(disclosure).toHaveTextContent(/never records the content/i);
    expect(disclosure).toHaveTextContent(/Needs Npcap/);
    expect(await screen.findByTestId('npcap-status')).toHaveTextContent('installed Npcap 1.80');
  });

  it('Npcap missing is explained', async () => {
    mockFetch((_m, p) => {
      if (p === '/settings') return jsonResponse(settings);
      if (p === '/capture/status') return jsonResponse(captureStatus({ npcap_installed: false, npcap_version: null }));
      return undefined;
    });
    renderWithProviders(<PassiveCapture />);
    expect(await screen.findByText('not installed')).toHaveClass('tag-warn');
    expect(screen.getByTestId('npcap-status')).toHaveTextContent(/npcap\.com/);
  });

  it('the consent toggle sends PUT {passive_capture:true} and refreshes the capture status', async () => {
    let consent = false;
    const fetchMock = mockFetch((m, p) => {
      if (p === '/settings' && m === 'GET') return jsonResponse(settings);
      if (p === '/settings' && m === 'PUT') {
        consent = true;
        return jsonResponse({ ...settings, passive_capture: true });
      }
      if (p === '/capture/status') return jsonResponse(captureStatus({ consent }));
      return undefined;
    });
    renderWithProviders(<PassiveCapture />);
    fireEvent.click(await screen.findByRole('switch', { name: 'Allow passive capture' }));
    await waitFor(() => expect(screen.getByRole('switch', { name: 'Allow passive capture' })).toBeChecked());
    expect(screen.getByText('on')).toHaveClass('tag-ok');
    const put = fetchMock.mock.calls.find(([, init]) => init?.method === 'PUT')!;
    expect(JSON.parse(String(put[1]!.body))).toEqual({ passive_capture: true });
    await waitFor(() =>
      expect(fetchMock.mock.calls.filter(([u]) => String(u).endsWith('/capture/status')).length).toBeGreaterThan(1),
    );
  });
});
