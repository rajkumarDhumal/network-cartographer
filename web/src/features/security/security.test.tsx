import { fireEvent, render, screen, waitFor, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { FindingList } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { FindingsList } from './FindingCard';
import { findingsPath as findingsPathFor } from '../../api/security';
import { categoryLabel, daysUntil, expiryText, groupBySeverity, smb1Text } from './findings';
import { ServicesTable } from './ServicesTable';
import { finding, serviceCheck } from './fixtures';
import { SecurityPage } from '../../pages/SecurityPage';

afterEach(() => vi.unstubAllGlobals());

const network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

describe('finding helpers', () => {
  it('groups by severity high → info, dropping empty groups, newest first', () => {
    const groups = groupBySeverity([
      finding({ id: 'a', severity: 'low' }),
      finding({ id: 'b', severity: 'high', last_seen: '2026-12-01T00:00:00Z' }),
      finding({ id: 'c', severity: 'info' }),
      finding({ id: 'd', severity: 'high', last_seen: '2026-12-05T00:00:00Z' }),
    ]);
    expect(groups.map((g) => g.severity)).toEqual(['high', 'low', 'info']);
    expect(groups[0]!.items.map((f) => f.id)).toEqual(['d', 'b']);
  });

  it('labels the Phase 7 passive categories', () => {
    expect(categoryLabel('arp_spoof')).toBe('Possible ARP spoofing');
    expect(categoryLabel('rogue_dhcp')).toBe('Unexpected DHCP server');
    expect(categoryLabel('rogue_router_advert')).toBe('Unexpected IPv6 router');
    renderWithProviders(
      <FindingsList
        findings={[
          finding({ id: 'a', category: 'arp_spoof', title: 'Two MACs claim 192.168.1.1' }),
          finding({ id: 'b', category: 'rogue_dhcp', severity: 'medium', title: 'Second DHCP server' }),
          finding({ id: 'c', category: 'rogue_router_advert', severity: 'low', title: 'Unexpected RA' }),
        ]}
      />,
    );
    expect(screen.getByText(/Possible ARP spoofing/)).toBeInTheDocument();
    expect(screen.getByText(/Unexpected DHCP server/)).toBeInTheDocument();
    expect(screen.getByText(/Unexpected IPv6 router/)).toBeInTheDocument();
  });

  it('builds the findings path; Active omits status', () => {
    expect(findingsPathFor('n 1', 'active')).toBe('/findings?network_id=n+1');
    expect(findingsPathFor('n1', 'all')).toBe('/findings?network_id=n1&status=all');
  });

  it('formats TLS expiry and SMBv1', () => {
    const now = Date.parse('2026-12-05T00:00:00Z');
    expect(expiryText(daysUntil('2026-12-15T12:00:00Z', now))).toBe('10 days left');
    expect(expiryText(daysUntil('2026-12-03T00:00:00Z', now))).toBe('expired 2 days ago');
    expect(expiryText(daysUntil('not a date', now))).toBe('unknown');
    expect(smb1Text(serviceCheck({ smb1_accepted: true }))).toBe('yes');
    expect(smb1Text(serviceCheck({ smb1_accepted: false }))).toBe('no');
    expect(smb1Text(serviceCheck())).toBe('—');
  });
});

describe('FindingsList', () => {
  it('renders groups in order with subject link, evidence, remediation and inferred confidence', () => {
    renderWithProviders(
      <FindingsList
        findings={[
          finding({ id: 'low', severity: 'low', device_id: null, subject: 'aa:bb:cc:dd:ee:ff', title: 'WPS is on' }),
          finding({ id: 'hi' }),
          finding({
            id: 'med',
            severity: 'medium',
            category: 'evil_twin',
            epistemic: 'inferred',
            confidence: 0.62,
            title: 'Two access points use the name HomeNet',
          }),
        ]}
      />,
    );
    const groups = screen.getAllByRole('region');
    expect(groups.map((g) => g.getAttribute('aria-label'))).toEqual([
      'High severity',
      'Medium severity',
      'Low severity',
    ]);
    const high = within(screen.getByTestId('group-high'));
    expect(high.getByRole('link', { name: '192.168.1.20:23' })).toHaveAttribute('href', '/devices/d-20');
    expect(high.getByText('Port 23 accepted a TCP connection')).toBeInTheDocument();
    expect(high.getByText(/Turn off Telnet/)).toBeInTheDocument();
    const med = within(screen.getByTestId('group-medium'));
    expect(med.getByTestId('finding-confidence')).toHaveTextContent('confidence 62%');
    expect(med.getByRole('img', { name: /Inferred/ })).toBeInTheDocument();
    expect(med.getByText(/Possible look-alike network/)).toBeInTheDocument();
    // No device: plain subject, no link.
    expect(within(screen.getByTestId('group-low')).queryByRole('link')).toBeNull();
  });

  it('acknowledges a finding (POST status) and shows Reopen after the refetch', async () => {
    let list: FindingList = { items: [finding()], counts: { high: 1, medium: 0, low: 0, info: 0 } };
    const fetchMock = mockFetch((m, p) => {
      if (m === 'GET' && p === '/networks') return jsonResponse({ items: [network] });
      if (m === 'GET' && p.startsWith('/findings?')) return jsonResponse(list);
      if (m === 'GET' && p.startsWith('/security/checks?')) return jsonResponse({ items: [] });
      if (m === 'POST' && p === '/findings/f-1/status') {
        const acked = finding({ status: 'acknowledged' });
        list = { items: [acked], counts: { high: 0, medium: 0, low: 0, info: 0 } };
        return jsonResponse(acked);
      }
      return undefined;
    });
    renderWithProviders(<SecurityPage />);
    fireEvent.click(await screen.findByRole('button', { name: 'Acknowledge' }));
    expect(await screen.findByRole('button', { name: 'Reopen' })).toBeInTheDocument();
    const post = fetchMock.mock.calls.find(([, init]) => init?.method === 'POST')!;
    expect(JSON.parse(String(post[1]!.body))).toEqual({ status: 'acknowledged' });
    await waitFor(() => expect(screen.getByTestId('count-high')).toHaveTextContent('0'));
    expect(screen.getByTestId('finding')).toHaveAttribute('data-status', 'acknowledged');
  });

  it('hides the status button for findings without an id (not stored)', () => {
    renderWithProviders(<FindingsList findings={[finding({ id: '' })]} />);
    expect(screen.queryByRole('button')).toBeNull();
  });
});

describe('ServicesTable', () => {
  it('shows ip:port, presentation, TLS days left, SMBv1 and errors', () => {
    const now = Date.parse('2026-12-05T00:00:00Z');
    render(
      <MemoryRouter>
        <ServicesTable
          now={now}
          checks={[
            serviceCheck({
              tls: {
                subject: 'CN=router.lan',
                issuer: 'CN=router.lan',
                not_before: '2025-01-01T00:00:00Z',
                not_after: '2026-12-25T00:00:00Z',
                self_signed: true,
                san: [],
                key: 'rsa-2048',
                signature_algorithm: null,
              },
            }),
            serviceCheck({ ip: '192.168.1.30', port: 445, service: 'smb', http_status: null, http_title: null, http_server: null, http_auth_required: null, smb1_accepted: true }),
            serviceCheck({ ip: '192.168.1.40', port: 23, service: 'telnet', http_status: null, http_title: null, http_server: null, http_auth_required: null, error: 'connection reset' }),
          ]}
        />
      </MemoryRouter>,
    );
    const rows = screen.getAllByTestId('service-row');
    expect(rows[0]).toHaveTextContent('192.168.1.1:443');
    expect(rows[0]).toHaveTextContent('“Router login”');
    expect(rows[0]).toHaveTextContent('20 days left');
    expect(rows[0]).toHaveTextContent('self-signed');
    expect(within(rows[1]!).getByText('yes')).toHaveClass('tag-warn');
    expect(rows[2]).toHaveTextContent('connection reset');
  });
});
