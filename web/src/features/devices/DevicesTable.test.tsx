import { render, screen, within } from '@testing-library/react';
import { MemoryRouter } from 'react-router-dom';
import { describe, expect, it } from 'vitest';
import type { DeviceSummary, Fingerprint, Identifier } from '../../api/types';
import { IdentificationSection } from './DeviceClass';
import { fingerprintText, matchesClass } from './deviceClasses';
import { identifierStatus } from '../../pages/DevicePage';
import { devicesPath } from '../../api/devices';
import { DevicesTable } from './DevicesTable';

const device = (over: Partial<DeviceSummary>): DeviceSummary => ({
  id: 'd-1',
  network_id: 'n-1',
  label: null,
  display_name: 'Router',
  current_ip: '192.168.1.1',
  mac: 'a0:b1:c2:d3:e4:f5',
  mac_randomized: false,
  vendor: 'Acme',
  names: ['router.lan'],
  services: ['http', 'dns'],
  first_seen: '2026-12-05T09:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  seen_by: ['neighbor_cache', 'arp'],
  status: 'active',
  fingerprint: null,
  ...over,
});

describe('DevicesTable', () => {
  it('shows the randomized pill and seen-by method chips', () => {
    render(
      <MemoryRouter>
        <DevicesTable
          devices={[
            device({}),
            device({
              id: 'd-2',
              display_name: 'Phone',
              mac: 'da:a1:19:00:11:22',
              mac_randomized: true,
              vendor: null,
              services: [],
              seen_by: ['mdns', 'icmp', 'passive'],
            }),
          ]}
        />
      </MemoryRouter>,
    );
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).queryByText('randomized')).not.toBeInTheDocument();
    expect(within(rows[1]!).getByText('randomized')).toHaveClass('tag');

    expect(within(rows[0]!).getByText('Neighbour cache')).toHaveClass('chip', 'chip-observe');
    expect(within(rows[0]!).getByText('ARP')).toHaveClass('chip-discover');
    expect(within(rows[1]!).getByText('mDNS')).toHaveAttribute('data-method', 'mdns');
    expect(within(rows[1]!).getByText('ICMP')).toHaveClass('chip-probe');
    // Phase 7 passive sightings.
    expect(within(rows[1]!).getByText('Heard passively')).toHaveClass('chip', 'chip-observe');
    expect(within(rows[1]!).getByText('Heard passively')).toHaveAttribute('data-method', 'passive');

    expect(within(rows[0]!).getByTestId('services-count')).toHaveTextContent('2');
    expect(within(rows[1]!).getByRole('link', { name: 'Phone' })).toHaveAttribute('href', '/devices/d-2');
  });
});

const fp = (over: Partial<Fingerprint>): Fingerprint => ({
  class: 'printer',
  confidence: 0.82,
  distribution: [
    { class: 'printer', p: 0.82 },
    { class: 'computer', p: 0.1 },
  ],
  vendor: 'Brother',
  os_family: 'embedded',
  evidence: [{ rule: 'port.9100.printer', reason: 'Port 9100 (raw printing) is open', supports: 'printer', weight: 12 }],
  algorithm: 'nb-1',
  ...over,
});

describe('device class', () => {
  it('labels known classes and the honest unknown best guess', () => {
    expect(fingerprintText(fp({}))).toBe('Printer');
    expect(
      fingerprintText(
        fp({ class: 'unknown', confidence: 0.42, distribution: [{ class: 'tv', p: 0.42 }, { class: 'unknown', p: 0.3 }] }),
      ),
    ).toBe('Unknown (best guess: TV, 42%)');
    expect(fingerprintText(fp({ class: 'unknown', distribution: [] }))).toBe('Unknown');
    expect(fingerprintText(null)).toBe('Unknown');
  });

  it('class filter: unknown also matches devices not identified yet', () => {
    expect(matchesClass(device({ fingerprint: null }), 'unknown')).toBe(true);
    expect(matchesClass(device({ fingerprint: fp({}) }), 'printer')).toBe(true);
    expect(matchesClass(device({ fingerprint: fp({}) }), 'tv')).toBe(false);
    expect(matchesClass(device({ fingerprint: null }), '')).toBe(true);
  });

  it('table shows class label, confidence, vendor and unknown', () => {
    render(
      <MemoryRouter>
        <DevicesTable
          devices={[
            device({ fingerprint: fp({}) }),
            device({
              id: 'd-2',
              vendor: null,
              fingerprint: fp({ class: 'unknown', confidence: 0.4, distribution: [{ class: 'phone', p: 0.4 }], vendor: null }),
            }),
            device({ id: 'd-3', vendor: null, fingerprint: null }),
          ]}
        />
      </MemoryRouter>,
    );
    const rows = screen.getAllByRole('row').slice(1);
    expect(within(rows[0]!).getByTestId('device-class')).toHaveTextContent('Printer · 82%');
    expect(within(rows[0]!).getByTestId('vendor')).toHaveTextContent('Acme');
    expect(within(rows[1]!).getByTestId('device-class')).toHaveTextContent('Unknown (best guess: Phone, 40%)');
    expect(within(rows[1]!).getByTestId('vendor')).toHaveTextContent('vendor unknown');
    expect(within(rows[2]!).getByTestId('device-class')).toHaveTextContent('Unknown (not identified yet)');
  });

  it('identification section shows distribution bars, OS family and rule evidence', () => {
    render(
      <MemoryRouter>
        <IdentificationSection fingerprint={fp({})} />
      </MemoryRouter>,
    );
    expect(screen.getAllByTestId('dist-row')).toHaveLength(2);
    expect(screen.getByText('embedded')).toBeInTheDocument();
    expect(screen.getByText('Port 9100 (raw printing) is open')).toBeInTheDocument();
    expect(screen.getByText('×12')).toBeInTheDocument();
  });
});

describe('device helpers', () => {
  const ident = (kind: string, confidence: number): Identifier => ({
    kind,
    value: 'x',
    first_seen: '2026-12-05T09:00:00Z',
    last_seen: '2026-12-05T10:00:00Z',
    confidence,
  });

  it('badges mac/ip as observed and weaker links as inferred', () => {
    expect(identifierStatus(ident('mac', 0.8))).toBe('observed');
    expect(identifierStatus(ident('ip', 1))).toBe('observed');
    expect(identifierStatus(ident('mdns_name', 0.7))).toBe('inferred');
    expect(identifierStatus(ident('hostname', 1))).toBe('observed');
  });

  it('builds the device list query string', () => {
    expect(devicesPath({})).toBe('/devices');
    expect(devicesPath({ network_id: 'n 1', q: ' tv ' })).toBe('/devices?network_id=n+1&q=tv');
  });
});
