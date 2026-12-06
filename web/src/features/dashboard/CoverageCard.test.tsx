import { screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { CoverageReport, FindingList } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { CoverageCard } from './CoverageCard';
import { FindingsSummaryCard } from './FindingsSummaryCard';

const report: CoverageReport = {
  network_id: 'net-1',
  at: '2026-12-05T10:00:00Z',
  items: [
    { area: 'local_subnet', status: 'visible', reason: 'Active discovery found 6 hosts; the AP reports 6 stations.', improve: null },
    {
      area: 'other_clients_unicast',
      status: 'hidden',
      reason: 'Wi-Fi does not deliver other clients’ traffic to this computer.',
      improve: 'connect by cable to a mirror port',
    },
    { area: 'announcements', status: 'partial', reason: 'Only one device answered mDNS.', improve: null },
    { area: 'router_wan_view', status: 'unknown', reason: 'The router did not answer UPnP.', improve: 'enable UPnP status' },
  ],
};

afterEach(() => vi.unstubAllGlobals());

describe('CoverageCard', () => {
  it('lists each area with a status dot, the reason and an improve hint', async () => {
    mockFetch((_m, p) => (p === '/coverage?network_id=net-1' ? jsonResponse(report) : undefined));
    renderWithProviders(<CoverageCard networkId="net-1" />);
    const items = await screen.findAllByTestId('coverage-item');
    expect(items).toHaveLength(4);
    expect(items.map((i) => i.getAttribute('data-status'))).toEqual(['visible', 'hidden', 'partial', 'unknown']);
    expect(items[0]).toHaveTextContent('Local subnet');
    expect(items[1]).toHaveTextContent("Other clients' traffic");
    expect(items[1]).toHaveTextContent('To improve: connect by cable to a mirror port');
    expect(screen.getByRole('img', { name: 'hidden from here' })).toHaveClass('cov-dot', 'cov-hidden');
    expect(screen.getByRole('img', { name: 'unknown' })).toHaveClass('cov-unknown');
    expect(screen.getAllByTestId('coverage-improve')).toHaveLength(2);
  });

  it('404 → not assessed yet', async () => {
    mockFetch(() => jsonResponse({ type: 'about:blank', title: 'Not found', status: 404, code: 'not-found' }, 404));
    renderWithProviders(<CoverageCard networkId="net-1" />);
    expect(await screen.findByText(/Coverage not assessed yet/)).toBeInTheDocument();
  });
});

describe('FindingsSummaryCard', () => {
  it('shows open counts by severity and links to /security', async () => {
    const list: FindingList = { items: [], counts: { high: 2, medium: 1, low: 0, info: 4 } };
    mockFetch((_m, p) => (p === '/findings?network_id=net-1' ? jsonResponse(list) : undefined));
    renderWithProviders(<FindingsSummaryCard networkId="net-1" />);
    expect(await screen.findByTestId('count-high')).toHaveTextContent('2 High');
    expect(screen.getByTestId('count-info')).toHaveTextContent('4 Info');
    expect(screen.getByRole('link', { name: 'Open Security' })).toHaveAttribute('href', '/security');
  });
});
