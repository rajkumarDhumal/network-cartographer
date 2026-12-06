import { fireEvent, render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ConfigChange, Connection, Neighbor } from '../../api/types';
import { ConfigTimeline, sortChanges } from './ConfigTimeline';
import { ConnectionsTable } from './ConnectionsTable';
import { NEIGHBORS_NOTE, NeighborsTable } from './NeighborsTable';

describe('NeighborsTable', () => {
  const neighbors: Neighbor[] = [
    { ip: '192.168.1.1', mac: 'a0:b1:c2:d3:e4:f5', mac_randomized: false, state: 'reachable', last_seen: '2026-12-05T10:00:00Z' },
    { ip: '192.168.1.42', mac: 'da:a1:19:00:11:22', mac_randomized: true, state: 'stale', last_seen: '2026-12-05T09:58:00Z' },
  ];

  it('marks randomized MACs with a pill and shows the inventory caveat', () => {
    render(<NeighborsTable neighbors={neighbors} />);
    const rows = screen.getAllByRole('row').slice(1); // skip header
    expect(rows).toHaveLength(2);
    expect(within(rows[0]!).queryByText('randomized')).not.toBeInTheDocument();
    expect(within(rows[1]!).getByText('randomized')).toHaveClass('tag');
    expect(within(rows[1]!).getByText('da:a1:19:00:11:22')).toBeInTheDocument();
    expect(screen.getByText(NEIGHBORS_NOTE)).toBeInTheDocument();
  });
});

describe('ConfigTimeline', () => {
  const changes: ConfigChange[] = [
    { at: '2026-12-05T10:00:00Z', kind: 'interface_up', summary: 'Wi-Fi up' },
    { at: '2026-12-05T10:05:00Z', kind: 'ssid_changed', summary: 'SSID HomeNet → Cafe' },
    { at: '2026-12-05T10:02:00Z', kind: 'address_changed', summary: 'IPv4 192.168.1.23 → 10.0.0.7' },
  ];

  it('sorts changes newest first', () => {
    expect(sortChanges(changes).map((c) => c.kind)).toEqual([
      'ssid_changed',
      'address_changed',
      'interface_up',
    ]);
  });

  it('renders the timeline newest first with readable kind labels', () => {
    render(<ConfigTimeline changes={changes} />);
    const items = within(screen.getByRole('list')).getAllByRole('listitem');
    expect(items.map((li) => li.querySelector('.timeline-summary')?.textContent)).toEqual([
      'SSID HomeNet → Cafe',
      'IPv4 192.168.1.23 → 10.0.0.7',
      'Wi-Fi up',
    ]);
    expect(within(items[0]!).getByText('SSID changed')).toBeInTheDocument();
  });

  it('says so when there are no changes', () => {
    render(<ConfigTimeline changes={[]} />);
    expect(screen.getByText(/No configuration changes/)).toBeInTheDocument();
  });
});

describe('ConnectionsTable', () => {
  const conns: Connection[] = [
    { proto: 'tcp', local: '192.168.1.23:50000', remote: '140.82.112.3:443', state: 'established', pid: 100, process: 'firefox.exe' },
    { proto: 'udp', local: '0.0.0.0:5353', remote: null, state: null, pid: 200, process: 'svchost.exe' },
  ];

  it('filters by process or remote', () => {
    render(<ConnectionsTable connections={conns} />);
    expect(screen.getByText("Your own computer's connections only.")).toBeInTheDocument();
    const filter = screen.getByLabelText('Filter');
    fireEvent.change(filter, { target: { value: 'svchost' } });
    expect(screen.getAllByRole('row')).toHaveLength(2);
    expect(screen.getByText('svchost.exe')).toBeInTheDocument();
    fireEvent.change(filter, { target: { value: '140.82' } });
    expect(screen.getByText('firefox.exe')).toBeInTheDocument();
    expect(screen.queryByText('svchost.exe')).not.toBeInTheDocument();
  });
});
