import { afterEach, describe, expect, it, vi } from 'vitest';
import { dnsPath, formatBytes, throttle, trafficPath } from '../../api/traffic';
import { flow } from './fixtures';
import { protocolLabel, protocolRows, sortFlows } from './traffic';

afterEach(() => vi.useRealTimers());

describe('traffic helpers', () => {
  it('formats bytes', () => {
    expect(formatBytes(0)).toBe('0 B');
    expect(formatBytes(1536)).toBe('1.5 KB');
    expect(formatBytes(5 * 1024 * 1024)).toBe('5 MB');
  });

  it('builds paths; empty search omits q', () => {
    expect(trafficPath('n 1', 15)).toBe('/traffic?network_id=n%201&minutes=15');
    expect(dnsPath('n1', 60, '  ')).toBe('/traffic/dns?network_id=n1&minutes=60');
    expect(dnsPath('n1', 60, ' git hub ')).toBe('/traffic/dns?network_id=n1&minutes=60&q=git+hub');
  });

  it('protocol rows sorted by bytes with relative widths', () => {
    const rows = protocolRows({
      arp: { packets: 10, bytes: 600 },
      'ipv4/tcp': { packets: 100, bytes: 6000 },
      empty: { packets: 0, bytes: 0 },
    });
    expect(rows.map((r) => [r.protocol, r.width])).toEqual([
      ['ipv4/tcp', 100],
      ['arp', 10],
      ['empty', 1],
    ]);
    expect(protocolRows({})).toEqual([]);
    expect(protocolLabel('ipv6/udp')).toBe('IPv6/UDP');
    expect(protocolLabel('eapol')).toBe('EAPOL');
  });

  it('sorts flows by total bytes', () => {
    const a = flow({ bytes_in: 1, bytes_out: 1 });
    const b = flow({ bytes_in: 100, bytes_out: 0 });
    expect(sortFlows([a, b], 'desc')).toEqual([b, a]);
    expect(sortFlows([b, a], 'asc')).toEqual([a, b]);
  });

  it('throttle: leading call, then at most one trailing call per interval', () => {
    vi.useFakeTimers();
    const fn = vi.fn();
    const t = throttle(fn, 10_000);
    t();
    expect(fn).toHaveBeenCalledTimes(1);
    t();
    t();
    t();
    expect(fn).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(9_999);
    expect(fn).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(1);
    expect(fn).toHaveBeenCalledTimes(2);
    vi.advanceTimersByTime(60_000);
    expect(fn).toHaveBeenCalledTimes(2);
    t.cancel();
  });
});
