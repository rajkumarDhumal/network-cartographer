import type {
  BroadcastCensus,
  CaptureStatus,
  DnsObservation,
  FlowRecord,
  Reconciliation,
  TrafficSummary,
} from '../../api/types';

export const captureStatus = (over: Partial<CaptureStatus> = {}): CaptureStatus => ({
  npcap_installed: true,
  npcap_version: 'Npcap 1.80',
  consent: true,
  running: false,
  interface: null,
  started_at: null,
  packets: 0,
  bytes: 0,
  dropped: 0,
  windows_flushed: 0,
  window_s: 10,
  error: null,
  ...over,
});

export const flow = (over: Partial<FlowRecord> = {}): FlowRecord => ({
  proto: 'tcp',
  local: '192.168.1.10:50000',
  remote: '142.250.1.1:443',
  first: '2026-12-05T09:00:00Z',
  last: '2026-12-05T09:05:00Z',
  packets_out: 10,
  packets_in: 20,
  bytes_out: 1_000,
  bytes_in: 20_000,
  syn_seen: true,
  fin_or_rst_seen: false,
  app: 'https',
  pid: 1234,
  process: 'chrome.exe',
  ...over,
});

/** Deliberately free of digits so tests can assert the unknown band shows no numbers. */
export const UNKNOWN_NOTE =
  "Other devices' private traffic is not delivered to a Wi-Fi client, so it is unknown from this vantage point.";

export const trafficSummary = (over: Partial<TrafficSummary> = {}): TrafficSummary => ({
  network_id: 'net-1',
  start: '2026-12-05T09:00:00Z',
  end: '2026-12-05T10:00:00Z',
  windows: 360,
  totals: {
    all: { packets: 5_300, bytes: 4_300_000 },
    own_unicast: { packets: 5_000, bytes: 4_194_304 },
    broadcast_multicast: { packets: 300, bytes: 30_720 },
    other_unicast: { packets: 0, bytes: 0 },
    by_protocol: {
      'ipv4/tcp': { packets: 4_000, bytes: 4_000_000 },
      'ipv4/udp': { packets: 1_000, bytes: 200_000 },
      arp: { packets: 300, bytes: 18_000 },
    },
  },
  apps: [
    {
      process: 'chrome.exe',
      pids: [1234, 1240],
      flows: 12,
      bytes_out: 100_000,
      bytes_in: 3_000_000,
      top_remotes: ['142.250.1.1', '151.101.1.1'],
    },
    { process: '(unknown)', pids: [], flows: 2, bytes_out: 500, bytes_in: 800, top_remotes: ['8.8.8.8'] },
  ],
  remotes: [
    {
      ip: '142.250.1.1',
      bytes_out: 50_000,
      bytes_in: 2_000_000,
      flows: 6,
      asn: 'AS15169 GOOGLE - Google LLC',
      country: 'US',
      names: ['www.google.com'],
    },
    { ip: '10.0.0.5', bytes_out: 10, bytes_in: 10, flows: 1, asn: null, country: null, names: [] },
  ],
  flows: [
    flow({ remote: '151.101.1.1:443', bytes_out: 100, bytes_in: 200 }),
    flow(),
    flow({ remote: '8.8.8.8:53', proto: 'udp', app: 'dns', pid: null, process: null, bytes_out: 80, bytes_in: 120 }),
  ],
  unknown_band_note: UNKNOWN_NOTE,
  ...over,
});

export const dnsObservation = (over: Partial<DnsObservation> = {}): DnsObservation => ({
  at: '2026-12-05T09:59:00Z',
  client: '192.168.1.10',
  server: '192.168.1.1',
  qname: 'www.example.com',
  qtype: 'A',
  rcode: 'NOERROR',
  answers: ['93.184.216.34'],
  latency_ms: 12.5,
  ...over,
});

export const census: BroadcastCensus = {
  start: '2026-12-05T09:00:00Z',
  end: '2026-12-05T10:00:00Z',
  senders: [
    {
      mac: 'aa:bb:cc:00:00:02',
      ip: '192.168.1.20',
      protocols: ['mdns', 'arp'],
      packets: 42,
      first: '2026-12-05T09:01:00Z',
      last: '2026-12-05T09:58:00Z',
      names: ['Living-Room-TV.local'],
    },
    {
      mac: 'aa:bb:cc:00:00:03',
      ip: null,
      protocols: ['dhcp'],
      packets: 3,
      first: '2026-12-05T09:10:00Z',
      last: '2026-12-05T09:10:05Z',
      names: [],
    },
  ],
  arp_intents: [
    { sender_ip: '192.168.1.20', sender_mac: 'aa:bb:cc:00:00:02', target_ip: '192.168.1.1', count: 7 },
  ],
};

export const reconciliation = (over: Partial<Reconciliation> = {}): Reconciliation => ({
  at: '2026-12-05T10:00:00Z',
  os_connections: 40,
  matched: 39,
  coverage_pct: 97.5,
  unmatched_examples: ['192.168.1.10:51000 → 20.1.2.3:443'],
  note: 'Connections idle for the whole period produce no packets and cannot match.',
  ...over,
});
