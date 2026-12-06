export interface NavRoute {
  path: string;
  label: string;
  /** Phase in which the screen gets real content (plan §17). Undefined = available now. */
  phase?: number;
  summary: string;
}

/** Screens from plan §12, in nav order. */
export const ROUTES: NavRoute[] = [
  { path: '/', label: 'Dashboard', summary: 'Current network, capabilities and health.' },
  { path: '/sessions', label: 'Sessions', summary: 'Observation sessions: connection, configuration changes, neighbours and own connections.' },
  { path: '/map', label: 'Network Map', summary: 'Logical map with hierarchical and force layouts, confidence filtering and evidence drawer.' },
  { path: '/devices', label: 'Devices', summary: 'Device table, identifiers timeline, profiles and identity decisions.' },
  { path: '/infrastructure', label: 'Infrastructure', summary: 'Upstream path, NAT/CGNAT tier, resolvers, ASN/ISP and traceroutes.' },
  { path: '/wifi', label: 'Wi-Fi',summary: 'BSS table, channel occupancy, physical-AP grouping and recommendations.' },
  { path: '/traffic', label: 'Traffic', summary: 'Passive capture: own traffic per app and destination, protocols, DNS and the broadcast census.' },
  { path: '/lan', label: 'Local services', summary: 'Passive picture of devices, services, ecosystems and chatter, built only from broadcast announcements.' },
  { path: '/presence', label: 'Presence', summary: 'Devices present, joins and leaves on your access point, and household internet load.' },
  { path: '/intelligence', label: 'Intelligence', summary: 'Topology hypotheses, recommended next measurements, wired vs wireless and identity links.' },
  { path: '/enterprise', label: 'Enterprise map', summary: 'Enterprise-scale L3 map: subnets, routers, site tree, graph and what-if (needs Probe-tier authorization).' },
  { path: '/survey', label: 'Walk survey', summary: 'Walk the home with this laptop, record Wi-Fi readings per room and see inferred coverage verdicts and a zone map.' },
  { path: '/security', label: 'Security',summary: 'Defensive findings with severity, evidence and remediation.' },
  { path: '/history', label: 'History', summary: 'Session comparison, change timeline and prediction scoreboard.' },
  { path: '/lab', label: 'Research Lab', summary: 'Synthetic experiments, ground truth vs reconstruction, metrics.' },
  { path: '/settings', label: 'Settings', summary: 'Authorizations, privacy, data sources and capability setup guides.' },
];
