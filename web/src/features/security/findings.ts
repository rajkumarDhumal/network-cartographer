// Pure, plain-language mappings for security findings and service checks (plan §6 M12).
import type { Finding, FindingCategory, FindingStatusFilter, ServiceCheck, Severity } from '../../api/types';

/** Display order: most important first. */
export const SEVERITY_ORDER: Severity[] = ['high', 'medium', 'low', 'info'];

export const SEVERITY_LABEL: Record<Severity, string> = {
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info',
};

export const CATEGORY_LABEL: Record<FindingCategory, string> = {
  new_device: 'New device',
  exposed_service: 'Exposed service',
  certificate: 'Certificate',
  weak_wifi: 'Weak Wi-Fi security',
  evil_twin: 'Possible look-alike network',
  upnp: 'UPnP',
  dns_interception: 'DNS interception',
  arp_spoof: 'Possible ARP spoofing',
  rogue_dhcp: 'Unexpected DHCP server',
  rogue_router_advert: 'Unexpected IPv6 router',
};

export function categoryLabel(c: FindingCategory | string): string {
  return CATEGORY_LABEL[c as FindingCategory] ?? c.replace(/_/g, ' ');
}

export const STATUS_FILTERS: { value: FindingStatusFilter; label: string }[] = [
  { value: 'active', label: 'Active' },
  { value: 'acknowledged', label: 'Acknowledged' },
  { value: 'resolved', label: 'Resolved' },
  { value: 'all', label: 'All' },
];

export interface SeverityGroup {
  severity: Severity;
  items: Finding[];
}

/** Groups findings by severity (high → info), newest `last_seen` first inside a group; empty groups dropped. */
export function groupBySeverity(findings: Finding[]): SeverityGroup[] {
  return SEVERITY_ORDER.map((severity) => ({
    severity,
    items: findings
      .filter((f) => f.severity === severity)
      .sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen)),
  })).filter((g) => g.items.length > 0);
}

export const READ_ONLY_NOTE =
  'Checks are read-only: they look at what services present (banners, page titles, certificates, SMB dialects) and never try passwords.';

const PHASE_TEXT: Record<string, string> = {
  services: 'Checking services',
  tls: 'Reading certificates',
  rules: 'Evaluating findings',
  fingerprint: 'Identifying devices',
};

export function securityPhaseLabel(phase: string | null): string {
  if (!phase) return 'Starting';
  return PHASE_TEXT[phase] ?? phase.replace(/[_.-]+/g, ' ');
}

/** Whole days from `now` until `iso` (negative = already past). */
export function daysUntil(iso: string, now = Date.now()): number | null {
  const t = Date.parse(iso);
  if (!Number.isFinite(t)) return null;
  return Math.floor((t - now) / 86_400_000);
}

export function expiryText(days: number | null): string {
  if (days === null) return 'unknown';
  if (days < 0) return `expired ${-days} day${days === -1 ? '' : 's'} ago`;
  if (days === 0) return 'expires today';
  return `${days} day${days === 1 ? '' : 's'} left`;
}

/** "yes" / "no" / "—" for the SMBv1 column. */
export function smb1Text(c: ServiceCheck): 'yes' | 'no' | '—' {
  if (c.smb1_accepted === null) return '—';
  return c.smb1_accepted ? 'yes' : 'no';
}

/** Most informative presentation line of a service: HTTP title/server, else banner. */
export function serviceDetail(c: ServiceCheck): string | null {
  const parts: string[] = [];
  if (c.http_status !== null) parts.push(`HTTP ${c.http_status}`);
  if (c.http_title) parts.push(`“${c.http_title}”`);
  if (c.http_server) parts.push(c.http_server);
  if (c.http_auth_required) parts.push('login required');
  if (parts.length === 0 && c.banner) parts.push(c.banner);
  return parts.length ? parts.join(' · ') : null;
}
