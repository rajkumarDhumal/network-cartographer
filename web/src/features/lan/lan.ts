import type { CatalogueEntry, DeviceInsight, LanInsight } from '../../api/lan.types';
import { redactHw } from '../intelligence/intelligence';

export { redactHw };

export const HOUR_OPTIONS: { hours: number; label: string }[] = [
  { hours: 1, label: '1 h' },
  { hours: 6, label: '6 h' },
  { hours: 24, label: '24 h' },
  { hours: 168, label: '7 d' },
];

export function deviceName(d: DeviceInsight): string {
  return d.friendly_name ?? d.names[0] ?? d.model ?? redactHw(d.mac);
}

/** Name for a MAC referenced by links / ecosystems / talkers. */
export function nameFor(insight: LanInsight, mac: string): string {
  const d = insight.devices.find((x) => x.mac === mac);
  return d ? deviceName(d) : redactHw(mac);
}

export function sensitiveTypes(catalogue: CatalogueEntry[]): Set<string> {
  return new Set(catalogue.filter((c) => c.sensitive).map((c) => c.service_type));
}

export function hasSensitive(d: DeviceInsight, sensitive: Set<string>): boolean {
  return d.offers.some((o) => sensitive.has(o.service_type));
}

export interface LanFilters {
  role: string;
  ecosystem: string;
  sensitiveOnly: boolean;
  personal: 'all' | 'personal' | 'other';
  search: string;
}

export const NO_FILTERS: LanFilters = { role: '', ecosystem: '', sensitiveOnly: false, personal: 'all', search: '' };

export function filterDevices(devices: DeviceInsight[], f: LanFilters, sensitive: Set<string>): DeviceInsight[] {
  const q = f.search.trim().toLowerCase();
  return devices.filter((d) => {
    if (f.role && !d.roles.includes(f.role)) return false;
    if (f.ecosystem && !d.ecosystems.includes(f.ecosystem)) return false;
    if (f.sensitiveOnly && !hasSensitive(d, sensitive)) return false;
    if (f.personal === 'personal' && !d.personal) return false;
    if (f.personal === 'other' && d.personal) return false;
    if (q) {
      const hay = [deviceName(d), ...d.names, d.model ?? '', d.friendly_name ?? '', d.manufacturer ?? ''].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
}

export function unique(xs: string[]): string[] {
  return [...new Set(xs)].sort();
}

export function pct(x: number): string {
  return `${Math.round(x * 100)}%`;
}

export function levelTag(level: string): string {
  return level === 'ok' ? 'tag-ok' : level === 'storm' ? 'tag-bad' : 'tag-warn';
}
