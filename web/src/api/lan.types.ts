// Mirrors crates/nc-model/src/lan.rs (GET /lan). Snake_case; DateTime → ISO string; tuples → JSON arrays.
import type { Epistemic } from './types';

export interface ServiceUse {
  service_type: string;
  label: string;
  category: string;
  first_seen: string;
  last_seen: string;
  windows: number;
}

export interface ActivityProfile {
  /** [hour start ISO, packets] */
  hourly: [string, number][];
  patterns: string[];
  last_heard: string;
}

export interface DeviceInsight {
  device_id: string | null;
  mac: string;
  ipv4: string | null;
  ipv6: string[];
  names: string[];
  model: string | null;
  friendly_name: string | null;
  manufacturer: string | null;
  os_hints: string[];
  offers: ServiceUse[];
  seeks: ServiceUse[];
  multicast_groups: string[];
  roles: string[];
  ecosystems: string[];
  personal: boolean;
  activity: ActivityProfile | null;
  packets: number;
  first_heard: string;
  last_heard: string;
  epistemic: Epistemic;
  evidence: string[];
}

export interface ServiceLink {
  from: string;
  to: string;
  service_type: string;
  label: string;
  count: number;
  last_seen: string;
  confidence: number;
  epistemic: Epistemic;
}

export interface Ecosystem {
  name: string;
  members: string[];
  hubs: string[];
  evidence: string[];
}

export interface CatalogueEntry {
  service_type: string;
  label: string;
  category: string;
  sensitive: boolean;
  offered_by: number;
  sought_by: number;
}

export type ChatterLevel = 'ok' | 'busy' | 'storm';

export interface ChatterHealth {
  packets_per_s: number;
  bytes_per_s: number;
  /** [mac, share 0..1] */
  top_talkers: [string, number][];
  level: ChatterLevel | string;
  notes: string[];
}

export interface LanInsight {
  network_id: string;
  at: string;
  since: string;
  windows: number;
  devices: DeviceInsight[];
  links: ServiceLink[];
  ecosystems: Ecosystem[];
  catalogue: CatalogueEntry[];
  health: ChatterHealth;
  personal_activity: boolean;
  notes: string[];
}
