// Device class labels and the honest "unknown" text (plan M3, ADR 0006).
import type { DeviceClass, DeviceSummary, Fingerprint } from '../../api/types';

export const CLASS_LABEL: Record<DeviceClass, string> = {
  router: 'Router',
  access_point: 'Access point',
  computer: 'Computer',
  phone: 'Phone',
  tablet: 'Tablet',
  printer: 'Printer',
  tv: 'TV',
  media_streamer: 'Media streamer',
  smart_speaker: 'Smart speaker',
  camera: 'Camera',
  nas: 'NAS / storage',
  game_console: 'Game console',
  iot_device: 'IoT device',
  server: 'Server',
  unknown: 'Unknown',
};

export const CLASS_ICON: Record<DeviceClass, string> = {
  router: '🛜',
  access_point: '📡',
  computer: '💻',
  phone: '📱',
  tablet: '📱',
  printer: '🖨️',
  tv: '📺',
  media_streamer: '📺',
  smart_speaker: '🔊',
  camera: '📷',
  nas: '🗄️',
  game_console: '🎮',
  iot_device: '🔌',
  server: '🖥️',
  unknown: '❔',
};

export const DEVICE_CLASSES = Object.keys(CLASS_LABEL) as DeviceClass[];

export function classLabel(c: DeviceClass | string): string {
  return CLASS_LABEL[c as DeviceClass] ?? c.replace(/_/g, ' ');
}

export function classIcon(c: DeviceClass | string): string {
  return CLASS_ICON[c as DeviceClass] ?? CLASS_ICON.unknown;
}

function pct(p: number): string {
  return `${Math.round(p * 100)}%`;
}

/**
 * Human text for a fingerprint:
 * - known class → "Printer";
 * - unknown with a distribution → "Unknown (best guess: Printer, 42%)";
 * - unknown without one, or no fingerprint → "Unknown".
 */
export function fingerprintText(fp: Fingerprint | null): string {
  if (!fp) return 'Unknown';
  if (fp.class !== 'unknown') return classLabel(fp.class);
  const best = fp.distribution.find((d) => d.class !== 'unknown') ?? fp.distribution[0];
  if (!best) return 'Unknown';
  return `Unknown (best guess: ${classLabel(best.class)}, ${pct(best.p)})`;
}

/** Filter value: a class; `unknown` also matches devices not classified yet. */
export function matchesClass(d: DeviceSummary, filter: DeviceClass | ''): boolean {
  if (filter === '') return true;
  const c = d.fingerprint?.class ?? 'unknown';
  return c === filter;
}
