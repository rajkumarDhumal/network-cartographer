// Pure, plain-language mappings for the Wi-Fi screen (plan §6 M11).
import type { BssEntry, SecurityMode, WifiBand, WifiReport } from '../../api/types';

export const BAND_LABEL: Record<WifiBand, string> = {
  '2.4ghz': '2.4 GHz',
  '5ghz': '5 GHz',
  '6ghz': '6 GHz',
  unknown: 'unknown band',
};

export function bandLabel(b: WifiBand | string): string {
  return BAND_LABEL[b as WifiBand] ?? b;
}

export const SECURITY_LABEL: Record<SecurityMode, string> = {
  open: 'Open (no encryption)',
  owe: 'Enhanced Open (OWE)',
  wep: 'WEP',
  wpa: 'WPA (original)',
  wpa2_personal: 'WPA2-Personal',
  wpa2_enterprise: 'WPA2-Enterprise',
  wpa3_transition: 'WPA3/WPA2 transition',
  wpa3_personal: 'WPA3-Personal',
  wpa3_enterprise: 'WPA3-Enterprise',
  unknown: 'Unknown',
};

export function securityLabel(s: SecurityMode | string): string {
  return SECURITY_LABEL[s as SecurityMode] ?? s;
}

/**
 * Why a BSS's security is weak, or null if it is not: open, WEP, WPA (original) or a TKIP cipher.
 * OWE (Enhanced Open) is encrypted and is not flagged.
 */
export function weakSecurityReason(e: Pick<BssEntry, 'security' | 'ciphers'>): string | null {
  switch (e.security) {
    case 'open':
      return 'Open network: traffic is not encrypted over the air.';
    case 'wep':
      return 'WEP can be broken in minutes; switch to WPA2 or WPA3.';
    case 'wpa':
      return 'Original WPA is outdated; switch to WPA2 or WPA3.';
    default:
      break;
  }
  if (e.ciphers.some((c) => c.toLowerCase() === 'tkip')) {
    return 'TKIP cipher allowed: outdated; use AES (CCMP) only.';
  }
  return null;
}

export function weakSecurityKind(e: Pick<BssEntry, 'security' | 'ciphers'>): string | null {
  if (e.security === 'open' || e.security === 'wep' || e.security === 'wpa') return e.security === 'wpa' ? 'WPA' : e.security.toUpperCase();
  if (e.ciphers.some((c) => c.toLowerCase() === 'tkip')) return 'TKIP';
  return null;
}

export const HIDDEN_SSID = '(hidden)';

export function ssidText(ssid: string | null): string {
  return ssid === null || ssid === '' ? HIDDEN_SSID : ssid;
}

/** The BSS the observer is associated with, if any. */
export function connectedEntry(report: WifiReport): BssEntry | null {
  const s = report.survey;
  return (
    s.entries.find((e) => e.connected) ??
    (s.connected_bssid ? s.entries.find((e) => e.bssid.toLowerCase() === s.connected_bssid!.toLowerCase()) : undefined) ??
    null
  );
}

/** Strongest first. */
export function sortEntries(entries: BssEntry[]): BssEntry[] {
  return [...entries].sort((a, b) => Number(b.connected) - Number(a.connected) || b.rssi_dbm - a.rssi_dbm);
}

/** Plain-language signal strength. */
export function signalText(rssi: number): string {
  if (rssi >= -55) return 'excellent';
  if (rssi >= -67) return 'good';
  if (rssi >= -75) return 'fair';
  return 'weak';
}

/** Bar width in percent for a channel score relative to the worst score (lower score = shorter bar = better). */
export function scoreWidth(score: number, maxScore: number): number {
  if (!Number.isFinite(score) || maxScore <= 0) return 0;
  return Math.max(2, Math.min(100, (score / maxScore) * 100));
}
