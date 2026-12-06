import type { AuthorizationRequest } from '../../api/types';

export const ATTESTATION_TEXT = "I own this network or have the owner's permission to scan it.";
export const DEFAULT_RATE_PPS = 50;
export const MAX_RATE_PPS = 200;
export const DEFAULT_EXPIRY_HOURS = 24;
export const EXPIRY_OPTIONS = [1, 4, 24, 72, 168] as const;

export interface AuthorizationFormValues {
  tier: 'discover' | 'probe';
  /** Comma/space/newline separated CIDRs. */
  scope: string;
  rate: string;
  expiryHours: number;
  attested: boolean;
  note: string;
}

export type AuthorizationFormErrors = Partial<Record<'scope' | 'rate' | 'attested', string>>;

export function splitCidrs(scope: string): string[] {
  return scope
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

const IPV4_CIDR = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/;

/** IPv4 "a.b.c.d/n" (octets 0–255, n 0–32) or a loosely checked IPv6 "x::/n" (n 0–128). */
export function isValidCidr(s: string): boolean {
  const m = IPV4_CIDR.exec(s);
  if (m) {
    const octets = m.slice(1, 5).map(Number);
    const prefix = Number(m[5]);
    return octets.every((o) => o >= 0 && o <= 255) && prefix >= 0 && prefix <= 32;
  }
  const v6 = /^([0-9a-fA-F:]+)\/(\d{1,3})$/.exec(s);
  if (v6 && v6[1]!.includes(':')) {
    const prefix = Number(v6[2]);
    const groups = v6[1]!.split('::');
    return prefix <= 128 && groups.length <= 2 && v6[1]!.split(':').every((g) => g.length <= 4);
  }
  return false;
}

export function validateAuthorizationForm(v: AuthorizationFormValues): AuthorizationFormErrors {
  const errors: AuthorizationFormErrors = {};
  const cidrs = splitCidrs(v.scope);
  if (cidrs.length === 0) {
    errors.scope = 'Enter at least one CIDR, e.g. 192.168.1.0/24.';
  } else {
    const bad = cidrs.filter((c) => !isValidCidr(c));
    if (bad.length) errors.scope = `Not a valid CIDR: ${bad.join(', ')} (expected e.g. 192.168.1.0/24).`;
  }
  const rate = Number(v.rate);
  if (v.rate.trim() === '' || !Number.isInteger(rate) || rate < 1 || rate > MAX_RATE_PPS) {
    errors.rate = `Rate limit must be a whole number from 1 to ${MAX_RATE_PPS} probes/s.`;
  }
  if (!v.attested) errors.attested = 'You must confirm that you may scan this network.';
  return errors;
}

export function buildStatement(note: string): string {
  const n = note.trim();
  return n ? `${ATTESTATION_TEXT} ${n}` : ATTESTATION_TEXT;
}

export function toRequest(v: AuthorizationFormValues): AuthorizationRequest {
  return {
    tier: v.tier,
    scope_cidrs: splitCidrs(v.scope),
    rate_limit_pps: Number(v.rate),
    statement: buildStatement(v.note),
    expires_in_hours: v.expiryHours,
  };
}
