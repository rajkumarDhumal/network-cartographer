// Pure, plain-language mappings for the Infrastructure screen (plan §6 M5).
import type { AddrClass, AsnInfo, Interception, NatVerdict } from '../../api/types';

export const NAT_VERDICT_TEXT: Record<NatVerdict, string> = {
  no_nat: 'Your device has a public address',
  single_nat: 'One NAT (your router)',
  double_nat: 'Two NAT layers (e.g. ISP modem + your router)',
  cgnat: 'Carrier-grade NAT: your ISP shares a public IP among many customers',
  inconclusive: 'Inconclusive: the evidence does not settle how many NAT layers there are',
};

/** Short consequence note for verdicts that limit inbound connections; null otherwise. */
export const NAT_CONSEQUENCE: Partial<Record<NatVerdict, string>> = {
  cgnat:
    'Consequence: port forwarding on your router will not make services reachable from the internet; ' +
    'hosting servers and some online games or peer-to-peer apps may not work. Ask your ISP for a public IPv4 address, or use IPv6.',
  double_nat:
    'Consequence: port forwarding has to be set up on both devices (or put one in bridge mode); ' +
    'hosting and some online games may not work until then.',
};

export function natVerdictText(v: NatVerdict | string): string {
  return NAT_VERDICT_TEXT[v as NatVerdict] ?? `Unrecognised verdict (${v})`;
}

export type ConfidenceTier = 'very high' | 'high' | 'medium' | 'low';

/** ≥ 0.95 very high, ≥ 0.85 high, ≥ 0.6 medium, else low. */
export function confidenceTier(c: number): ConfidenceTier {
  if (c >= 0.95) return 'very high';
  if (c >= 0.85) return 'high';
  if (c >= 0.6) return 'medium';
  return 'low';
}

export const ADDR_CLASS_LABEL: Record<AddrClass, string> = {
  private: 'private',
  cgnat: 'CGNAT (100.64/10)',
  benchmark: 'benchmark (198.18/15)',
  link_local: 'link-local',
  loopback: 'loopback',
  public: 'public',
};

export const ADDR_CLASS_DESCRIPTION: Record<AddrClass, string> = {
  private: 'Private (RFC 1918 / ULA) address: inside a home or ISP network.',
  cgnat: 'Shared address space (RFC 6598) used by carrier-grade NAT.',
  benchmark: 'Benchmarking range (RFC 2544), sometimes used inside ISP networks.',
  link_local: 'Link-local address: only valid on one link.',
  loopback: 'Loopback address.',
  public: 'Publicly routable address.',
};

export const NO_REPLY = '* (no reply)';

/** "min / avg ms", or null when the hop did not answer. */
export function rttSummary(rtts: number[]): { min: number; avg: number } | null {
  const xs = rtts.filter((x) => Number.isFinite(x));
  if (xs.length === 0) return null;
  return { min: Math.min(...xs), avg: xs.reduce((a, b) => a + b, 0) / xs.length };
}

export function formatMs(ms: number): string {
  return ms < 10 ? ms.toFixed(1) : String(Math.round(ms));
}

export function formatAsn(a: AsnInfo): string {
  return `AS${a.asn} ${a.name}${a.country ? ` (${a.country})` : ''}`;
}

export interface InterceptionMessage {
  icon: string;
  label: string;
  explanation: string;
  tone: 'ok' | 'warn' | 'info';
}

export const INTERCEPTION_MESSAGE: Record<Interception, InterceptionMessage> = {
  none: {
    icon: '✓',
    label: 'No interception detected',
    explanation: 'Queries sent to a public resolver were answered by that resolver.',
    tone: 'ok',
  },
  suspected: {
    icon: '⚠',
    label: 'DNS interception suspected',
    explanation:
      'Queries sent to 8.8.8.8 appear to be answered by another resolver — your network may redirect DNS.',
    tone: 'warn',
  },
  unknown: {
    icon: '?',
    label: 'Interception unknown',
    explanation: 'The check could not be completed, so DNS redirection can be neither confirmed nor ruled out.',
    tone: 'info',
  },
};

export function interceptionMessage(i: Interception | string): InterceptionMessage {
  return INTERCEPTION_MESSAGE[i as Interception] ?? INTERCEPTION_MESSAGE.unknown;
}

/** Human-readable progress phase ("public_ip" → "public ip"). */
export function phaseLabel(phase: string | null): string {
  if (!phase) return 'starting';
  return phase.replace(/[_.-]+/g, ' ');
}
