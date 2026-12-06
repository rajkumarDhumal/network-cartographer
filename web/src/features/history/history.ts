import type { ChangeDirection, ChangeEvent, Detector, Session } from '../../api/types';
import { redactHw } from '../intelligence/intelligence';
import { TIER_LABEL } from '../sessions/format';

/** Why a change was stored but not alerted, in plain words. */
export const SUPPRESSION_LABEL: Record<string, string> = {
  roaming: 'you moved between access points',
  own_traffic: "this computer's own transfer",
  budget: 'daily alert budget used',
  warmup: 'learning baseline',
};

export function suppressionLabel(reason: string): string {
  return SUPPRESSION_LABEL[reason] ?? reason.replace(/_/g, ' ');
}

export const DETECTOR_LABEL: Record<Detector, string> = {
  cusum: 'CUSUM',
  bocpd: 'Bayesian change point',
  beta_binomial: 'Beta-binomial',
  appearance: 'Appearance',
};

export function detectorLabel(d: string): string {
  return (DETECTOR_LABEL as Record<string, string>)[d] ?? d;
}

export const DIRECTION: Record<ChangeDirection, { arrow: string; label: string }> = {
  up: { arrow: '↑', label: 'rose' },
  down: { arrow: '↓', label: 'fell' },
  appeared: { arrow: '+', label: 'appeared' },
  disappeared: { arrow: '−', label: 'disappeared' },
};

export function direction(d: string): { arrow: string; label: string } {
  return (DIRECTION as Record<string, { arrow: string; label: string }>)[d] ?? { arrow: '•', label: d };
}

/** Number with up to 2 significant decimals and a unit ("12.5 ms", "40 %"). */
export function formatValue(v: number | null | undefined, unit = ''): string {
  if (typeof v !== 'number' || !Number.isFinite(v)) return '—';
  const abs = Math.abs(v);
  const digits = abs >= 100 ? 0 : abs >= 10 ? 1 : 2;
  const s = v.toLocaleString(undefined, { maximumFractionDigits: digits });
  return unit ? `${s} ${unit}` : s;
}

export function formatPct(p: number | null | undefined): string {
  return typeof p === 'number' && Number.isFinite(p) ? `${Math.round(p * 100)}%` : '—';
}

/** Newest first by change time. */
export function sortChanges(events: ChangeEvent[]): ChangeEvent[] {
  return [...events].sort((a, b) => new Date(b.at).getTime() - new Date(a.at).getTime());
}

/** Option label for a session: start time and tier (ids are opaque). */
export function sessionLabel(s: Session): string {
  const when = new Date(s.started_at);
  const at = Number.isNaN(when.getTime()) ? s.started_at : when.toLocaleString();
  return `${at} · ${TIER_LABEL[s.tier] ?? s.tier}${s.ended_at === null ? ' (active)' : ''}`;
}

/** Free text from the server with any hardware address cut to its vendor prefix. */
export function safe(text: string | null | undefined): string {
  return text ? redactHw(text) : '';
}
