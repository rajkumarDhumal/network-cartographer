import type { WifiBand } from '../../api/types';
import type { CoverageVerdict, SurveyAnalysis, SurveyMode, SurveySpot } from '../../api/survey.types';
import { bandLabel } from '../wifi/wifi';

export { redactHw } from '../intelligence/intelligence';

export const MODE_LABEL: Record<SurveyMode, string> = {
  room_labels: 'Room labels',
  grid_sketch: 'Grid sketch',
  continuous_walk: 'Continuous walk',
};

export const MODE_HELP: Record<SurveyMode, string> = {
  room_labels: 'Stand in each room and press Record here.',
  grid_sketch: 'Click the grid where you stand, then Record. Gives a heatmap.',
  continuous_walk: 'Walk normally; short readings are taken back-to-back and you tap which room you are in.',
};

export const VERDICT_LABEL: Record<CoverageVerdict, string> = { good: 'Good', usable: 'Usable', weak: 'Weak', dead: 'Dead' };
export const VERDICT_COLOR: Record<CoverageVerdict, string> = {
  good: '#2e9e5b',
  usable: '#c9a227',
  weak: '#e07b2a',
  dead: '#c23b3b',
};

export const DEFAULT_SECONDS = 8;
export const WALK_SECONDS = 3;
export const WALK_PINGS = 2;
/** Pause between back-to-back continuous-walk spots (ms). */
export const WALK_GAP_MS = 300;
export const DEFAULT_GRID_W = 20;
export const DEFAULT_GRID_H = 15;

export const TIPS = [
  'Hold the laptop as you normally use it.',
  'Stand still while measuring.',
  'Take 2–4 spots per room.',
];

export const fmtNum = (v: number | null | undefined, digits = 0, unit = ''): string =>
  v === null || v === undefined ? '—' : `${v.toFixed(digits)}${unit}`;

export const fmtBand = (b: WifiBand | null | undefined): string => (b ? bandLabel(b) : '—');

/** Red (weak) → green (strong) for an RSSI in dBm. */
export function rssiColor(rssi: number): string {
  const t = Math.max(0, Math.min(1, (rssi + 90) / 40));
  return `hsl(${Math.round(t * 120)}, 65%, 48%)`;
}

/** Distinct foreign (neighbouring) BSS keys heard across spots — only ever shown as a count. */
export function neighbourCount(spots: SurveySpot[]): number {
  const keys = new Set<string>();
  for (const s of spots) for (const h of s.heard) if (!h.own) keys.add(h.key);
  return keys.size;
}

export function roomNames(a: SurveyAnalysis | undefined): string[] {
  const names = new Set<string>();
  a?.survey.rooms.forEach((r) => names.add(r.name));
  a?.spots.forEach((s) => s.room && names.add(s.room));
  return [...names];
}

export function gridDims(a: { grid_w: number | null; grid_h: number | null }): { w: number; h: number } {
  return { w: a.grid_w ?? DEFAULT_GRID_W, h: a.grid_h ?? DEFAULT_GRID_H };
}


/** Normalised rectangle (positive w/h) from two drag corners, snapped to whole units and clamped to the grid. */
export function rectFromDrag(
  a: { x: number; y: number },
  b: { x: number; y: number },
  gw: number,
  gh: number,
): { x: number; y: number; w: number; h: number } {
  const cl = (v: number, m: number) => Math.max(0, Math.min(m, Math.round(v)));
  const x1 = cl(Math.min(a.x, b.x), gw);
  const x2 = cl(Math.max(a.x, b.x), gw);
  const y1 = cl(Math.min(a.y, b.y), gh);
  const y2 = cl(Math.max(a.y, b.y), gh);
  return { x: x1, y: y1, w: x2 - x1, h: y2 - y1 };
}
