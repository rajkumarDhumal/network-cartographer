import type { CalibrationBin, ExperimentKind, ExperimentManifest, MetricValue } from '../../api/types';

/** Mirrors `LAB_DISCLAIMER` in crates/nc-model/src/lab.rs; used when the server sends none. */
export const LAB_DISCLAIMER =
  'Synthetic results: success on generated networks does not demonstrate real-world reconstruction. Only validation on real networks with ground truth (owner inventories, LLDP, switch tables) does.';

const KIND_LABELS: Record<ExperimentKind, string> = {
  nat_calibration: 'NAT calibration',
  fingerprint: 'Device fingerprinting',
  discovery: 'Discovery',
  graph_validation: 'Graph validation',
  presence: 'Presence & device count',
  medium: 'Wired vs wireless',
  identity: 'Identity linking',
  topology_inference: 'Topology hypotheses & EIG',
  change_detection: 'Change detection',
  forecast: 'Forecast skill',
};

/** Plain label for a kind; unknown kinds fall back to the raw value. */
export function kindLabel(kind: string): string {
  return (KIND_LABELS as Record<string, string>)[kind] ?? kind;
}

/** Metric value with 3 decimals; non-finite → "—". */
export function formatMetric(v: number | null | undefined): string {
  return typeof v === 'number' && Number.isFinite(v) ? v.toFixed(3) : '—';
}

export function formatCi(m: MetricValue): string | null {
  if (m.ci_low === null || m.ci_high === null) return null;
  return `${formatMetric(m.ci_low)} – ${formatMetric(m.ci_high)}`;
}

/** First 12 characters of a hash, or "—". */
export function shortHash(h: string | null | undefined): string {
  return h ? h.slice(0, 12) : '—';
}

export interface MetricGroup {
  key: string;
  params: [string, string][];
  metrics: MetricValue[];
}

/** Groups metrics by their sweep cell (params), keeping first-seen order. */
export function groupMetrics(metrics: MetricValue[]): MetricGroup[] {
  const groups = new Map<string, MetricGroup>();
  for (const m of metrics) {
    const params = Object.entries(m.params ?? {}).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const key = JSON.stringify(params);
    let g = groups.get(key);
    if (!g) {
      g = { key, params, metrics: [] };
      groups.set(key, g);
    }
    g.metrics.push(m);
  }
  return [...groups.values()];
}

/** The `ece` metric for the whole experiment (no params preferred), if any. */
export function findEce(metrics: MetricValue[]): MetricValue | null {
  const eces = metrics.filter((m) => m.name.toLowerCase() === 'ece');
  return eces.find((m) => Object.keys(m.params ?? {}).length === 0) ?? eces[0] ?? null;
}

const KINDS = Object.keys(KIND_LABELS);

export type ManifestParse = { ok: true; manifest: ExperimentManifest } | { ok: false; error: string };

function isObject(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v);
}

/**
 * Client-side check of an edited manifest before POST: valid JSON with the manifest's fields and
 * types. The server still validates the kind-specific contents (400 `bad-manifest`).
 */
export function parseManifest(text: string): ManifestParse {
  let v: unknown;
  try {
    v = JSON.parse(text);
  } catch (e) {
    return { ok: false, error: `Not valid JSON: ${e instanceof Error ? e.message : String(e)}` };
  }
  if (!isObject(v)) return { ok: false, error: 'The manifest must be a JSON object.' };
  if (typeof v.name !== 'string' || v.name.trim() === '') return { ok: false, error: '"name" must be a non-empty string.' };
  if (typeof v.kind !== 'string' || !KINDS.includes(v.kind))
    return { ok: false, error: `"kind" must be one of ${KINDS.join(', ')}.` };
  if (typeof v.seed !== 'number' || !Number.isSafeInteger(v.seed) || v.seed < 0)
    return { ok: false, error: '"seed" must be a non-negative integer.' };
  if (typeof v.start !== 'string' || Number.isNaN(Date.parse(v.start)))
    return { ok: false, error: '"start" must be an RFC 3339 date-time.' };
  if (typeof v.replicates !== 'number' || !Number.isInteger(v.replicates) || v.replicates < 1)
    return { ok: false, error: '"replicates" must be a positive integer.' };
  if (!isObject(v.generator)) return { ok: false, error: '"generator" must be a JSON object.' };
  if (!isObject(v.visibility)) return { ok: false, error: '"visibility" must be a JSON object.' };
  return { ok: true, manifest: v as unknown as ExperimentManifest };
}

// ---------- reliability diagram geometry ----------

export const DIAGRAM = { size: 300, margin: { left: 48, right: 12, top: 12, bottom: 42 } } as const;
const R_MIN = 4;
const R_MAX = 12;

export function plotWidth(): number {
  return DIAGRAM.size - DIAGRAM.margin.left - DIAGRAM.margin.right;
}

export function plotHeight(): number {
  return DIAGRAM.size - DIAGRAM.margin.top - DIAGRAM.margin.bottom;
}

const clamp01 = (v: number) => (Number.isFinite(v) ? Math.min(1, Math.max(0, v)) : 0);

export function xOf(v: number): number {
  return DIAGRAM.margin.left + clamp01(v) * plotWidth();
}

export function yOf(v: number): number {
  return DIAGRAM.margin.top + (1 - clamp01(v)) * plotHeight();
}

/** Dot radius by count (area ∝ count), at least 4 px so small bins stay visible. */
export function binRadius(count: number, maxCount: number): number {
  if (maxCount <= 0 || count <= 0) return R_MIN;
  return R_MIN + (R_MAX - R_MIN) * Math.sqrt(count / maxCount);
}

export function binLabel(b: CalibrationBin): string {
  return `Bin ${b.lower.toFixed(2)}–${b.upper.toFixed(2)}: mean confidence ${formatMetric(b.mean_confidence)}, observed accuracy ${formatMetric(b.accuracy)}, n = ${b.count}`;
}
