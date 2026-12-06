import type { CalibrationBin, ExperimentManifest, ExperimentResult, ExperimentSummary, MetricValue } from '../../api/types';
import { LAB_DISCLAIMER } from './lab';

export function manifest(over: Partial<ExperimentManifest> = {}): ExperimentManifest {
  return {
    name: 'NAT calibration sweep',
    kind: 'nat_calibration',
    seed: 42,
    start: '2026-01-01T00:00:00Z',
    replicates: 20,
    generator: { scenarios: ['single_nat', 'cgnat_rfc1918'] },
    visibility: { jitter: ['wired', 'wifi_busy'] },
    ...over,
  };
}

export function metric(over: Partial<MetricValue> = {}): MetricValue {
  return { name: 'accuracy', value: 0.91234, ci_low: 0.88, ci_high: 0.94, n: 400, params: {}, ...over };
}

export const BINS: CalibrationBin[] = [
  { lower: 0.5, upper: 0.6, count: 40, mean_confidence: 0.55, accuracy: 0.5 },
  { lower: 0.6, upper: 0.7, count: 80, mean_confidence: 0.65, accuracy: 0.62 },
  { lower: 0.7, upper: 0.8, count: 120, mean_confidence: 0.75, accuracy: 0.74 },
  { lower: 0.8, upper: 0.9, count: 160, mean_confidence: 0.86, accuracy: 0.8 },
];

export function result(over: Partial<ExperimentResult> = {}): ExperimentResult {
  return {
    id: 'exp-1',
    manifest: manifest(),
    manifest_hash: 'a'.repeat(64),
    output_hash: '0123456789abcdef'.repeat(4),
    status: 'completed',
    started_at: '2026-12-05T10:00:00Z',
    finished_at: '2026-12-05T10:02:00Z',
    algorithms: { 'nat-tiers': '0.2.0' },
    metrics: [
      metric(),
      metric({ name: 'ece', value: 0.0432, ci_low: null, ci_high: null }),
      metric({ name: 'accuracy', value: 0.8, params: { scenario: 'cgnat_rfc1918', jitter: 'wifi_busy' }, n: 20 }),
    ],
    calibration: BINS,
    tables: [{ title: 'Confusion matrix', columns: ['truth', 'single_nat', 'cgnat'], rows: [['single_nat', '18', '2']] }],
    notes: ['Visibility sweep included.', 'Re-run of exp-0: output_hash matched.'],
    error: null,
    disclaimer: LAB_DISCLAIMER,
    ...over,
  };
}

export function summary(over: Partial<ExperimentSummary> = {}): ExperimentSummary {
  return {
    id: 'exp-1',
    name: 'NAT calibration sweep',
    kind: 'nat_calibration',
    seed: 42,
    status: 'completed',
    started_at: '2026-12-05T10:00:00Z',
    finished_at: '2026-12-05T10:02:00Z',
    output_hash: '0123456789abcdef'.repeat(4),
    headline: [metric(), metric({ name: 'ece', value: 0.0432 })],
    ...over,
  };
}
