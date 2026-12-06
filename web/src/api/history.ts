import { useQuery, type QueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ChangeList, PredictionReport, SeriesList, SessionDiff, TimeSeries } from './types';

const enc = encodeURIComponent;

export const historyKeys = {
  all: ['history'] as const,
  seriesList: (networkId: string) => ['history', 'series-list', networkId] as const,
  series: (networkId: string, key: string, hours: number) => ['history', 'series', networkId, key, hours] as const,
  changesAll: ['history', 'changes'] as const,
  changes: (networkId: string, hours: number) => ['history', 'changes', networkId, hours] as const,
  compare: (a: string, b: string) => ['history', 'compare', a, b] as const,
  predictionsAll: ['history', 'predictions'] as const,
  predictions: (networkId: string) => ['history', 'predictions', networkId] as const,
};

/** Periods offered by the History page (backend accepts 1–2160 hours). */
export const HISTORY_PERIODS: { hours: number; label: string }[] = [
  { hours: 6, label: '6 hours' },
  { hours: 24, label: '24 hours' },
  { hours: 24 * 7, label: '7 days' },
  { hours: 24 * 30, label: '30 days' },
];

/** Bucket size per period, keeping a chart to a few hundred points. */
export function resolutionFor(hours: number): number {
  if (hours <= 6) return 60;
  if (hours <= 24) return 300;
  if (hours <= 24 * 7) return 1800;
  return 3 * 3600;
}

export function seriesListPath(networkId: string): string {
  return `/timeseries/series?network_id=${enc(networkId)}`;
}

export function seriesPath(networkId: string, key: string, hours: number): string {
  return `/timeseries?network_id=${enc(networkId)}&key=${enc(key)}&hours=${hours}&resolution_s=${resolutionFor(hours)}`;
}

export function changesPath(networkId: string, hours: number): string {
  return `/changes?network_id=${enc(networkId)}&hours=${hours}`;
}

export function comparePath(a: string, b: string): string {
  return `/history/compare?a=${enc(a)}&b=${enc(b)}`;
}

export function predictionsPath(networkId: string): string {
  return `/predictions?network_id=${enc(networkId)}`;
}

/** GET /timeseries/series — the series stored for a network. */
export function useSeriesList(networkId: string | undefined) {
  return useQuery({
    queryKey: historyKeys.seriesList(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<SeriesList>(seriesListPath(networkId ?? ''), { signal }),
    enabled: networkId !== undefined,
  });
}

/** GET /timeseries — rollups + seasonal baseline; 404 for an unknown key. */
export function useSeries(networkId: string | undefined, key: string | undefined, hours: number) {
  return useQuery({
    queryKey: historyKeys.series(networkId ?? '', key ?? '', hours),
    queryFn: ({ signal }) => apiFetch<TimeSeries>(seriesPath(networkId ?? '', key ?? '', hours), { signal }),
    enabled: networkId !== undefined && key !== undefined,
    placeholderData: (prev) => prev,
  });
}

/** GET /changes — detected changes (alerted and suppressed) and today's alert budget. */
export function useChanges(networkId: string | undefined, hours: number) {
  return useQuery({
    queryKey: historyKeys.changes(networkId ?? '', hours),
    queryFn: ({ signal }) => apiFetch<ChangeList>(changesPath(networkId ?? '', hours), { signal }),
    enabled: networkId !== undefined,
    placeholderData: (prev) => prev,
  });
}

/** GET /history/compare?a=&b= — what changed between two sessions. */
export function useSessionCompare(a: string | undefined, b: string | undefined) {
  return useQuery({
    queryKey: historyKeys.compare(a ?? '', b ?? ''),
    queryFn: ({ signal }) => apiFetch<SessionDiff>(comparePath(a ?? '', b ?? ''), { signal }),
    enabled: a !== undefined && b !== undefined && a !== b,
  });
}

/** GET /predictions — structural + temporal predictions and the track record. */
export function usePredictions(networkId: string | undefined) {
  return useQuery({
    queryKey: historyKeys.predictions(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<PredictionReport>(predictionsPath(networkId ?? ''), { signal }),
    enabled: networkId !== undefined,
  });
}

/** SSE `change.detected`: refetch change lists (and series, whose markers come from them). */
export function applyChangeDetected(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: historyKeys.changesAll });
}

/** SSE `prediction.scored`: refetch prediction reports. */
export function applyPredictionScored(qc: QueryClient) {
  void qc.invalidateQueries({ queryKey: historyKeys.predictionsAll });
}
