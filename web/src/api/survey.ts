import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { RecordSpot, StartSurvey, SurveyAnalysis, SurveyList, SurveySpot, WalkSurvey } from './survey.types';

export const surveyKeys = {
  all: ['surveys'] as const,
  list: (n: string) => ['surveys', 'list', n] as const,
  one: (n: string, id: string) => ['surveys', 'one', n, id] as const,
};

function qs(networkId: string | undefined): string {
  return networkId ? `?network_id=${encodeURIComponent(networkId)}` : '';
}

export function useSurveys(networkId: string | undefined) {
  return useQuery({
    queryKey: surveyKeys.list(networkId ?? ''),
    queryFn: ({ signal }) => apiFetch<SurveyList>(`/surveys${qs(networkId)}`, { signal }),
    enabled: networkId !== undefined,
  });
}

/** GET /surveys/{id} — analysis recomputed on each GET; 404 if unknown. */
export function useSurvey(networkId: string | undefined, id: string | null) {
  return useQuery({
    queryKey: surveyKeys.one(networkId ?? '', id ?? ''),
    queryFn: ({ signal }) => apiFetch<SurveyAnalysis>(`/surveys/${encodeURIComponent(id!)}${qs(networkId)}`, { signal }),
    enabled: networkId !== undefined && id !== null,
    staleTime: 0,
  });
}

export function useStartSurvey(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<WalkSurvey, ApiProblem, StartSurvey>({
    mutationFn: (body) => apiFetch<WalkSurvey>(`/surveys${qs(networkId)}`, { method: 'POST', body: JSON.stringify(body) }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: surveyKeys.all }),
  });
}

/** POST /surveys/{id}/spots — blocks for `seconds`. 409 busy, 503 Wi-Fi unavailable. */
export function useRecordSpot(networkId: string | undefined, id: string | null) {
  const qc = useQueryClient();
  return useMutation<SurveySpot, ApiProblem, RecordSpot>({
    mutationFn: (body) =>
      apiFetch<SurveySpot>(`/surveys/${encodeURIComponent(id!)}/spots${qs(networkId)}`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: surveyKeys.one(networkId ?? '', id ?? '') }),
  });
}

export function useDeleteSpot(networkId: string | undefined, id: string | null) {
  const qc = useQueryClient();
  return useMutation<void, ApiProblem, string>({
    mutationFn: (spotId) =>
      apiFetch<void>(`/surveys/${encodeURIComponent(id!)}/spots/${encodeURIComponent(spotId)}${qs(networkId)}`, {
        method: 'DELETE',
      }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: surveyKeys.one(networkId ?? '', id ?? '') }),
  });
}

export function useFinishSurvey(networkId: string | undefined) {
  const qc = useQueryClient();
  return useMutation<WalkSurvey, ApiProblem, string>({
    mutationFn: (id) =>
      apiFetch<WalkSurvey>(`/surveys/${encodeURIComponent(id)}/finish${qs(networkId)}`, { method: 'POST' }),
    onSuccess: () => void qc.invalidateQueries({ queryKey: surveyKeys.all }),
  });
}
