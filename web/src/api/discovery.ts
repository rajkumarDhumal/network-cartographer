import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
  type QueryClient,
} from '@tanstack/react-query';
import { apiFetch } from './client';
import { tierCovers } from './networks';
import { ApiProblem } from './problem';
import type {
  DiscoveryRun,
  DiscoveryStatus,
  JobProgressEvent,
  ProbeMethod,
  StopResult,
  Tier,
  VisibilityProfile,
} from './types';

const enc = encodeURIComponent;

/** Poll interval for jobs believed to be running (fallback to SSE `job.progress`). */
export const JOB_POLL_MS = 2_000;

// ---------- probe methods ----------

export const METHOD_TIER: Record<ProbeMethod, Tier> = {
  neighbor_cache: 'observe',
  arp: 'discover',
  mdns: 'discover',
  ssdp: 'discover',
  wsd: 'discover',
  nbns: 'discover',
  icmp: 'probe',
  tcp: 'probe',
  // Passive capture sends nothing.
  passive: 'observe',
};

export const METHOD_LABEL: Record<ProbeMethod, string> = {
  neighbor_cache: 'Neighbour cache',
  arp: 'ARP',
  mdns: 'mDNS',
  ssdp: 'SSDP',
  wsd: 'WS-Discovery',
  nbns: 'NetBIOS',
  icmp: 'ICMP',
  tcp: 'TCP',
  passive: 'Heard passively',
};

export interface MethodGroup {
  id: string;
  label: string;
  tier: Tier;
  methods: ProbeMethod[];
  description: string;
}

export const METHOD_GROUPS: MethodGroup[] = [
  {
    id: 'passive',
    label: 'Neighbour cache',
    tier: 'observe',
    methods: ['neighbor_cache'],
    description: "Re-reads this computer's neighbour cache. Sends nothing.",
  },
  {
    id: 'multicast',
    label: 'Multicast queries',
    tier: 'discover',
    methods: ['mdns', 'ssdp', 'wsd', 'nbns'],
    description: 'Asks devices to announce themselves (mDNS, SSDP, WS-Discovery, NetBIOS).',
  },
  {
    id: 'arp',
    label: 'ARP sweep',
    tier: 'discover',
    methods: ['arp'],
    description: 'Rate-limited ARP sweep of the authorized subnet.',
  },
  {
    id: 'probe',
    label: 'ICMP/TCP probes',
    tier: 'probe',
    methods: ['icmp', 'tcp'],
    description: 'Pings hosts in scope and tries a small list of common TCP ports.',
  },
];

export function methodAllowed(method: ProbeMethod, sessionTier: Tier): boolean {
  return tierCovers(sessionTier, METHOD_TIER[method]);
}

// ---------- tracked jobs (client-side store in the query cache) ----------

export interface TrackedJob {
  job_id: string;
  session_id: string | null;
  status: DiscoveryStatus;
  probes_sent: number;
  hosts_found: number;
  /** Last phase from `job.progress`; null when unknown or finished. */
  phase: string | null;
  /** Latest full record (from POST, GET /jobs/{id} or `discovery.finished`). */
  run: DiscoveryRun | null;
  /** Local ms since epoch of the last update. */
  updated_at: number;
}

export type TrackedJobs = Record<string, TrackedJob>;

export const jobKeys = {
  tracked: ['jobs', 'tracked'] as const,
  byIdPrefix: ['jobs', 'by-id'] as const,
  byId: (id: string) => ['jobs', 'by-id', id] as const,
};

export const discoveryKeys = {
  visibility: (sessionId: string) => ['sessions', 'by-id', sessionId, 'visibility'] as const,
};

/** Merges a `job.progress` event. A late progress event never resurrects a finished job. */
export function applyJobProgress(jobs: TrackedJobs, ev: JobProgressEvent, now = Date.now()): TrackedJobs {
  const prev = jobs[ev.job_id];
  if (prev && prev.status !== 'running') return jobs;
  return {
    ...jobs,
    [ev.job_id]: {
      job_id: ev.job_id,
      session_id: prev?.session_id ?? null,
      status: 'running',
      probes_sent: ev.probes_sent,
      hosts_found: ev.hosts_found,
      phase: ev.phase,
      run: prev?.run ?? null,
      updated_at: now,
    },
  };
}

/** Merges a full DiscoveryRun. Finished states are terminal: a stale "running" poll is ignored. */
export function applyJobRun(jobs: TrackedJobs, run: DiscoveryRun, now = Date.now()): TrackedJobs {
  const prev = jobs[run.job_id];
  if (prev && prev.status !== 'running' && run.status === 'running') return jobs;
  const running = run.status === 'running';
  return {
    ...jobs,
    [run.job_id]: {
      job_id: run.job_id,
      session_id: run.session_id,
      status: run.status,
      // While running, SSE progress may be ahead of a polled record.
      probes_sent: running ? Math.max(run.probes_sent, prev?.probes_sent ?? 0) : run.probes_sent,
      hosts_found: running ? Math.max(run.hosts_found, prev?.hosts_found ?? 0) : run.hosts_found,
      phase: running ? (prev?.phase ?? null) : null,
      run,
      updated_at: now,
    },
  };
}

export function runningJobs(jobs: TrackedJobs): TrackedJob[] {
  return Object.values(jobs).filter((j) => j.status === 'running');
}

/** The kill switch is shown whenever any known job is running. */
export function shouldShowKillSwitch(jobs: TrackedJobs): boolean {
  return runningJobs(jobs).length > 0;
}

/** Most recent job of a session (by start time, else last update). */
export function latestJobForSession(jobs: TrackedJobs, sessionId: string): TrackedJob | null {
  const key = (j: TrackedJob) => (j.run ? Date.parse(j.run.started_at) : 0) || j.updated_at;
  let best: TrackedJob | null = null;
  for (const j of Object.values(jobs)) {
    if (j.session_id !== sessionId) continue;
    if (!best || key(j) > key(best)) best = j;
  }
  return best;
}

export function updateTrackedJobs(qc: QueryClient, fn: (jobs: TrackedJobs) => TrackedJobs): void {
  qc.setQueryData<TrackedJobs>(jobKeys.tracked, (prev) => fn(prev ?? {}));
}

function removeTrackedJob(qc: QueryClient, id: string): void {
  updateTrackedJobs(qc, (jobs) => {
    if (!(id in jobs)) return jobs;
    const next = { ...jobs };
    delete next[id];
    return next;
  });
}

export function useTrackedJobs(): TrackedJobs {
  return useQuery<TrackedJobs>({
    queryKey: jobKeys.tracked,
    queryFn: () => ({}),
    initialData: {},
    enabled: false,
    staleTime: Infinity,
    gcTime: Infinity,
  }).data;
}

// The latest job id survives reloads so a job started before a reload still shows the kill switch.
const LATEST_JOB_KEY = 'nc.latestJobId';

export function rememberLatestJob(id: string): void {
  try {
    localStorage.setItem(LATEST_JOB_KEY, id);
  } catch {
    /* storage unavailable */
  }
}

function readLatestJob(): string | null {
  try {
    return localStorage.getItem(LATEST_JOB_KEY);
  } catch {
    return null;
  }
}

function forgetLatestJob(id: string): void {
  try {
    if (localStorage.getItem(LATEST_JOB_KEY) === id) localStorage.removeItem(LATEST_JOB_KEY);
  } catch {
    /* storage unavailable */
  }
}

/** GET /jobs/{id}, merged into the tracked store; 404 drops the job. */
async function fetchJob(qc: QueryClient, id: string, signal?: AbortSignal): Promise<DiscoveryRun | null> {
  try {
    const run = await apiFetch<DiscoveryRun>(`/jobs/${enc(id)}`, { signal });
    updateTrackedJobs(qc, (jobs) => applyJobRun(jobs, run));
    return run;
  } catch (err) {
    if (err instanceof ApiProblem && err.status === 404) {
      removeTrackedJob(qc, id);
      forgetLatestJob(id);
      return null;
    }
    throw err;
  }
}

/**
 * Keeps the tracked store honest without SSE: checks the last remembered job once on mount,
 * then polls every running job until it finishes. Mount once (the kill switch does).
 */
export function useJobPolling(): void {
  const qc = useQueryClient();
  const jobs = useTrackedJobs();
  const running = runningJobs(jobs).map((j) => j.job_id);
  const seed = readLatestJob();
  const seedId = seed && !(seed in jobs) ? seed : null;

  useQueries({
    queries: [
      ...(seedId
        ? [
            {
              queryKey: jobKeys.byId(seedId),
              queryFn: ({ signal }: { signal: AbortSignal }) => fetchJob(qc, seedId, signal),
              retry: false,
            },
          ]
        : []),
      ...running.map((id) => ({
        queryKey: jobKeys.byId(id),
        queryFn: ({ signal }: { signal: AbortSignal }) => fetchJob(qc, id, signal),
        refetchInterval: JOB_POLL_MS,
        refetchIntervalInBackground: true,
        staleTime: 0,
      })),
    ],
  });
}

// ---------- mutations & queries ----------

/** POST /sessions/{id}/discovery. `methods` undefined = every method the session tier allows. */
export function useStartDiscovery(sessionId: string) {
  const qc = useQueryClient();
  return useMutation<DiscoveryRun, ApiProblem, ProbeMethod[] | undefined>({
    mutationFn: (methods) =>
      apiFetch<DiscoveryRun>(`/sessions/${enc(sessionId)}/discovery`, {
        method: 'POST',
        body: JSON.stringify(methods ? { methods } : {}),
      }),
    onSuccess: (run) => {
      updateTrackedJobs(qc, (jobs) => applyJobRun(jobs, run));
      rememberLatestJob(run.job_id);
    },
  });
}

/** KILL SWITCH: POST /discovery/stop, then re-check every tracked job right away. */
export function useStopAllDiscovery() {
  const qc = useQueryClient();
  return useMutation<StopResult, ApiProblem, void>({
    mutationFn: () => apiFetch<StopResult>('/discovery/stop', { method: 'POST' }),
    onSettled: () => void qc.invalidateQueries({ queryKey: jobKeys.byIdPrefix }),
  });
}

/** GET /sessions/{id}/visibility; 404 (no discovery yet) → null. */
export function useVisibility(sessionId: string) {
  return useQuery({
    queryKey: discoveryKeys.visibility(sessionId),
    queryFn: async ({ signal }) => {
      try {
        return await apiFetch<VisibilityProfile>(`/sessions/${enc(sessionId)}/visibility`, { signal });
      } catch (err) {
        if (err instanceof ApiProblem && err.status === 404) return null;
        throw err;
      }
    },
  });
}
