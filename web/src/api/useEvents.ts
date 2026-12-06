import {
  createContext,
  createElement,
  useCallback,
  useContext,
  useEffect,
  useMemo,
  useRef,
  useState,
  type ReactNode,
} from 'react';
import { useQueryClient } from '@tanstack/react-query';
import { eventsUrl } from './auth';
import { queryKeys } from './client';
import { deviceKeys } from './devices';
import { markGraphChanged } from './graph';
import {
  applyJobProgress,
  applyJobRun,
  discoveryKeys,
  jobKeys,
  rememberLatestJob,
  updateTrackedJobs,
} from './discovery';
import {
  applyInfraFinished,
  applyInfraProgress,
  infraKeys,
  setInfraRun,
} from './infrastructure';
import { invalidateCoverage } from './coverage';
import {
  applyFindingsChanged,
  applySecurityFinished,
  applySecurityProgress,
} from './security';
import { applySessionUpdate, sessionKeys } from './sessions';
import { applyAsnDownloaded, applyOuiDownloaded } from './settings';
import { applyWifiScanned } from './wifi';
import { applyDataDeleted } from './privacy';
import { applyCaptureStatus, invalidateTraffic, throttle, TRAFFIC_INVALIDATE_MS } from './traffic';
import { applyLabFinished, applyLabProgress, labFinishedNotice } from './lab';
import { applyMonitorStatus, invalidatePresence, presenceKeys, PRESENCE_INVALIDATE_MS } from './presence';
import { applyChangeDetected, applyPredictionScored } from './history';
import { applyEnterpriseFinished, applyEnterpriseProgress } from './enterprise';
import type { EnterpriseFinishedEvent, EnterpriseProgressEvent } from './enterprise.types';
import { applyInferenceFinished, applyInferenceProgress, inferenceFinishedNotice } from './inference';
import type {
  ChangeEvent,
  InferenceFinishedEvent,
  InferenceProgressEvent,
  LabFinishedEvent,
  LabProgressEvent,
  MonitorStatus,
  CaptureStatus,
  AsnDownloadedEvent,
  FindingsChangedEvent,
  OuiDownloadedEvent,
  SecurityFinishedEvent,
  SecurityProgressEvent,
  WifiReport,
  Capabilities,
  InfraProgressEvent,
  UpstreamReport,
  DeviceUpdatedEvent,
  DiscoveryRun,
  HeartbeatEvent,
  JobProgressEvent,
  NetworkChangedEvent,
  ObservationBatchEvent,
  Session,
} from './types';

export type EventsConnection = 'connecting' | 'open' | 'error';

export interface EventsState {
  connection: EventsConnection;
  /** `at` of the last heartbeat event (server time, RFC 3339). */
  lastHeartbeat: string | null;
  /** Local time the last heartbeat was received (ms since epoch). */
  lastHeartbeatReceivedAt: number | null;
}

/** A short-lived notice (toast) raised by a server event. */
export interface Notice {
  id: number;
  text: string;
  /** Optional in-app link, e.g. to the session the notice is about. */
  href?: string;
}

export interface NoticesState {
  notices: Notice[];
  dismiss: (id: number) => void;
}

/** How long a notice stays on screen. */
export const NOTICE_TTL_MS = 8_000;
const MAX_NOTICES = 4;

const initialState: EventsState = {
  connection: 'connecting',
  lastHeartbeat: null,
  lastHeartbeatReceivedAt: null,
};

const EventsContext = createContext<EventsState | null>(null);
const NoticesContext = createContext<NoticesState | null>(null);

/**
 * Owns the single EventSource for this tab (plan §11: one stream per tab).
 * Mount once near the root; read state with useEvents(), notices with useNotices().
 */
export function EventsProvider({ children }: { children: ReactNode }) {
  const notices = useNoticeQueue();
  const state = useEventSource(notices.push);
  const noticesValue = useMemo<NoticesState>(
    () => ({ notices: notices.notices, dismiss: notices.dismiss }),
    [notices.notices, notices.dismiss],
  );
  return createElement(
    EventsContext.Provider,
    { value: state },
    createElement(NoticesContext.Provider, { value: noticesValue }, children),
  );
}

export function useEvents(): EventsState {
  const ctx = useContext(EventsContext);
  if (!ctx) throw new Error('useEvents must be used inside <EventsProvider>');
  return ctx;
}

export function useNotices(): NoticesState {
  const ctx = useContext(NoticesContext);
  if (!ctx) throw new Error('useNotices must be used inside <EventsProvider>');
  return ctx;
}

function useNoticeQueue() {
  const [notices, setNotices] = useState<Notice[]>([]);
  const nextId = useRef(1);
  const timers = useRef(new Map<number, ReturnType<typeof setTimeout>>());

  const dismiss = useCallback((id: number) => {
    const t = timers.current.get(id);
    if (t !== undefined) clearTimeout(t);
    timers.current.delete(id);
    setNotices((ns) => ns.filter((n) => n.id !== id));
  }, []);

  const push = useCallback(
    (notice: Omit<Notice, 'id'>) => {
      const id = nextId.current++;
      setNotices((ns) => [...ns, { ...notice, id }].slice(-MAX_NOTICES));
      timers.current.set(
        id,
        setTimeout(() => dismiss(id), NOTICE_TTL_MS),
      );
    },
    [dismiss],
  );

  useEffect(() => {
    const map = timers.current;
    return () => map.forEach((t) => clearTimeout(t));
  }, []);

  return { notices, push, dismiss };
}

function parse<T>(ev: MessageEvent<string>): T | null {
  try {
    return JSON.parse(ev.data) as T;
  } catch {
    return null;
  }
}

function useEventSource(pushNotice: (n: Omit<Notice, 'id'>) => void): EventsState {
  const queryClient = useQueryClient();
  const [state, setState] = useState<EventsState>(initialState);

  useEffect(() => {
    if (typeof EventSource === 'undefined') {
      setState((s) => ({ ...s, connection: 'error' }));
      return;
    }
    const es = new EventSource(eventsUrl());

    es.onopen = () => setState((s) => ({ ...s, connection: 'open' }));
    // EventSource reconnects automatically; readyState tells us whether it gave up.
    es.onerror = () =>
      setState((s) => ({
        ...s,
        connection: es.readyState === EventSource.CONNECTING ? 'connecting' : 'error',
      }));

    es.addEventListener('heartbeat', (ev: MessageEvent<string>) => {
      // malformed heartbeat: still counts as liveness
      const at = parse<HeartbeatEvent>(ev)?.at ?? null;
      setState({ connection: 'open', lastHeartbeat: at, lastHeartbeatReceivedAt: Date.now() });
    });

    es.addEventListener('capability.changed', (ev: MessageEvent<string>) => {
      const caps = parse<Capabilities>(ev);
      if (caps) queryClient.setQueryData(queryKeys.capabilities, caps);
      void queryClient.invalidateQueries({ queryKey: queryKeys.capabilities });
    });

    es.addEventListener('session.state', (ev: MessageEvent<string>) => {
      const session = parse<Session>(ev);
      if (session && typeof session.id === 'string') {
        applySessionUpdate(queryClient, session);
      } else {
        void queryClient.invalidateQueries({ queryKey: sessionKeys.current });
        void queryClient.invalidateQueries({ queryKey: sessionKeys.list });
      }
    });

    es.addEventListener('network.changed', (ev: MessageEvent<string>) => {
      markGraphChanged(queryClient);
      const data = parse<NetworkChangedEvent>(ev);
      if (!data) return;
      void queryClient.invalidateQueries({ queryKey: sessionKeys.config(data.session_id) });
      void queryClient.invalidateQueries({ queryKey: sessionKeys.neighbors(data.session_id) });
      pushNotice({
        text: `Network changed: ${data.summary}`,
        href: `/sessions/${encodeURIComponent(data.session_id)}?tab=changes`,
      });
    });

    es.addEventListener('observation.batch', (ev: MessageEvent<string>) => {
      const data = parse<ObservationBatchEvent>(ev);
      const current = queryClient.getQueryData<Session | null>(sessionKeys.current);
      if (data && current && current.id === data.session_id && typeof data.count === 'number') {
        const bumped: Session = {
          ...current,
          observation_count: current.observation_count + data.count,
        };
        queryClient.setQueryData<Session | null>(sessionKeys.current, bumped);
      } else {
        void queryClient.invalidateQueries({ queryKey: sessionKeys.current });
      }
    });

    es.addEventListener('job.progress', (ev: MessageEvent<string>) => {
      const data = parse<JobProgressEvent>(ev);
      if (!data || typeof data.job_id !== 'string') return;
      updateTrackedJobs(queryClient, (jobs) => applyJobProgress(jobs, data));
      rememberLatestJob(data.job_id);
    });

    es.addEventListener('discovery.finished', (ev: MessageEvent<string>) => {
      markGraphChanged(queryClient);
      invalidateCoverage(queryClient);
      const run = parse<DiscoveryRun>(ev);
      if (!run || typeof run.job_id !== 'string') {
        void queryClient.invalidateQueries({ queryKey: jobKeys.byIdPrefix });
        return;
      }
      updateTrackedJobs(queryClient, (jobs) => applyJobRun(jobs, run));
      void queryClient.invalidateQueries({ queryKey: discoveryKeys.visibility(run.session_id) });
      void queryClient.invalidateQueries({ queryKey: deviceKeys.lists });
      const what =
        run.status === 'completed'
          ? `found ${run.hosts_found} host${run.hosts_found === 1 ? '' : 's'}`
          : run.status;
      pushNotice({
        text: `Discovery ${what}.`,
        href: `/sessions/${encodeURIComponent(run.session_id)}?tab=discovery`,
      });
    });

    // Graph-affecting events only mark the map stale; it never re-lays out on its own.
    es.addEventListener('device.discovered', () => {
      markGraphChanged(queryClient);
      void queryClient.invalidateQueries({ queryKey: deviceKeys.lists });
    });

    es.addEventListener('device.updated', (ev: MessageEvent<string>) => {
      markGraphChanged(queryClient);
      const data = parse<DeviceUpdatedEvent>(ev);
      void queryClient.invalidateQueries({ queryKey: deviceKeys.lists });
      if (data && typeof data.device_id === 'string') {
        void queryClient.invalidateQueries({ queryKey: deviceKeys.detail(data.device_id) });
      }
    });

    es.addEventListener('infra.progress', (ev: MessageEvent<string>) => {
      const data = parse<InfraProgressEvent>(ev);
      if (data && typeof data.run_id === 'string') applyInfraProgress(queryClient, data);
    });

    es.addEventListener('infra.finished', (ev: MessageEvent<string>) => {
      // Hops may have changed the upstream part of the map.
      markGraphChanged(queryClient);
      invalidateCoverage(queryClient);
      const report = parse<UpstreamReport>(ev);
      if (report && typeof report.network_id === 'string') {
        applyInfraFinished(queryClient, report);
      } else {
        setInfraRun(queryClient, null);
        void queryClient.invalidateQueries({ queryKey: infraKeys.all });
      }
      pushNotice({ text: 'Upstream analysis finished.', href: '/infrastructure' });
    });

    es.addEventListener('asn.downloaded', (ev: MessageEvent<string>) => {
      const data = parse<AsnDownloadedEvent>(ev);
      applyAsnDownloaded(queryClient);
      pushNotice({
        text:
          data && typeof data.entries === 'number'
            ? `ASN database updated (${data.entries.toLocaleString()} entries).`
            : 'ASN database updated.',
        href: '/settings',
      });
    });

    es.addEventListener('oui.downloaded', (ev: MessageEvent<string>) => {
      const data = parse<OuiDownloadedEvent>(ev);
      applyOuiDownloaded(queryClient);
      // Vendors of existing devices may now be filled in.
      void queryClient.invalidateQueries({ queryKey: deviceKeys.all });
      pushNotice({
        text:
          data && typeof data.entries === 'number'
            ? `MAC vendor database updated (${data.entries.toLocaleString()} entries).`
            : 'MAC vendor database updated.',
        href: '/settings',
      });
    });

    es.addEventListener('wifi.scanned', (ev: MessageEvent<string>) => {
      const report = parse<WifiReport>(ev);
      applyWifiScanned(queryClient, report && report.survey && report.analysis ? report : null);
      invalidateCoverage(queryClient);
    });

    es.addEventListener('findings.changed', (ev: MessageEvent<string>) => {
      const data = parse<FindingsChangedEvent>(ev);
      applyFindingsChanged(queryClient);
      if (data && typeof data.new === 'number' && data.new > 0) {
        pushNotice({
          text: `${data.new} new security finding${data.new === 1 ? '' : 's'} (${data.total_open} open).`,
          href: '/security',
        });
      }
    });

    es.addEventListener('security.progress', (ev: MessageEvent<string>) => {
      const data = parse<SecurityProgressEvent>(ev);
      if (data && typeof data.run_id === 'string') applySecurityProgress(queryClient, data);
    });

    es.addEventListener('security.finished', (ev: MessageEvent<string>) => {
      const data = parse<SecurityFinishedEvent>(ev);
      const ok = data && typeof data.run_id === 'string';
      applySecurityFinished(queryClient, ok ? data : null);
      // The fingerprint phase may have re-classified devices.
      void queryClient.invalidateQueries({ queryKey: deviceKeys.all });
      invalidateCoverage(queryClient);
      pushNotice({
        text: ok
          ? `Security check finished: ${data.checked} service${data.checked === 1 ? '' : 's'} checked, ${data.findings} finding${data.findings === 1 ? '' : 's'} (${data.new} new).`
          : 'Security check finished.',
        href: '/security',
      });
    });

    es.addEventListener('capture.status', (ev: MessageEvent<string>) => {
      const data = parse<CaptureStatus>(ev);
      if (data && typeof data.running === 'boolean') applyCaptureStatus(queryClient, data);
    });

    es.addEventListener('lab.progress', (ev: MessageEvent<string>) => {
      const data = parse<LabProgressEvent>(ev);
      if (data && typeof data.id === 'string') applyLabProgress(queryClient, data);
    });

    es.addEventListener('lab.finished', (ev: MessageEvent<string>) => {
      const data = parse<LabFinishedEvent>(ev);
      const ok = data !== null && typeof data.id === 'string';
      applyLabFinished(queryClient, ok ? data : null);
      pushNotice(labFinishedNotice(ok ? data : null));
    });

    es.addEventListener('inference.progress', (ev: MessageEvent<string>) => {
      const data = parse<InferenceProgressEvent>(ev);
      if (data && typeof data.run_id === 'string') applyInferenceProgress(queryClient, data);
    });

    es.addEventListener('inference.finished', (ev: MessageEvent<string>) => {
      const data = parse<InferenceFinishedEvent>(ev);
      const ok = data !== null && typeof data.run_id === 'string';
      applyInferenceFinished(queryClient, ok ? data : null);
      pushNotice(inferenceFinishedNotice(ok ? data : null));
    });

    es.addEventListener('enterprise.progress', (ev: MessageEvent<string>) => {
      const data = parse<EnterpriseProgressEvent>(ev);
      if (data && typeof data.phase === 'string') applyEnterpriseProgress(queryClient, data);
    });

    // Another tab (or this one) deleted collected data: drop every cached view.
    es.addEventListener('data.deleted', () => {
      applyDataDeleted(queryClient);
    });

    es.addEventListener('enterprise.finished', (ev: MessageEvent<string>) => {
      const data = parse<EnterpriseFinishedEvent>(ev);
      applyEnterpriseFinished(queryClient, data && typeof data.report_id === 'string' ? data : null);
      pushNotice({ text: 'Enterprise mapping finished.', href: '/enterprise' });
    });

    es.addEventListener('change.detected', (ev: MessageEvent<string>) => {
      const data = parse<ChangeEvent>(ev);
      applyChangeDetected(queryClient);
      // Only alerted changes raise a notice; suppressed ones are stored quietly.
      if (data && typeof data.id === 'string' && !data.suppressed) {
        pushNotice({ text: `Change detected: ${changeNoticeText(data)}.`, href: '/history' });
      }
    });

    es.addEventListener('prediction.scored', () => applyPredictionScored(queryClient));

    // A window is flushed every few seconds while capturing: refetch at most once per 10 s.
    const trafficChanged = throttle(() => invalidateTraffic(queryClient), TRAFFIC_INVALIDATE_MS);
    es.addEventListener('traffic.window', () => trafficChanged());

    // Presence / load: refetch the summary at most once per 5 s.
    const presenceChanged = throttle(() => invalidatePresence(queryClient), PRESENCE_INVALIDATE_MS);
    es.addEventListener('presence.event', () => presenceChanged());
    es.addEventListener('presence.count', () => presenceChanged());
    es.addEventListener('load.event', () => presenceChanged());
    es.addEventListener('monitor.status', (ev: MessageEvent<string>) => {
      const data = parse<MonitorStatus>(ev);
      if (data && typeof data.radio_running === 'boolean') applyMonitorStatus(queryClient, data);
      else void queryClient.invalidateQueries({ queryKey: presenceKeys.status });
      presenceChanged();
    });

    return () => {
      trafficChanged.cancel();
      presenceChanged.cancel();
      es.close();
    };
  }, [queryClient, pushNotice]);

  return state;
}

/** "link.queue_ms rose 3 → 40" for a change notice. */
export function changeNoticeText(e: ChangeEvent): string {
  const verb = e.direction === 'up' ? 'rose' : e.direction === 'down' ? 'fell' : e.direction;
  const fmt = (v: number | null) => (v === null ? '—' : v.toLocaleString(undefined, { maximumFractionDigits: 1 }));
  const values = e.before !== null || e.after !== null ? ` ${fmt(e.before)} → ${fmt(e.after)}` : '';
  return `${e.series} ${verb}${values}`;
}
