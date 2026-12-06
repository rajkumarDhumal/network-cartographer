import { Link, useParams, useSearchParams } from 'react-router-dom';
import {
  useCurrentSession,
  useSessionConfig,
  useSessionConnections,
  useSessionNeighbors,
  useSessions,
  useStopSession,
} from '../api/sessions';
import type { Session } from '../api/types';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { DiscoveryPanel } from '../features/discovery/DiscoveryPanel';
import { ConfigTimeline } from '../features/sessions/ConfigTimeline';
import { ConnectionsTable } from '../features/sessions/ConnectionsTable';
import { NeighborsTable } from '../features/sessions/NeighborsTable';
import { SnapshotView } from '../features/sessions/SnapshotView';
import { TierBadge } from '../features/sessions/TierBadge';
import { formatDateTime, sessionDuration, useNow } from '../features/sessions/format';

const TABS = [
  { id: 'connection', label: 'Connection' },
  { id: 'changes', label: 'Configuration changes' },
  { id: 'neighbors', label: 'Neighbours' },
  { id: 'connections', label: 'Connections' },
  { id: 'discovery', label: 'Discovery' },
] as const;
type TabId = (typeof TABS)[number]['id'];

function isTab(v: string | null): v is TabId {
  return TABS.some((t) => t.id === v);
}

/** /sessions/:id — host observations recorded in one session. */
export function SessionPage() {
  const { id = '' } = useParams();
  const [params, setParams] = useSearchParams();
  const tabParam = params.get('tab');
  const tab: TabId = isTab(tabParam) ? tabParam : 'connection';

  // There is no GET /sessions/{id}; the header comes from "current" or the recent list.
  const current = useCurrentSession();
  const list = useSessions();
  const session: Session | undefined =
    current.data?.id === id ? current.data : list.data?.items.find((s) => s.id === id);

  return (
    <section className="page">
      <p className="small">
        <Link to="/sessions">← Sessions</Link>
      </p>
      <header className="page-header">
        <h1>Session</h1>
      </header>

      {session ? (
        <SessionHeader session={session} />
      ) : list.isPending ? (
        <Loading what="session" />
      ) : (
        <p className="muted small">
          Session <span className="mono">{id}</span> is not among the recent sessions; showing its
          recorded data only.
        </p>
      )}

      <div className="tabs" role="tablist" aria-label="Session sections">
        {TABS.map((t) => (
          <button
            key={t.id}
            type="button"
            role="tab"
            id={`tab-${t.id}`}
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            className={tab === t.id ? 'tab active' : 'tab'}
            onClick={() => setParams({ tab: t.id }, { replace: true })}
          >
            {t.label}
          </button>
        ))}
      </div>

      <div className="card tab-panel" role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-${tab}`}>
        {tab === 'connection' && <ConnectionPanel id={id} />}
        {tab === 'changes' && <ChangesPanel id={id} />}
        {tab === 'neighbors' && <NeighborsPanel id={id} />}
        {tab === 'connections' && <ConnectionsPanel id={id} />}
        {tab === 'discovery' && <DiscoveryPanel sessionId={id} session={session} />}
      </div>
    </section>
  );
}

function SessionHeader({ session }: { session: Session }) {
  const now = useNow();
  const stop = useStopSession();
  const active = session.ended_at === null;
  return (
    <div className="card session-header">
      <dl className="kv">
        <dt>Tier</dt>
        <dd>
          <TierBadge tier={session.tier} />
        </dd>
        <dt>Started</dt>
        <dd>{formatDateTime(session.started_at)}</dd>
        <dt>{active ? 'Running for' : 'Duration'}</dt>
        <dd>{sessionDuration(session, now)}</dd>
        {!active && (
          <>
            <dt>Ended</dt>
            <dd>
              {formatDateTime(session.ended_at!)}
              {session.end_reason && <span className="muted"> ({session.end_reason})</span>}
            </dd>
          </>
        )}
        <dt>Observations</dt>
        <dd>{session.observation_count.toLocaleString()}</dd>
      </dl>
      {active && (
        <div className="actions">
          <button
            type="button"
            className="btn btn-danger"
            disabled={stop.isPending}
            onClick={() => stop.mutate(session.id)}
          >
            {stop.isPending ? 'Stopping…' : 'Stop'}
          </button>
        </div>
      )}
      {stop.isError && <ActionError error={stop.error} action="Could not stop session" />}
    </div>
  );
}

function ConnectionPanel({ id }: { id: string }) {
  const config = useSessionConfig(id);
  if (config.isPending) return <Loading what="connection" />;
  if (config.isError) return <ErrorNote error={config.error} what="connection" />;
  const latest = config.data.snapshots[0];
  return (
    <>
      <h2>Connection</h2>
      {latest ? (
        <>
          <SnapshotView snapshot={latest} />
          {config.data.snapshots.length > 1 && (
            <p className="muted small">
              Latest of {config.data.snapshots.length} snapshots recorded in this session.
            </p>
          )}
        </>
      ) : (
        <p className="muted">No interface snapshot recorded yet.</p>
      )}
    </>
  );
}

function ChangesPanel({ id }: { id: string }) {
  const config = useSessionConfig(id);
  if (config.isPending) return <Loading what="configuration changes" />;
  if (config.isError) return <ErrorNote error={config.error} what="configuration changes" />;
  return (
    <>
      <h2>Configuration changes</h2>
      <ConfigTimeline changes={config.data.changes} />
    </>
  );
}

function NeighborsPanel({ id }: { id: string }) {
  const q = useSessionNeighbors(id);
  return (
    <>
      <h2>Neighbours</h2>
      {q.isPending ? (
        <Loading what="neighbours" />
      ) : q.isError ? (
        <ErrorNote error={q.error} what="neighbours" />
      ) : (
        <NeighborsTable neighbors={q.data.items} />
      )}
    </>
  );
}

function ConnectionsPanel({ id }: { id: string }) {
  const q = useSessionConnections(id);
  return (
    <>
      <h2>Connections</h2>
      {q.isPending ? (
        <Loading what="connections" />
      ) : q.isError ? (
        <ErrorNote error={q.error} what="connections" />
      ) : (
        <ConnectionsTable connections={q.data.items} />
      )}
    </>
  );
}
