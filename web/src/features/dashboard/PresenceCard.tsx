import { Link } from 'react-router-dom';
import { usePresence } from '../../api/presence';
import { ApiProblem } from '../../api/problem';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { KIND_LABEL, totalRange } from '../presence/PresenceCards';
import { formatDateTime } from '../sessions/format';

/** Dashboard → devices present now (associated / estimated total) and the latest join/leave. */
export function PresenceCard({ networkId }: { networkId: string | undefined }) {
  const summary = usePresence(networkId, 24);
  const data = summary.data;
  const count = data?.count ?? null;
  const last = data?.events.reduce<(typeof data.events)[number] | null>(
    (a, e) => (a === null || new Date(e.at).getTime() > new Date(a.at).getTime() ? e : a),
    null,
  );
  const range = count ? totalRange(count) : null;
  const running = data ? data.monitor.radio_running || data.monitor.load_running : false;

  return (
    <section className="card" aria-labelledby="presence-card-h" data-testid="presence-card">
      <h2 id="presence-card-h">Devices present</h2>
      {networkId === undefined || (summary.error instanceof ApiProblem && summary.error.status === 404) ? (
        <p className="muted small">No network observed yet.</p>
      ) : summary.isError ? (
        <p className="muted small">Unavailable.</p>
      ) : !data ? (
        <p className="muted small">…</p>
      ) : (
        <>
          <p>
            {running ? <span className="tag tag-ok">monitoring</span> : <span className="tag tag-info">monitor off</span>}
          </p>
          {count ? (
            <p data-testid="presence-card-count">
              {count.associated !== null && (
                <>
                  <strong>{count.associated}</strong> associated <EpistemicBadge status="observed" />
                </>
              )}
              {count.associated !== null && range !== null && ' · '}
              {range !== null && (
                <>
                  {range} total <EpistemicBadge status="inferred" />
                </>
              )}
              {count.associated === null && range === null && <>{count.seen_recently} seen recently</>}
            </p>
          ) : (
            <p className="muted small">No device count yet.</p>
          )}
          <p className="small" data-testid="presence-card-last">
            Last change:{' '}
            {last ? (
              <>
                {KIND_LABEL[last.kind] ?? last.kind} ({last.stations_before} → {last.stations_after}) at{' '}
                {formatDateTime(last.at)}
              </>
            ) : (
              <span className="muted">none in 24 h</span>
            )}
          </p>
        </>
      )}
      <p className="small">
        <Link to="/presence">Open Presence</Link>
      </p>
    </section>
  );
}
