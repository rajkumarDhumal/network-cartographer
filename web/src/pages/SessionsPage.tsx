import { Link } from 'react-router-dom';
import { useSessions } from '../api/sessions';
import { ErrorNote, Loading } from '../components/QueryState';
import { SessionCard } from '../features/sessions/SessionCard';
import { TierBadge } from '../features/sessions/TierBadge';
import { formatDateTime, sessionDuration, useNow } from '../features/sessions/format';

/** /sessions: start/stop plus the most recent sessions, newest first. */
export function SessionsPage() {
  const sessions = useSessions();
  const now = useNow(10_000);

  return (
    <section className="page">
      <header className="page-header">
        <h1>Sessions</h1>
      </header>

      <div className="grid">
        <SessionCard />
      </div>

      <section className="card" aria-labelledby="sessions-h">
        <h2 id="sessions-h">Recent sessions</h2>
        {sessions.isPending ? (
          <Loading what="sessions" />
        ) : sessions.isError ? (
          <ErrorNote error={sessions.error} what="sessions" />
        ) : sessions.data.items.length === 0 ? (
          <p className="muted">No sessions yet. Start an observation to record one.</p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Started</th>
                  <th scope="col">Tier</th>
                  <th scope="col">Duration</th>
                  <th scope="col">Observations</th>
                  <th scope="col">Status</th>
                </tr>
              </thead>
              <tbody>
                {sessions.data.items.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Link to={`/sessions/${encodeURIComponent(s.id)}`}>
                        {formatDateTime(s.started_at)}
                      </Link>
                    </td>
                    <td>
                      <TierBadge tier={s.tier} />
                    </td>
                    <td>{sessionDuration(s, now)}</td>
                    <td>{s.observation_count.toLocaleString()}</td>
                    <td>
                      {s.ended_at === null ? (
                        <span className="tag tag-ok">Active</span>
                      ) : (
                        <span className="muted">
                          Ended{s.end_reason ? ` (${s.end_reason})` : ''}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </section>
  );
}
