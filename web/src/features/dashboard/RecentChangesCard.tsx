import { Link } from 'react-router-dom';
import { useChanges, useSeriesList } from '../../api/history';
import { ApiProblem } from '../../api/problem';
import { direction, formatValue, sortChanges } from '../history/history';
import { formatDateTime } from '../sessions/format';

/** Dashboard → the latest alerted changes of the last 24 h and today's alert budget. */
export function RecentChangesCard({ networkId }: { networkId: string | undefined }) {
  const changes = useChanges(networkId, 24);
  const series = useSeriesList(networkId);
  const info = new Map((series.data?.items ?? []).map((s) => [s.key, s]));
  const data = changes.data;
  const alerted = data ? sortChanges(data.events.filter((e) => !e.suppressed)).slice(0, 3) : [];

  return (
    <section className="card" aria-labelledby="changes-card-h" data-testid="recent-changes-card">
      <h2 id="changes-card-h">Recent changes</h2>
      {networkId === undefined || (changes.error instanceof ApiProblem && changes.error.status === 404) ? (
        <p className="muted small">No network observed yet.</p>
      ) : changes.isError ? (
        <p className="muted small">Unavailable.</p>
      ) : !data ? (
        <p className="muted small">…</p>
      ) : (
        <>
          {alerted.length === 0 ? (
            <p className="muted small">No alerted changes in 24 h.</p>
          ) : (
            <ul className="small">
              {alerted.map((e) => {
                const s = info.get(e.series);
                const d = direction(e.direction);
                return (
                  <li key={e.id}>
                    {d.arrow} {s?.title ?? e.series} {d.label}
                    {(e.before !== null || e.after !== null) &&
                      ` ${formatValue(e.before, s?.unit)} → ${formatValue(e.after, s?.unit)}`}{' '}
                    <span className="muted">{formatDateTime(e.at)}</span>
                  </li>
                );
              })}
            </ul>
          )}
          <p className="small muted">
            {data.budget.used_today} of {data.budget.per_day} alerts used today
          </p>
        </>
      )}
      <p className="small">
        <Link to="/history">Open History</Link>
      </p>
    </section>
  );
}
