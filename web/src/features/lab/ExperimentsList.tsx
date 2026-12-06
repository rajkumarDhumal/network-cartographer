import { Link } from 'react-router-dom';
import { useExperiments } from '../../api/lab';
import { ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { formatMetric, kindLabel, shortHash } from './lab';
import { StatusTag } from './LabParts';

/** GET /lab/experiments, newest first; the name opens the (synthetic) result. */
export function ExperimentsList({ selectedId }: { selectedId?: string }) {
  const list = useExperiments();
  return (
    <section className="card lab-card section-gap" aria-labelledby="lab-exp-h">
      <h2 id="lab-exp-h">Experiments</h2>
      {list.isPending ? (
        <Loading what="experiments" />
      ) : list.isError ? (
        <ErrorNote error={list.error} what="experiments" />
      ) : list.data.items.length === 0 ? (
        <p className="muted">No experiments yet — run a preset above.</p>
      ) : (
        <div className="table-wrap">
          <table className="table" aria-labelledby="lab-exp-h">
            <thead>
              <tr>
                <th scope="col">Name</th>
                <th scope="col">Kind</th>
                <th scope="col">Status</th>
                <th scope="col">Started</th>
                <th scope="col">Finished</th>
                <th scope="col">Seed</th>
                <th scope="col">Output hash</th>
                <th scope="col">Headline</th>
              </tr>
            </thead>
            <tbody>
              {list.data.items.map((e) => (
                <tr key={e.id} data-testid="experiment-row" className={e.id === selectedId ? 'lab-selected' : undefined}>
                  <td>
                    <Link to={`/lab/${encodeURIComponent(e.id)}`}>{e.name}</Link>
                  </td>
                  <td>{kindLabel(e.kind)}</td>
                  <td>
                    <StatusTag status={e.status} />
                  </td>
                  <td className="small">{formatDateTime(e.started_at)}</td>
                  <td className="small">{e.finished_at ? formatDateTime(e.finished_at) : '—'}</td>
                  <td className="mono small">{e.seed}</td>
                  <td className="mono small" title={e.output_hash ?? undefined}>
                    {shortHash(e.output_hash)}
                  </td>
                  <td className="small">
                    {e.headline.length === 0
                      ? '—'
                      : e.headline.map((m, i) => (
                          <span key={`${m.name}-${i}`} className="lab-headline">
                            {m.name}: {formatMetric(m.value)}
                          </span>
                        ))}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
