import { Link } from 'react-router-dom';
import { useExperiment, useLabRun, useRerunExperiment } from '../../api/lab';
import { ApiProblem } from '../../api/problem';
import type { ExperimentResult, MetricValue, ResultTable } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { findEce, formatCi, formatMetric, groupMetrics, kindLabel } from './lab';
import { LabDisclaimer, LabProgress, StatusTag } from './LabParts';
import { ReliabilityDiagram } from './ReliabilityDiagram';

/** GET /lab/experiments/{id}, rendered generically so new experiment kinds need no UI change. */
export function ResultView({ id }: { id: string }) {
  const q = useExperiment(id);
  const notFound = q.error instanceof ApiProblem && q.error.status === 404;
  return (
    <section className="card lab-card section-gap" aria-labelledby="lab-result-h" data-testid="lab-result">
      {q.isPending ? (
        <Loading what="the experiment" />
      ) : notFound ? (
        <>
          <LabDisclaimer />
          <p className="muted">No experiment with this id.</p>
        </>
      ) : q.isError ? (
        <ErrorNote error={q.error} what="the experiment" />
      ) : (
        <ResultBody result={q.data} />
      )}
    </section>
  );
}

export function ResultBody({ result }: { result: ExperimentResult }) {
  const run = useLabRun();
  const rerun = useRerunExperiment(result.id);
  const busy = run !== null || rerun.isPending;
  const m = result.manifest;
  const ece = findEce(result.metrics);
  const algorithms = Object.entries(result.algorithms ?? {});

  return (
    <>
      <div className="card-header">
        <h2 id="lab-result-h">
          {m.name} <EpistemicBadge status="simulated" />
        </h2>
        <StatusTag status={result.status} />
      </div>
      <LabDisclaimer text={result.disclaimer} />

      {run && run.id === result.id && <LabProgress run={run} />}

      <dl className="kv small" data-testid="manifest-summary">
        <dt>Kind</dt>
        <dd>{kindLabel(m.kind)}</dd>
        <dt>Seed</dt>
        <dd className="mono">{m.seed}</dd>
        <dt>Replicates</dt>
        <dd>{m.replicates}</dd>
        <dt>Simulated start</dt>
        <dd>{formatDateTime(m.start)}</dd>
        <dt>Started</dt>
        <dd>{formatDateTime(result.started_at)}</dd>
        <dt>Finished</dt>
        <dd>{result.finished_at ? formatDateTime(result.finished_at) : '—'}</dd>
        <dt>Manifest hash</dt>
        <dd className="mono lab-hash">{result.manifest_hash}</dd>
        <dt>Output hash</dt>
        <dd className="mono lab-hash" data-testid="output-hash">
          {result.output_hash ?? '—'}
        </dd>
        <dt>Algorithms</dt>
        <dd>
          {algorithms.length === 0
            ? '—'
            : algorithms.map(([name, version]) => (
                <span key={name} className="chip mono">
                  {name} {version}
                </span>
              ))}
        </dd>
      </dl>

      <div className="actions infra-actions">
        <button type="button" className="btn" disabled={busy || result.status === 'running'} onClick={() => rerun.mutate()}>
          {rerun.isPending ? 'Starting…' : 'Re-run to check reproducibility'}
        </button>
        <span className="small muted">Same manifest and seed; the new result notes whether the output hash matched.</span>
      </div>
      {rerun.isSuccess && (
        <p className="small" role="status" data-testid="rerun-started">
          Re-run started. <Link to={`/lab/${encodeURIComponent(rerun.data.run_id)}`}>Open the new result</Link>
        </p>
      )}
      {rerun.isError && <ActionError error={rerun.error} action="Could not re-run the experiment" />}

      {result.status === 'failed' && (
        <div className="error-note" role="alert" data-testid="lab-error">
          Experiment failed{result.error ? `: ${result.error}` : '.'}
        </div>
      )}

      {result.metrics.length > 0 && (
        <section className="section-gap" aria-labelledby="lab-metrics-h">
          <h3 id="lab-metrics-h">Metrics</h3>
          <MetricsTable metrics={result.metrics} />
        </section>
      )}

      {result.calibration.length > 0 && (
        <section className="section-gap" aria-labelledby="lab-cal-h">
          <h3 id="lab-cal-h">Calibration</h3>
          <ReliabilityDiagram bins={result.calibration} ece={ece?.value ?? null} />
        </section>
      )}

      {result.tables.map((t, i) => (
        <LabTable key={`${t.title}-${i}`} table={t} />
      ))}

      {result.notes.length > 0 && (
        <section className="section-gap" aria-labelledby="lab-notes-h">
          <h3 id="lab-notes-h">Notes</h3>
          <ul className="bullets" data-testid="lab-notes">
            {result.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        </section>
      )}
    </>
  );
}

export function MetricsTable({ metrics }: { metrics: MetricValue[] }) {
  const groups = groupMetrics(metrics);
  const grouped = groups.some((g) => g.params.length > 0);
  return (
    <div className="table-wrap">
      <table className="table" data-testid="metrics-table">
        <thead>
          <tr>
            <th scope="col">Metric</th>
            <th scope="col">Value</th>
            <th scope="col">95% CI</th>
            <th scope="col">n</th>
          </tr>
        </thead>
        {groups.map((g) => (
          <tbody key={g.key}>
            {grouped && (
              <tr className="lab-group" data-testid="metric-group">
                <th scope="colgroup" colSpan={4}>
                  {g.params.length === 0
                    ? 'Overall'
                    : g.params.map(([k, v]) => (
                        <span key={k} className="chip">
                          {k}: {v}
                        </span>
                      ))}
                </th>
              </tr>
            )}
            {g.metrics.map((mv, i) => (
              <tr key={`${mv.name}-${i}`} data-testid="metric-row">
                <td className="mono">{mv.name}</td>
                <td>{formatMetric(mv.value)}</td>
                <td className="small">{formatCi(mv) ?? '—'}</td>
                <td>{mv.n.toLocaleString()}</td>
              </tr>
            ))}
          </tbody>
        ))}
      </table>
    </div>
  );
}

export function LabTable({ table }: { table: ResultTable }) {
  return (
    <section className="section-gap">
      <div className="table-wrap">
        <table className="table" data-testid="result-table">
          <caption>
            <strong>{table.title}</strong>
          </caption>
          <thead>
            <tr>
              {table.columns.map((c, i) => (
                <th key={i} scope="col">
                  {c}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {table.rows.map((r, i) => (
              <tr key={i}>
                {r.map((cell, j) => (
                  <td key={j}>{cell}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </section>
  );
}
