import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useSessionCompare } from '../../api/history';
import type {
  AlertBudget,
  ChangeEvent,
  DeviceDelta,
  DeviceRef,
  Prediction,
  PredictionReport,
  SeriesInfo,
  Session,
  TrackRecord,
} from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import {
  detectorLabel,
  direction,
  formatPct,
  formatValue,
  safe,
  sessionLabel,
  sortChanges,
  suppressionLabel,
} from './history';

/** Temporal forecasts are made only once this much history exists (plan §10). */
export const FORECAST_MIN_DAYS = 14;

// ---------------------------------------------------------------- change timeline

export function BudgetSummary({ budget }: { budget: AlertBudget }) {
  return (
    <p className="small" data-testid="alert-budget">
      <strong>
        {budget.used_today} of {budget.per_day}
      </strong>{' '}
      alerts used today
      {budget.suppressed_today > 0 && (
        <span className="muted">
          {' '}
          · {budget.suppressed_today} change{budget.suppressed_today === 1 ? '' : 's'} not alerted
        </span>
      )}
    </p>
  );
}

export function SuppressedBadge({ reason }: { reason: string }) {
  const why = suppressionLabel(reason);
  return (
    <span className="tag tag-info" title={`Not alerted: ${why}`} data-testid="suppressed-badge">
      not alerted: {why}
    </span>
  );
}

export function ChangeTimeline({ events, series }: { events: ChangeEvent[]; series: SeriesInfo[] }) {
  if (events.length === 0) {
    return (
      <p className="muted" data-testid="changes-empty">
        No changes detected in this period.
      </p>
    );
  }
  const info = new Map(series.map((s) => [s.key, s]));
  return (
    <ol className="change-list">
      {sortChanges(events).map((e) => {
        const s = info.get(e.series);
        const unit = s?.unit ?? '';
        const d = direction(e.direction);
        const numeric = e.before !== null || e.after !== null;
        return (
          <li
            key={e.id}
            className={`change-item${e.suppressed ? ' change-suppressed' : ''}`}
            data-testid="change-event"
          >
            <p>
              <span className="change-arrow" aria-label={d.label} title={d.label}>
                {d.arrow}
              </span>{' '}
              <strong>{s?.title ?? e.series}</strong> {d.label}
              {numeric && (
                <span data-testid="change-values">
                  {' '}
                  {formatValue(e.before, unit)} → {formatValue(e.after, unit)}
                </span>
              )}{' '}
              <EpistemicBadge status={e.epistemic} confidence={e.confidence} showLabel />{' '}
              {e.suppressed && <SuppressedBadge reason={e.suppressed} />}
            </p>
            <p className="small muted">
              {formatDateTime(e.at)} · {detectorLabel(e.detector)} · confidence {formatPct(e.confidence)}
              {e.device_id && (
                <>
                  {' '}
                  · <Link to={`/devices/${encodeURIComponent(e.device_id)}`}>device</Link>
                </>
              )}
            </p>
            {e.evidence.length > 0 && (
              <details className="small">
                <summary>Evidence ({e.evidence.length})</summary>
                <ul>
                  {e.evidence.map((x, i) => (
                    <li key={i}>{safe(x)}</li>
                  ))}
                </ul>
              </details>
            )}
          </li>
        );
      })}
    </ol>
  );
}

// ---------------------------------------------------------------- session compare

function DeviceList({ items, testId }: { items: DeviceRef[]; testId: string }) {
  if (items.length === 0) return <p className="muted small">None.</p>;
  return (
    <ul data-testid={testId}>
      {items.map((d) => (
        <li key={d.device_id}>
          <Link to={`/devices/${encodeURIComponent(d.device_id)}`}>{safe(d.label) || 'device'}</Link>
          {d.ip && <span className="muted"> · {d.ip}</span>}
        </li>
      ))}
    </ul>
  );
}

function DeltaTable({ rows, testId, device }: { rows: DeviceDelta[]; testId: string; device: boolean }) {
  if (rows.length === 0) return <p className="muted small">None.</p>;
  return (
    <div className="table-wrap">
      <table className="table" data-testid={testId}>
        <thead>
          <tr>
            {device && <th scope="col">Device</th>}
            <th scope="col">Field</th>
            <th scope="col">Before</th>
            <th scope="col">After</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={`${r.device_id}-${r.field}-${i}`}>
              {device && (
                <td>
                  <Link to={`/devices/${encodeURIComponent(r.device_id)}`}>{safe(r.label) || 'device'}</Link>
                </td>
              )}
              <td>{safe(r.field)}</td>
              <td>{r.before === null ? <span className="muted">—</span> : safe(r.before)}</td>
              <td>{r.after === null ? <span className="muted">—</span> : safe(r.after)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** Two session pickers (default: previous → latest) and their diff. */
export function SessionCompare({ sessions }: { sessions: Session[] }) {
  // The list is newest first.
  const [aSel, setA] = useState<string | null>(null);
  const [bSel, setB] = useState<string | null>(null);
  const a = aSel ?? sessions[1]?.id;
  const b = bSel ?? sessions[0]?.id;
  const diff = useSessionCompare(a, b);

  if (sessions.length < 2) {
    return (
      <p className="muted" data-testid="compare-empty">
        Comparing needs at least two observation sessions ({sessions.length} so far).
      </p>
    );
  }

  const picker = (label: string, value: string | undefined, set: (v: string) => void) => (
    <label className="small">
      {label}{' '}
      <select aria-label={label} value={value ?? ''} onChange={(e) => set(e.target.value)}>
        {sessions.map((s) => (
          <option key={s.id} value={s.id}>
            {sessionLabel(s)}
          </option>
        ))}
      </select>
    </label>
  );

  const d = diff.data;
  return (
    <>
      <div className="actions infra-actions">
        {picker('Earlier session', a, setA)}
        {picker('Later session', b, setB)}
      </div>
      {a === b ? (
        <p className="muted section-gap">Pick two different sessions.</p>
      ) : diff.isError ? (
        <ErrorNote error={diff.error} what="the comparison" />
      ) : !d ? (
        <Loading what="the comparison" />
      ) : (
        <div data-testid="compare-result" className="section-gap">
          <p className="small muted">
            {formatDateTime(d.a_started)} → {formatDateTime(d.b_started)} · {d.unchanged} device
            {d.unchanged === 1 ? '' : 's'} unchanged
          </p>
          {d.notes.map((n, i) => (
            <p key={i} className="banner banner-info small" data-testid="compare-note">
              {safe(n)}
            </p>
          ))}
          <div className="grid">
            <section>
              <h3>New devices ({d.added.length})</h3>
              <DeviceList items={d.added} testId="compare-added" />
            </section>
            <section>
              <h3>Gone devices ({d.removed.length})</h3>
              <DeviceList items={d.removed} testId="compare-removed" />
            </section>
          </div>
          <h3>Changed devices ({d.changed.length})</h3>
          <DeltaTable rows={d.changed} testId="compare-changed" device />
          <h3>Network configuration ({d.config.length})</h3>
          <DeltaTable rows={d.config} testId="compare-config" device={false} />
        </div>
      )}
    </>
  );
}

// ---------------------------------------------------------------- predictions

function scoreText(p: Prediction): string | null {
  if (p.score === null) return null;
  const s = `score ${formatValue(p.score)}`;
  return p.baseline_score === null ? s : `${s} (baseline ${formatValue(p.baseline_score)}; lower is better)`;
}

function PredictionItem({ p }: { p: Prediction }) {
  const score = scoreText(p);
  return (
    <li className={`prediction-item${p.hidden ? ' prediction-hidden' : ''}`} data-testid="prediction">
      <p>
        {safe(p.statement)} <EpistemicBadge status="predicted" showLabel />
        {p.probability !== null && (
          <>
            {' '}
            <strong data-testid="prediction-probability">{formatPct(p.probability)}</strong>
          </>
        )}
        {p.quantiles && (
          <span data-testid="prediction-quantiles">
            {' '}
            likely {formatValue(p.quantiles[1])} (80% range {formatValue(p.quantiles[0])} – {formatValue(p.quantiles[2])})
          </span>
        )}
        {p.hidden && (
          <>
            {' '}
            <span className="tag tag-info">did not beat the seasonal baseline</span>
          </>
        )}
      </p>
      <p className="small muted" data-testid="prediction-status">
        {p.outcome !== null || score !== null ? (
          <>
            Outcome: {p.outcome !== null ? safe(p.outcome) : '—'}
            {score && <> · {score}</>}
          </>
        ) : p.resolves_at ? (
          <>pending until {formatDateTime(p.resolves_at)}</>
        ) : (
          <>pending</>
        )}{' '}
        · made {formatDateTime(p.made_at)}
      </p>
      {p.evidence.length > 0 && (
        <details className="small">
          <summary>Evidence ({p.evidence.length})</summary>
          <ul>
            {p.evidence.map((x, i) => (
              <li key={i}>{safe(x)}</li>
            ))}
          </ul>
        </details>
      )}
    </li>
  );
}

function PredictionList({ items, empty, testId }: { items: Prediction[]; empty: string; testId: string }) {
  if (items.length === 0) return <p className="muted small" data-testid={`${testId}-empty`}>{empty}</p>;
  return (
    <ul className="prediction-list" data-testid={testId}>
      {items.map((p) => (
        <PredictionItem key={p.id} p={p} />
      ))}
    </ul>
  );
}

export function TrackRecordCard({ record }: { record: TrackRecord }) {
  const targets = Object.entries(record.by_target);
  const skill = record.skill;
  return (
    <section className="card section-gap" aria-labelledby="track-h" data-testid="track-record">
      <h2 id="track-h">Track record</h2>
      <p>
        <strong data-testid="track-made">{record.made}</strong> made ·{' '}
        <strong data-testid="track-scored">{record.scored}</strong> scored
        {record.mean_score !== null && <> · mean score {formatValue(record.mean_score)}</>}
        {record.mean_baseline_score !== null && <> (baseline {formatValue(record.mean_baseline_score)})</>}
      </p>
      <p className="small" data-testid="track-skill">
        {skill === null ? (
          <span className="muted">Skill vs baseline: not enough scored predictions yet.</span>
        ) : (
          <>
            Skill vs baseline: <strong>{formatPct(skill)}</strong>{' '}
            <span className="muted">
              ({skill > 0 ? 'better than' : 'no better than'} the seasonal / base-rate baseline; scores: lower is better)
            </span>
          </>
        )}
      </p>
      {targets.length > 0 && (
        <div className="table-wrap">
          <table className="table" data-testid="track-targets">
            <thead>
              <tr>
                <th scope="col">Target</th>
                <th scope="col">Scored</th>
                <th scope="col">Mean score</th>
              </tr>
            </thead>
            <tbody>
              {targets.map(([t, [n, s]]) => (
                <tr key={t}>
                  <td>{t}</td>
                  <td>{n}</td>
                  <td>{s === null ? '—' : formatValue(s)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function PredictionsSection({ report }: { report: PredictionReport }) {
  const [showHidden, setShowHidden] = useState(false);
  const visible = (ps: Prediction[]) => (showHidden ? ps : ps.filter((p) => !p.hidden));
  const hiddenCount = [...report.structural, ...report.temporal].filter((p) => p.hidden).length;
  const days = report.history_days;
  return (
    <>
      {report.notes.map((n, i) => (
        <p key={i} className="banner banner-info small" data-testid="prediction-note">
          {safe(n)}
        </p>
      ))}
      <label className="small">
        <input
          type="checkbox"
          checked={showHidden}
          onChange={(e) => setShowHidden(e.target.checked)}
          data-testid="show-hidden"
        />{' '}
        show hidden (did not beat the seasonal baseline){hiddenCount > 0 && ` — ${hiddenCount}`}
      </label>
      <h3 className="section-gap">About the network</h3>
      <PredictionList
        items={visible(report.structural)}
        empty="No structural predictions yet."
        testId="structural-predictions"
      />
      <h3 className="section-gap">Forecasts</h3>
      {days < FORECAST_MIN_DAYS && (
        <p className="muted small" data-testid="forecast-warmup">
          Forecasts need 2 weeks of history ({formatValue(days)} day{days === 1 ? '' : 's'} so far).
        </p>
      )}
      {(days >= FORECAST_MIN_DAYS || report.temporal.length > 0) && (
        <PredictionList items={visible(report.temporal)} empty="No forecasts right now." testId="temporal-predictions" />
      )}
      <TrackRecordCard record={report.track_record} />
    </>
  );
}
