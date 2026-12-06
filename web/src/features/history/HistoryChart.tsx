import { useId, useState, type MouseEvent } from 'react';
import type { ChangeEvent, TimeSeries } from '../../api/types';
import { niceMax, seriesPath, type TimePoint } from '../presence/TimeChart';
import { direction, formatValue, suppressionLabel } from './history';

const W = 640;
const H = 220;
const M = { top: 18, right: 16, bottom: 26, left: 48 };
const PW = W - M.left - M.right;
const PH = H - M.top - M.bottom;

interface BandPoint {
  t: number;
  lo: number;
  hi: number;
}

/** Split points into runs wherever consecutive timestamps are further apart than `maxGap`. */
export function runs<T extends { t: number }>(points: T[], maxGap: number): T[][] {
  const out: T[][] = [];
  let cur: T[] = [];
  for (const p of points) {
    const prev = cur[cur.length - 1];
    if (prev && p.t - prev.t > maxGap) {
      out.push(cur);
      cur = [];
    }
    cur.push(p);
  }
  if (cur.length) out.push(cur);
  return out;
}

/** Closed SVG area between `lo` and `hi` for each run. */
export function bandPath(
  points: BandPoint[],
  maxGap: number,
  x: (t: number) => number,
  y: (v: number) => number,
): string {
  return runs(points, maxGap)
    .map((r) => {
      const upper = r.map((p) => `${x(p.t).toFixed(1)},${y(p.hi).toFixed(1)}`);
      const lower = [...r].reverse().map((p) => `${x(p.t).toFixed(1)},${y(p.lo).toFixed(1)}`);
      return `M${upper.join('L')}L${lower.join('L')}Z`;
    })
    .join('');
}

/** Line points with a null inserted at every gap, so the line breaks there. */
function gapped(points: TimePoint[], maxGap: number): TimePoint[] {
  return runs(points, maxGap).flatMap((r, i) => (i === 0 ? r : [{ t: r[0]!.t - 1, v: null }, ...r]));
}

const ms = (iso: string) => new Date(iso).getTime();

function timeLabel(t: number, spanMs: number): string {
  const d = new Date(t);
  return spanMs > 36 * 3_600_000
    ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
    : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

/**
 * One series over time: median (p50) line, p95 shading above it, the seasonal baseline band
 * (low–high, median dashed) and detected changes as markers. One y-axis, crosshair tooltip,
 * legend and a data table.
 */
export function HistoryChart({
  series,
  events,
  start,
  end,
}: {
  series: TimeSeries;
  events: ChangeEvent[];
  start: number;
  end: number;
}) {
  const uid = useId();
  const [hover, setHover] = useState<number | null>(null);
  const [hoverEvent, setHoverEvent] = useState<ChangeEvent | null>(null);
  const span = Math.max(end - start, 1);
  const res = Math.max(series.resolution_s, 1) * 1000;
  const maxGap = res * 2.5;
  const unit = series.unit;

  const pts = series.points
    .map((p) => ({ t: ms(p.start), p50: p.p50, p95: p.p95, n: p.n }))
    .filter((p) => Number.isFinite(p.t) && p.t >= start - res && p.t <= end)
    .sort((a, b) => a.t - b.t);
  const base = series.baseline
    .map((b) => ({ t: ms(b.start), median: b.median, lo: b.low, hi: b.high }))
    .filter((b) => Number.isFinite(b.t) && b.t >= start - res && b.t <= end)
    .sort((a, b) => a.t - b.t);
  const marks = events
    .map((e) => ({ e, t: ms(e.at) }))
    .filter((m) => Number.isFinite(m.t) && m.t >= start && m.t <= end);

  const top = niceMax(Math.max(0, ...pts.map((p) => Math.max(p.p50, p.p95)), ...base.map((b) => b.hi)));
  const bottom = Math.min(0, ...pts.map((p) => p.p50), ...base.map((b) => b.lo));
  const x = (t: number) => M.left + ((t - start) / span) * PW;
  const y = (v: number) => M.top + PH - ((Math.min(v, top) - bottom) / (top - bottom || 1)) * PH;
  const yTicks = bottom < 0 ? [bottom, 0, top] : [0, top / 2, top];
  const xTicks = [start, start + span / 2, end];

  const hasBaseline = base.length > 0;
  const fmt = (v: number | null | undefined) => formatValue(v, unit);

  const times = [...new Set([...pts.map((p) => p.t), ...base.map((b) => b.t)])].sort((a, b) => a - b);
  const onMove = (e: MouseEvent<SVGRectElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width === 0 || times.length === 0) return;
    const t = start + ((e.clientX - rect.left) / rect.width) * span;
    let best = 0;
    for (let i = 1; i < times.length; i++) if (Math.abs(times[i]! - t) < Math.abs(times[best]! - t)) best = i;
    setHover(times[best]!);
  };
  const pointAt = (t: number) => pts.find((p) => p.t === t);
  const baseAt = (t: number) => base.find((b) => b.t === t);
  const hp = hover !== null ? pointAt(hover) : undefined;
  const hb = hover !== null ? baseAt(hover) : undefined;

  return (
    <figure className="ts-chart" data-testid="history-chart">
      <div className="ts-plot">
        <svg role="img" aria-labelledby={`${uid}-t ${uid}-d`} viewBox={`0 0 ${W} ${H}`} className="ts-svg">
          <title id={`${uid}-t`}>{series.title}</title>
          <desc id={`${uid}-d`}>
            {`Median and 95th percentile of ${series.title} per ${Math.round(series.resolution_s / 60)} min${
              hasBaseline ? ', with the usual range for this time of week' : ''
            }; ${marks.length} detected change${marks.length === 1 ? '' : 's'} marked.`}
          </desc>
          {yTicks.map((v) => (
            <g key={v} className="ts-grid">
              <line x1={M.left} x2={M.left + PW} y1={y(v)} y2={y(v)} />
              <text x={M.left - 6} y={y(v) + 4} textAnchor="end">
                {formatValue(v)}
              </text>
            </g>
          ))}
          {xTicks.map((t, i) => (
            <text key={t} className="ts-tick" x={x(t)} y={H - 8} textAnchor={i === 0 ? 'start' : i === 2 ? 'end' : 'middle'}>
              {timeLabel(t, span)}
            </text>
          ))}
          <line className="ts-axis" x1={M.left} x2={M.left + PW} y1={M.top + PH} y2={M.top + PH} />
          {hasBaseline && (
            <>
              <path className="hc-band" data-testid="baseline-band" d={bandPath(base, maxGap, x, y)} />
              <path
                className="hc-median"
                d={seriesPath(gapped(base.map((b) => ({ t: b.t, v: b.median })), maxGap), x, y)}
              />
            </>
          )}
          <path
            className="hc-p95"
            d={bandPath(
              pts.map((p) => ({ t: p.t, lo: p.p50, hi: Math.max(p.p50, p.p95) })),
              maxGap,
              x,
              y,
            )}
          />
          <path
            className="ts-line ts-line-1"
            d={seriesPath(gapped(pts.map((p) => ({ t: p.t, v: p.p50 })), maxGap), x, y)}
          />
          {hover !== null && (
            <g className="ts-hover">
              <line x1={x(hover)} x2={x(hover)} y1={M.top} y2={M.top + PH} />
              {hp && <circle className="ts-dot ts-line-1" cx={x(hover)} cy={y(hp.p50)} r={4} />}
            </g>
          )}
          <rect
            className="ts-hit"
            x={M.left}
            y={M.top}
            width={PW}
            height={PH}
            onMouseMove={onMove}
            onMouseLeave={() => setHover(null)}
          />
          {marks.map(({ e, t }) => {
            const d = direction(e.direction);
            const why = e.suppressed ? ` — not alerted: ${suppressionLabel(e.suppressed)}` : '';
            const label = `${d.label} ${fmt(e.before)} → ${fmt(e.after)} at ${new Date(t).toLocaleString()}${why}`;
            return (
              <g
                key={e.id}
                className={`hc-marker${e.suppressed ? ' hc-marker-suppressed' : ''}`}
                data-testid="change-marker"
                data-suppressed={e.suppressed ?? undefined}
                tabIndex={0}
                role="img"
                aria-label={`Change: ${label}`}
                onMouseEnter={() => setHoverEvent(e)}
                onMouseLeave={() => setHoverEvent(null)}
                onFocus={() => setHoverEvent(e)}
                onBlur={() => setHoverEvent(null)}
              >
                <title>{label}</title>
                <line x1={x(t)} x2={x(t)} y1={M.top} y2={M.top + PH} />
                <rect className="hc-marker-hit" x={x(t) - 8} y={M.top - 12} width={16} height={PH + 12} />
                <circle cx={x(t)} cy={M.top - 4} r={5} />
              </g>
            );
          })}
        </svg>
        {hoverEvent ? (
          <div
            className="ts-tooltip small"
            role="status"
            style={{ left: `${(x(ms(hoverEvent.at)) / W) * 100}%` }}
            data-testid="change-marker-tooltip"
          >
            <div className="muted">{new Date(hoverEvent.at).toLocaleString()}</div>
            <div>
              {direction(hoverEvent.direction).arrow} {fmt(hoverEvent.before)} → <strong>{fmt(hoverEvent.after)}</strong>
            </div>
            {hoverEvent.suppressed && <div>Not alerted: {suppressionLabel(hoverEvent.suppressed)}</div>}
          </div>
        ) : (
          hover !== null && (
            <div className="ts-tooltip small" role="status" style={{ left: `${(x(hover) / W) * 100}%` }}>
              <div className="muted">{new Date(hover).toLocaleString()}</div>
              <div>
                Median: <strong>{hp ? fmt(hp.p50) : 'no data'}</strong>
              </div>
              {hp && (
                <div>
                  95th percentile: <strong>{fmt(hp.p95)}</strong>
                </div>
              )}
              {hb && (
                <div>
                  Usual: {fmt(hb.lo)} – {fmt(hb.hi)}
                </div>
              )}
            </div>
          )
        )}
      </div>
      <figcaption className="small">
        <ul className="rel-legend" aria-label="Legend">
          <li>
            <span className="ts-swatch ts-line-1" aria-hidden="true" /> Median
          </li>
          <li>
            <span className="hc-key hc-key-p95" aria-hidden="true" /> up to 95th percentile
          </li>
          {hasBaseline && (
            <li>
              <span className="hc-key hc-key-band" aria-hidden="true" /> usual range for this time of week
            </li>
          )}
          {marks.length > 0 && (
            <li>
              <span className="hc-key-marker" aria-hidden="true" /> detected change (faded = not alerted)
            </li>
          )}
        </ul>
        <details>
          <summary>Data as a table</summary>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Median{unit && ` (${unit})`}</th>
                  <th scope="col">95th pct{unit && ` (${unit})`}</th>
                  {hasBaseline && <th scope="col">Usual range{unit && ` (${unit})`}</th>}
                </tr>
              </thead>
              <tbody>
                {times.map((t) => {
                  const p = pointAt(t);
                  const b = baseAt(t);
                  return (
                    <tr key={t}>
                      <td>{new Date(t).toLocaleString()}</td>
                      <td>{p ? formatValue(p.p50) : '—'}</td>
                      <td>{p ? formatValue(p.p95) : '—'}</td>
                      {hasBaseline && <td>{b ? `${formatValue(b.lo)} – ${formatValue(b.hi)}` : '—'}</td>}
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </details>
      </figcaption>
    </figure>
  );
}
