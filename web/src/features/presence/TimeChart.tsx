import { useId, useState, type MouseEvent } from 'react';

export interface TimePoint {
  /** ms since epoch */
  t: number;
  /** null = no measurement (drawn as a gap) */
  v: number | null;
}

export interface TimeSeries {
  name: string;
  points: TimePoint[];
  /** CSS modifier: `ts-line-1` (solid accent) or `ts-line-2` (lighter, dashed). */
  variant: 1 | 2;
  /** Draw as steps (value holds until the next point), e.g. station counts. */
  step?: boolean;
}

const W = 640;
const H = 180;
const M = { top: 12, right: 16, bottom: 26, left: 44 };
const PW = W - M.left - M.right;
const PH = H - M.top - M.bottom;

/** Round `max` up to a readable axis maximum (1, 2, 5 × 10^n). */
export function niceMax(max: number): number {
  if (!(max > 0)) return 1;
  const p = 10 ** Math.floor(Math.log10(max));
  for (const m of [1, 2, 5, 10]) if (m * p >= max) return m * p;
  return 10 * p;
}

/** SVG path segments for a series; nulls break the line. */
export function seriesPath(
  points: TimePoint[],
  x: (t: number) => number,
  y: (v: number) => number,
  step = false,
): string {
  let d = '';
  let prev: { x: number; y: number } | null = null;
  for (const p of points) {
    if (p.v === null) {
      prev = null;
      continue;
    }
    const px = x(p.t);
    const py = y(p.v);
    if (prev === null) d += `M${px.toFixed(1)},${py.toFixed(1)}`;
    else if (step) d += `H${px.toFixed(1)}V${py.toFixed(1)}`;
    else d += `L${px.toFixed(1)},${py.toFixed(1)}`;
    prev = { x: px, y: py };
  }
  return d;
}

function timeLabel(t: number, spanMs: number): string {
  const d = new Date(t);
  return spanMs > 36 * 3_600_000
    ? d.toLocaleString(undefined, { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' })
    : d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
}

/**
 * Small time-series chart (plain SVG, one y-axis): recessive grid, 2px lines, a crosshair +
 * tooltip on hover, a legend for 2+ series and the data as a table.
 */
export function TimeChart({
  title,
  description,
  series,
  start,
  end,
  unit,
  format = (v) => v.toLocaleString(undefined, { maximumFractionDigits: 1 }),
  yMax,
  testId,
}: {
  title: string;
  description: string;
  series: TimeSeries[];
  start: number;
  end: number;
  unit: string;
  format?: (v: number) => string;
  yMax?: number;
  testId?: string;
}) {
  const uid = useId();
  const [hover, setHover] = useState<number | null>(null);
  const span = Math.max(end - start, 1);
  const values = series.flatMap((s) => s.points.map((p) => p.v).filter((v): v is number => v !== null));
  const top = yMax ?? niceMax(Math.max(0, ...values));
  const x = (t: number) => M.left + ((t - start) / span) * PW;
  const y = (v: number) => M.top + PH - (Math.min(v, top) / top) * PH;
  const yTicks = [0, top / 2, top];
  const xTicks = [start, start + span / 2, end];

  // Hover snaps to the nearest timestamp of any series.
  const times = [...new Set(series.flatMap((s) => s.points.map((p) => p.t)))].sort((a, b) => a - b);
  const onMove = (e: MouseEvent<SVGRectElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    if (rect.width === 0 || times.length === 0) return;
    const t = start + ((e.clientX - rect.left) / rect.width) * span;
    let best = 0;
    for (let i = 1; i < times.length; i++) if (Math.abs(times[i]! - t) < Math.abs(times[best]! - t)) best = i;
    setHover(times[best]!);
  };
  const valueAt = (s: TimeSeries, t: number) => s.points.find((p) => p.t === t)?.v ?? null;
  const fmt = (v: number | null) => (v === null ? 'no data' : `${format(v)} ${unit}`.trim());

  return (
    <figure className="ts-chart" data-testid={testId}>
      <div className="ts-plot">
        <svg
          role="img"
          aria-labelledby={`${uid}-t ${uid}-d`}
          viewBox={`0 0 ${W} ${H}`}
          className="ts-svg"
        >
          <title id={`${uid}-t`}>{title}</title>
          <desc id={`${uid}-d`}>{description}</desc>
          {yTicks.map((v) => (
            <g key={v} className="ts-grid">
              <line x1={M.left} x2={M.left + PW} y1={y(v)} y2={y(v)} />
              <text x={M.left - 6} y={y(v) + 4} textAnchor="end">
                {format(v)}
              </text>
            </g>
          ))}
          {xTicks.map((t, i) => (
            <text
              key={t}
              className="ts-tick"
              x={x(t)}
              y={H - 8}
              textAnchor={i === 0 ? 'start' : i === 2 ? 'end' : 'middle'}
            >
              {timeLabel(t, span)}
            </text>
          ))}
          <line className="ts-axis" x1={M.left} x2={M.left + PW} y1={M.top + PH} y2={M.top + PH} />
          {series.map((s) => (
            <path key={s.name} className={`ts-line ts-line-${s.variant}`} d={seriesPath(s.points, x, y, s.step)} />
          ))}
          {hover !== null && (
            <g className="ts-hover">
              <line x1={x(hover)} x2={x(hover)} y1={M.top} y2={M.top + PH} />
              {series.map((s) => {
                const v = valueAt(s, hover);
                return v === null ? null : (
                  <circle key={s.name} className={`ts-dot ts-line-${s.variant}`} cx={x(hover)} cy={y(v)} r={4} />
                );
              })}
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
        </svg>
        {hover !== null && (
          <div
            className="ts-tooltip small"
            role="status"
            style={{ left: `${(x(hover) / W) * 100}%` }}
            data-testid={testId ? `${testId}-tooltip` : undefined}
          >
            <div className="muted">{new Date(hover).toLocaleString()}</div>
            {series.map((s) => (
              <div key={s.name}>
                {series.length > 1 && <span className={`ts-swatch ts-line-${s.variant}`} aria-hidden="true" />}
                {s.name}: <strong>{fmt(valueAt(s, hover))}</strong>
              </div>
            ))}
          </div>
        )}
      </div>
      <figcaption className="small">
        {series.length > 1 && (
          <ul className="rel-legend" aria-label="Legend">
            {series.map((s) => (
              <li key={s.name}>
                <span className={`ts-swatch ts-line-${s.variant}`} aria-hidden="true" /> {s.name}
              </li>
            ))}
          </ul>
        )}
        <details>
          <summary>Data as a table</summary>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  {series.map((s) => (
                    <th key={s.name} scope="col">
                      {s.name}
                      {unit && ` (${unit})`}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {times.map((t) => (
                  <tr key={t}>
                    <td>{new Date(t).toLocaleString()}</td>
                    {series.map((s) => {
                      const v = valueAt(s, t);
                      return <td key={s.name}>{v === null ? '—' : format(v)}</td>;
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      </figcaption>
    </figure>
  );
}
