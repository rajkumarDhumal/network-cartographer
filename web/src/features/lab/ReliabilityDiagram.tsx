import { useId } from 'react';
import type { CalibrationBin } from '../../api/types';
import { DIAGRAM, binLabel, binRadius, formatMetric, plotHeight, plotWidth, xOf, yOf } from './lab';

const TICKS = [0, 0.25, 0.5, 0.75, 1];

/**
 * Reliability diagram (plain SVG): x = mean predicted confidence, y = observed accuracy, one dot
 * per non-empty bin sized by count, and the "perfectly calibrated" diagonal. Renders nothing for
 * an empty calibration.
 */
export function ReliabilityDiagram({ bins, ece }: { bins: CalibrationBin[]; ece?: number | null }) {
  const uid = useId();
  const shown = bins.filter((b) => b.count > 0);
  if (shown.length === 0) return null;
  const maxCount = Math.max(...shown.map((b) => b.count));
  const titleId = `${uid}-title`;
  const descId = `${uid}-desc`;
  const { size, margin } = DIAGRAM;
  const x0 = margin.left;
  const y0 = margin.top + plotHeight();

  return (
    <figure className="reliability" data-testid="reliability-diagram">
      <svg
        role="img"
        aria-labelledby={`${titleId} ${descId}`}
        viewBox={`0 0 ${size} ${size}`}
        width={size}
        height={size}
        className="reliability-svg"
      >
        <title id={titleId}>Reliability diagram (simulated)</title>
        <desc id={descId}>
          Observed accuracy against mean predicted confidence for {shown.length} bin{shown.length === 1 ? '' : 's'}.
          Dots on the diagonal are perfectly calibrated; below it means over-confident.
        </desc>
        {/* recessive grid + axes */}
        {TICKS.map((t) => (
          <g key={t} className="rel-grid">
            <line x1={xOf(t)} y1={margin.top} x2={xOf(t)} y2={y0} />
            <line x1={x0} y1={yOf(t)} x2={x0 + plotWidth()} y2={yOf(t)} />
          </g>
        ))}
        <rect x={x0} y={margin.top} width={plotWidth()} height={plotHeight()} className="rel-frame" />
        {TICKS.map((t) => (
          <g key={`l${t}`} className="rel-tick">
            <text x={xOf(t)} y={y0 + 14} textAnchor="middle">
              {t}
            </text>
            <text x={x0 - 6} y={yOf(t) + 4} textAnchor="end">
              {t}
            </text>
          </g>
        ))}
        <text className="rel-axis-label" x={x0 + plotWidth() / 2} y={size - 6} textAnchor="middle">
          Mean predicted confidence
        </text>
        <text
          className="rel-axis-label"
          x={12}
          y={margin.top + plotHeight() / 2}
          textAnchor="middle"
          transform={`rotate(-90 12 ${margin.top + plotHeight() / 2})`}
        >
          Observed accuracy
        </text>
        <line
          data-testid="calibration-diagonal"
          className="rel-diagonal"
          x1={xOf(0)}
          y1={yOf(0)}
          x2={xOf(1)}
          y2={yOf(1)}
        >
          <title>Perfectly calibrated</title>
        </line>
        {shown.map((b) => (
          <circle
            key={`${b.lower}-${b.upper}`}
            data-testid="calibration-dot"
            className="rel-dot"
            cx={xOf(b.mean_confidence)}
            cy={yOf(b.accuracy)}
            r={binRadius(b.count, maxCount)}
          >
            <title>{binLabel(b)}</title>
          </circle>
        ))}
      </svg>
      <figcaption className="small">
        <ul className="rel-legend" aria-label="Legend">
          <li>
            <span className="rel-legend-dot" aria-hidden="true" /> Bin (size = number of predictions)
          </li>
          <li>
            <span className="rel-legend-line" aria-hidden="true" /> Perfectly calibrated
          </li>
        </ul>
        {ece !== undefined && ece !== null && (
          <p data-testid="ece">
            Expected calibration error: <strong>{formatMetric(ece)}</strong>
          </p>
        )}
        <details>
          <summary>Bins as a table</summary>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Bin</th>
                  <th scope="col">Mean confidence</th>
                  <th scope="col">Observed accuracy</th>
                  <th scope="col">n</th>
                </tr>
              </thead>
              <tbody>
                {bins.map((b) => (
                  <tr key={`${b.lower}-${b.upper}`}>
                    <td className="mono">
                      {b.lower.toFixed(2)}–{b.upper.toFixed(2)}
                    </td>
                    <td>{b.count > 0 ? formatMetric(b.mean_confidence) : '—'}</td>
                    <td>{b.count > 0 ? formatMetric(b.accuracy) : '—'}</td>
                    <td>{b.count.toLocaleString()}</td>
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
