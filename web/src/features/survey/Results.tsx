import type { CoverageVerdict, Heatmap, SurveyAnalysis, ZoneMap } from '../../api/survey.types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { fmtBand, fmtNum, gridDims, rssiColor, VERDICT_COLOR, VERDICT_LABEL } from './survey';

export function VerdictBadge({ verdict }: { verdict: CoverageVerdict }) {
  return (
    <span className={`verdict verdict-${verdict}`} data-testid={`verdict-${verdict}`}>
      {VERDICT_LABEL[verdict]}
    </span>
  );
}

export function RoomVerdicts({ analysis }: { analysis: SurveyAnalysis }) {
  return (
    <section className="card section-gap" data-testid="survey-rooms">
      <h2>
        Room verdicts <EpistemicBadge status="inferred" showLabel />
      </h2>
      {analysis.rooms.length === 0 ? (
        <p className="muted">Record a spot to see verdicts.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Room</th>
                <th>Verdict</th>
                <th>Spots</th>
                <th>RSSI</th>
                <th>Speed</th>
                <th>Ping</th>
                <th>Best band</th>
                <th>Walls to router</th>
                <th>Advice</th>
              </tr>
            </thead>
            <tbody>
              {analysis.rooms.map((r) => (
                <tr key={r.room} data-testid={`room-${r.room}`}>
                  <td>{r.room}</td>
                  <td>
                    <VerdictBadge verdict={r.verdict} /> <EpistemicBadge status={r.epistemic} />
                  </td>
                  <td>{r.spots}</td>
                  <td>{fmtNum(r.rssi_dbm, 0, ' dBm')}</td>
                  <td>{fmtNum(r.rx_rate_mbps, 0, ' Mbps')}</td>
                  <td>{fmtNum(r.gw_rtt_ms, 1, ' ms')}</td>
                  <td>{fmtBand(r.best_band)}</td>
                  <td>{r.walls_estimate === null ? '—' : `~${r.walls_estimate.toFixed(1)}`}</td>
                  <td>
                    {r.advice.length === 0 ? '—' : (
                      <ul className="small">
                        {r.advice.map((a, i) => (
                          <li key={i}>{a}</li>
                        ))}
                      </ul>
                    )}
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

const W = 640;
const H = 400;
const PAD = 50;

export function ZoneMapView({ zones }: { zones: ZoneMap }) {
  const xs = zones.zones.map((z) => z.x);
  const ys = zones.zones.map((z) => z.y);
  const minX = Math.min(...xs), maxX = Math.max(...xs), minY = Math.min(...ys), maxY = Math.max(...ys);
  const sx = (v: number) => (maxX === minX ? W / 2 : PAD + ((v - minX) / (maxX - minX)) * (W - 2 * PAD));
  const sy = (v: number) => (maxY === minY ? H / 2 : PAD + ((v - minY) / (maxY - minY)) * (H - 2 * PAD));
  const pos = new Map(zones.zones.map((z) => [z.id, { x: sx(z.x), y: sy(z.y) }]));
  const maxD = Math.max(1e-9, ...zones.links.map((l) => l.distance));
  return (
    <section className="card section-gap" data-testid="survey-zonemap">
      <h2>
        Zone map <EpistemicBadge status="inferred" showLabel />
      </h2>
      <p className="survey-caption" data-testid="zonemap-caption">
        Inferred layout of how areas relate — not a floor plan
      </p>
      {zones.zones.length === 0 ? (
        <p className="muted">Not enough spots to infer zones yet.</p>
      ) : (
        <svg className="survey-svg" viewBox={`0 0 ${W} ${H}`} role="img" aria-label="Inferred zone map, not a floor plan">
          {zones.links.map((l) => {
            const a = pos.get(l.a);
            const b = pos.get(l.b);
            if (!a || !b) return null;
            const walls = l.walls_estimate ?? 0;
            return (
              <g key={`${l.a}|${l.b}`} data-testid={`zlink-${l.a}-${l.b}`}>
                <line
                  x1={a.x} y1={a.y} x2={b.x} y2={b.y}
                  stroke="currentColor"
                  strokeOpacity={0.5}
                  strokeWidth={Math.max(1, 4 * (1 - l.distance / maxD))}
                  strokeDasharray={walls >= 0.5 ? '6 4' : undefined}
                />
                {walls >= 0.5 && (
                  <text x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 4} fontSize={11} textAnchor="middle" fill="currentColor">
                    ~{walls.toFixed(1)} walls
                  </text>
                )}
              </g>
            );
          })}
          {zones.zones.map((z) => {
            const p = pos.get(z.id)!;
            const router = zones.router_zone === z.id;
            return (
              <g key={z.id} data-testid={`zone-${z.id}`} data-verdict={z.verdict} data-router={router}>
                {router && <circle cx={p.x} cy={p.y} r={26} fill="none" stroke="#7a3fb0" strokeWidth={3} strokeDasharray="4 3" />}
                <circle cx={p.x} cy={p.y} r={18} fill={VERDICT_COLOR[z.verdict]} stroke="#fff" strokeWidth={2}>
                  <title>{`${z.label ?? z.id}: ${VERDICT_LABEL[z.verdict]}`}</title>
                </circle>
                <text x={p.x} y={p.y + 34} fontSize={12} textAnchor="middle" fill="currentColor">
                  {z.label ?? z.id}
                </text>
                {router && (
                  <text x={p.x} y={p.y - 30} fontSize={11} textAnchor="middle" fill="#7a3fb0">
                    Router zone
                  </text>
                )}
              </g>
            );
          })}
        </svg>
      )}
      <p className="small muted">
        Circle colour = verdict ({(['good', 'usable', 'weak', 'dead'] as const).map((v) => VERDICT_LABEL[v]).join(', ')}); dashed
        lines cross likely walls; shorter, thicker lines mean more open between areas.
        {zones.stress !== null && (
          <>
            {' '}
            Layout stress <span data-testid="zone-stress">{zones.stress.toFixed(2)}</span> (lower = the 2D picture fits better).
          </>
        )}
      </p>
      {zones.zones.some((z) => Object.keys(z.labels).length > 1) && (
        <ul className="small" data-testid="zone-merged">
          {zones.zones
            .filter((z) => Object.keys(z.labels).length > 1)
            .map((z) => (
              <li key={z.id}>{Object.keys(z.labels).join(' + ')} look like one open area.</li>
            ))}
        </ul>
      )}
      {zones.notes.length > 0 && (
        <ul className="small muted">
          {zones.notes.map((n, i) => (
            <li key={i}>{n}</li>
          ))}
        </ul>
      )}
    </section>
  );
}

export function HeatmapView({ heatmap, analysis }: { heatmap: Heatmap; analysis: SurveyAnalysis }) {
  const gd = gridDims(analysis.survey);
  const w = Math.max(gd.w, heatmap.cols * heatmap.cell);
  const h = Math.max(gd.h, heatmap.rows * heatmap.cell);
  return (
    <section className="card section-gap" data-testid="survey-heatmap">
      <h2>
        Heatmap <EpistemicBadge status="observed" /> <EpistemicBadge status="inferred" showLabel />
      </h2>
      <p className="survey-caption">Observed at dots, Inferred between</p>
      <svg className="survey-svg" viewBox={`0 0 ${w} ${h}`} role="img" aria-label="Signal strength heatmap">
        <defs>
          <pattern id="survey-hatch" width={0.5} height={0.5} patternUnits="userSpaceOnUse" patternTransform="rotate(45)">
            <line x1={0} y1={0} x2={0} y2={0.5} stroke="currentColor" strokeOpacity={0.3} strokeWidth={0.08} />
          </pattern>
        </defs>
        {heatmap.rssi_dbm.map((v, i) => {
          const cx = i % heatmap.cols;
          const cy = Math.floor(i / heatmap.cols);
          return (
            <rect
              key={i}
              x={cx * heatmap.cell} y={cy * heatmap.cell} width={heatmap.cell} height={heatmap.cell}
              fill={v === null ? 'url(#survey-hatch)' : rssiColor(v)}
              fillOpacity={v === null ? 1 : 0.8}
              data-testid={`cell-${cx}-${cy}`}
              data-rssi={v ?? 'none'}
            />
          );
        })}
        {analysis.survey.rooms.map((r, i) => (
          <g key={i}>
            <rect x={r.x} y={r.y} width={r.w} height={r.h} fill="none" stroke="currentColor" strokeWidth={0.12} />
            <text x={r.x + 0.2} y={r.y + 0.8} fontSize={0.7} fill="currentColor">
              {r.name}
            </text>
          </g>
        ))}
        {analysis.spots
          .filter((s) => s.x !== null && s.y !== null)
          .map((s) => (
            <circle key={s.id} data-testid={`heat-spot-${s.id}`} cx={s.x!} cy={s.y!} r={0.3} fill="#fff" stroke="#000" strokeWidth={0.1} />
          ))}
      </svg>
      <p className="small muted">
        Colour = own-network signal (red weak to green strong); hatched cells are too far from any spot to say. Method:{' '}
        {heatmap.method}.
      </p>
    </section>
  );
}

export function SurveyResults({ analysis }: { analysis: SurveyAnalysis }) {
  return (
    <>
      <RoomVerdicts analysis={analysis} />
      {analysis.zones && <ZoneMapView zones={analysis.zones} />}
      {analysis.heatmap && <HeatmapView heatmap={analysis.heatmap} analysis={analysis} />}
      {(analysis.summary.length > 0 || analysis.notes.length > 0) && (
        <section className="card section-gap" data-testid="survey-summary">
          <h2>
            Summary <EpistemicBadge status="inferred" showLabel />
          </h2>
          {analysis.summary.length > 0 && (
            <ul>
              {analysis.summary.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          )}
          {analysis.notes.length > 0 && (
            <ul className="small muted" data-testid="survey-notes">
              {analysis.notes.map((s, i) => (
                <li key={i}>{s}</li>
              ))}
            </ul>
          )}
        </section>
      )}
    </>
  );
}
