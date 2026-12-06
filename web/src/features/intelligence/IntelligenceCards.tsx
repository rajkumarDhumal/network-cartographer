import { useState } from 'react';
import { Link } from 'react-router-dom';
import { useInferenceRun, useReviewLink, useRunInference } from '../../api/inference';
import type {
  AttachmentSummary,
  HypothesisSet,
  IdentityLink,
  InferenceReport,
  MediumEstimate,
  RadioAttachment,
  Recommendation,
  ReviewState,
  TopologyHypothesis,
} from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { HypothesisDiagram } from './HypothesisDiagram';
import {
  bits,
  DECISION_LABEL,
  diffNodes,
  EQUIVALENCE_HEADING,
  INTRUSIVENESS_CLASS,
  INTRUSIVENESS_LABEL,
  keyFeatures,
  MEDIUM_LABEL,
  NO_MERGE_NOTE,
  NODE_KIND_LABEL,
  num,
  pct,
  redactBssid,
  redactHw,
  seconds,
  sortRecommendations,
} from './intelligence';

export const RTT_CHECKBOX_LABEL = 'Measure device RTT profiles (light probing)';

function Evidence({ items, label = 'Evidence' }: { items: string[]; label?: string }) {
  if (items.length === 0) return <span className="muted">—</span>;
  return (
    <details>
      <summary className="small">
        {label} ({items.length})
      </summary>
      <ul className="bullets small">
        {items.map((e, i) => (
          <li key={i}>{redactHw(e)}</li>
        ))}
      </ul>
    </details>
  );
}

/** Single-hue probability meter with the value as text (identity never by colour alone). */
function Meter({ p, label, testId }: { p: number; label: string; testId?: string }) {
  const w = Math.max(0, Math.min(100, p * 100));
  return (
    <span className="prob-meter" title={`${label}: ${pct(p)}`} data-testid={testId}>
      <span className="chan-track" role="img" aria-label={`${label} ${pct(p)}`}>
        <span className="chan-bar" style={{ width: `${Math.max(w, p > 0 ? 1 : 0)}%` }} />
      </span>
      <span className="prob-value">{pct(p)}</span>
    </span>
  );
}

// ---------------------------------------------------------------- run bar

/** Run inference + RTT checkbox, SSE progress, last run time and algorithms. */
export function RunBar({ networkId, report }: { networkId: string | undefined; report: InferenceReport | undefined }) {
  const [rtt, setRtt] = useState(false);
  const run = useRunInference();
  const progress = useInferenceRun();
  const running = progress !== null;
  return (
    <section className="card capture-bar" aria-label="Inference run" data-testid="inference-run-bar">
      <div className="capture-row">
        <span data-testid="inference-state">
          {running ? <span className="tag tag-ok">running</span> : <span className="tag tag-info">idle</span>}
        </span>
        <dl className="capture-stats small">
          <dt>Last run</dt>
          <dd data-testid="inference-last-run">{report ? formatDateTime(report.at) : 'never'}</dd>
        </dl>
        <label className="small">
          <input type="checkbox" checked={rtt} onChange={(e) => setRtt(e.target.checked)} disabled={running} />{' '}
          {RTT_CHECKBOX_LABEL}
        </label>
        <span className="capture-buttons">
          <button
            type="button"
            className="btn btn-primary"
            disabled={running || run.isPending || networkId === undefined}
            onClick={() => run.mutate({ networkId, rttProfiles: rtt })}
          >
            {running || run.isPending ? 'Running…' : 'Run inference'}
          </button>
        </span>
      </div>
      {running && (
        <div className="job-progress small section-gap" data-testid="inference-progress">
          <progress
            max={progress.total || 1}
            value={progress.total ? progress.done : undefined}
            aria-label="Inference progress"
          />
          <span>
            {progress.phase ?? 'starting'}
            {progress.total > 0 && ` (${progress.done}/${progress.total})`}
          </span>
        </div>
      )}
      {rtt && (
        <p className="small muted">
          Sends a few echo requests to each known device and to the gateway; needs a probe-tier authorization for this
          network, otherwise it is skipped with a note.
        </p>
      )}
      {report && report.algorithms.length > 0 && (
        <p className="small muted" data-testid="inference-algorithms">
          Algorithms:{' '}
          {report.algorithms.map(([name, ver]) => (
            <span key={`${name}-${ver}`} className="chip mono">
              {name} {ver}
            </span>
          ))}
        </p>
      )}
      {run.isError && <ActionError error={run.error} action="Could not start inference" />}
    </section>
  );
}

// ---------------------------------------------------------------- hypotheses

function HypothesisDetail({ h }: { h: TopologyHypothesis }) {
  return (
    <>
      <p className="small">{redactHw(h.description)}</p>
      <p className="small muted">
        Complexity {h.complexity} · log-likelihood {num(h.log_likelihood)} · log-prior {num(h.log_prior)}
      </p>
      <div className="hyp-evidence">
        <Evidence items={h.supporting} label="Supporting" />
        <Evidence items={h.contradicting} label="Contradicting" />
      </div>
    </>
  );
}

export function HypothesesSection({ set }: { set: HypothesisSet }) {
  const ranked = [...set.hypotheses].sort((a, b) => a.rank - b.rank);
  const [selected, setSelected] = useState<string | null>(null);
  const [compare, setCompare] = useState<string[]>([]);
  const current = ranked.find((h) => h.id === selected) ?? ranked[0];
  const toggleCompare = (id: string) =>
    setCompare((c) => (c.includes(id) ? c.filter((x) => x !== id) : [...c, id].slice(-2)));
  const pair = compare.map((id) => ranked.find((h) => h.id === id)).filter((h): h is TopologyHypothesis => !!h);

  return (
    <section className="card section-gap" aria-labelledby="hyp-h" data-testid="hypotheses">
      <h2 id="hyp-h">
        Topology hypotheses <EpistemicBadge status="inferred" />
      </h2>
      <p className="small muted">
        Candidate models of how your network is wired, ranked by posterior probability. Hidden boxes are implied by a
        hypothesis, not observed. <span data-testid="entropy">uncertainty: {bits(set.entropy_bits)} bits</span>
        {' · '}
        <span className="mono">{set.algorithm}</span>
      </p>

      {set.equivalence_notes.length > 0 && (
        <div className="banner banner-info equivalence" data-testid="equivalence-notes">
          <strong>{EQUIVALENCE_HEADING}</strong>
          <ul>
            {set.equivalence_notes.map((n, i) => (
              <li key={i}>{redactHw(n)}</li>
            ))}
          </ul>
        </div>
      )}

      {ranked.length === 0 ? (
        <p className="muted">No hypotheses — not enough observations yet.</p>
      ) : (
        <>
          <ol className="hyp-list">
            {ranked.map((h) => (
              <li
                key={h.id}
                className={`hyp-item${current?.id === h.id ? ' hyp-selected' : ''}`}
                data-testid="hypothesis"
              >
                <div className="hyp-row">
                  <button
                    type="button"
                    className="link-btn hyp-title"
                    aria-pressed={current?.id === h.id}
                    onClick={() => setSelected(h.id)}
                  >
                    #{h.rank} {redactHw(h.label)}
                  </button>
                  <Meter p={h.posterior} label="Posterior probability" testId="hyp-posterior" />
                  <label className="small hyp-compare">
                    <input type="checkbox" checked={compare.includes(h.id)} onChange={() => toggleCompare(h.id)} />{' '}
                    Compare
                  </label>
                </div>
                <HypothesisDetail h={h} />
              </li>
            ))}
          </ol>

          {current && pair.length < 2 && (
            <div className="section-gap" data-testid="hyp-selected">
              <h3>
                #{current.rank} {redactHw(current.label)}
              </h3>
              <HypothesisDiagram hypothesis={current} testId="hyp-diagram" />
              {compare.length === 1 && <p className="small muted">Tick a second hypothesis to compare side by side.</p>}
            </div>
          )}

          {pair.length === 2 && <CompareView a={pair[0]!} b={pair[1]!} onClear={() => setCompare([])} />}
        </>
      )}
    </section>
  );
}

function CompareView({ a, b, onClear }: { a: TopologyHypothesis; b: TopologyHypothesis; onClear: () => void }) {
  const d = diffNodes(a, b);
  const col = (h: TopologyHypothesis, only: typeof d.onlyA) => (
    <div className="hyp-compare-col" data-testid="compare-col">
      <h3>
        #{h.rank} {redactHw(h.label)} <span className="small muted">({pct(h.posterior)})</span>
      </h3>
      <HypothesisDiagram hypothesis={h} />
      <p className="small">
        Only in this one:{' '}
        {only.length === 0
          ? 'nothing'
          : only.map((n) => `${NODE_KIND_LABEL[n.kind] ?? n.kind} “${redactHw(n.label)}”`).join(', ')}
      </p>
      <p className="small muted">Complexity {h.complexity}</p>
    </div>
  );
  return (
    <div className="section-gap" data-testid="hyp-compare">
      <div className="actions">
        <h3 className="hyp-compare-title">Side-by-side comparison</h3>
        <button type="button" className="btn" onClick={onClear}>
          Clear comparison
        </button>
      </div>
      <div className="grid hyp-compare-grid">
        {col(a, d.onlyA)}
        {col(b, d.onlyB)}
      </div>
    </div>
  );
}

// ---------------------------------------------------------------- recommendations

export function RecommendationsTable({ recs }: { recs: Recommendation[] }) {
  const sorted = sortRecommendations(recs);
  return (
    <section className="card section-gap" aria-labelledby="recs-h" data-testid="recommendations">
      <h2 id="recs-h">Recommended next measurements</h2>
      <p className="small muted">
        Ranked by expected information gain per unit of cost: how much each measurement would reduce the uncertainty
        between the hypotheses above.
      </p>
      {sorted.length === 0 ? (
        <p className="muted">Nothing to recommend — the current measurements cannot be improved on cheaply.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Measurement</th>
                <th scope="col">Expected gain</th>
                <th scope="col">Cost</th>
                <th scope="col">Gain / cost</th>
                <th scope="col">Intrusiveness</th>
                <th scope="col">Requires</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((r) => (
                <tr key={r.key} data-testid="recommendation">
                  <td>
                    <strong>{redactHw(r.title)}</strong>
                    {r.intrusiveness === 'manual' && (
                      <>
                        {' '}
                        <span className="tag tag-owner" data-testid="owner-action">
                          you do this
                        </span>
                      </>
                    )}
                    <div className="small muted">{redactHw(r.description)}</div>
                  </td>
                  <td data-testid="rec-gain">{bits(r.expected_gain_bits)} bits</td>
                  <td className="small">
                    {r.intrusiveness === 'manual' ? (
                      <span className="muted">owner time</span>
                    ) : (
                      <>
                        {r.probes} probe{r.probes === 1 ? '' : 's'} · {seconds(r.seconds)}
                      </>
                    )}
                  </td>
                  <td>{num(r.gain_per_cost, 3)}</td>
                  <td>
                    <span className={INTRUSIVENESS_CLASS[r.intrusiveness] ?? 'tag tag-info'}>
                      {INTRUSIVENESS_LABEL[r.intrusiveness] ?? r.intrusiveness}
                    </span>
                  </td>
                  <td className="small">{r.requires ?? <span className="muted">—</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- wired vs wireless

function featureName(k: string): string {
  return k.replace(/_/g, ' ');
}

export function MediaTable({ media }: { media: MediumEstimate[] }) {
  const sorted = [...media].sort((a, b) => b.p_wireless - a.p_wireless);
  return (
    <section className="card section-gap" aria-labelledby="media-h" data-testid="media">
      <h2 id="media-h">
        Wired vs wireless <EpistemicBadge status="inferred" />
      </h2>
      <p className="small muted">
        Estimated from round-trip-time profiles: a device on Wi-Fi adds its own radio jitter on top of the gateway's. A
        medium is committed only above 80% or below 20%; the timing features are Observed.
      </p>
      {sorted.length === 0 ? (
        <p className="muted">No estimates yet — run inference with RTT profiles turned on.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Device</th>
                <th scope="col">P(wireless)</th>
                <th scope="col">Medium</th>
                <th scope="col">Key features</th>
                <th scope="col">Evidence</th>
              </tr>
            </thead>
            <tbody>
              {sorted.map((m) => (
                <tr key={m.device_id ?? m.ip} data-testid="medium-row">
                  <td>
                    {m.device_id ? (
                      <Link to={`/devices/${encodeURIComponent(m.device_id)}`} className="mono">
                        {m.ip}
                      </Link>
                    ) : (
                      <span className="mono">{m.ip}</span>
                    )}
                  </td>
                  <td>
                    <Meter p={m.p_wireless} label="Probability wireless" />
                  </td>
                  <td data-testid="medium">
                    <span className={m.medium === 'unknown' ? 'tag tag-info' : 'tag tag-ok'}>
                      {MEDIUM_LABEL[m.medium] ?? m.medium}
                    </span>{' '}
                    <EpistemicBadge status={m.epistemic} confidence={Math.max(m.p_wireless, 1 - m.p_wireless)} />
                  </td>
                  <td className="small">
                    {keyFeatures(m.features).map(([k, v]) => (
                      <span key={k} className="chip" title={k}>
                        {featureName(k)} {num(v)}
                      </span>
                    ))}
                  </td>
                  <td>
                    <Evidence items={m.evidence} />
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

// ---------------------------------------------------------------- identity links

const OPPOSITE: Record<ReviewState, ReviewState> = { accepted: 'rejected', rejected: 'accepted' };

function DeviceRef({ id, label }: { id: string; label: string }) {
  return <Link to={`/devices/${encodeURIComponent(id)}`}>{redactHw(label)}</Link>;
}

function LinkCard({ link, networkId }: { link: IdentityLink; networkId: string }) {
  const review = useReviewLink(networkId);
  const send = (decision: ReviewState) => review.mutate({ linkId: link.id, decision });
  return (
    <li className="card identity-link" data-testid="identity-link">
      <p>
        <DeviceRef id={link.a_device_id} label={link.a_label} /> <span aria-label="possibly the same as">↔</span>{' '}
        <DeviceRef id={link.b_device_id} label={link.b_label} />{' '}
        <EpistemicBadge status="inferred" confidence={link.probability} />{' '}
        <strong data-testid="link-probability">{pct(link.probability)}</strong>{' '}
        <span className={link.decision === 'link' ? 'tag tag-ok' : link.decision === 'possible' ? 'tag tag-warn' : 'tag tag-info'}>
          {DECISION_LABEL[link.decision] ?? link.decision}
        </span>{' '}
        <span className="small muted">weight {num(link.weight, 1)}</span>
      </p>
      <p className="identity-chips">
        {link.comparisons.map((c) => (
          <span
            key={c.field}
            className={`chip chip-${c.agreement}`}
            data-testid="comparison-chip"
            data-agreement={c.agreement}
            title={`${c.field}: ${c.agreement}, weight ${num(c.weight, 2)}`}
          >
            {c.agreement === 'agree' ? '✓' : c.agreement === 'disagree' ? '✗' : '?'} {c.field}{' '}
            {c.agreement === 'missing' ? '' : `${c.weight >= 0 ? '+' : ''}${num(c.weight, 1)}`}
          </span>
        ))}
      </p>
      <div className="actions identity-actions">
        {link.review === null ? (
          <>
            <button type="button" className="btn btn-primary" disabled={review.isPending} onClick={() => send('accepted')}>
              Accept
            </button>
            <button type="button" className="btn" disabled={review.isPending} onClick={() => send('rejected')}>
              Reject
            </button>
          </>
        ) : (
          <>
            <span className={link.review === 'accepted' ? 'tag tag-ok' : 'tag tag-bad'} data-testid="link-review">
              {link.review === 'accepted' ? 'Accepted as same device' : 'Rejected'}
            </span>
            <button
              type="button"
              className="btn"
              disabled={review.isPending}
              onClick={() => send(OPPOSITE[link.review!])}
              title={`Undo: mark as ${OPPOSITE[link.review]}`}
            >
              Undo
            </button>
          </>
        )}
        <Evidence items={link.evidence} />
      </div>
      {review.isError && <ActionError error={review.error} action="Could not save the review" />}
    </li>
  );
}

export function IdentitySection({ links, networkId }: { links: IdentityLink[]; networkId: string }) {
  const sorted = [...links].sort((a, b) => b.probability - a.probability);
  return (
    <section className="card section-gap" aria-labelledby="identity-h" data-testid="identity">
      <h2 id="identity-h">
        Identity links <EpistemicBadge status="inferred" />
      </h2>
      <p className="small muted">
        Pairs of device records that may be one device (for example a phone that rotated its private MAC address),
        scored field by field.{' '}
        <strong data-testid="no-merge-note">{NO_MERGE_NOTE}</strong>
      </p>
      {sorted.length === 0 ? (
        <p className="muted">No identity proposals.</p>
      ) : (
        <ul className="identity-list">
          {sorted.map((l) => (
            <LinkCard key={l.id} link={l} networkId={networkId} />
          ))}
        </ul>
      )}
    </section>
  );
}

// ---------------------------------------------------------------- AP attachment

export function AttachmentCard({ attachment }: { attachment: AttachmentSummary | null }) {
  return (
    <section className="card" aria-labelledby="attach-h" data-testid="attachment">
      <h2 id="attach-h">Access points</h2>
      {!attachment ? (
        <p className="muted">No Wi-Fi scan data yet — run a scan on the Wi-Fi page.</p>
      ) : (
        <AttachmentBody a={attachment} />
      )}
    </section>
  );
}

function AttachmentBody({ a }: { a: AttachmentSummary }) {
  const groups = new Map<string, RadioAttachment[]>();
  for (const r of a.radios) groups.set(r.physical_ap, [...(groups.get(r.physical_ap) ?? []), r]);
  return (
    <>
      <p>
        <strong data-testid="physical-aps">{a.physical_aps}</strong> physical access point
        {a.physical_aps === 1 ? '' : 's'} <EpistemicBadge status="inferred" />
      </p>
      {a.single_ap && (
        <p className="banner banner-info small" data-testid="single-ap">
          Only one access point is visible: every wireless device is attached to it.
        </p>
      )}
      {a.note && <p className="small muted">{redactHw(a.note)}</p>}
      <ul className="ap-groups">
        {[...groups.entries()].map(([ap, radios], i) => (
          <li key={ap} data-testid="ap-group">
            <strong>Access point {i + 1}</strong> <span className="mono small muted">{redactBssid(ap)}</span>
            {a.stations_by_ap[ap] !== undefined && (
              <span className="small"> · {a.stations_by_ap[ap]} stations</span>
            )}
            <ul className="bullets small">
              {radios.map((r) => (
                <li key={r.bssid} data-testid="radio">
                  <span className="mono">{redactBssid(r.bssid)}</span> {r.ssid ?? <em>hidden network</em>} · {r.band}{' '}
                  ch {r.channel}
                  {r.stations !== null && ` · ${r.stations} stations`}
                  {r.connected && (
                    <>
                      {' '}
                      <span className="tag tag-ok">connected</span>
                    </>
                  )}
                  <span className="muted"> · {r.age_s} s old</span>
                </li>
              ))}
            </ul>
          </li>
        ))}
      </ul>
    </>
  );
}
