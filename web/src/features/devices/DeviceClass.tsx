import type { Fingerprint } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { classIcon, classLabel, fingerprintText } from './deviceClasses';

/** Compact class cell: icon + label (+ inferred badge and confidence). Unknown is shown, never hidden. */
export function DeviceClassLabel({ fingerprint }: { fingerprint: Fingerprint | null }) {
  if (!fingerprint) {
    return (
      <span className="device-class" data-testid="device-class">
        <EpistemicBadge status="unknown" /> <span className="muted">Unknown (not identified yet)</span>
      </span>
    );
  }
  return (
    <span className="device-class" data-testid="device-class">
      <span aria-hidden="true">{classIcon(fingerprint.class)}</span>{' '}
      <EpistemicBadge status="inferred" confidence={fingerprint.confidence} /> {fingerprintText(fingerprint)}
      {fingerprint.class !== 'unknown' && (
        <span className="small muted"> · {Math.round(fingerprint.confidence * 100)}%</span>
      )}
    </span>
  );
}

/** Device detail → Identification: distribution bars, OS family, rule evidence. */
export function IdentificationSection({ fingerprint }: { fingerprint: Fingerprint | null }) {
  return (
    <section className="card section-gap" aria-labelledby="dev-ident-h">
      <h2 id="dev-ident-h">Identification</h2>
      {!fingerprint ? (
        <p className="muted">
          <EpistemicBadge status="unknown" /> Not identified yet. Classification runs with discovery and the
          security check.
        </p>
      ) : (
        <>
          <p>
            <DeviceClassLabel fingerprint={fingerprint} />
          </p>
          <dl className="kv">
            <dt>Operating system family</dt>
            <dd>{fingerprint.os_family ?? <span className="muted">unknown (no basis)</span>}</dd>
            <dt>Vendor</dt>
            <dd>{fingerprint.vendor ?? <span className="muted">unknown</span>}</dd>
          </dl>
          {fingerprint.distribution.length > 0 && (
            <>
              <h3 className="section-gap">Possible types</h3>
              <ul className="dist-bars" aria-label="Class distribution">
                {fingerprint.distribution.slice(0, 5).map((d) => (
                  <li key={d.class} className="dist-row" data-testid="dist-row">
                    <span className="dist-label">
                      <span aria-hidden="true">{classIcon(d.class)}</span> {classLabel(d.class)}
                    </span>
                    <span className="chan-track" aria-hidden="true">
                      <span className="chan-bar" style={{ width: `${Math.max(1, Math.min(100, d.p * 100))}%` }} />
                    </span>
                    <span className="small">{Math.round(d.p * 100)}%</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          <h3 className="section-gap">Evidence</h3>
          {fingerprint.evidence.length === 0 ? (
            <p className="muted small">No rules fired; the result rests on prior probabilities only.</p>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    <th scope="col">Reason</th>
                    <th scope="col">Supports</th>
                    <th scope="col">Weight</th>
                  </tr>
                </thead>
                <tbody>
                  {fingerprint.evidence.map((h, i) => (
                    <tr key={`${h.rule}-${i}`}>
                      <td title={h.rule}>{h.reason}</td>
                      <td>{classLabel(h.supports)}</td>
                      <td title="Likelihood ratio: above 1 supports the class, below 1 counts against it">
                        ×{h.weight.toFixed(h.weight >= 10 ? 0 : 1)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <p className="small muted">Classifier {fingerprint.algorithm}.</p>
        </>
      )}
    </section>
  );
}
