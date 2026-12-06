import { redactHw } from '../intelligence/intelligence';
import { Link } from 'react-router-dom';
import { useSetFindingStatus } from '../../api/security';
import type { Finding, Severity, SeverityCounts } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';
import { SEVERITY_LABEL, SEVERITY_ORDER, categoryLabel, groupBySeverity } from './findings';

export function SeverityChip({ severity }: { severity: Severity }) {
  return (
    <span className={`chip sev sev-${severity}`} data-severity={severity}>
      {SEVERITY_LABEL[severity] ?? severity}
    </span>
  );
}

/** Count chips per severity (open findings). */
export function SeverityCounts({ counts }: { counts: SeverityCounts }) {
  return (
    <ul className="sev-counts" aria-label="Open findings by severity">
      {SEVERITY_ORDER.map((s) => (
        <li key={s} className={`sev-count sev-${s}`} data-testid={`count-${s}`}>
          <strong>{counts[s] ?? 0}</strong> {SEVERITY_LABEL[s]}
        </li>
      ))}
    </ul>
  );
}

/** One finding: title, subject, category, badge + confidence, evidence, remediation, dates, ack/reopen. */
export function FindingItem({ finding }: { finding: Finding }) {
  const setStatus = useSetFindingStatus();
  const f = finding;
  const inferred = f.epistemic === 'inferred';
  // Findings produced by an analysis but not stored yet have no id and cannot change status.
  const canChange = f.id !== '' && f.status !== 'resolved';
  const next = f.status === 'acknowledged' ? 'open' : 'acknowledged';
  return (
    <li className={`finding finding-${f.severity}`} data-testid="finding" data-status={f.status}>
      <div className="finding-head">
        <SeverityChip severity={f.severity} />{' '}
        <EpistemicBadge status={f.epistemic} confidence={inferred ? f.confidence : undefined} />{' '}
        <strong className="finding-title">{redactHw(f.title)}</strong>
        {f.status !== 'open' && (
          <>
            {' '}
            <span className="tag tag-info">{f.status}</span>
          </>
        )}
      </div>
      <div className="small">
        <span className="muted">About </span>
        {f.device_id ? (
          <Link to={`/devices/${encodeURIComponent(f.device_id)}`} className="mono">
            {redactHw(f.subject)}
          </Link>
        ) : (
          <span className="mono">{redactHw(f.subject)}</span>
        )}
        <span className="muted"> · {categoryLabel(f.category)}</span>
        {inferred && (
          <span className="muted" data-testid="finding-confidence">
            {' '}
            · inferred, confidence {Math.round(f.confidence * 100)}%
          </span>
        )}
      </div>
      {f.evidence.length > 0 && (
        <ul className="bullets small">
          {f.evidence.map((e, i) => (
            <li key={i}>{redactHw(e)}</li>
          ))}
        </ul>
      )}
      <p className="finding-remediation small">
        <strong>What you can do:</strong> {redactHw(f.remediation)}
      </p>
      <div className="finding-foot small muted">
        First seen <time dateTime={f.first_seen}>{formatDateTime(f.first_seen)}</time> · last seen{' '}
        <time dateTime={f.last_seen}>{formatDateTime(f.last_seen)}</time>
        {canChange && (
          <button
            type="button"
            className="btn btn-small finding-action"
            disabled={setStatus.isPending}
            onClick={() => setStatus.mutate({ id: f.id, status: next })}
          >
            {setStatus.isPending ? 'Saving…' : f.status === 'acknowledged' ? 'Reopen' : 'Acknowledge'}
          </button>
        )}
      </div>
      {setStatus.isError && <ActionError error={setStatus.error} action="Could not update the finding" />}
    </li>
  );
}

/** Findings grouped by severity, high → info. */
export function FindingsList({ findings, empty }: { findings: Finding[]; empty?: string }) {
  const groups = groupBySeverity(findings);
  if (groups.length === 0) return <p className="muted">{empty ?? 'No findings.'}</p>;
  return (
    <div className="finding-groups">
      {groups.map((g) => (
        <section key={g.severity} aria-label={`${SEVERITY_LABEL[g.severity]} severity`} data-testid={`group-${g.severity}`}>
          <h3>
            {SEVERITY_LABEL[g.severity]} <span className="muted small">({g.items.length})</span>
          </h3>
          <ul className="finding-list">
            {g.items.map((f) => (
              <FindingItem key={f.id || f.key} finding={f} />
            ))}
          </ul>
        </section>
      ))}
    </div>
  );
}
