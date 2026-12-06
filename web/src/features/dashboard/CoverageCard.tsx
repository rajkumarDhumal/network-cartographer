import { Link } from 'react-router-dom';
import { useCoverage } from '../../api/coverage';
import { ApiProblem } from '../../api/problem';
import type { CoverageReport, CoverageStatus } from '../../api/types';
import { ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';

export const AREA_LABEL: Record<string, string> = {
  local_subnet: 'Local subnet',
  other_subnets: 'Other subnets / VLANs',
  other_clients_unicast: "Other clients' traffic",
  broadcast_multicast: 'Broadcast / multicast',
  announcements: 'Device announcements',
  upstream_path: 'Upstream path',
  router_wan_view: "Router's internet side",
  radio_environment: 'Radio environment (Wi-Fi)',
};

export function areaLabel(area: string): string {
  return AREA_LABEL[area] ?? area.replace(/_/g, ' ');
}

export const COVERAGE_STATUS_LABEL: Record<CoverageStatus, string> = {
  visible: 'visible',
  partial: 'partly visible',
  hidden: 'hidden from here',
  unknown: 'unknown',
};

export const COVERAGE_NOTE =
  'What this computer can and cannot see from where it sits. Hidden areas may hold devices or traffic that are not shown elsewhere.';

export function CoverageList({ report }: { report: CoverageReport }) {
  if (report.items.length === 0) return <p className="muted">No coverage areas reported.</p>;
  return (
    <ul className="coverage-list">
      {report.items.map((it) => (
        <li key={it.area} className="coverage-item" data-testid="coverage-item" data-status={it.status}>
          <span
            className={`cov-dot cov-${it.status}`}
            role="img"
            aria-label={COVERAGE_STATUS_LABEL[it.status] ?? it.status}
            title={COVERAGE_STATUS_LABEL[it.status] ?? it.status}
          />{' '}
          <strong>{areaLabel(it.area)}</strong>{' '}
          <span className="small muted">— {COVERAGE_STATUS_LABEL[it.status] ?? it.status}</span>
          <div className="small">{it.reason}</div>
          {it.improve && (
            <div className="small muted" data-testid="coverage-improve">
              To improve: {it.improve}
            </div>
          )}
        </li>
      ))}
    </ul>
  );
}

/** Dashboard → Coverage (ADR 0006). */
export function CoverageCard({ networkId }: { networkId: string | undefined }) {
  const q = useCoverage(networkId);
  const notFound = q.error instanceof ApiProblem && q.error.status === 404;
  return (
    <section className="card" aria-labelledby="coverage-h">
      <h2 id="coverage-h">Coverage</h2>
      <p className="small muted">{COVERAGE_NOTE}</p>
      {networkId === undefined ? (
        <p className="muted">No network observed yet.</p>
      ) : q.isPending ? (
        <Loading what="coverage" />
      ) : notFound ? (
        <p className="muted">
          Coverage not assessed yet for this network — start a session or run <Link to="/infrastructure">an
          upstream analysis</Link>.
        </p>
      ) : q.isError ? (
        <ErrorNote error={q.error} what="coverage" />
      ) : (
        <>
          <CoverageList report={q.data} />
          <p className="small muted">As of {formatDateTime(q.data.at)}</p>
        </>
      )}
    </section>
  );
}
