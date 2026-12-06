import { Link } from 'react-router-dom';
import { useFindings } from '../../api/security';
import { ErrorNote, Loading } from '../../components/QueryState';
import { SeverityCounts } from '../security/FindingCard';

/** Dashboard → security findings summary (open findings by severity). */
export function FindingsSummaryCard({ networkId }: { networkId: string | undefined }) {
  const q = useFindings(networkId, 'active');
  return (
    <section className="card" aria-labelledby="findings-summary-h">
      <h2 id="findings-summary-h">Security findings</h2>
      {networkId === undefined ? (
        <p className="muted">No network observed yet.</p>
      ) : q.isPending ? (
        <Loading what="findings" />
      ) : q.isError ? (
        <ErrorNote error={q.error} what="findings" />
      ) : (
        <SeverityCounts counts={q.data.counts} />
      )}
      <p className="small">
        <Link to="/security">Open Security</Link>
      </p>
    </section>
  );
}
