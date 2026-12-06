import { Link } from 'react-router-dom';
import { useInference } from '../../api/inference';
import { ApiProblem } from '../../api/problem';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { bits, pct, redactHw } from '../intelligence/intelligence';

/** Dashboard → the most probable topology hypothesis and the remaining uncertainty. */
export function TopHypothesisCard({ networkId }: { networkId: string | undefined }) {
  const report = useInference(networkId);
  const top = report.data?.hypotheses.hypotheses.reduce<
    (typeof report.data.hypotheses.hypotheses)[number] | null
  >((a, h) => (a === null || h.rank < a.rank ? h : a), null);

  return (
    <section className="card" aria-labelledby="top-hyp-h" data-testid="top-hypothesis-card">
      <h2 id="top-hyp-h">Top hypothesis</h2>
      {networkId === undefined || (report.error instanceof ApiProblem && report.error.status === 404) ? (
        <p className="muted small">No inference run yet.</p>
      ) : report.isError ? (
        <p className="muted small">Unavailable.</p>
      ) : !report.data ? (
        <p className="muted small">…</p>
      ) : top ? (
        <>
          <p data-testid="top-hypothesis">
            <strong>{redactHw(top.label)}</strong> <EpistemicBadge status="inferred" confidence={top.posterior} />{' '}
            {pct(top.posterior)}
          </p>
          <p className="small muted">uncertainty: {bits(report.data.hypotheses.entropy_bits)} bits</p>
        </>
      ) : (
        <p className="muted small">No hypotheses yet.</p>
      )}
      <p className="small">
        <Link to="/intelligence">Open Intelligence</Link>
      </p>
    </section>
  );
}
