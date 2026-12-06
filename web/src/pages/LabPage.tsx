import { Link, useParams } from 'react-router-dom';
import { useLabRun } from '../api/lab';
import { EpistemicBadge } from '../components/EpistemicBadge';
import { ExperimentsList } from '../features/lab/ExperimentsList';
import { LabDisclaimer, LabProgress } from '../features/lab/LabParts';
import { PresetsPanel } from '../features/lab/PresetsPanel';
import { ResultView } from '../features/lab/ResultView';

/**
 * /lab and /lab/:id — synthetic research lab (plan §8, Phase 8). Everything here is Simulated and
 * drawn with a dashed accent; nothing links into the real network.
 */
export function LabPage() {
  const { id } = useParams<{ id: string }>();
  const run = useLabRun();
  return (
    <section className="page lab-page">
      <header className="page-header">
        <h1>
          Research Lab <EpistemicBadge status="simulated" showLabel />
        </h1>
        {id !== undefined && (
          <Link to="/lab" className="small">
            All experiments
          </Link>
        )}
      </header>
      <LabDisclaimer />
      <p className="small muted">
        Reproducible experiments on generated networks: the same manifest and seed always give the same
        output hash. These are not measurements of your network.
      </p>

      {run && (
        <div className="card lab-card">
          <p className="small">Running experiment</p>
          <LabProgress run={run} />
        </div>
      )}

      {id !== undefined && <ResultView id={id} />}
      <PresetsPanel />
      <ExperimentsList selectedId={id} />
    </section>
  );
}
