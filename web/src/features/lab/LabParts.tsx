import type { LabRun } from '../../api/lab';
import type { ExperimentStatus } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { LAB_DISCLAIMER } from './lab';

/** The §8.3 disclaimer: always shown at the top of the lab and of every result. */
export function LabDisclaimer({ text }: { text?: string | null }) {
  return (
    <p className="banner lab-disclaimer small" data-testid="lab-disclaimer">
      <EpistemicBadge status="simulated" showLabel /> {text && text.trim() ? text : LAB_DISCLAIMER}
    </p>
  );
}

const STATUS_CLASS: Record<ExperimentStatus, string> = {
  running: 'job-running',
  completed: 'job-completed',
  failed: 'job-failed',
};

export function StatusTag({ status }: { status: ExperimentStatus }) {
  return <span className={`tag ${STATUS_CLASS[status] ?? ''}`}>{status}</span>;
}

/** Progress bar for the running experiment (SSE `lab.progress`). */
export function LabProgress({ run }: { run: LabRun }) {
  return (
    <p className="infra-progress" role="status" data-testid="lab-progress">
      <progress
        aria-label="Experiment in progress"
        {...(run.total > 0 ? { max: run.total, value: run.done } : {})}
      />{' '}
      {run.phase ?? 'Starting'}
      {run.total > 0 ? `: ${run.done} / ${run.total}` : '…'}
    </p>
  );
}
