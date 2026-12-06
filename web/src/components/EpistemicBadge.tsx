import type { Epistemic } from '../api/types';

interface BadgeSpec {
  letter: string;
  label: string;
  description: string;
}

/** Plan §3.1: every fact carries one of these statuses. */
export const EPISTEMIC: Record<Epistemic, BadgeSpec> = {
  observed: {
    letter: 'O',
    label: 'Observed',
    description: 'Directly measured, with provenance.',
  },
  inferred: {
    letter: 'I',
    label: 'Inferred',
    description: 'Estimated about the present from evidence, with confidence and alternatives.',
  },
  predicted: {
    letter: 'P',
    label: 'Predicted',
    description: 'Estimated about the future or unexplored regions; has a horizon and expiry.',
  },
  simulated: {
    letter: 'S',
    label: 'Simulated',
    description: 'Output of a what-if model; never a claim about reality.',
  },
  unknown: {
    letter: '?',
    label: 'Unknown',
    description: 'No basis; shown explicitly rather than hidden.',
  },
};

export const EPISTEMIC_STATUSES = Object.keys(EPISTEMIC) as Epistemic[];

interface Props {
  status: Epistemic;
  /** Optional confidence in [0,1], appended to the tooltip (useful for inferred). */
  confidence?: number;
  /** Show the full label next to the letter. */
  showLabel?: boolean;
}

export function EpistemicBadge({ status, confidence, showLabel = false }: Props) {
  const spec = EPISTEMIC[status];
  const conf =
    confidence !== undefined ? ` Confidence ${Math.round(confidence * 100)}%.` : '';
  const title = `${spec.label}: ${spec.description}${conf}`;
  return (
    <span
      className={`epi epi-${status}`}
      title={title}
      aria-label={`${spec.label}${conf}`}
      role="img"
      data-status={status}
    >
      <span className="epi-letter" aria-hidden="true">
        {spec.letter}
      </span>
      {showLabel && (
        <span className="epi-label" aria-hidden="true">
          {spec.label}
        </span>
      )}
    </span>
  );
}
