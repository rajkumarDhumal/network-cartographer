import { METHOD_LABEL, METHOD_TIER } from '../../api/discovery';
import type { ProbeMethod } from '../../api/types';

/** Small chip naming a probe method, tinted by the tier it requires. */
export function MethodChip({ method }: { method: ProbeMethod }) {
  const tier = METHOD_TIER[method] ?? 'observe';
  return (
    <span className={`chip chip-${tier}`} data-method={method} title={`Method: ${method} (${tier} tier)`}>
      {METHOD_LABEL[method] ?? method}
    </span>
  );
}
