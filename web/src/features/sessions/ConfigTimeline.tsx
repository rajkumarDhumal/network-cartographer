import { redactHw } from '../intelligence/intelligence';
import type { ConfigChange } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { formatDateTime } from './format';

const KIND_LABEL: Record<string, string> = {
  interface_up: 'Interface up',
  interface_down: 'Interface down',
  address_changed: 'Address changed',
  route_changed: 'Route changed',
  network_changed: 'Network changed',
  ssid_changed: 'SSID changed',
};

export function kindLabel(kind: string): string {
  return KIND_LABEL[kind] ?? kind.replace(/_/g, ' ');
}

/** Newest first, regardless of the order the API returned. Stable for equal timestamps. */
export function sortChanges(changes: ConfigChange[]): ConfigChange[] {
  return changes
    .map((c, i) => ({ c, i, t: new Date(c.at).getTime() }))
    .sort((a, b) => (b.t - a.t) || (a.i - b.i))
    .map(({ c }) => c);
}

export function ConfigTimeline({ changes }: { changes: ConfigChange[] }) {
  if (changes.length === 0) {
    return <p className="muted">No configuration changes recorded in this session.</p>;
  }
  return (
    <ol className="timeline" aria-label="Configuration changes, newest first">
      {sortChanges(changes).map((c, i) => (
        <li key={`${c.at}-${c.kind}-${i}`} className={`timeline-item kind-${c.kind}`}>
          <time dateTime={c.at} className="muted small">
            {formatDateTime(c.at)}
          </time>
          <div>
            <EpistemicBadge status="observed" /> <span className="tag tag-info">{kindLabel(c.kind)}</span>{' '}
            <span className="timeline-summary">{redactHw(c.summary)}</span>
          </div>
        </li>
      ))}
    </ol>
  );
}
