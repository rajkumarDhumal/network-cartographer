import type { GraphView } from '../../api/types';
import type { FilteredView } from './elements';

export function StatsBar({ view, filtered }: { view: GraphView; filtered: FilteredView }) {
  const { stats } = view;
  const asOf = Date.parse(view.as_of);
  return (
    <div className="map-stats">
      <ul className="map-stats-list small" aria-label="Graph statistics">
        <li>
          <strong>{stats.node_count}</strong> nodes
        </li>
        <li>
          <strong>{stats.edge_count}</strong> edges
        </li>
        <li>
          <strong>{stats.components}</strong> component{stats.components === 1 ? '' : 's'}
        </li>
        <li>
          <strong>{stats.articulation_points.length}</strong> articulation point
          {stats.articulation_points.length === 1 ? '' : 's'}
        </li>
        <li>
          as of{' '}
          <time dateTime={view.as_of}>{Number.isNaN(asOf) ? view.as_of : new Date(asOf).toLocaleString()}</time>
        </li>
        <li className="muted">algorithm {view.algorithm_version}</li>
        {(filtered.hiddenNodes > 0 || filtered.hiddenEdges > 0) && (
          <li className="muted">
            hidden by filters: {filtered.hiddenNodes} node{filtered.hiddenNodes === 1 ? '' : 's'},{' '}
            {filtered.hiddenEdges} edge{filtered.hiddenEdges === 1 ? '' : 's'}
          </li>
        )}
      </ul>
      {view.notes.map((note, i) => (
        <p key={i} className="banner banner-info small map-note">
          {note}
        </p>
      ))}
    </div>
  );
}
