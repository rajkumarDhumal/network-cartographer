import { useMemo } from 'react';
import type { L3Graph } from '../../api/enterprise.types';
import { capGraph, layerLayout, nodeRadius } from './enterprise';

const W = 960;
const H = 520;

interface Props {
  graph: L3Graph;
  selected: ReadonlySet<string>;
  /** Node ids that a what-if result cut off (highlighted). */
  cutOff?: ReadonlySet<string>;
  onToggle: (id: string) => void;
}

/** Layered SVG view of the L3 graph (Inferred). Capped for large graphs; node size = betweenness. */
export function GraphView({ graph, selected, cutOff, onToggle }: Props) {
  const capped = useMemo(() => capGraph(graph), [graph]);
  const pos = useMemo(() => layerLayout(capped.nodes, capped.edges, W, H), [capped]);
  const maxB = useMemo(() => Math.max(0, ...capped.nodes.map((n) => n.betweenness ?? 0)), [capped]);
  return (
    <div data-testid="enterprise-graph">
      <p className="small muted">
        <span className="tag tag-info">Inferred</span> Layers are hop distance from the observer. Node size = betweenness
        {graph.betweenness_sampled ? (
          <>
            {' '}
            (<strong data-testid="betweenness-sampled">sampled betweenness</strong>
            {graph.pivots !== null ? `, ${graph.pivots} pivots` : ''} — approximate)
          </>
        ) : (
          ' (exact)'
        )}
        . <span style={{ color: '#c0392b' }}>Red ring</span> = articulation point,{' '}
        <span style={{ color: '#d35400' }}>orange edge</span> = bridge. Click a node to select it for the what-if panel.
      </p>
      {capped.capped && (
        <p className="banner banner-info small" data-testid="graph-capped">
          Showing the top {capped.nodes.length} of {capped.total} nodes by betweenness; the tables list everything.
        </p>
      )}
      <svg viewBox={`0 0 ${W} ${H}`} role="img" aria-label="L3 graph" style={{ width: '100%', maxHeight: 520 }}>
        {capped.edges.map((e, i) => {
          const a = pos.get(e.from);
          const b = pos.get(e.to);
          if (!a || !b) return null;
          return (
            <line
              key={i}
              x1={a.x}
              y1={a.y}
              x2={b.x}
              y2={b.y}
              stroke={e.bridge ? '#d35400' : '#9aa5b1'}
              strokeWidth={e.bridge ? 2.5 : 1}
              data-bridge={e.bridge ? 'true' : undefined}
            />
          );
        })}
        {capped.nodes.map((n) => {
          const p = pos.get(n.id);
          if (!p) return null;
          const sel = selected.has(n.id);
          const cut = cutOff?.has(n.id) ?? false;
          return (
            <circle
              key={n.id}
              cx={p.x}
              cy={p.y}
              r={nodeRadius(n.betweenness, maxB)}
              fill={cut ? '#7f8c8d' : n.kind === 'subnet' ? '#2e86c1' : n.kind === 'observer' ? '#27ae60' : '#5d6d7e'}
              stroke={n.articulation ? '#c0392b' : sel ? '#000' : 'none'}
              strokeWidth={n.articulation ? 2.5 : 2}
              opacity={sel || !selected.size ? 1 : 0.85}
              style={{ cursor: 'pointer' }}
              data-testid={`gnode-${n.id}`}
              data-articulation={n.articulation ? 'true' : undefined}
              data-selected={sel ? 'true' : undefined}
              onClick={() => onToggle(n.id)}
            >
              <title>
                {n.label} ({n.kind}){n.articulation ? ' — articulation point' : ''}
                {n.betweenness !== null ? ` — betweenness ${n.betweenness.toFixed(3)}` : ''}
              </title>
            </circle>
          );
        })}
      </svg>
    </div>
  );
}
