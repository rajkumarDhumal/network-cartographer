import type { TopologyHypothesis } from '../../api/types';
import { layoutHypothesis, NODE_H, NODE_KIND_LABEL, NODE_W, redactHw } from './intelligence';

function clip(s: string, n = 16): string {
  return s.length > n ? `${s.slice(0, n - 1)}…` : s;
}

/**
 * Small layered SVG of one hypothesis: internet → ISP NAT → router → AP/switch → devices.
 * Hidden (implied) nodes have a dashed neutral outline and an "implied" caption; wireless links are dashed.
 */
export function HypothesisDiagram({ hypothesis, testId }: { hypothesis: TopologyHypothesis; testId?: string }) {
  const lay = layoutHypothesis(hypothesis);
  const hidden = hypothesis.nodes.filter((n) => n.hidden).length;
  return (
    <figure className="hyp-diagram" data-testid={testId}>
      <svg
        className="hyp-svg"
        viewBox={`0 0 ${lay.width} ${lay.height}`}
        width={lay.width}
        role="img"
        aria-label={`Diagram of “${hypothesis.label}”: ${hypothesis.nodes.length} nodes (${hidden} implied), ${hypothesis.edges.length} links.`}
      >
        <g className="hyp-edges">
          {lay.edges.map(({ edge, from, to }, i) => {
            const down = from.y <= to.y;
            const a = down ? from : to;
            const b = down ? to : from;
            return (
              <line
                key={i}
                className={`hyp-edge hyp-edge-${edge.kind}`}
                x1={a.x + NODE_W / 2}
                y1={a.y + NODE_H}
                x2={b.x + NODE_W / 2}
                y2={b.y}
              >
                <title>{`${edge.src} → ${edge.dst} (${edge.kind})`}</title>
              </line>
            );
          })}
        </g>
        {lay.nodes.map((n) => (
          <g
            key={n.key}
            className={`hyp-node hyp-node-${n.kind}${n.hidden ? ' hyp-node-hidden' : ''}`}
            transform={`translate(${n.x},${n.y})`}
            data-hidden={n.hidden ? 'true' : undefined}
          >
            <title>{`${NODE_KIND_LABEL[n.kind] ?? n.kind}: ${redactHw(n.label)}${n.hidden ? ' (implied, not observed)' : ''}`}</title>
            <rect width={NODE_W} height={NODE_H} rx={6} />
            <text x={NODE_W / 2} y={n.hidden ? 15 : 22} textAnchor="middle" className="hyp-label">
              {clip(redactHw(n.label))}
            </text>
            {n.hidden && (
              <text x={NODE_W / 2} y={29} textAnchor="middle" className="hyp-implied">
                implied
              </text>
            )}
          </g>
        ))}
      </svg>
      <figcaption className="small muted hyp-legend">
        <span>
          <span className="hyp-key hyp-key-solid" aria-hidden="true" /> observed
        </span>
        <span>
          <span className="hyp-key hyp-key-hidden" aria-hidden="true" /> implied (not observed)
        </span>
        <span>
          <span className="hyp-key-line" aria-hidden="true" /> wired / upstream
        </span>
        <span>
          <span className="hyp-key-line hyp-key-line-wireless" aria-hidden="true" /> wireless
        </span>
      </figcaption>
    </figure>
  );
}
