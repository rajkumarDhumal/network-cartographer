import type { CSSProperties } from 'react';
import type { EdgeKind, Epistemic, NodeKind } from '../../api/types';
import { EPISTEMIC } from '../../components/EpistemicBadge';
import {
  ANONYMOUS_HOP_TOOLTIP,
  EDGE_KIND,
  EPISTEMIC_COLOR,
  NODE_KIND,
  UNKNOWN_FILL,
  edgeStyle,
  type NodeShape,
} from './style';

/** CSS approximations of the cytoscape node shapes for the legend. */
const SHAPE_CSS: Record<NodeShape, CSSProperties> = {
  'round-rectangle': { borderRadius: 4, width: 18 },
  diamond: { transform: 'rotate(45deg) scale(0.8)' },
  triangle: { clipPath: 'polygon(50% 0, 100% 100%, 0 100%)' },
  star: {
    clipPath: 'polygon(50% 0,61% 35%,98% 35%,68% 57%,79% 91%,50% 70%,21% 91%,32% 57%,2% 35%,39% 35%)',
  },
  ellipse: { borderRadius: '50%' },
  tag: { clipPath: 'polygon(0 0, 70% 0, 100% 50%, 70% 100%, 0 100%)', height: 9 },
  hexagon: { clipPath: 'polygon(25% 0,75% 0,100% 50%,75% 100%,25% 100%,0 50%)' },
  'round-octagon': { clipPath: 'polygon(30% 0,70% 0,100% 30%,100% 70%,70% 100%,30% 100%,0 70%,0 30%)' },
};

const NODE_ORDER: NodeKind[] = [
  'internet',
  'hop',
  'gateway',
  'access_point',
  'subnet',
  'observer',
  'device',
  'service',
  'dns_resolver',
];
const EPI_ORDER: Epistemic[] = ['observed', 'inferred', 'predicted', 'simulated', 'unknown'];

export function MapLegend() {
  return (
    <details className="map-legend">
      <summary>Legend</summary>
      <div className="map-legend-body">
        <div>
          <h3>Nodes</h3>
          <ul className="legend-list">
            {NODE_ORDER.map((k) => (
              <li key={k}>
                <span
                  className="legend-shape"
                  aria-hidden="true"
                  style={{ background: NODE_KIND[k].color, ...SHAPE_CSS[NODE_KIND[k].shape] }}
                />{' '}
                {k === 'observer' ? 'You (this computer)' : NODE_KIND[k].label}
              </li>
            ))}
            <li title={ANONYMOUS_HOP_TOOLTIP}>
              <span
                className="legend-shape"
                aria-hidden="true"
                style={{
                  background: UNKNOWN_FILL,
                  // No clip-path here: it would clip the dashed border.
                  border: `2px dashed ${EPISTEMIC_COLOR.unknown}`,
                  borderRadius: '30%',
                }}
              />{' '}
              Anonymous hop (* = no reply)
            </li>
          </ul>
        </div>
        <div>
          <h3>Edges</h3>
          <ul className="legend-list">
            {(Object.keys(EDGE_KIND) as EdgeKind[]).map((k) => (
              <li key={k}>
                <span className="legend-line" aria-hidden="true" style={{ borderTopColor: EDGE_KIND[k].color }} />{' '}
                {EDGE_KIND[k].label}
              </li>
            ))}
          </ul>
        </div>
        <div>
          <h3>Status (border / line style)</h3>
          <ul className="legend-list">
            {EPI_ORDER.map((s) => {
              const v = edgeStyle({ kind: 'routes_via', epistemic: s, confidence: 0.6 });
              return (
                <li key={s} title={EPISTEMIC[s].description}>
                  <span
                    className="legend-line"
                    aria-hidden="true"
                    style={{
                      borderTopColor: EPISTEMIC_COLOR[s],
                      borderTopStyle: s === 'simulated' ? 'double' : v.lineStyle,
                      opacity: v.opacity,
                    }}
                  />{' '}
                  {EPISTEMIC[s].label}
                  {s === 'inferred' && ' (opacity ∝ confidence)'}
                </li>
              );
            })}
            <li>
              <span className="legend-shape legend-articulation" aria-hidden="true" /> Articulation point
              (single point of failure in this logical model)
            </li>
            <li>
              <span className="legend-line legend-bridge" aria-hidden="true" /> Bridge
            </li>
          </ul>
        </div>
      </div>
    </details>
  );
}
