import type { ReactNode } from 'react';
import { Link } from 'react-router-dom';
import { useEdgeEvidence } from '../../api/graph';
import type { GraphEdge, GraphNode, GraphView } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ErrorNote, Loading } from '../../components/QueryState';
import { redactHw } from '../intelligence/intelligence';
import { displayLabel } from './elements';
import { ARTICULATION_TOOLTIP, edgeKindSpec, kindSpec } from './style';

const pct = (c: number) => `${Math.round(c * 100)}%`;

function fmtTime(iso: string): string {
  const t = Date.parse(iso);
  return Number.isNaN(t) ? iso : new Date(t).toLocaleString();
}

interface DrawerProps {
  title: string;
  onClose: () => void;
  children: ReactNode;
}

function Drawer({ title, onClose, children }: DrawerProps) {
  return (
    <aside className="map-drawer card" aria-label={title}>
      <div className="map-drawer-head">
        <h2>{title}</h2>
        <button type="button" className="notice-close" onClick={onClose} aria-label="Close details">
          ×
        </button>
      </div>
      {children}
    </aside>
  );
}

export function NodeDrawer({ node, onClose }: { node: GraphNode; onClose: () => void }) {
  const attrs = Object.entries(node.attrs);
  return (
    <Drawer title={displayLabel(node)} onClose={onClose}>
      <dl className="kv">
        <dt>Kind</dt>
        <dd>{kindSpec(node.kind).label}</dd>
        <dt>Status</dt>
        <dd>
          <EpistemicBadge status={node.epistemic} confidence={node.confidence} showLabel />{' '}
          <span className="small muted">confidence {pct(node.confidence)}</span>
        </dd>
      </dl>
      {node.ref_id && (
        <p>
          <Link to={`/devices/${encodeURIComponent(node.ref_id)}`}>Open device page</Link>
        </p>
      )}
      {node.metrics && (
        <div className="subsection">
          <h3>Graph metrics</h3>
          <dl className="kv">
            <dt>Degree</dt>
            <dd>{node.metrics.degree}</dd>
            <dt>Betweenness</dt>
            <dd>{node.metrics.betweenness.toFixed(3)}</dd>
            <dt>Articulation point</dt>
            <dd>{node.metrics.articulation ? 'Yes' : 'No'}</dd>
          </dl>
          {node.metrics.articulation && (
            <p className="small banner banner-warning section-gap">{ARTICULATION_TOOLTIP}.</p>
          )}
        </div>
      )}
      {attrs.length > 0 && (
        <div className="subsection">
          <h3>Attributes</h3>
          <table className="table">
            <tbody>
              {attrs.map(([k, v]) => (
                <tr key={k}>
                  <th scope="row">{k}</th>
                  <td className="mono">{redactHw(String(v))}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Drawer>
  );
}

export const INFERRED_EDGE_NOTE = 'Inferred: alternatives exist.';

interface EdgeDrawerProps {
  snapshotId: string;
  edge: GraphEdge;
  /** Node lookup for endpoint labels. */
  nodes: Map<string, GraphNode>;
  onClose: () => void;
}

/** "Why is this here?" — the evidence behind one edge. */
export function EdgeDrawer({ snapshotId, edge, nodes, onClose }: EdgeDrawerProps) {
  const evidence = useEdgeEvidence(snapshotId, edge.id);
  const name = (id: string) => {
    const n = nodes.get(id);
    return n ? displayLabel(n) : id;
  };
  const arrow = edge.directed ? '→' : '—';
  return (
    <Drawer title={edgeKindSpec(edge.kind).label} onClose={onClose}>
      <p>
        {name(edge.source)} {arrow} {name(edge.target)}
        {edge.label && <span className="muted small"> ({redactHw(edge.label)})</span>}
      </p>
      <dl className="kv">
        <dt>Status</dt>
        <dd>
          <EpistemicBadge status={edge.epistemic} confidence={edge.confidence} showLabel />{' '}
          <span className="small muted">confidence {pct(edge.confidence)}</span>
        </dd>
        <dt>Evidence records</dt>
        <dd>{edge.evidence_count}</dd>
      </dl>
      {edge.epistemic === 'inferred' && <p className="banner banner-info small section-gap">{INFERRED_EDGE_NOTE}</p>}
      <div className="subsection">
        <h3>Why is this here?</h3>
        {evidence.isPending ? (
          <Loading what="evidence" />
        ) : evidence.isError ? (
          <ErrorNote error={evidence.error} what="evidence" />
        ) : evidence.data.evidence.length === 0 ? (
          <p className="muted">No evidence records for this edge.</p>
        ) : (
          <ul className="evidence-list">
            {evidence.data.evidence.map((item) => (
              <li key={item.observation_id} className="evidence-item" data-observation={item.observation_id}>
                <div>{redactHw(item.summary)}</div>
                <div className="small muted">
                  <span className="chip">{item.kind}</span>
                  <span className="chip">{item.method}</span>
                  <time dateTime={item.observed_at}>{fmtTime(item.observed_at)}</time>
                </div>
              </li>
            ))}
          </ul>
        )}
      </div>
    </Drawer>
  );
}

/** Picks the drawer for the current selection; null if nothing (or a vanished element) is selected. */
export function SelectionDrawer({
  view,
  selection,
  nodesById,
  onClose,
}: {
  view: GraphView;
  selection: { type: 'node' | 'edge'; id: string } | null;
  nodesById: Map<string, GraphNode>;
  onClose: () => void;
}) {
  if (!selection) return null;
  if (selection.type === 'node') {
    const node = nodesById.get(selection.id);
    return node ? <NodeDrawer node={node} onClose={onClose} /> : null;
  }
  const edge = view.edges.find((e) => e.id === selection.id);
  return edge ? <EdgeDrawer snapshotId={view.snapshot_id} edge={edge} nodes={nodesById} onClose={onClose} /> : null;
}
