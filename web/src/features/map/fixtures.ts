// Test fixtures for the map (not imported by app code).
import type { GraphEdge, GraphNode, GraphView } from '../../api/types';

export function gNode(over: Partial<GraphNode> & Pick<GraphNode, 'id' | 'kind'>): GraphNode {
  return {
    label: over.id,
    parent: null,
    epistemic: 'observed',
    confidence: 1,
    ref_id: null,
    attrs: {},
    metrics: null,
    ...over,
  };
}

export function gEdge(over: Partial<GraphEdge> & Pick<GraphEdge, 'id' | 'source' | 'target' | 'kind'>): GraphEdge {
  return {
    directed: true,
    epistemic: 'observed',
    confidence: 1,
    evidence_count: 1,
    label: null,
    ...over,
  };
}

/** internet ← gateway ← subnet{observer, printer, (inferred) phone, (inferred 0.2) ghost} */
export function sampleView(over: Partial<GraphView> = {}): GraphView {
  const nodes: GraphNode[] = [
    gNode({ id: 'inet', kind: 'internet', label: 'Internet' }),
    gNode({
      id: 'gw',
      kind: 'gateway',
      label: '192.168.1.1',
      ref_id: 'dev-gw',
      metrics: { degree: 3, betweenness: 0.66666, articulation: true },
    }),
    gNode({ id: 'sn', kind: 'subnet', label: '192.168.1.0/24' }),
    gNode({ id: 'me', kind: 'observer', label: 'laptop', parent: 'sn' }),
    gNode({ id: 'printer', kind: 'device', label: 'printer', parent: 'sn', ref_id: 'dev-p' }),
    gNode({ id: 'phone', kind: 'device', label: 'phone', parent: 'sn', epistemic: 'inferred', confidence: 0.7 }),
    gNode({ id: 'ghost', kind: 'device', label: 'ghost', parent: 'sn', epistemic: 'inferred', confidence: 0.2 }),
  ];
  const edges: GraphEdge[] = [
    gEdge({ id: 'e-gw-inet', source: 'gw', target: 'inet', kind: 'default_route' }),
    gEdge({ id: 'e-sn-gw', source: 'sn', target: 'gw', kind: 'routes_via' }),
    gEdge({ id: 'e-me-sn', source: 'me', target: 'sn', kind: 'member_of_subnet' }),
    gEdge({ id: 'e-printer-sn', source: 'printer', target: 'sn', kind: 'member_of_subnet' }),
    gEdge({
      id: 'e-phone-sn',
      source: 'phone',
      target: 'sn',
      kind: 'member_of_subnet',
      epistemic: 'inferred',
      confidence: 0.7,
    }),
    gEdge({
      id: 'e-ghost-sn',
      source: 'ghost',
      target: 'sn',
      kind: 'member_of_subnet',
      epistemic: 'inferred',
      confidence: 0.9,
    }),
    gEdge({
      id: 'e-me-gw',
      source: 'me',
      target: 'gw',
      kind: 'default_route',
      epistemic: 'inferred',
      confidence: 0.4,
      directed: true,
    }),
  ];
  return {
    snapshot_id: 'snap-1',
    network_id: 'net-1',
    projection: 'l3_connectivity',
    as_of: '2026-12-05T10:00:00Z',
    algorithm_version: 'graph-1.0',
    nodes,
    edges,
    stats: {
      node_count: nodes.length,
      edge_count: edges.length,
      components: 1,
      articulation_points: ['gw'],
      bridges: [['inet', 'gw']],
    },
    notes: [],
    ...over,
  };
}
