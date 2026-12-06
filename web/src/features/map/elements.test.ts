import { describe, expect, it } from 'vitest';
import type { ElementDefinition } from 'cytoscape';
import {
  LARGE_GRAPH_ELEMENTS,
  defaultShowMembership,
  filterView,
  hierarchyEdges,
  isLargeGraph,
  toElements,
} from './elements';
import { gEdge, gNode, sampleView } from './fixtures';

const ids = (els: ElementDefinition[], group: 'nodes' | 'edges') =>
  els.filter((e) => e.group === group).map((e) => String(e.data.id));
const byId = (els: ElementDefinition[], id: string) => els.find((e) => e.data.id === id)!;

describe('toElements', () => {
  it('maps nodes and compound parents', () => {
    const els = toElements(sampleView(), { minConfidence: 0, showMembership: false });
    expect(ids(els, 'nodes')).toEqual(['inet', 'gw', 'sn', 'me', 'printer', 'phone', 'ghost']);
    expect(byId(els, 'printer').data.parent).toBe('sn');
    expect(byId(els, 'me').data.parent).toBe('sn');
    expect('parent' in byId(els, 'gw').data).toBe(false);
    expect(byId(els, 'me').data.label).toBe('You (laptop)');
    expect(byId(els, 'printer').data.shape).toBe('ellipse');
    expect(byId(els, 'gw').data.shape).toBe('diamond');
  });

  it('marks articulation points, bridges and directed edges', () => {
    const els = toElements(sampleView(), { minConfidence: 0, showMembership: false });
    const gw = byId(els, 'gw');
    expect(gw.classes).toContain('articulation');
    expect(String(gw.data.tooltip)).toMatch(/single point of failure in this logical model/i);
    const bridge = byId(els, 'e-gw-inet');
    expect(bridge.classes).toContain('bridge');
    expect(bridge.data.width).toBeGreaterThan(byId(els, 'e-sn-gw').data.width as number);
    expect(bridge.classes).toContain('directed');
    const undirected = toElements(
      sampleView({ edges: [gEdge({ id: 'u', source: 'gw', target: 'inet', kind: 'default_route', directed: false })] }),
    );
    expect(byId(undirected, 'u').classes).not.toContain('directed');
  });

  it('confidence filter removes low-confidence inferred nodes/edges and dangling edges', () => {
    const view = sampleView();
    const els = toElements(view, { minConfidence: 0.5, showMembership: true });
    // ghost (inferred 0.2) is gone, and so is its 0.9-confidence edge (dangling).
    expect(ids(els, 'nodes')).not.toContain('ghost');
    expect(ids(els, 'edges')).not.toContain('e-ghost-sn');
    // inferred edge 0.4 < 0.5 removed; inferred 0.7 node/edge kept.
    expect(ids(els, 'edges')).not.toContain('e-me-gw');
    expect(ids(els, 'nodes')).toContain('phone');
    expect(ids(els, 'edges')).toContain('e-phone-sn');

    const f = filterView(view, { minConfidence: 0.5, showMembership: true });
    expect(f.hiddenNodes).toBe(1);
    expect(f.hiddenEdges).toBe(2);
  });

  it('never hides observed facts by confidence', () => {
    const view = sampleView({
      nodes: [gNode({ id: 'a', kind: 'device', confidence: 0.1 })],
      edges: [],
    });
    expect(ids(toElements(view, { minConfidence: 0.9, showMembership: true }), 'nodes')).toEqual(['a']);
  });

  it('re-homes children when their subnet is filtered out', () => {
    const view = sampleView();
    view.nodes = view.nodes.map((n) => (n.id === 'sn' ? { ...n, epistemic: 'inferred', confidence: 0.3 } : n));
    const els = toElements(view, { minConfidence: 0.5, showMembership: true });
    expect(ids(els, 'nodes')).not.toContain('sn');
    expect('parent' in byId(els, 'printer').data).toBe(false);
    expect(ids(els, 'edges')).not.toContain('e-printer-sn');
  });

  it('membership-edge toggle', () => {
    const view = sampleView();
    const off = toElements(view, { minConfidence: 0, showMembership: false });
    expect(ids(off, 'edges')).toEqual(['e-gw-inet', 'e-sn-gw', 'e-me-gw']);
    const on = toElements(view, { minConfidence: 0, showMembership: true });
    expect(ids(on, 'edges')).toEqual(expect.arrayContaining(['e-me-sn', 'e-printer-sn', 'e-phone-sn', 'e-ghost-sn']));
  });

  it('membership edges default off with compound parents, on without', () => {
    expect(defaultShowMembership(sampleView())).toBe(false);
    const flat = sampleView();
    flat.nodes = flat.nodes.map((n) => ({ ...n, parent: null }));
    expect(defaultShowMembership(flat)).toBe(true);
  });
});

describe('hierarchyEdges', () => {
  it('orients rank edges internet → gateway → subnet → devices and skips child→own-parent edges', () => {
    const els = toElements(sampleView(), { minConfidence: 0, showMembership: true });
    const helpers = hierarchyEdges(els);
    const pairs = helpers.map((h) => `${String(h.data.source)}>${String(h.data.target)}`);
    expect(pairs).toContain('inet>gw'); // semantic gw → inet, flipped
    expect(pairs).toContain('gw>sn'); // semantic sn → gw, flipped
    expect(pairs).toContain('gw>me'); // semantic me → gw, flipped
    expect(pairs.some((p) => p.endsWith('>sn') && p !== 'gw>sn')).toBe(false); // member_of_subnet skipped
    expect(helpers.every((h) => h.classes === 'layout-helper')).toBe(true);
  });
});

describe('large graphs', () => {
  it(`counts nodes + edges against ${LARGE_GRAPH_ELEMENTS}`, () => {
    const nodes = Array.from({ length: 1000 }, (_, i) => gNode({ id: `n${i}`, kind: 'device' }));
    const edges = Array.from({ length: 499 }, (_, i) =>
      gEdge({ id: `e${i}`, source: `n${i}`, target: `n${i + 1}`, kind: 'associated_with' }),
    );
    expect(isLargeGraph({ nodes, edges })).toBe(false);
    edges.push(gEdge({ id: 'x', source: 'n0', target: 'n2', kind: 'associated_with' }));
    expect(isLargeGraph({ nodes, edges })).toBe(true);
  });
});
