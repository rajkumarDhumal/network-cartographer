import { describe, expect, it } from 'vitest';
import {
  EPISTEMIC_COLOR,
  MIN_INFERRED_OPACITY,
  NODE_KIND,
  SIMULATED_DASH,
  isAnonymousHop,
  UNKNOWN_FILL,
  buildStylesheet,
  edgeStyle,
  epistemicVisual,
  nodeStyle,
} from './style';

describe('epistemic → style', () => {
  it('observed is solid and opaque', () => {
    expect(epistemicVisual('observed', 1)).toEqual({ lineStyle: 'solid', opacity: 1, color: EPISTEMIC_COLOR.observed });
  });

  it('inferred is dashed with opacity proportional to confidence, floored at 0.3', () => {
    expect(epistemicVisual('inferred', 0.8)).toMatchObject({ lineStyle: 'dashed', opacity: 0.8 });
    expect(epistemicVisual('inferred', 0.1).opacity).toBe(MIN_INFERRED_OPACITY);
    expect(epistemicVisual('inferred', Number.NaN).opacity).toBe(MIN_INFERRED_OPACITY);
  });

  it('predicted dotted, simulated double, unknown grey', () => {
    expect(epistemicVisual('predicted', 0.5).lineStyle).toBe('dotted');
    expect(epistemicVisual('simulated', 0.5).lineStyle).toBe('double');
    expect(epistemicVisual('unknown', 0.5).color).toBe(EPISTEMIC_COLOR.unknown);
  });

  it('nodeStyle maps kind to shape and epistemic to border', () => {
    const gw = nodeStyle({ kind: 'gateway', epistemic: 'observed', confidence: 1 });
    expect(gw).toMatchObject({ shape: 'diamond', borderStyle: 'solid', borderWidth: 2, opacity: 1 });
    expect(nodeStyle({ kind: 'access_point', epistemic: 'inferred', confidence: 0.5 })).toMatchObject({
      shape: 'triangle',
      borderStyle: 'dashed',
      opacity: 0.5,
    });
    expect(nodeStyle({ kind: 'observer', epistemic: 'observed', confidence: 1 }).shape).toBe('star');
    expect(nodeStyle({ kind: 'dns_resolver', epistemic: 'observed', confidence: 1 }).shape).toBe('hexagon');
    expect(nodeStyle({ kind: 'service', epistemic: 'observed', confidence: 1 }).shape).toBe('tag');
    expect(nodeStyle({ kind: 'internet', epistemic: 'observed', confidence: 1 }).shape).toBe('round-rectangle');
    expect(nodeStyle({ kind: 'device', epistemic: 'simulated', confidence: 1 })).toMatchObject({
      borderStyle: 'double',
      borderWidth: 5,
    });
    expect(nodeStyle({ kind: 'device', epistemic: 'unknown', confidence: 0 }).color).toBe(UNKNOWN_FILL);
  });

  it('anonymous hops (*) are greyed with a dashed border; answering hops keep the hop colour', () => {
    const anon = nodeStyle({ kind: 'hop', epistemic: 'observed', confidence: 1, label: '*' });
    expect(isAnonymousHop({ kind: 'hop', epistemic: 'observed', confidence: 1, label: '* (ttl 3)' })).toBe(true);
    expect(anon).toMatchObject({ shape: 'round-octagon', color: UNKNOWN_FILL, borderStyle: 'dashed' });
    expect(anon.borderColor).toBe(EPISTEMIC_COLOR.unknown);
    const named = nodeStyle({ kind: 'hop', epistemic: 'observed', confidence: 1, label: '10.0.0.1' });
    expect(named).toMatchObject({ color: NODE_KIND.hop.color, borderStyle: 'solid' });
    expect(isAnonymousHop({ kind: 'device', epistemic: 'observed', confidence: 1, label: '*' })).toBe(false);
  });

  it('attrs.anonymous takes precedence over the label; the label is only a fallback', () => {
    const hop = { kind: 'hop' as const, epistemic: 'observed' as const, confidence: 1 };
    expect(isAnonymousHop({ ...hop, label: '10.0.0.1', attrs: { anonymous: 'true' } })).toBe(true);
    expect(isAnonymousHop({ ...hop, label: '* weird label', attrs: { anonymous: 'false' } })).toBe(false);
    expect(isAnonymousHop({ ...hop, label: '*', attrs: {} })).toBe(true);
    expect(isAnonymousHop({ ...hop, label: '10.0.0.1', attrs: {} })).toBe(false);
    expect(nodeStyle({ ...hop, label: '* x', attrs: { anonymous: 'false' } }).color).toBe(NODE_KIND.hop.color);
  });

  it('articulation points get a thick outline', () => {
    const plain = nodeStyle({ kind: 'gateway', epistemic: 'observed', confidence: 1 });
    const art = nodeStyle({ kind: 'gateway', epistemic: 'observed', confidence: 1 }, true);
    expect(art.borderWidth).toBeGreaterThan(plain.borderWidth);
  });

  it('edgeStyle: bridges thicker, simulated dash-dot, predicted dotted', () => {
    expect(edgeStyle({ kind: 'routes_via', epistemic: 'observed', confidence: 1 }, true).width).toBe(5);
    expect(edgeStyle({ kind: 'routes_via', epistemic: 'observed', confidence: 1 }).width).toBe(2);
    expect(edgeStyle({ kind: 'routes_via', epistemic: 'simulated', confidence: 1 })).toMatchObject({
      lineStyle: 'dashed',
      dashPattern: SIMULATED_DASH,
    });
    expect(edgeStyle({ kind: 'routes_via', epistemic: 'predicted', confidence: 1 }).lineStyle).toBe('dotted');
    expect(edgeStyle({ kind: 'routes_via', epistemic: 'inferred', confidence: 0.2 }).opacity).toBe(0.3);
  });

  it('stylesheet hides labels when asked', () => {
    const on = buildStylesheet({ showLabels: true, textColor: '#000', backgroundColor: '#fff' });
    const off = buildStylesheet({ showLabels: false, textColor: '#000', backgroundColor: '#fff' });
    expect(on.find((b) => b.selector === 'node')!.style.label).toBe('data(label)');
    expect(off.find((b) => b.selector === 'node')!.style.label).toBe('');
    expect(off.find((b) => b.selector === 'edge[lineStyle]')!.style.label).toBe('');
  });
});
