import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { BINS, manifest, metric } from './fixtures';
import { findEce, formatMetric, groupMetrics, parseManifest, shortHash, xOf, yOf } from './lab';
import { ReliabilityDiagram } from './ReliabilityDiagram';

describe('lab helpers', () => {
  it('formats metrics with 3 decimals and short hashes', () => {
    expect(formatMetric(0.91234)).toBe('0.912');
    expect(formatMetric(Number.NaN)).toBe('—');
    expect(shortHash('0123456789abcdef')).toBe('0123456789ab');
    expect(shortHash(null)).toBe('—');
  });

  it('groups metrics by params and prefers the overall ece', () => {
    const ms = [
      metric({ name: 'ece', value: 0.1, params: { s: 'a' } }),
      metric(),
      metric({ name: 'ece', value: 0.05 }),
      metric({ name: 'f1', params: { s: 'a' } }),
    ];
    const groups = groupMetrics(ms);
    expect(groups).toHaveLength(2);
    expect(groups[0]!.params).toEqual([['s', 'a']]);
    expect(groups[0]!.metrics.map((m) => m.name)).toEqual(['ece', 'f1']);
    expect(findEce(ms)?.value).toBe(0.05);
    expect(findEce([metric()])).toBeNull();
  });

  it('parseManifest accepts a manifest and rejects invalid JSON or fields', () => {
    expect(parseManifest(JSON.stringify(manifest()))).toEqual({ ok: true, manifest: manifest() });
    const bad = parseManifest('{ "name": ');
    expect(bad.ok).toBe(false);
    expect(!bad.ok && bad.error).toMatch(/Not valid JSON/);
    expect(parseManifest('[1]').ok).toBe(false);
    const wrongKind = parseManifest(JSON.stringify({ ...manifest(), kind: 'nope' }));
    expect(!wrongKind.ok && wrongKind.error).toMatch(/"kind"/);
    const negSeed = parseManifest(JSON.stringify({ ...manifest(), seed: -1 }));
    expect(!negSeed.ok && negSeed.error).toMatch(/"seed"/);
  });
});

describe('ReliabilityDiagram', () => {
  it('renders one dot per bin, the diagonal, axis labels, a legend and the ECE', () => {
    render(<ReliabilityDiagram bins={BINS} ece={0.0432} />);
    const dots = screen.getAllByTestId('calibration-dot');
    expect(dots).toHaveLength(BINS.length);
    expect(dots[0]).toHaveAttribute('cx', String(xOf(0.55)));
    expect(dots[0]).toHaveAttribute('cy', String(yOf(0.5)));
    // larger count → larger dot
    expect(Number(dots[3]!.getAttribute('r'))).toBeGreaterThan(Number(dots[0]!.getAttribute('r')));
    expect(dots[1]!.querySelector('title')).toHaveTextContent('mean confidence 0.650, observed accuracy 0.620, n = 80');

    const diag = screen.getByTestId('calibration-diagonal');
    expect(diag).toHaveAttribute('x1', String(xOf(0)));
    expect(diag).toHaveAttribute('y1', String(yOf(0)));
    expect(diag).toHaveAttribute('x2', String(xOf(1)));
    expect(diag).toHaveAttribute('y2', String(yOf(1)));

    const svg = screen.getByRole('img', { name: /Reliability diagram \(simulated\)/ });
    expect(within(svg).getByText('Mean predicted confidence')).toBeInTheDocument();
    expect(within(svg).getByText('Observed accuracy')).toBeInTheDocument();
    expect(within(svg).getAllByText('0')).toHaveLength(2);
    expect(within(svg).getAllByText('1')).toHaveLength(2);
    expect(screen.getByRole('list', { name: 'Legend' })).toHaveTextContent('Perfectly calibrated');
    expect(screen.getByTestId('ece')).toHaveTextContent('Expected calibration error: 0.043');
  });

  it('renders nothing for an empty calibration', () => {
    const { container } = render(<ReliabilityDiagram bins={[]} ece={0.1} />);
    expect(container).toBeEmptyDOMElement();
    expect(screen.queryByTestId('calibration-diagonal')).toBeNull();
  });

  it('omits the ECE line when there is no ece metric', () => {
    render(<ReliabilityDiagram bins={BINS} ece={null} />);
    expect(screen.queryByTestId('ece')).toBeNull();
  });
});
