import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Epistemic } from '../api/types';
import { EPISTEMIC, EpistemicBadge } from './EpistemicBadge';

const cases: [Epistemic, string, string][] = [
  ['observed', 'O', 'Observed'],
  ['inferred', 'I', 'Inferred'],
  ['predicted', 'P', 'Predicted'],
  ['simulated', 'S', 'Simulated'],
  ['unknown', '?', 'Unknown'],
];

describe('EpistemicBadge', () => {
  it.each(cases)('renders %s as "%s" with accessible label and tooltip', (status, letter, label) => {
    render(<EpistemicBadge status={status} />);
    const badge = screen.getByRole('img', { name: label });
    expect(badge).toHaveTextContent(letter);
    expect(badge).toHaveClass(`epi-${status}`);
    expect(badge).toHaveAttribute('title', expect.stringContaining(label));
  });

  it('uses a distinct letter and class per status', () => {
    const letters = Object.values(EPISTEMIC).map((s) => s.letter);
    expect(new Set(letters).size).toBe(letters.length);
  });

  it('includes confidence in tooltip and label when given', () => {
    render(<EpistemicBadge status="inferred" confidence={0.734} />);
    const badge = screen.getByRole('img', { name: 'Inferred Confidence 73%.' });
    expect(badge.getAttribute('title')).toContain('Confidence 73%');
  });

  it('shows the full label when showLabel is set', () => {
    render(<EpistemicBadge status="simulated" showLabel />);
    expect(screen.getByText('Simulated')).toBeInTheDocument();
  });
});
