import { render, screen, within } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Hop, ResolverIdentity } from '../../api/types';
import { DnsCard, HOPS_NOTE, NatCard, PathCard } from './InfraCards';
import {
  INTERCEPTION_MESSAGE,
  NAT_VERDICT_TEXT,
  confidenceTier,
  interceptionMessage,
  natVerdictText,
  rttSummary,
} from './infra';

describe('NAT verdict text and confidence tiers', () => {
  it('maps every verdict to plain language', () => {
    expect(natVerdictText('no_nat')).toBe('Your device has a public address');
    expect(natVerdictText('single_nat')).toBe('One NAT (your router)');
    expect(natVerdictText('double_nat')).toBe('Two NAT layers (e.g. ISP modem + your router)');
    expect(natVerdictText('cgnat')).toBe(
      'Carrier-grade NAT: your ISP shares a public IP among many customers',
    );
    expect(natVerdictText('inconclusive')).toMatch(/^Inconclusive/);
    expect(natVerdictText('weird')).toMatch(/Unrecognised/);
    expect(Object.keys(NAT_VERDICT_TEXT)).toHaveLength(5);
  });

  it('tiers: ≥0.95 very high, ≥0.85 high, ≥0.6 medium, else low', () => {
    expect(confidenceTier(1)).toBe('very high');
    expect(confidenceTier(0.95)).toBe('very high');
    expect(confidenceTier(0.949)).toBe('high');
    expect(confidenceTier(0.85)).toBe('high');
    expect(confidenceTier(0.84)).toBe('medium');
    expect(confidenceTier(0.6)).toBe('medium');
    expect(confidenceTier(0.59)).toBe('low');
    expect(confidenceTier(0)).toBe('low');
  });

  it('NatCard shows the verdict, an inferred badge with tier, evidence, alternatives and consequences', () => {
    render(
      <NatCard
        nat={{
          verdict: 'cgnat',
          confidence: 0.9,
          evidence: ['Router WAN address 100.72.1.5 is in 100.64.0.0/10'],
          alternatives: ['ISP uses 100.64/10 internally without NAT'],
        }}
      />,
    );
    expect(screen.getByTestId('nat-verdict')).toHaveTextContent(/Carrier-grade NAT/);
    expect(screen.getByTestId('nat-tier')).toHaveTextContent('high');
    const badge = screen.getByRole('img', { name: /Inferred/ });
    expect(badge).toHaveAttribute('data-status', 'inferred');
    expect(badge).toHaveAccessibleName(/Confidence 90%/);
    expect(screen.getByText(/100.72.1.5 is in 100.64.0.0\/10/)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Alternatives' })).toBeInTheDocument();
    expect(screen.getByText(/port forwarding/)).toBeInTheDocument();
  });

  it('NatCard has no consequence note for a single NAT', () => {
    render(<NatCard nat={{ verdict: 'single_nat', confidence: 0.97, evidence: [], alternatives: [] }} />);
    expect(screen.getByTestId('nat-tier')).toHaveTextContent('very high');
    expect(screen.queryByText(/port forwarding/)).toBeNull();
    expect(screen.queryByRole('heading', { name: 'Alternatives' })).toBeNull();
  });
});

describe('hop rendering', () => {
  const hops: Hop[] = [
    { ttl: 1, responder: '192.168.1.1', rtt_ms: [1.2, 0.8, 1.0], class: 'private', asn: null, reverse_dns: 'router.lan' },
    { ttl: 2, responder: null, rtt_ms: [], class: null, asn: null, reverse_dns: null },
    { ttl: 3, responder: '100.64.0.1', rtt_ms: [9.5], class: 'cgnat', asn: null, reverse_dns: null },
    {
      ttl: 4,
      responder: '203.0.113.9',
      rtt_ms: [12, 14],
      class: 'public',
      asn: { asn: 64500, name: 'Example ISP', country: 'DE', prefix: '203.0.113.0/24', source: 'iptoasn' },
      reverse_dns: null,
    },
  ];

  it('rttSummary gives min/avg and null for no replies', () => {
    expect(rttSummary([1.2, 0.8, 1.0])).toEqual({ min: 0.8, avg: 1 });
    expect(rttSummary([])).toBeNull();
  });

  it('renders anonymous hops, class chips, RTT and ASN names', () => {
    render(<PathCard traceroutes={[{ target: '1.1.1.1', at: '2026-12-05T10:00:00Z', hops, reached: false, method: 'icmp' }]} />);
    expect(screen.getByText(HOPS_NOTE)).toBeInTheDocument();
    expect(screen.getByText('not reached')).toBeInTheDocument();
    const rows = screen.getAllByRole('row').slice(1);
    expect(rows).toHaveLength(4);

    expect(within(rows[0]!).getByText('192.168.1.1')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('router.lan')).toBeInTheDocument();
    expect(within(rows[0]!).getByText('private')).toHaveClass('chip', 'addr-private');
    expect(within(rows[0]!).getByText('0.8 / 1.0')).toBeInTheDocument();

    expect(rows[1]).toHaveClass('hop-anonymous');
    expect(within(rows[1]!).getByText('* (no reply)')).toBeInTheDocument();
    expect(rows[1]!.querySelector('.chip')).toBeNull();

    expect(within(rows[2]!).getByText(/CGNAT/)).toHaveClass('addr-cgnat');
    expect(within(rows[3]!).getByText('public')).toHaveClass('addr-public');
    expect(within(rows[3]!).getByText('Example ISP')).toBeInTheDocument();
    expect(within(rows[3]!).getByText('12 / 13')).toBeInTheDocument();
  });
});

describe('DNS interception messages', () => {
  const base: ResolverIdentity = {
    configured: ['192.168.1.1'],
    egress_ips: ['74.125.18.1'],
    egress_asn: { asn: 15169, name: 'GOOGLE', country: 'US', prefix: null, source: 'iptoasn' },
    interception: 'none',
    evidence: ['whoami.ds.akahelp.net answered 74.125.18.1'],
  };

  it('has a message for every status', () => {
    expect(interceptionMessage('none').icon).toBe('✓');
    expect(interceptionMessage('suspected').explanation).toBe(
      'Queries sent to 8.8.8.8 appear to be answered by another resolver — your network may redirect DNS.',
    );
    expect(interceptionMessage('bogus')).toBe(INTERCEPTION_MESSAGE.unknown);
  });

  it('renders none with a check mark and the egress ASN as external data', () => {
    render(<DnsCard resolver={base} />);
    expect(screen.getByTestId('interception')).toHaveTextContent('✓ No interception detected');
    expect(screen.getByText('GOOGLE')).toBeInTheDocument();
    expect(screen.getByText(/external data/)).toBeInTheDocument();
    expect(screen.getByText(/whoami.ds.akahelp.net/)).toBeInTheDocument();
  });

  it('renders suspected with a warning and explanation', () => {
    render(<DnsCard resolver={{ ...base, interception: 'suspected' }} />);
    const box = screen.getByTestId('interception');
    expect(box).toHaveTextContent('⚠ DNS interception suspected');
    expect(box).toHaveTextContent(/your network may redirect DNS/);
    expect(box).toHaveClass('interception-warn');
  });

  it('renders unknown and a missing resolver section', () => {
    const { unmount } = render(<DnsCard resolver={{ ...base, interception: 'unknown' }} />);
    expect(screen.getByTestId('interception')).toHaveTextContent('Interception unknown');
    unmount();
    render(<DnsCard resolver={null} />);
    expect(screen.getByText(/not run/)).toBeInTheDocument();
  });
});
