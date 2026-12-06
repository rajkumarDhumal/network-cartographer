import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import type { NatMappingTest } from '../../api/types';
import { MAPPING_MISSING_TEXT, MappingCard } from './InfraCards';

const mapping: NatMappingTest = {
  local_port: 50000,
  mappings: [
    { server: 'stun.l.google.com:19302', mapped: '198.51.100.7:61000' },
    { server: 'stun.cloudflare.com:3478', mapped: '198.51.100.7:61004' },
  ],
  behaviour: 'endpoint_dependent',
  port_preserved: false,
  evidence: ['Public port differs between the two servers (61000 vs 61004)'],
};

describe('MappingCard', () => {
  it('shows behaviour, mappings table, port preservation and evidence', () => {
    render(<MappingCard mapping={mapping} />);
    expect(screen.getByTestId('mapping-behaviour')).toHaveTextContent('Endpoint-dependent mapping');
    expect(screen.getByText(/peer-to-peer apps may fall back to relays/)).toBeInTheDocument();
    expect(screen.getByText('stun.l.google.com:19302')).toBeInTheDocument();
    expect(screen.getByText('198.51.100.7:61004')).toBeInTheDocument();
    expect(screen.getByText('50000')).toBeInTheDocument();
    expect(screen.getByTestId('port-preserved')).toHaveTextContent('Port preserved: no');
    expect(screen.getByText(/Public port differs/)).toBeInTheDocument();
  });

  it('port preservation unknown and endpoint-independent', () => {
    render(<MappingCard mapping={{ ...mapping, behaviour: 'endpoint_independent', port_preserved: null }} />);
    expect(screen.getByTestId('mapping-behaviour')).toHaveTextContent('Endpoint-independent mapping');
    expect(screen.getByTestId('port-preserved')).toHaveTextContent('Port preserved: unknown');
  });

  it('shows the port-allocation block when present', () => {
    render(
      <MappingCard
        mapping={{
          ...mapping,
          port_block: {
            samples: 24,
            min_port: 61000,
            max_port: 61950,
            allocation: 'random_in_block',
            estimated_block: 1024,
            subscribers_per_ip_max: 63,
            distinct_public_ips: 1,
            evidence: ['24 mappings all inside 61000–61950'],
          },
        }}
      />,
    );
    expect(screen.getByTestId('port-allocation')).toHaveTextContent('Random inside a fixed block');
    expect(screen.getByTestId('port-span')).toHaveTextContent('61000–61950 over 24 samples');
    expect(screen.getByTestId('port-block-size')).toHaveTextContent('1,024 ports');
    expect(screen.getByTestId('port-subscribers')).toHaveTextContent('≤ 63 subscribers per public IP');
    expect(screen.getByTestId('port-subscribers').querySelector('[data-status="inferred"]')).not.toBeNull();
    expect(screen.getByText(/24 mappings all inside/)).toBeInTheDocument();
  });

  it('no port block section for older reports', () => {
    render(<MappingCard mapping={mapping} />);
    expect(screen.queryByTestId('port-block')).toBeNull();
  });

  it('missing mapping (older report) offers Re-run analysis', () => {
    const onRerun = vi.fn();
    render(<MappingCard mapping={null} onRerun={onRerun} />);
    expect(screen.getByTestId('mapping-missing')).toHaveTextContent(`${MAPPING_MISSING_TEXT} — Re-run analysis`);
    fireEvent.click(screen.getByRole('button', { name: 'Re-run analysis' }));
    expect(onRerun).toHaveBeenCalledTimes(1);
  });

  it('missing mapping with the re-run disabled (e.g. lookups off)', () => {
    render(<MappingCard mapping={undefined} onRerun={() => {}} rerunDisabled />);
    expect(screen.getByRole('button', { name: 'Re-run analysis' })).toBeDisabled();
  });
});
