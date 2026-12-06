import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { Capabilities } from '../../api/types';
import { CapabilityBanner } from './CapabilityBanner';
import { capabilityMessages } from './messages';

const healthy: Capabilities = {
  platform: 'windows',
  elevated: false,
  npcap: { installed: true },
  location: { wifi_control: 'allowed' },
  firewall_profile: 'private',
  egress: {
    interface: 'Wi-Fi',
    description: 'Intel(R) Wi-Fi 6E AX211',
    ipv4: '192.168.1.23',
    prefix_len: 24,
    gateway: '192.168.1.1',
    ssid: 'HomeNet',
    mac_randomized: true,
  },
  timestamping: { kernel_rx: true },
};

const degraded: Capabilities = {
  ...healthy,
  elevated: true,
  npcap: { installed: false },
  location: { wifi_control: 'denied' },
  firewall_profile: 'public',
};

describe('capabilityMessages', () => {
  it('returns nothing when all capabilities are available', () => {
    expect(capabilityMessages(healthy)).toEqual([]);
  });

  it('describes every degraded capability in plain language', () => {
    const texts = capabilityMessages(degraded).map((m) => m.text);
    expect(texts).toEqual([
      'Npcap not installed — passive capture off',
      'Location permission not granted — Wi-Fi details limited',
      'Network is Public — inbound discovery replies may be blocked',
      'Running elevated — not recommended',
    ]);
  });

  it('flags missing egress and kernel timestamps', () => {
    const ids = capabilityMessages({ ...healthy, egress: null, timestamping: { kernel_rx: false } }).map(
      (m) => m.id,
    );
    expect(ids).toEqual(['egress', 'timestamping']);
  });
});

describe('CapabilityBanner', () => {
  it('lists degraded capabilities', () => {
    render(<CapabilityBanner capabilities={degraded} />);
    const region = screen.getByRole('region', { name: 'Capability notes' });
    expect(region).toHaveClass('banner-warning');
    expect(screen.getAllByRole('listitem')).toHaveLength(4);
    expect(screen.getByText('Npcap not installed — passive capture off')).toBeInTheDocument();
    expect(screen.getByText('Running elevated — not recommended')).toBeInTheDocument();
  });

  it('shows an all-clear when nothing is degraded', () => {
    render(<CapabilityBanner capabilities={healthy} />);
    expect(screen.getByRole('status')).toHaveTextContent('All capabilities available.');
  });
});
