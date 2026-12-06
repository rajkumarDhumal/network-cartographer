import type { Capabilities } from '../../api/types';

export type Severity = 'warning' | 'info';

export interface CapabilityMessage {
  id: string;
  severity: Severity;
  text: string;
}

/**
 * Turns a capabilities object into plain-language notes about what is
 * degraded. Empty array = everything available.
 */
export function capabilityMessages(caps: Capabilities): CapabilityMessage[] {
  const out: CapabilityMessage[] = [];

  if (!caps.npcap.installed) {
    out.push({ id: 'npcap', severity: 'warning', text: 'Npcap not installed — passive capture off' });
  }

  switch (caps.location.wifi_control) {
    case 'allowed':
      break;
    case 'denied':
      out.push({ id: 'location', severity: 'warning', text: 'Location permission not granted — Wi-Fi details limited' });
      break;
    case 'prompt_required':
      out.push({ id: 'location', severity: 'warning', text: 'Location permission not yet requested — Wi-Fi details limited until granted' });
      break;
    case 'unknown':
      out.push({ id: 'location', severity: 'info', text: 'Location permission state unknown — Wi-Fi details may be limited' });
      break;
  }

  if (caps.firewall_profile === 'public') {
    out.push({ id: 'firewall', severity: 'warning', text: 'Network is Public — inbound discovery replies may be blocked' });
  } else if (caps.firewall_profile === 'unknown') {
    out.push({ id: 'firewall', severity: 'info', text: 'Firewall profile unknown — discovery replies may be blocked' });
  }

  if (caps.egress === null) {
    out.push({ id: 'egress', severity: 'warning', text: 'No active network connection detected' });
  }

  if (!caps.timestamping.kernel_rx) {
    out.push({ id: 'timestamping', severity: 'info', text: 'Kernel receive timestamps unavailable — latency measurements less precise' });
  }

  if (caps.elevated) {
    out.push({ id: 'elevated', severity: 'warning', text: 'Running elevated — not recommended' });
  }

  return out;
}
