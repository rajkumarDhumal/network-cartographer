import type { Finding, ServiceCheck } from '../../api/types';

export const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 'f-1',
  key: 'exposed-service:telnet:192.168.1.20:23',
  category: 'exposed_service',
  severity: 'high',
  title: 'Telnet is open on 192.168.1.20',
  subject: '192.168.1.20:23',
  device_id: 'd-20',
  epistemic: 'observed',
  confidence: 1,
  evidence: ['Port 23 accepted a TCP connection', 'Banner: "BusyBox telnetd"'],
  remediation: 'Turn off Telnet in the device settings, or use SSH instead.',
  status: 'open',
  first_seen: '2026-12-04T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  ...over,
});

export const serviceCheck = (over: Partial<ServiceCheck> = {}): ServiceCheck => ({
  ip: '192.168.1.1',
  port: 443,
  service: 'https',
  at: '2026-12-05T10:00:00Z',
  banner: null,
  http_status: 200,
  http_title: 'Router login',
  http_server: 'lighttpd',
  http_auth_required: true,
  tls: null,
  smb1_accepted: null,
  error: null,
  ...over,
});
