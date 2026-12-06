import type { Capabilities } from '../../api/types';
import { capabilityMessages } from './messages';

export function CapabilityBanner({ capabilities }: { capabilities: Capabilities }) {
  const messages = capabilityMessages(capabilities);
  if (messages.length === 0) {
    return (
      <div className="banner banner-ok" role="status">
        All capabilities available.
      </div>
    );
  }
  const hasWarning = messages.some((m) => m.severity === 'warning');
  return (
    <div
      className={`banner ${hasWarning ? 'banner-warning' : 'banner-info'}`}
      role="region"
      aria-label="Capability notes"
    >
      <strong>Some capabilities are limited</strong>
      <ul>
        {messages.map((m) => (
          <li key={m.id} className={`msg-${m.severity}`}>
            {m.text}
          </li>
        ))}
      </ul>
    </div>
  );
}
