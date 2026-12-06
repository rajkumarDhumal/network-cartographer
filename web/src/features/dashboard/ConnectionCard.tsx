import type { EgressInterface } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';

export function ConnectionCard({ egress }: { egress: EgressInterface | null }) {
  return (
    <section className="card" aria-labelledby="conn-h">
      <h2 id="conn-h">Connection</h2>
      {egress === null ? (
        <p className="muted">No active network connection detected.</p>
      ) : (
        <dl className="kv">
          <dt>Interface</dt>
          <dd>
            {egress.interface}
            {egress.description && <div className="muted small">{egress.description}</div>}
          </dd>
          <dt>SSID</dt>
          <dd>{egress.ssid ?? <span className="muted">— (wired or hidden)</span>}</dd>
          <dt>IPv4</dt>
          <dd className="mono">
            {egress.ipv4 ? `${egress.ipv4}/${egress.prefix_len}` : <span className="muted">none</span>}
          </dd>
          <dt>Gateway</dt>
          <dd className="mono">{egress.gateway ?? <span className="muted">none</span>}</dd>
          <dt>MAC</dt>
          <dd>
            {egress.mac_randomized ? (
              <span className="tag tag-info" title="This adapter uses a randomized (private) MAC address on this network">
                Randomized MAC
              </span>
            ) : (
              <span className="muted">hardware address</span>
            )}
          </dd>
        </dl>
      )}
      <p className="card-foot small muted">
        <EpistemicBadge status="observed" /> Read from the operating system.
      </p>
    </section>
  );
}
