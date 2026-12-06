import { useState } from 'react';
import {
  isAuthorizationActive,
  networkName,
  useAuthorizations,
  useNetworks,
  useRevokeAuthorization,
} from '../api/networks';
import type { Authorization, Network } from '../api/types';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { AuthorizationForm } from '../features/settings/AuthorizationForm';
import { DeleteData } from '../features/settings/DeleteData';
import { InternetDiagnostics } from '../features/settings/InternetDiagnostics';
import { PassiveCapture } from '../features/settings/PassiveCapture';
import { TierBadge } from '../features/sessions/TierBadge';
import { formatDateTime } from '../features/sessions/format';

/** /settings — Internet diagnostics opt-in, ASN database, networks & authorization (plan §12 Settings, §14). */
export function SettingsPage() {
  const networks = useNetworks();
  return (
    <section className="page">
      <header className="page-header">
        <h1>Settings</h1>
      </header>
      <InternetDiagnostics />
      <PassiveCapture />
      <h2>Networks &amp; authorization</h2>
      <p className="small muted">
        Every network starts in <strong>Observe</strong> (passive) mode. Active discovery and probing
        need an explicit, scoped, expiring authorization per network. Revoking it stops new active
        work; use <strong>Stop all active scanning</strong> to stop running jobs.
      </p>
      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networks.data.items.length === 0 ? (
        <p className="muted">No networks recorded yet — start an observation session first.</p>
      ) : (
        [...networks.data.items]
          .sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen))
          .map((n) => <NetworkCard key={n.id} network={n} />)
      )}
      <DeleteData />
    </section>
  );
}

function NetworkCard({ network }: { network: Network }) {
  const [formOpen, setFormOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const auth = network.active_authorization;
  const active = isAuthorizationActive(auth);
  const headingId = `net-${network.id}-h`;
  return (
    <section className="card section-gap" aria-labelledby={headingId}>
      <h3 id={headingId}>{networkName(network)}</h3>
      <dl className="kv">
        <dt>SSID</dt>
        <dd>{network.fingerprint.ssid ?? <span className="muted">— (wired or hidden)</span>}</dd>
        <dt>Subnet</dt>
        <dd className="mono">{network.fingerprint.subnet ?? '—'}</dd>
        <dt>Gateway</dt>
        <dd className="mono">{network.fingerprint.gateway ?? '—'}</dd>
        <dt>Last seen</dt>
        <dd>{formatDateTime(network.last_seen)}</dd>
        <dt>Authorization</dt>
        <dd>
          {active ? (
            <ActiveAuthorization auth={auth} />
          ) : (
            <span>
              <TierBadge tier="observe" /> <span className="muted">only (no active authorization)</span>
            </span>
          )}
        </dd>
      </dl>
      <div className="actions">
        {!formOpen && (
          <button type="button" className="btn btn-primary" onClick={() => setFormOpen(true)}>
            {active ? 'Replace authorization' : 'Authorize active discovery'}
          </button>
        )}
      </div>
      {formOpen && <AuthorizationForm network={network} onDone={() => setFormOpen(false)} />}
      <details onToggle={(e) => setHistoryOpen((e.target as HTMLDetailsElement).open)}>
        <summary className="small">Authorization history</summary>
        {historyOpen && <AuthorizationHistory networkId={network.id} />}
      </details>
    </section>
  );
}

function ActiveAuthorization({ auth }: { auth: Authorization }) {
  const revoke = useRevokeAuthorization();
  return (
    <div>
      <TierBadge tier={auth.tier} /> scope <span className="mono">{auth.scope_cidrs.join(', ')}</span>,{' '}
      ≤ {auth.rate_limit_pps} probes/s,{' '}
      {auth.expires_at ? <>expires {formatDateTime(auth.expires_at)}</> : 'no expiry'}
      <div className="small muted">
        Granted {formatDateTime(auth.granted_at)}: “{auth.statement}”
      </div>
      <button
        type="button"
        className="btn btn-danger btn-small"
        disabled={revoke.isPending}
        onClick={() => revoke.mutate(auth.id)}
      >
        {revoke.isPending ? 'Revoking…' : 'Revoke'}
      </button>
      {revoke.isError && <ActionError error={revoke.error} action="Could not revoke" />}
    </div>
  );
}

function AuthorizationHistory({ networkId }: { networkId: string }) {
  const q = useAuthorizations(networkId);
  if (q.isPending) return <Loading what="authorizations" />;
  if (q.isError) return <ErrorNote error={q.error} what="authorizations" />;
  if (q.data.items.length === 0) return <p className="muted small">No authorizations yet.</p>;
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Tier</th>
            <th scope="col">Scope</th>
            <th scope="col">Rate</th>
            <th scope="col">Granted</th>
            <th scope="col">Ended</th>
          </tr>
        </thead>
        <tbody>
          {q.data.items.map((a) => (
            <tr key={a.id}>
              <td>
                <TierBadge tier={a.tier} />
              </td>
              <td className="mono">{a.scope_cidrs.join(', ')}</td>
              <td>{a.rate_limit_pps}/s</td>
              <td>{formatDateTime(a.granted_at)}</td>
              <td>
                {a.revoked_at
                  ? `revoked ${formatDateTime(a.revoked_at)}`
                  : a.expires_at
                    ? `${Date.parse(a.expires_at) <= Date.now() ? 'expired' : 'expires'} ${formatDateTime(a.expires_at)}`
                    : '—'}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
