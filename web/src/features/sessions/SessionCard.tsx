import { useState } from 'react';
import { Link } from 'react-router-dom';
import { networkName, pickCurrentNetwork, tierAllowed, useNetworks } from '../../api/networks';
import { useCurrentSession, useStartSession, useStopSession } from '../../api/sessions';
import type { Session, SessionTier } from '../../api/types';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { TierBadge } from './TierBadge';
import { formatDateTime, sessionDuration, TIER_DESCRIPTION, TIER_LABEL, useNow } from './format';

const TIERS: SessionTier[] = ['observe', 'discover', 'probe'];

/**
 * Tier radio group. Discover/Probe are enabled only when the current network (the most recently
 * seen one from GET /networks) has an active authorization covering them.
 */
function TierSelector({ tier, onChange }: { tier: SessionTier; onChange: (t: SessionTier) => void }) {
  const networks = useNetworks();
  const network = networks.data ? pickCurrentNetwork(networks.data.items) : null;
  const auth = network?.active_authorization ?? null;
  const reasonFor = (t: SessionTier): string | undefined => {
    if (tierAllowed(t, auth)) return undefined;
    if (networks.isPending) return 'Checking network authorization…';
    if (networks.isError) return 'Could not load networks; authorization unknown.';
    if (!network) return 'No network recorded yet. Start an Observe session first.';
    return `Not authorized on ${networkName(network)}. Authorize ${TIER_LABEL[t]} in Settings.`;
  };
  const anyDisabled = TIERS.some((t) => reasonFor(t) !== undefined);
  return (
    <fieldset className="tier-select">
      <legend className="small">Tier</legend>
      {TIERS.map((t) => {
        const reason = reasonFor(t);
        return (
          <label key={t} className="radio-inline" title={reason ?? TIER_DESCRIPTION[t]}>
            <input
              type="radio"
              name="session-tier"
              value={t}
              checked={tier === t}
              disabled={reason !== undefined}
              onChange={() => onChange(t)}
            />{' '}
            {TIER_LABEL[t]}
          </label>
        );
      })}
      {anyDisabled && (
        <p className="small muted">
          {network && !networks.isError
            ? `Discover/Probe need an authorization for ${networkName(network)}.`
            : 'Discover/Probe need a network authorization.'}{' '}
          <Link to="/settings">Settings</Link>
        </p>
      )}
    </fieldset>
  );
}

/** Dashboard card: start/stop the observation session and show its live state. */
export function SessionCard() {
  const current = useCurrentSession();
  const start = useStartSession();
  const stop = useStopSession();
  const networks = useNetworks();
  const [tier, setTier] = useState<SessionTier>('observe');
  const network = networks.data ? pickCurrentNetwork(networks.data.items) : null;
  const auth = network?.active_authorization ?? null;
  // Fall back to Observe if the chosen tier stopped being allowed (revoked/expired).
  const effectiveTier: SessionTier = tierAllowed(tier, auth) ? tier : 'observe';

  return (
    <section className="card" aria-labelledby="session-h">
      <div className="card-header">
        <h2 id="session-h">Session</h2>
        <Link to="/sessions" className="small">
          All sessions
        </Link>
      </div>

      {current.isPending ? (
        <Loading what="session" />
      ) : current.isError ? (
        <ErrorNote error={current.error} what="session" />
      ) : current.data === null ? (
        <>
          <p className="muted">No active session.</p>
          <p className="small">
            <strong>Observe</strong> mode is passive: it records what this computer already knows
            (interfaces, Wi-Fi link, neighbour cache, own connections) and sends no probes.
          </p>
          <TierSelector tier={effectiveTier} onChange={setTier} />
          <button
            type="button"
            className="btn btn-primary"
            disabled={start.isPending}
            onClick={() => {
              stop.reset();
              start.mutate(effectiveTier);
            }}
          >
            {start.isPending
              ? 'Starting…'
              : effectiveTier === 'observe'
                ? 'Start observation'
                : `Start ${TIER_LABEL[effectiveTier]} session`}
          </button>
        </>
      ) : (
        <ActiveSession
          session={current.data}
          stopping={stop.isPending}
          onStop={(id) => {
            start.reset();
            stop.mutate(id);
          }}
        />
      )}

      {start.isError && <ActionError error={start.error} action="Could not start session" />}
      {stop.isError && <ActionError error={stop.error} action="Could not stop session" />}
    </section>
  );
}

function ActiveSession({
  session,
  stopping,
  onStop,
}: {
  session: Session;
  stopping: boolean;
  onStop: (id: string) => void;
}) {
  const now = useNow();
  return (
    <>
      <dl className="kv">
        <dt>Tier</dt>
        <dd>
          <TierBadge tier={session.tier} />
        </dd>
        <dt>Started</dt>
        <dd>{formatDateTime(session.started_at)}</dd>
        <dt>Running for</dt>
        <dd aria-label="Duration">{sessionDuration(session, now)}</dd>
        <dt>Observations</dt>
        <dd data-testid="observation-count">{session.observation_count.toLocaleString()}</dd>
      </dl>
      <div className="actions">
        <Link to={`/sessions/${encodeURIComponent(session.id)}`} className="btn">
          Open session
        </Link>
        <button type="button" className="btn btn-danger" disabled={stopping} onClick={() => onStop(session.id)}>
          {stopping ? 'Stopping…' : 'Stop'}
        </button>
      </div>
    </>
  );
}
