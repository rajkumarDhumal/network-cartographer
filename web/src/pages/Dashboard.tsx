import { useCapabilities, useSystemStatus } from '../api/client';
import { ErrorNote, Loading } from '../components/QueryState';
import { LiveIndicator } from '../components/LiveIndicator';
import { EpistemicBadge, EPISTEMIC_STATUSES } from '../components/EpistemicBadge';
import { CapabilityBanner } from '../features/capabilities/CapabilityBanner';
import { pickCurrentNetwork, useNetworks } from '../api/networks';
import { CaptureCard } from '../features/dashboard/CaptureCard';
import { ConnectionCard } from '../features/dashboard/ConnectionCard';
import { CoverageCard } from '../features/dashboard/CoverageCard';
import { PresenceCard } from '../features/dashboard/PresenceCard';
import { TopHypothesisCard } from '../features/dashboard/TopHypothesisCard';
import { RecentChangesCard } from '../features/dashboard/RecentChangesCard';
import { FindingsSummaryCard } from '../features/dashboard/FindingsSummaryCard';
import { SystemCard } from '../features/dashboard/SystemCard';
import { SessionCard } from '../features/sessions/SessionCard';

export function Dashboard() {
  const caps = useCapabilities();
  const status = useSystemStatus();
  const networks = useNetworks();
  const networkId = pickCurrentNetwork(networks.data?.items ?? [])?.id;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Dashboard</h1>
        <LiveIndicator />
      </header>

      {caps.isPending ? (
        <Loading what="capabilities" />
      ) : caps.isError ? (
        <ErrorNote error={caps.error} what="capabilities" />
      ) : (
        <CapabilityBanner capabilities={caps.data} />
      )}

      <div className="grid">
        <SessionCard />
        {caps.isSuccess && <ConnectionCard egress={caps.data.egress} />}
        {status.isPending ? (
          <section className="card">
            <Loading what="system status" />
          </section>
        ) : status.isError ? (
          <section className="card">
            <ErrorNote error={status.error} what="system status" />
          </section>
        ) : (
          <SystemCard status={status.data} />
        )}
        <FindingsSummaryCard networkId={networkId} />
        <CaptureCard networkId={networkId} />
        <PresenceCard networkId={networkId} />
        <TopHypothesisCard networkId={networkId} />
        <RecentChangesCard networkId={networkId} />
      </div>

      <div className="section-gap">
        <CoverageCard networkId={networkId} />
      </div>

      <section className="card legend" aria-labelledby="legend-h">
        <h2 id="legend-h">How to read badges</h2>
        <ul className="legend-list">
          {EPISTEMIC_STATUSES.map((s) => (
            <li key={s}>
              <EpistemicBadge status={s} showLabel />
            </li>
          ))}
        </ul>
      </section>
    </section>
  );
}
