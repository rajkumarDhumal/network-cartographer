import { useState } from 'react';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import {
  useFindings,
  useLastSecurityResult,
  useRunSecurityCheck,
  useSecurityRun,
  useServiceChecks,
} from '../api/security';
import type { FindingStatusFilter } from '../api/types';
import { ActionError, ErrorNote, Loading, hasProblemCode } from '../components/QueryState';
import { FindingsList, SeverityCounts } from '../features/security/FindingCard';
import { READ_ONLY_NOTE, STATUS_FILTERS, securityPhaseLabel } from '../features/security/findings';
import { ServicesTable } from '../features/security/ServicesTable';

export const PROBE_TIER_TEXT =
  'Security checks connect to services on your devices, so they need a Probe-tier authorization for this network.';

/** /security — defensive findings with evidence and remediation, plus the read-only service check. */
export function SecurityPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [status, setStatus] = useState<FindingStatusFilter>('active');
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;

  const findings = useFindings(networkId, status);
  const checks = useServiceChecks(networkId);
  const run = useSecurityRun();
  const last = useLastSecurityResult();
  const start = useRunSecurityCheck(networkId);
  const activeRun = run !== null && (run.network_id === null || run.network_id === networkId) ? run : null;
  const running = activeRun !== null;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Security</h1>
        {items.length > 1 && (
          <label className="small">
            Network{' '}
            <select value={networkId ?? ''} onChange={(e) => setNetworkSel(e.target.value)}>
              {items.map((n) => (
                <option key={n.id} value={n.id}>
                  {networkName(n)}
                </option>
              ))}
            </select>
          </label>
        )}
      </header>
      <p className="small muted">
        Things on your own network worth a look, each with the evidence behind it and what you can do
        about it.
      </p>

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : (
        <>
          <div className="card">
            <div className="actions infra-actions">
              <button
                type="button"
                className="btn btn-primary"
                disabled={running || start.isPending}
                onClick={() => start.mutate()}
              >
                {running || start.isPending ? 'Checking…' : 'Run security check'}
              </button>
              <span className="small muted" data-testid="read-only-note">
                {READ_ONLY_NOTE}
              </span>
            </div>
            {activeRun && (
              <p className="infra-progress" role="status">
                <progress
                  aria-label="Security check in progress"
                  {...(activeRun.total > 0 ? { max: activeRun.total, value: activeRun.done } : {})}
                />{' '}
                {securityPhaseLabel(activeRun.phase)}
                {activeRun.total > 0 ? `: ${activeRun.done} / ${activeRun.total}` : '…'}
              </p>
            )}
            {!running && last && (
              <p className="small" data-testid="last-result">
                Last check: {last.checked} service{last.checked === 1 ? '' : 's'} checked, {last.findings} finding
                {last.findings === 1 ? '' : 's'} ({last.new} new).
              </p>
            )}
            {start.isError && (
              <>
                {hasProblemCode(start.error, 'tier-not-authorized') && (
                  <p className="banner banner-info small">{PROBE_TIER_TEXT}</p>
                )}
                <ActionError error={start.error} action="Could not start the security check" />
              </>
            )}
          </div>

          <section className="card section-gap" aria-labelledby="sec-findings-h">
            <div className="card-header">
              <h2 id="sec-findings-h">Findings</h2>
              <label className="small">
                Show{' '}
                <select
                  aria-label="Finding status filter"
                  value={status}
                  onChange={(e) => setStatus(e.target.value as FindingStatusFilter)}
                >
                  {STATUS_FILTERS.map((s) => (
                    <option key={s.value} value={s.value}>
                      {s.label}
                    </option>
                  ))}
                </select>
              </label>
            </div>
            {findings.isPending ? (
              <Loading what="findings" />
            ) : findings.isError ? (
              <ErrorNote error={findings.error} what="findings" />
            ) : (
              <>
                <SeverityCounts counts={findings.data.counts} />
                <FindingsList
                  findings={findings.data.items}
                  empty={
                    status === 'active'
                      ? 'No open findings. Run a security check to look at the services on your devices.'
                      : 'No findings with this status.'
                  }
                />
              </>
            )}
          </section>

          <section className="card section-gap" aria-labelledby="sec-services-h">
            <h2 id="sec-services-h">Services checked</h2>
            {checks.isPending ? (
              <Loading what="service checks" />
            ) : checks.isError ? (
              <ErrorNote error={checks.error} what="service checks" />
            ) : (
              <ServicesTable checks={checks.data.items} />
            )}
          </section>
        </>
      )}
    </section>
  );
}
