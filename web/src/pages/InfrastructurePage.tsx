import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';
import { useQueryClient } from '@tanstack/react-query';
import {
  reportEndsRun,
  setInfraRun,
  useAnalyzeUpstream,
  useInfraRun,
  useUpstreamReport,
} from '../api/infrastructure';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import { useSettings } from '../api/settings';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { phaseLabel } from '../features/infrastructure/infra';
import {
  AddressesCard,
  DnsCard,
  MappingCard,
  NatCard,
  PathCard,
} from '../features/infrastructure/InfraCards';
import { formatDateTime } from '../features/sessions/format';

export const LOOKUPS_OFF_TEXT =
  'Upstream analysis contacts public servers (traceroute, STUN, DNS test names), so it needs Internet diagnostics to be turned on.';

/** /infrastructure — upstream path, NAT tier, public IP/ASN, resolvers (plan §6 M5, §12). */
export function InfrastructurePage() {
  const qc = useQueryClient();
  const networks = useNetworks();
  const settings = useSettings();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;

  const run = useInfraRun();
  const running = run !== null && (run.network_id === null || run.network_id === networkId);
  const report = useUpstreamReport(networkId, running);
  const analyze = useAnalyzeUpstream(networkId);

  // Polling fallback when SSE `infra.finished` is missed.
  useEffect(() => {
    if (reportEndsRun(report.data, run)) setInfraRun(qc, null);
  }, [report.data, run, qc]);

  const lookupsOn = settings.data?.external_lookups === true;
  const notFound = report.error instanceof ApiProblem && report.error.status === 404;
  const canAnalyze = lookupsOn && networkId !== undefined && !running && !analyze.isPending;
  const hasReport = report.data !== undefined;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Infrastructure</h1>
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
        Where your traffic goes after your router: NAT layers, public address and ISP, the path of
        routers to the internet, and which DNS resolver really answers.
      </p>

      {networks.isPending || settings.isPending ? (
        <Loading what="infrastructure" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : (
        <>
          <div className="actions infra-actions">
            <button
              type="button"
              className="btn btn-primary"
              disabled={!canAnalyze}
              onClick={() => analyze.mutate()}
            >
              {running ? 'Analyzing…' : hasReport ? 'Re-run' : 'Analyze upstream'}
            </button>
            {hasReport && (
              <span className="small muted">
                Report from <time dateTime={report.data.at}>{formatDateTime(report.data.at)}</time>
              </span>
            )}
          </div>
          {settings.isError && <ErrorNote error={settings.error} what="settings" />}
          {settings.isSuccess && !lookupsOn && (
            <p className="banner banner-info small" data-testid="lookups-off">
              {LOOKUPS_OFF_TEXT} <Link to="/settings">Turn them on in Settings</Link>.
            </p>
          )}
          {running && (
            <p className="infra-progress" role="status">
              <progress aria-label="Upstream analysis in progress" /> Analyzing upstream:{' '}
              {phaseLabel(run?.phase ?? null)}…
            </p>
          )}
          {analyze.isError && <ActionError error={analyze.error} action="Could not start the analysis" />}

          {report.isPending ? (
            <Loading what="the upstream report" />
          ) : notFound ? (
            <p className="muted">No upstream analysis yet for this network.</p>
          ) : report.isError ? (
            <ErrorNote error={report.error} what="the upstream report" />
          ) : (
            <>
              {report.data.notes.map((n, i) => (
                <p key={i} className="banner banner-info small map-note">
                  {n}
                </p>
              ))}
              <div className="grid">
                <NatCard nat={report.data.nat} />
                <AddressesCard report={report.data} />
              </div>
              <div className="section-gap">
                <MappingCard
                  mapping={report.data.mapping ?? null}
                  onRerun={() => analyze.mutate()}
                  rerunDisabled={!canAnalyze}
                />
              </div>
              <PathCard traceroutes={report.data.traceroutes} />
              <div className="section-gap">
                <DnsCard resolver={report.data.resolver} />
              </div>
            </>
          )}
        </>
      )}
    </section>
  );
}
