import { useState } from 'react';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import { useWifiReport, useWifiScan } from '../api/wifi';
import type { WifiReport } from '../api/types';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { FindingsList } from '../features/security/FindingCard';
import { formatDateTime } from '../features/sessions/format';
import { ApCard, BssTable, ConnectedSummary, RecommendationCard } from '../features/wifi/WifiCards';

/** /wifi — radio environment: BSS table, physical APs, channel advice, Wi-Fi findings. */
export function WifiPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const report = useWifiReport(networkId);
  const scan = useWifiScan(networkId);
  const notFound = report.error instanceof ApiProblem && report.error.status === 404;
  const data: WifiReport | undefined = report.data ?? scan.data;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Wi-Fi</h1>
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
        The radio environment as this computer's Wi-Fi adapter hears it: nearby networks, which ones
        belong to the same access point, how crowded each channel is, and security settings worth a
        look.
      </p>

      <div className="actions infra-actions">
        <button type="button" className="btn btn-primary" disabled={scan.isPending} onClick={() => scan.mutate()}>
          {scan.isPending ? 'Scanning…' : 'Scan now'}
        </button>
        {scan.isPending && (
          <span className="infra-progress small" role="status">
            <progress aria-label="Wi-Fi scan in progress" /> Scanning (takes a few seconds)…
          </span>
        )}
        {data && !scan.isPending && (
          <span className="small muted">
            Scan from <time dateTime={data.survey.at}>{formatDateTime(data.survey.at)}</time> on{' '}
            {data.survey.interface}
          </span>
        )}
      </div>
      {scan.isError && <ActionError error={scan.error} action="Could not scan" />}

      {networks.isError && <ErrorNote error={networks.error} what="networks" />}
      {data ? (
        <WifiReportView report={data} />
      ) : networks.isPending || (networkId !== undefined && report.isPending) ? (
        <Loading what="the Wi-Fi report" />
      ) : notFound || networkId === undefined ? (
        <p className="muted">No Wi-Fi scan yet — use Scan now.</p>
      ) : report.isError ? (
        <ErrorNote error={report.error} what="the Wi-Fi report" />
      ) : null}
    </section>
  );
}

export function WifiReportView({ report }: { report: WifiReport }) {
  const { survey, analysis } = report;
  return (
    <>
      <ConnectedSummary report={report} />
      {survey.notes.map((n, i) => (
        <p key={i} className="banner banner-info small map-note" data-testid="survey-note">
          {n}
        </p>
      ))}

      <section className="section-gap" aria-labelledby="wifi-aps-h">
        <h2 id="wifi-aps-h">Access points</h2>
        {analysis.aps.length === 0 ? (
          <p className="muted">No access points grouped from this scan.</p>
        ) : (
          <div className="grid">
            {[...analysis.aps]
              .sort((a, b) => Number(b.connected) - Number(a.connected) || b.rssi_dbm - a.rssi_dbm)
              .map((ap) => (
                <ApCard key={ap.id} ap={ap} />
              ))}
          </div>
        )}
      </section>

      <section className="section-gap" aria-labelledby="wifi-chan-h">
        <h2 id="wifi-chan-h">Channels</h2>
        {analysis.recommendations.length === 0 ? (
          <p className="muted">No channel advice for this scan.</p>
        ) : (
          <div className="grid">
            {analysis.recommendations.map((r) => (
              <RecommendationCard key={r.band} rec={r} />
            ))}
          </div>
        )}
      </section>

      <section className="card section-gap" aria-labelledby="wifi-findings-h">
        <h2 id="wifi-findings-h">Wi-Fi findings</h2>
        <FindingsList findings={analysis.findings} empty="No Wi-Fi findings in this scan." />
      </section>

      <section className="card section-gap" aria-labelledby="wifi-bss-h">
        <h2 id="wifi-bss-h">All networks heard</h2>
        <BssTable entries={survey.entries} />
      </section>
      <p className="small muted">Analysis {analysis.algorithm}.</p>
    </>
  );
}
