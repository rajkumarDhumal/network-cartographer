import { useState } from 'react';
import { useInference } from '../api/inference';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import type { InferenceReport } from '../api/types';
import { ErrorNote, Loading } from '../components/QueryState';
import {
  AttachmentCard,
  HypothesesSection,
  IdentitySection,
  MediaTable,
  RecommendationsTable,
  RunBar,
} from '../features/intelligence/IntelligenceCards';
import { redactHw } from '../features/intelligence/intelligence';
import { DeviceCountCard } from '../features/presence/PresenceCards';

/** /intelligence — topology hypotheses, next measurements, wired vs wireless, identity links (Phase 9b). */
export function IntelligencePage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const report = useInference(networkId);
  const notFound = report.error instanceof ApiProblem && report.error.status === 404;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Intelligence</h1>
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
        What can be inferred about the parts of your network this computer cannot see directly: competing explanations
        of how it is wired, which devices are on cables or Wi-Fi, and which records may be the same device. Everything
        here is Inferred from Observed evidence, with its uncertainty shown.
      </p>

      <RunBar networkId={networkId} report={report.data} />

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : notFound ? (
        <p className="muted section-gap" data-testid="inference-empty">
          No inference run yet for this network. Press <strong>Run inference</strong> to build topology hypotheses from
          what has been observed so far.
        </p>
      ) : report.data ? (
        <IntelligenceView report={report.data} networkId={networkId} />
      ) : report.isError ? (
        <ErrorNote error={report.error} what="the inference report" />
      ) : (
        <Loading what="the inference report" />
      )}
    </section>
  );
}

export function IntelligenceView({ report, networkId }: { report: InferenceReport; networkId: string }) {
  return (
    <>
      {report.notes.map((n, i) => (
        <p key={i} className="banner banner-info small section-gap" data-testid="inference-note">
          {redactHw(n)}
        </p>
      ))}
      <HypothesesSection set={report.hypotheses} />
      <RecommendationsTable recs={report.recommendations} />
      <MediaTable media={report.media} />
      <IdentitySection links={report.identity} networkId={networkId} />
      <div className="grid section-gap">
        <DeviceCountCard count={report.unseen} />
        <AttachmentCard attachment={report.attachment} />
      </div>
    </>
  );
}
