import { useState } from 'react';
import { HISTORY_PERIODS, useChanges, usePredictions, useSeries, useSeriesList } from '../api/history';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { ApiProblem } from '../api/problem';
import { useSessions } from '../api/sessions';
import type { ChangeList, SeriesInfo } from '../api/types';
import { ErrorNote, Loading } from '../components/QueryState';
import { HistoryChart } from '../features/history/HistoryChart';
import { BudgetSummary, ChangeTimeline, PredictionsSection, SessionCompare } from '../features/history/HistoryCards';
import { safe } from '../features/history/history';

export const DEFAULT_HISTORY_HOURS = 24;

const is404 = (e: unknown) => e instanceof ApiProblem && e.status === 404;

/** /history — series over time with detected changes, session comparison and the prediction scoreboard (Phase 10). */
export function HistoryPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [hours, setHours] = useState(DEFAULT_HISTORY_HOURS);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const seriesList = useSeriesList(networkId);
  const changes = useChanges(networkId, hours);
  const predictions = usePredictions(networkId);
  const sessions = useSessions();
  const series = seriesList.data?.items ?? [];

  return (
    <section className="page">
      <header className="page-header">
        <h1>History</h1>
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
        How your network behaves over time: measurements against their usual range, changes worth knowing about (with
        the ones deliberately not alerted), what differs between two sessions, and how well past predictions held up.
      </p>

      <div className="actions infra-actions section-gap">
        <label className="small">
          Period{' '}
          <select aria-label="Period" value={hours} onChange={(e) => setHours(Number(e.target.value))}>
            {HISTORY_PERIODS.map((h) => (
              <option key={h.hours} value={h.hours}>
                last {h.label}
              </option>
            ))}
          </select>
        </label>
      </div>

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : (
        <>
          <section className="card section-gap" aria-labelledby="history-series-h">
            <h2 id="history-series-h">Measurements over time</h2>
            {seriesList.isError && !is404(seriesList.error) ? (
              <ErrorNote error={seriesList.error} what="the series list" />
            ) : seriesList.isPending ? (
              <Loading what="the series list" />
            ) : series.length === 0 ? (
              <p className="muted" data-testid="series-empty">
                Nothing recorded yet. Measurements accumulate while sessions, the presence monitor or capture run.
              </p>
            ) : (
              <SeriesPanel networkId={networkId} series={series} hours={hours} changes={changes.data} />
            )}
          </section>

          <section className="card section-gap" aria-labelledby="history-changes-h">
            <h2 id="history-changes-h">Change timeline</h2>
            {changes.data ? (
              <>
                <BudgetSummary budget={changes.data.budget} />
                <ChangeTimeline events={changes.data.events} series={series} />
              </>
            ) : changes.isError ? (
              is404(changes.error) ? (
                <p className="muted" data-testid="changes-empty">
                  No changes detected in this period.
                </p>
              ) : (
                <ErrorNote error={changes.error} what="changes" />
              )
            ) : (
              <Loading what="changes" />
            )}
          </section>

          <section className="card section-gap" aria-labelledby="history-compare-h">
            <h2 id="history-compare-h">Compare sessions</h2>
            {sessions.data ? (
              <SessionCompare sessions={sessions.data.items} />
            ) : sessions.isError ? (
              <ErrorNote error={sessions.error} what="sessions" />
            ) : (
              <Loading what="sessions" />
            )}
          </section>

          <section className="card section-gap" aria-labelledby="history-predictions-h">
            <h2 id="history-predictions-h">Predictions</h2>
            <p className="small muted">
              Falsifiable statements made from what has been seen so far, each scored when its time comes and compared
              with a naive baseline. Predicted, not observed.
            </p>
            {predictions.data ? (
              <PredictionsSection report={predictions.data} />
            ) : predictions.isError ? (
              is404(predictions.error) ? (
                <p className="muted" data-testid="predictions-empty">
                  No predictions yet.
                </p>
              ) : (
                <ErrorNote error={predictions.error} what="predictions" />
              )
            ) : (
              <Loading what="predictions" />
            )}
          </section>
        </>
      )}
    </section>
  );
}

export function SeriesPanel({
  networkId,
  series,
  hours,
  changes,
}: {
  networkId: string;
  series: SeriesInfo[];
  hours: number;
  changes: ChangeList | undefined;
}) {
  const [keySel, setKeySel] = useState<string | null>(null);
  const key = keySel !== null && series.some((s) => s.key === keySel) ? keySel : series[0]!.key;
  const data = useSeries(networkId, key, hours);
  // The window ends now; the chart spans the selected period.
  const end = Date.now();
  const start = end - hours * 3_600_000;
  const events = (changes?.events ?? []).filter((e) => e.series === key);

  return (
    <>
      <label className="small">
        Series{' '}
        <select aria-label="Series" value={key} onChange={(e) => setKeySel(e.target.value)}>
          {series.map((s) => (
            <option key={s.key} value={s.key}>
              {s.title}
              {s.unit && ` (${s.unit})`}
            </option>
          ))}
        </select>
      </label>
      {data.isError ? (
        is404(data.error) ? (
          <p className="muted">This series has no data for the network.</p>
        ) : (
          <ErrorNote error={data.error} what="the series" />
        )
      ) : !data.data ? (
        <Loading what="the series" />
      ) : (
        <>
          {data.data.notes.map((n, i) => (
            <p key={i} className="banner banner-info small" data-testid="series-note">
              {safe(n)}
            </p>
          ))}
          {data.data.points.length === 0 ? (
            <p className="muted" data-testid="series-no-points">
              No measurements in this period.
            </p>
          ) : (
            <HistoryChart series={data.data} events={events} start={start} end={end} />
          )}
        </>
      )}
    </>
  );
}
