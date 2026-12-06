import { useState } from 'react';
import { networkName, pickCurrentNetwork, useNetworks } from '../api/networks';
import { useFinishSurvey, useSurvey, useSurveys } from '../api/survey';
import { ApiProblem } from '../api/problem';
import { EpistemicBadge } from '../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../components/QueryState';
import { formatDateTime } from '../features/sessions/format';
import { RecordPanel } from '../features/survey/RecordPanel';
import { SurveyResults } from '../features/survey/Results';
import { StartPanel } from '../features/survey/StartPanel';
import { MODE_LABEL } from '../features/survey/survey';

/** /survey — walk survey: record Wi-Fi readings room by room and see inferred verdicts and a zone map. */
export function SurveyPage() {
  const networks = useNetworks();
  const [networkSel, setNetworkSel] = useState<string | null>(null);
  const [activeId, setActiveId] = useState<string | null>(null);
  const items = networks.data?.items ?? [];
  const networkId = networkSel ?? pickCurrentNetwork(items)?.id;
  const list = useSurveys(networkId);
  const analysis = useSurvey(networkId, activeId);
  const finish = useFinishSurvey(networkId);
  const surveys = list.data?.items ?? [];
  const gone = analysis.error instanceof ApiProblem && analysis.error.status === 404;

  return (
    <section className="page">
      <header className="page-header">
        <h1>Walk survey</h1>
        {items.length > 1 && (
          <label className="small">
            Network{' '}
            <select value={networkId ?? ''} onChange={(e) => { setNetworkSel(e.target.value); setActiveId(null); }}>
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
        Walk your home with this laptop and record Wi-Fi readings at spots. Readings are{' '}
        <EpistemicBadge status="observed" showLabel />; room verdicts, the zone map and the areas between dots are{' '}
        <EpistemicBadge status="inferred" showLabel />. This is not a floor plan.
      </p>

      {networks.isPending ? (
        <Loading what="networks" />
      ) : networks.isError ? (
        <ErrorNote error={networks.error} what="networks" />
      ) : networkId === undefined ? (
        <p className="muted">No network observed yet — start an observation session first.</p>
      ) : (
        <>
          <StartPanel networkId={networkId} onStarted={(s) => setActiveId(s.id)} />

          {activeId !== null &&
            (analysis.data ? (
              <>
                <RecordPanel key={activeId} networkId={networkId} analysis={analysis.data} />
                <SurveyResults analysis={analysis.data} />
              </>
            ) : gone ? (
              <p className="muted section-gap">That survey no longer exists.</p>
            ) : analysis.isError ? (
              <ErrorNote error={analysis.error} what="the survey" />
            ) : (
              <Loading what="the survey" />
            ))}

          <section className="card section-gap" data-testid="survey-list">
            <h2>Surveys</h2>
            {list.isPending ? (
              <Loading what="surveys" />
            ) : list.isError ? (
              <ErrorNote error={list.error} what="surveys" />
            ) : surveys.length === 0 ? (
              <p className="muted" data-testid="survey-empty">
                No surveys yet. Start one above, then walk to a room and press <strong>Record here</strong>.
              </p>
            ) : (
              <div className="table-wrap">
                <table className="table">
                  <thead>
                    <tr>
                      <th>Name</th>
                      <th>Mode</th>
                      <th>Started</th>
                      <th>State</th>
                      <th />
                    </tr>
                  </thead>
                  <tbody>
                    {surveys.map((s) => (
                      <tr key={s.id} data-testid={`survey-${s.id}`}>
                        <td>{s.name}</td>
                        <td>{MODE_LABEL[s.mode]}</td>
                        <td>{formatDateTime(s.started_at)}</td>
                        <td>{s.finished_at ? 'finished' : 'in progress'}</td>
                        <td>
                          <button type="button" className="btn btn-small" aria-label={`Open ${s.name}`} onClick={() => setActiveId(s.id)}>
                            Open
                          </button>{' '}
                          {!s.finished_at && (
                            <button
                              type="button"
                              className="btn btn-small"
                              aria-label={`Finish ${s.name}`}
                              disabled={finish.isPending}
                              onClick={() => finish.mutate(s.id)}
                            >
                              Finish
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {finish.isError && <ActionError error={finish.error} action="Could not finish the survey" />}
          </section>
        </>
      )}
    </section>
  );
}
