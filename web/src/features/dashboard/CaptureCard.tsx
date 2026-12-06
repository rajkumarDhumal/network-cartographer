import { Link } from 'react-router-dom';
import { ApiProblem } from '../../api/problem';
import { formatCount, useCaptureStatus, useTraffic } from '../../api/traffic';
import { ErrorNote, Loading } from '../../components/QueryState';

/** Dashboard → passive capture status and packets heard in the last hour. */
export function CaptureCard({ networkId }: { networkId: string | undefined }) {
  const status = useCaptureStatus();
  const traffic = useTraffic(networkId, 60);
  const noData = traffic.error instanceof ApiProblem && traffic.error.status === 404;
  return (
    <section className="card" aria-labelledby="capture-card-h" data-testid="capture-card">
      <h2 id="capture-card-h">Passive capture</h2>
      {status.isPending ? (
        <Loading what="capture status" />
      ) : status.isError ? (
        <ErrorNote error={status.error} what="capture status" />
      ) : (
        <p>
          {status.data.running ? (
            <>
              <span className="tag tag-ok">capturing</span>{' '}
              <span className="mono small">{status.data.interface ?? ''}</span>
            </>
          ) : (
            <span className="tag tag-info">stopped</span>
          )}
          {!status.data.consent && (
            <span className="small muted">
              {' '}
              Off — <Link to="/settings">enable it in Settings</Link>.
            </span>
          )}
          {status.data.consent && !status.data.npcap_installed && (
            <span className="small muted"> Npcap is not installed.</span>
          )}
        </p>
      )}
      {networkId !== undefined && (
        <p className="small" data-testid="capture-last-hour">
          Packets in the last hour:{' '}
          {traffic.isSuccess ? (
            <strong>{formatCount(traffic.data.totals.all.packets)}</strong>
          ) : noData ? (
            <span className="muted">no capture data</span>
          ) : traffic.isError ? (
            <span className="muted">unavailable</span>
          ) : (
            <span className="muted">…</span>
          )}
        </p>
      )}
      <p className="small">
        <Link to="/traffic">Open Traffic</Link>
      </p>
    </section>
  );
}
