import {
  runningJobs,
  useJobPolling,
  useStopAllDiscovery,
  useTrackedJobs,
} from '../../api/discovery';
import { ActionError } from '../../components/QueryState';

/**
 * Global kill switch (plan §14): fixed, always-visible while any active job runs.
 * Mounted once in the layout, so it is reachable from every page.
 */
export function KillSwitch() {
  useJobPolling();
  const jobs = useTrackedJobs();
  const running = runningJobs(jobs);
  const stop = useStopAllDiscovery();

  const showResult = stop.isSuccess || stop.isError;
  if (running.length === 0 && !showResult) return null;

  const probes = running.reduce((sum, j) => sum + j.probes_sent, 0);
  return (
    <div className="killswitch" role="region" aria-label="Active scanning">
      {running.length > 0 && (
        <>
          <p className="killswitch-status" role="status">
            <strong>Active scanning:</strong> {running.length} job{running.length === 1 ? '' : 's'}{' '}
            running, {probes.toLocaleString()} probes sent
          </p>
          <button
            type="button"
            className="btn btn-kill"
            disabled={stop.isPending}
            onClick={() => stop.mutate()}
          >
            {stop.isPending ? 'Stopping…' : 'Stop all active scanning'}
          </button>
        </>
      )}
      {stop.isSuccess && (
        <p className="small killswitch-result">
          Stop requested: {stop.data.cancelled} job{stop.data.cancelled === 1 ? '' : 's'} cancelled.{' '}
          <button type="button" className="link-btn" onClick={() => stop.reset()}>
            Dismiss
          </button>
        </p>
      )}
      {stop.isError && <ActionError error={stop.error} action="Could not stop scanning" />}
    </div>
  );
}
