import { Link } from 'react-router-dom';
import {
  latestJobForSession,
  METHOD_GROUPS,
  methodAllowed,
  useStartDiscovery,
  useTrackedJobs,
  useVisibility,
  type TrackedJob,
} from '../../api/discovery';
import { tierCovers } from '../../api/networks';
import type { Session, VisibilityProfile } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ActionError, ErrorNote, Loading } from '../../components/QueryState';
import { TierBadge } from '../sessions/TierBadge';
import { formatDateTime, formatElapsed, TIER_LABEL } from '../sessions/format';
import { MethodChip } from '../devices/MethodChip';
import { visibilityFindings } from './visibility';

const STATUS_LABEL: Record<TrackedJob['status'], string> = {
  running: 'Running',
  completed: 'Completed',
  cancelled: 'Cancelled',
  failed: 'Failed',
};

/** Session "Discovery" tab: run discovery within the session tier, watch progress, read visibility. */
export function DiscoveryPanel({ sessionId, session }: { sessionId: string; session: Session | undefined }) {
  const start = useStartDiscovery(sessionId);
  const jobs = useTrackedJobs();
  const job = latestJobForSession(jobs, sessionId);
  const running = job?.status === 'running';
  const active = session ? session.ended_at === null : false;

  return (
    <>
      <h2>Discovery</h2>
      {session ? (
        <p>
          Session tier: <TierBadge tier={session.tier} />{' '}
          {session.tier === 'observe' && (
            <span className="small muted">
              Observe sessions only re-read local caches. To send queries, authorize this network in{' '}
              <Link to="/settings">Settings</Link> and start a Discover or Probe session.
            </span>
          )}
        </p>
      ) : (
        <p className="muted small">Session details unavailable; the server decides which methods are allowed.</p>
      )}
      {session && !active && <p className="muted small">This session has ended; discovery cannot be started.</p>}

      <ul className="method-groups">
        {METHOD_GROUPS.map((g) => {
          const allowed = session ? tierCovers(session.tier, g.tier) : true;
          const reason = !allowed
            ? `Requires a ${TIER_LABEL[g.tier]} session.`
            : !active && session
              ? 'Session has ended.'
              : running
                ? 'A discovery job is running.'
                : undefined;
          return (
            <li key={g.id} className="method-group">
              <div>
                <strong>{g.label}</strong>{' '}
                {g.methods.map((m) => (
                  <MethodChip key={m} method={m} />
                ))}
                <div className="small muted">{g.description}</div>
                {!allowed && <div className="small muted">{reason}</div>}
              </div>
              <button
                type="button"
                className="btn"
                disabled={!allowed || (session !== undefined && !active) || running || start.isPending}
                title={reason}
                aria-label={`Run discovery: ${g.label}`}
                onClick={() => start.mutate(session ? g.methods.filter((m) => methodAllowed(m, session.tier)) : g.methods)}
              >
                Run discovery
              </button>
            </li>
          );
        })}
      </ul>
      <div className="actions">
        <button
          type="button"
          className="btn btn-primary"
          disabled={(session !== undefined && !active) || running || start.isPending}
          onClick={() => start.mutate(undefined)}
        >
          {start.isPending ? 'Starting…' : 'Run all allowed methods'}
        </button>
      </div>
      {start.isError && <ActionError error={start.error} action="Could not start discovery" />}

      {job && <JobView job={job} />}

      <VisibilityCard sessionId={sessionId} />
    </>
  );
}

function JobView({ job }: { job: TrackedJob }) {
  const run = job.run;
  const running = job.status === 'running';
  return (
    <section className="subsection" aria-labelledby="job-h">
      <h3 id="job-h">
        {running ? 'Discovery in progress' : 'Last discovery'}{' '}
        <span className={`tag job-${job.status}`}>{STATUS_LABEL[job.status]}</span>
      </h3>
      {running && (
        <div className="job-progress">
          {/* No total is known up front, so the bar is indeterminate. */}
          <progress aria-label="Discovery progress" />
          <span className="small">
            {job.phase ? <>Phase: <strong>{job.phase}</strong> · </> : null}
            {job.probes_sent.toLocaleString()} probes sent · {job.hosts_found.toLocaleString()} hosts found
          </span>
        </div>
      )}
      <dl className="kv">
        <dt>Hosts found</dt>
        <dd>
          <EpistemicBadge status="observed" /> <span data-testid="job-hosts">{job.hosts_found.toLocaleString()}</span>
        </dd>
        <dt>Probes sent</dt>
        <dd>{job.probes_sent.toLocaleString()}</dd>
        {run && (
          <>
            <dt>Methods</dt>
            <dd>
              {run.methods.length === 0
                ? '—'
                : run.methods.map((m) => <MethodChip key={m} method={m} />)}
            </dd>
            <dt>Scope</dt>
            <dd className="mono">{run.scope.join(', ') || '—'}</dd>
            <dt>Started</dt>
            <dd>{formatDateTime(run.started_at)}</dd>
            {run.finished_at && (
              <>
                <dt>Took</dt>
                <dd>{formatElapsed(run.started_at, run.finished_at)}</dd>
              </>
            )}
          </>
        )}
      </dl>
      {run?.error && <div className="error-note">Discovery {job.status}: {run.error}</div>}
    </section>
  );
}

function VisibilityCard({ sessionId }: { sessionId: string }) {
  const q = useVisibility(sessionId);
  return (
    <section className="subsection" aria-labelledby="visibility-h">
      <h3 id="visibility-h">What discovery could see</h3>
      {q.isPending ? (
        <Loading what="visibility profile" />
      ) : q.isError ? (
        <ErrorNote error={q.error} what="visibility profile" />
      ) : q.data === null ? (
        <p className="muted">No visibility profile yet — run discovery first.</p>
      ) : (
        <VisibilityFindings profile={q.data} />
      )}
    </section>
  );
}

export function VisibilityFindings({ profile }: { profile: VisibilityProfile }) {
  const findings = visibilityFindings(profile);
  return (
    <>
      <ul className="findings">
        {findings.map((f) => (
          <li key={f.id} data-finding={f.id}>
            {f.status ? <EpistemicBadge status={f.status} /> : <span className="small muted">Note:</span>}{' '}
            {f.text}
          </li>
        ))}
      </ul>
      <p className="small muted">As of {formatDateTime(profile.at)}.</p>
    </>
  );
}
