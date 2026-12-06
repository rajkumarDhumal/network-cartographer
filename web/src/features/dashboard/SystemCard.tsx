import type { SystemStatus } from '../../api/types';

export function formatUptime(totalSeconds: number): string {
  const s = Math.max(0, Math.floor(totalSeconds));
  const d = Math.floor(s / 86_400);
  const h = Math.floor((s % 86_400) / 3_600);
  const m = Math.floor((s % 3_600) / 60);
  const sec = s % 60;
  if (d > 0) return `${d}d ${h}h ${m}m`;
  if (h > 0) return `${h}h ${m}m`;
  if (m > 0) return `${m}m ${sec}s`;
  return `${sec}s`;
}

export function SystemCard({ status }: { status: SystemStatus }) {
  return (
    <section className="card" aria-labelledby="sys-h">
      <h2 id="sys-h">System</h2>
      <dl className="kv">
        <dt>Version</dt>
        <dd className="mono">{status.app_version}</dd>
        <dt>Uptime</dt>
        <dd title={`Started ${new Date(status.started_at).toLocaleString()}`}>
          {formatUptime(status.uptime_s)}
        </dd>
        <dt>Database</dt>
        <dd>
          {status.db.connected ? (
            <span className="tag tag-ok">Connected</span>
          ) : (
            <span className="tag tag-bad">Not connected</span>
          )}
          {status.db.server_version && (
            <div className="muted small mono">{status.db.server_version}</div>
          )}
        </dd>
      </dl>
    </section>
  );
}
