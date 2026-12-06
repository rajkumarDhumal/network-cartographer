import type { ServiceCheck } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { daysUntil, expiryText, serviceDetail, smb1Text } from './findings';

export function ServicesTable({ checks, now = Date.now() }: { checks: ServiceCheck[]; now?: number }) {
  if (checks.length === 0) return <p className="muted">No services checked yet.</p>;
  const sorted = [...checks].sort((a, b) => a.ip.localeCompare(b.ip, undefined, { numeric: true }) || a.port - b.port);
  return (
    <div className="table-wrap">
      <table className="table">
        <caption className="small muted">
          <EpistemicBadge status="observed" /> latest check per address and port
        </caption>
        <thead>
          <tr>
            <th scope="col">Address</th>
            <th scope="col">Service</th>
            <th scope="col">Presents</th>
            <th scope="col">TLS certificate</th>
            <th scope="col">SMBv1</th>
            <th scope="col">Error</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((c) => {
            const detail = serviceDetail(c);
            const days = c.tls ? daysUntil(c.tls.not_after, now) : null;
            const smb1 = smb1Text(c);
            return (
              <tr key={`${c.ip}:${c.port}`} data-testid="service-row">
                <td className="mono">
                  {c.ip}:{c.port}
                </td>
                <td>{c.service}</td>
                <td className="small">{detail ?? <span className="muted">—</span>}</td>
                <td className="small">
                  {c.tls ? (
                    <>
                      <span className={days !== null && days < 0 ? 'text-bad' : days !== null && days < 30 ? 'text-warn' : undefined}>
                        {expiryText(days)}
                      </span>
                      {c.tls.self_signed && (
                        <>
                          {' '}
                          <span className="tag tag-info">self-signed</span>
                        </>
                      )}
                      <div className="muted mono" title={`Issuer: ${c.tls.issuer}`}>
                        {c.tls.subject}
                      </div>
                    </>
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
                <td>
                  {smb1 === 'yes' ? (
                    <span className="tag tag-warn">yes</span>
                  ) : smb1 === 'no' ? (
                    'no'
                  ) : (
                    <span className="muted">—</span>
                  )}
                </td>
                <td className="small">{c.error ?? <span className="muted">—</span>}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
