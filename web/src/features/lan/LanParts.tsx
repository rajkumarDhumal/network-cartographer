import { useState } from 'react';
import { Link } from 'react-router-dom';
import type { ActivityProfile, DeviceInsight, LanInsight } from '../../api/lan.types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { formatDateTime } from '../sessions/format';
import {
  deviceName, hasSensitive, levelTag, nameFor, pct, redactHw, unique, type LanFilters,
} from './lan';

export function Sparkline({ activity }: { activity: ActivityProfile }) {
  const pts = activity.hourly;
  if (pts.length === 0) return <span className="muted small">no hourly data</span>;
  const w = 120, h = 24;
  const max = Math.max(1, ...pts.map((p) => p[1]));
  const step = pts.length > 1 ? w / (pts.length - 1) : 0;
  const d = pts.map((p, i) => `${(i * step).toFixed(1)},${(h - 2 - (p[1] / max) * (h - 4)).toFixed(1)}`).join(' ');
  return (
    <svg width={w} height={h} role="img" aria-label={`Hourly activity, ${pts.length} hours, peak ${max} packets`} data-testid="sparkline">
      <polyline points={d} fill="none" stroke="currentColor" strokeWidth="1.5" />
    </svg>
  );
}

function IpList({ d }: { d: DeviceInsight }) {
  const [open, setOpen] = useState(false);
  return (
    <div className="small">
      {d.ipv4 && <span className="mono">{d.ipv4}</span>}
      {d.ipv6.length > 0 && (
        <>
          {' '}
          <button type="button" className="btn btn-small" aria-expanded={open} onClick={() => setOpen(!open)}>
            IPv6 ({d.ipv6.length})
          </button>
          {open && (
            <ul className="plain-list">
              {d.ipv6.map((a) => (
                <li key={a} className="mono">{a}</li>
              ))}
            </ul>
          )}
        </>
      )}
    </div>
  );
}

export function DeviceCard({ d, sensitive }: { d: DeviceInsight; sensitive: Set<string> }) {
  const name = deviceName(d);
  const modelLine = [d.model, d.manufacturer].filter(Boolean).join(' · ');
  return (
    <article className="card" data-testid={`lan-device-${d.mac}`}>
      <h3>
        {d.device_id ? <Link to={`/devices/${encodeURIComponent(d.device_id)}`}>{name}</Link> : name}{' '}
        <EpistemicBadge status={d.epistemic} />
      </h3>
      {modelLine && <p className="small">{modelLine}</p>}
      <p className="small muted mono">{redactHw(d.mac)}</p>
      <IpList d={d} />
      <div className="small">
        {d.roles.map((r) => <span key={r} className="chip">{r}</span>)}
        {d.ecosystems.map((e) => <span key={e} className="chip chip-discover">{e}</span>)}
      </div>
      {d.offers.length > 0 && (
        <p className="small">
          Offers:{' '}
          {d.offers.map((o) => (
            <span
              key={o.service_type}
              className={sensitive.has(o.service_type) ? 'tag tag-warn' : 'chip'}
              title={sensitive.has(o.service_type) ? `${o.service_type} (sensitive service)` : o.service_type}
              data-sensitive={sensitive.has(o.service_type) ? 'true' : undefined}
            >
              {o.label}
            </span>
          ))}
        </p>
      )}
      {d.seeks.length > 0 && (
        <p className="small">
          Looks for: {d.seeks.map((o) => <span key={o.service_type} className="chip" title={o.service_type}>{o.label}</span>)}
        </p>
      )}
      {d.os_hints.length > 0 && <p className="small">OS hints: {d.os_hints.join('; ')}</p>}
      <p className="small muted">
        First heard {formatDateTime(d.first_heard)} · last heard {formatDateTime(d.last_heard)}
      </p>
      <div className="small">
        {d.activity ? (
          <>
            <Sparkline activity={d.activity} />
            {d.activity.patterns.length > 0 && <ul className="plain-list">{d.activity.patterns.map((p) => <li key={p}>{p}</li>)}</ul>}
          </>
        ) : d.personal ? (
          <span className="muted">Activity hidden (personal device)</span>
        ) : (
          <span className="muted">Not enough data for an activity pattern</span>
        )}
      </div>
    </article>
  );
}

interface FilterProps {
  insight: LanInsight;
  filters: LanFilters;
  onChange: (f: LanFilters) => void;
}

export function FilterBar({ insight, filters, onChange }: FilterProps) {
  const roles = unique(insight.devices.flatMap((d) => d.roles));
  const ecos = unique(insight.devices.flatMap((d) => d.ecosystems));
  const set = (p: Partial<LanFilters>) => onChange({ ...filters, ...p });
  return (
    <div className="toolbar" role="search">
      <label className="small">
        Search name{' '}
        <input type="search" value={filters.search} onChange={(e) => set({ search: e.target.value })} />
      </label>{' '}
      <label className="small">
        Role{' '}
        <select value={filters.role} onChange={(e) => set({ role: e.target.value })}>
          <option value="">All roles</option>
          {roles.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
      </label>{' '}
      <label className="small">
        Ecosystem{' '}
        <select value={filters.ecosystem} onChange={(e) => set({ ecosystem: e.target.value })}>
          <option value="">All ecosystems</option>
          {ecos.map((r) => <option key={r} value={r}>{r}</option>)}
        </select>
      </label>{' '}
      <label className="small">
        Device type{' '}
        <select value={filters.personal} onChange={(e) => set({ personal: e.target.value as LanFilters['personal'] })}>
          <option value="all">All devices</option>
          <option value="personal">Personal devices</option>
          <option value="other">Non-personal devices</option>
        </select>
      </label>{' '}
      <label className="toggle small">
        <input type="checkbox" checked={filters.sensitiveOnly} onChange={(e) => set({ sensitiveOnly: e.target.checked })} />
        Has sensitive service
      </label>
    </div>
  );
}

export function WhoUsesWhat({ insight }: { insight: LanInsight }) {
  const links = insight.links;
  const from = unique(links.map((l) => l.from));
  const to = unique(links.map((l) => l.to));
  const rowH = 34, w = 640, lx = 150, rx = w - 150;
  const h = Math.max(from.length, to.length, 1) * rowH + 20;
  const y = (list: string[], mac: string) => 20 + list.indexOf(mac) * rowH;
  return (
    <section className="card section-gap" data-testid="lan-links">
      <h2>Who uses what <EpistemicBadge status="inferred" showLabel /></h2>
      <p className="small muted">
        A seeker looked for a service that a provider offers. This is a guess from broadcast announcements, not proof of use.
      </p>
      {links.length === 0 ? (
        <p className="muted">No likely uses found.</p>
      ) : (
        <>
          <svg viewBox={`0 0 ${w} ${h}`} width="100%" role="img" aria-label="Seekers on the left, providers on the right" data-testid="links-svg">
            {links.map((l, i) => (
              <g key={i}>
                <line x1={lx} y1={y(from, l.from)} x2={rx} y2={y(to, l.to)} stroke="currentColor" strokeOpacity={0.25 + 0.6 * l.confidence} />
                <text x={w / 2} y={(y(from, l.from) + y(to, l.to)) / 2 - 3} fontSize="10" textAnchor="middle" fill="currentColor">
                  {l.label} {pct(l.confidence)}
                </text>
              </g>
            ))}
            {from.map((m) => <text key={`f${m}`} x={lx - 6} y={y(from, m) + 4} fontSize="11" textAnchor="end" fill="currentColor">{nameFor(insight, m)}</text>)}
            {to.map((m) => <text key={`t${m}`} x={rx + 6} y={y(to, m) + 4} fontSize="11" fill="currentColor">{nameFor(insight, m)}</text>)}
          </svg>
          <ul data-testid="links-list">
            {links.map((l, i) => (
              <li key={i}>
                {nameFor(insight, l.from)} → {nameFor(insight, l.to)}: {l.label}, confidence {pct(l.confidence)}, seen in {l.count} windows
              </li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

export function EcosystemsPanel({ insight }: { insight: LanInsight }) {
  return (
    <section className="card section-gap" data-testid="lan-ecosystems">
      <h2>Ecosystems <EpistemicBadge status="inferred" showLabel /></h2>
      {insight.ecosystems.length === 0 ? (
        <p className="muted">No smart-home ecosystems recognised.</p>
      ) : (
        insight.ecosystems.map((e) => (
          <div key={e.name} data-testid={`eco-${e.name}`}>
            <h3>{e.name}</h3>
            <p className="small">Hubs: {e.hubs.length ? e.hubs.map((m) => nameFor(insight, m)).join(', ') : 'none identified'}</p>
            <p className="small">Members: {e.members.map((m) => nameFor(insight, m)).join(', ')}</p>
          </div>
        ))
      )}
    </section>
  );
}

export function CataloguePanel({ insight }: { insight: LanInsight }) {
  return (
    <section className="card section-gap" data-testid="lan-catalogue">
      <h2>Service catalogue <EpistemicBadge status="observed" showLabel /></h2>
      {insight.catalogue.length === 0 ? (
        <p className="muted">No services announced.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr><th>Service</th><th>Category</th><th>Offered by</th><th>Sought by</th><th>Sensitive</th></tr>
            </thead>
            <tbody>
              {insight.catalogue.map((c) => (
                <tr key={c.service_type}>
                  <td title={c.service_type}>{c.label}</td>
                  <td>{c.category}</td>
                  <td>{c.offered_by}</td>
                  <td>{c.sought_by}</td>
                  <td>{c.sensitive ? <span className="tag tag-warn">sensitive</span> : 'no'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function HealthPanel({ insight }: { insight: LanInsight }) {
  const h = insight.health;
  return (
    <section className="card section-gap" data-testid="lan-health">
      <h2>Network chatter health</h2>
      <p>
        <span className={`tag ${levelTag(h.level)}`} data-testid="health-level">{h.level}</span>{' '}
        {h.packets_per_s.toFixed(1)} packets/s · {Math.round(h.bytes_per_s).toLocaleString()} bytes/s
      </p>
      {h.top_talkers.length > 0 && (
        <ul className="plain-list">
          {h.top_talkers.map(([mac, share]) => (
            <li key={mac}>
              <span>{nameFor(insight, mac)}</span>{' '}
              <span
                role="img"
                aria-label={`${pct(share)} of packets`}
                style={{ display: 'inline-block', width: 120, height: 8, background: 'var(--surface-2)', verticalAlign: 'middle' }}
              >
                <span style={{ display: 'block', width: `${Math.min(100, share * 100)}%`, height: '100%', background: 'currentColor' }} />
              </span>{' '}
              <span className="small">{pct(share)}</span>
            </li>
          ))}
        </ul>
      )}
      {h.notes.length > 0 && <ul>{h.notes.map((n) => <li key={n}>{n}</li>)}</ul>}
    </section>
  );
}

const SECURITY_RE = /sensitive|llmnr|nbns|netbios|spoof|smb|rdp|ssh|vnc|upnp/i;

export function NotesPanel({ notes }: { notes: string[] }) {
  if (notes.length === 0) return null;
  const security = notes.filter((n) => SECURITY_RE.test(n));
  const rest = notes.filter((n) => !SECURITY_RE.test(n));
  return (
    <section className="section-gap" data-testid="lan-notes">
      {security.length > 0 && (
        <div className="banner banner-warning" role="alert">
          <strong>Security notes</strong>
          <ul>{security.map((n) => <li key={n}>{n}</li>)}</ul>
        </div>
      )}
      {rest.length > 0 && (
        <div className="banner banner-info">
          <strong>Notes</strong>
          <ul>{rest.map((n) => <li key={n}>{n}</li>)}</ul>
        </div>
      )}
    </section>
  );
}

export { hasSensitive };
