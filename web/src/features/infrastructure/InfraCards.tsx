import type { ReactNode } from 'react';
import type {
  AddrClass,
  AsnInfo,
  Hop,
  MappingBehaviour,
  NatAssessment,
  NatMappingTest,
  PortAllocation,
  PortBlock,
  ResolverIdentity,
  Traceroute,
  UpstreamReport,
} from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { formatDateTime } from '../sessions/format';
import {
  ADDR_CLASS_DESCRIPTION,
  ADDR_CLASS_LABEL,
  NAT_CONSEQUENCE,
  NO_REPLY,
  confidenceTier,
  formatAsn,
  formatMs,
  interceptionMessage,
  natVerdictText,
  rttSummary,
} from './infra';

/** "External data" marker: facts from a third-party dataset (e.g. the ASN database), not measured. */
export function ExternalDataTag({ source }: { source?: string | null }) {
  return (
    <span className="tag tag-external" title={`External data${source ? ` (${source})` : ''}: looked up, not measured.`}>
      external data{source ? `: ${source}` : ''}
    </span>
  );
}

export function NatCard({ nat }: { nat: NatAssessment }) {
  const tier = confidenceTier(nat.confidence);
  const consequence = NAT_CONSEQUENCE[nat.verdict];
  return (
    <section className="card" aria-labelledby="infra-nat-h">
      <h2 id="infra-nat-h">NAT</h2>
      <p className="nat-verdict">
        <EpistemicBadge status="inferred" confidence={nat.confidence} />{' '}
        <strong data-testid="nat-verdict">{natVerdictText(nat.verdict)}</strong>
      </p>
      <p className="small muted">
        Inferred, confidence <span data-testid="nat-tier">{tier}</span> ({Math.round(nat.confidence * 100)}%).
      </p>
      {consequence && <p className="banner banner-warning small">{consequence}</p>}
      {nat.evidence.length > 0 && (
        <>
          <h3>Evidence</h3>
          <ul className="bullets">
            {nat.evidence.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </>
      )}
      {nat.alternatives.length > 0 && (
        <>
          <h3>Alternatives</h3>
          <ul className="bullets">
            {nat.alternatives.map((a, i) => (
              <li key={i}>{a}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}

function Observed() {
  return <EpistemicBadge status="observed" />;
}

function Ip({ children }: { children: ReactNode }) {
  return <span className="mono">{children}</span>;
}

function AsnLine({ asn }: { asn: AsnInfo }) {
  return (
    <span>
      <strong>{asn.name}</strong> <span className="mono">AS{asn.asn}</span>
      {asn.country && <> · {asn.country}</>}
      {asn.prefix && (
        <>
          {' '}
          · <span className="mono">{asn.prefix}</span>
        </>
      )}{' '}
      <ExternalDataTag source={asn.source} />
    </span>
  );
}

export function AddressesCard({ report }: { report: UpstreamReport }) {
  const missing = <span className="muted">not determined</span>;
  return (
    <section className="card" aria-labelledby="infra-addr-h">
      <h2 id="infra-addr-h">Addresses</h2>
      <ol className="addr-chain">
        <li>
          <span className="addr-label">This computer</span>
          {report.observer_ip ? (
            <>
              <Ip>{report.observer_ip}</Ip> <Observed />
            </>
          ) : (
            missing
          )}
        </li>
        <li>
          <span className="addr-label">Gateway (router)</span>
          {report.gateway_ip ? (
            <>
              <Ip>{report.gateway_ip}</Ip> <Observed />
            </>
          ) : (
            missing
          )}
        </li>
        <li>
          <span className="addr-label">Router's WAN address (UPnP)</span>
          {report.upnp_wan_ip ? (
            <>
              <Ip>{report.upnp_wan_ip}</Ip> <Observed />
            </>
          ) : (
            <span className="muted">router doesn't report it (UPnP off)</span>
          )}
        </li>
        <li>
          <span className="addr-label">Public IP</span>
          {report.public_ip ? (
            <>
              <Ip>{report.public_ip.ip}</Ip> <Observed />{' '}
              <span className="small muted">
                via {report.public_ip.source === 'stun' ? 'STUN' : 'UPnP'}
                {report.public_ip.server && <> ({report.public_ip.server})</>}
              </span>
            </>
          ) : (
            missing
          )}
        </li>
        <li>
          <span className="addr-label">ISP / ASN</span>
          {report.public_asn ? <AsnLine asn={report.public_asn} /> : missing}
        </li>
      </ol>
    </section>
  );
}

export function AddrClassChip({ cls }: { cls: AddrClass | null }) {
  if (!cls) return <span className="muted">—</span>;
  return (
    <span className={`chip addr-${cls}`} title={ADDR_CLASS_DESCRIPTION[cls]} data-class={cls}>
      {ADDR_CLASS_LABEL[cls] ?? cls}
    </span>
  );
}

export function HopRow({ hop }: { hop: Hop }) {
  const rtt = rttSummary(hop.rtt_ms);
  const anonymous = hop.responder === null;
  return (
    <tr className={anonymous ? 'hop-anonymous' : undefined}>
      <td>{hop.ttl}</td>
      <td>
        {anonymous ? (
          <span className="muted">{NO_REPLY}</span>
        ) : (
          <>
            <span className="mono">{hop.responder}</span>
            {hop.reverse_dns && <div className="small muted mono">{hop.reverse_dns}</div>}
          </>
        )}
      </td>
      <td>{anonymous ? <span className="muted">—</span> : <AddrClassChip cls={hop.class} />}</td>
      <td>{rtt ? `${formatMs(rtt.min)} / ${formatMs(rtt.avg)}` : <span className="muted">—</span>}</td>
      <td>{hop.asn ? <span title={formatAsn(hop.asn)}>{hop.asn.name}</span> : <span className="muted">—</span>}</td>
    </tr>
  );
}

export function TracerouteTable({ trace }: { trace: Traceroute }) {
  return (
    <div className="table-wrap section-gap">
      <table className="table">
        <caption>
          To <span className="mono">{trace.target}</span> · {trace.method} · {formatDateTime(trace.at)} ·{' '}
          {trace.reached ? (
            <span className="tag tag-ok">reached</span>
          ) : (
            <span className="tag tag-warn">not reached</span>
          )}
        </caption>
        <thead>
          <tr>
            <th scope="col">TTL</th>
            <th scope="col">Responder</th>
            <th scope="col">Class</th>
            <th scope="col">RTT ms (min / avg)</th>
            <th scope="col">Network (ASN)</th>
          </tr>
        </thead>
        <tbody>
          {trace.hops.map((h) => (
            <HopRow key={h.ttl} hop={h} />
          ))}
        </tbody>
      </table>
    </div>
  );
}

export const HOPS_NOTE =
  'Hops are router interfaces that answered, not cables; anonymous hops (*) may hide several devices.';

export function PathCard({ traceroutes }: { traceroutes: Traceroute[] }) {
  return (
    <section className="card" aria-labelledby="infra-path-h">
      <h2 id="infra-path-h">Path</h2>
      <p className="small muted">{HOPS_NOTE}</p>
      {traceroutes.length === 0 ? (
        <p className="muted">No traceroutes in this report.</p>
      ) : (
        traceroutes.map((t, i) => <TracerouteTable key={`${t.target}-${i}`} trace={t} />)
      )}
    </section>
  );
}

export const MAPPING_BEHAVIOUR_TEXT: Record<MappingBehaviour, { label: string; explanation: string }> = {
  endpoint_independent: {
    label: 'Endpoint-independent mapping',
    explanation:
      'Your NAT kept the same public address and port towards both servers. Peer-to-peer apps, calls and games usually connect directly.',
  },
  endpoint_dependent: {
    label: 'Endpoint-dependent mapping ("symmetric"-style)',
    explanation:
      'Your NAT used a different public port (or address) for each server. This is common with carrier-grade NAT; peer-to-peer apps may fall back to relays.',
  },
  unknown: {
    label: 'Not determined',
    explanation: 'Not enough STUN answers to compare the mappings.',
  },
};

export const MAPPING_MISSING_TEXT = 'Not run (older report)';

/** STUN mapping-behaviour test (plan v1.1). `onRerun` adds a "Re-run analysis" action for older reports. */
export function MappingCard({
  mapping,
  onRerun,
  rerunDisabled = false,
}: {
  mapping: NatMappingTest | null | undefined;
  onRerun?: () => void;
  rerunDisabled?: boolean;
}) {
  if (!mapping) {
    return (
      <section className="card" aria-labelledby="infra-mapping-h">
        <h2 id="infra-mapping-h">NAT mapping test</h2>
        <p className="muted" data-testid="mapping-missing">
          <EpistemicBadge status="unknown" /> {MAPPING_MISSING_TEXT} —{' '}
          {onRerun ? (
            <button type="button" className="link-btn" disabled={rerunDisabled} onClick={onRerun}>
              Re-run analysis
            </button>
          ) : (
            'Re-run analysis'
          )}
        </p>
      </section>
    );
  }
  const b = MAPPING_BEHAVIOUR_TEXT[mapping.behaviour] ?? MAPPING_BEHAVIOUR_TEXT.unknown;
  return (
    <section className="card" aria-labelledby="infra-mapping-h">
      <h2 id="infra-mapping-h">NAT mapping test</h2>
      <p className="nat-verdict">
        <EpistemicBadge status={mapping.behaviour === 'unknown' ? 'unknown' : 'observed'} />{' '}
        <strong data-testid="mapping-behaviour">{b.label}</strong>
      </p>
      <p className="small">{b.explanation}</p>
      {mapping.mappings.length > 0 ? (
        <div className="table-wrap">
          <table className="table">
            <caption className="small muted">
              From local UDP port <span className="mono">{mapping.local_port}</span>
            </caption>
            <thead>
              <tr>
                <th scope="col">STUN server</th>
                <th scope="col">Public address it saw</th>
              </tr>
            </thead>
            <tbody>
              {mapping.mappings.map((m, i) => (
                <tr key={`${m.server}-${i}`}>
                  <td className="mono">{m.server}</td>
                  <td className="mono">
                    {m.mapped} <Observed />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <p className="muted small">No STUN server answered.</p>
      )}
      <p className="small" data-testid="port-preserved">
        Port preserved:{' '}
        {mapping.port_preserved === null ? (
          <span className="muted">unknown</span>
        ) : mapping.port_preserved ? (
          'yes (public port = local port)'
        ) : (
          'no'
        )}
      </p>
      {mapping.evidence.length > 0 && (
        <>
          <h3>Evidence</h3>
          <ul className="bullets">
            {mapping.evidence.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </>
      )}
      {mapping.port_block && <PortBlockSection block={mapping.port_block} />}
    </section>
  );
}

export const PORT_ALLOCATION_TEXT: Record<PortAllocation, { label: string; explanation: string }> = {
  preserving: {
    label: 'Port-preserving',
    explanation: 'The public port equals the local port.',
  },
  sequential: {
    label: 'Sequential',
    explanation: 'Each new mapping took the next (or a nearby) public port.',
  },
  random_in_block: {
    label: 'Random inside a fixed block',
    explanation:
      'Public ports were random but confined to a narrow range: a per-subscriber port block, typical of carrier-grade NAT.',
  },
  random: {
    label: 'Random',
    explanation: 'Public ports were spread over a wide range.',
  },
  unknown: {
    label: 'Not determined',
    explanation: 'Too few answers to tell how public ports are chosen.',
  },
};

/** NAT port-allocation probe (Phase 9): observed port span, inferred block size and sharing. */
export function PortBlockSection({ block }: { block: PortBlock }) {
  const a = PORT_ALLOCATION_TEXT[block.allocation] ?? PORT_ALLOCATION_TEXT.unknown;
  return (
    <div className="section-gap" data-testid="port-block">
      <h3>Port allocation</h3>
      <p>
        <EpistemicBadge status={block.allocation === 'unknown' ? 'unknown' : 'inferred'} />{' '}
        <strong data-testid="port-allocation">{a.label}</strong>
      </p>
      <p className="small">{a.explanation}</p>
      <dl className="kv">
        <dt>Observed public ports</dt>
        <dd data-testid="port-span">
          <span className="mono">
            {block.min_port}–{block.max_port}
          </span>{' '}
          over {block.samples} sample{block.samples === 1 ? '' : 's'}
          {block.distinct_public_ips > 1 && <> · {block.distinct_public_ips} public IPs</>} <Observed />
        </dd>
        <dt>Estimated block size</dt>
        <dd data-testid="port-block-size">
          {block.estimated_block !== null ? (
            <>
              ≈ {block.estimated_block.toLocaleString()} ports <EpistemicBadge status="inferred" />
            </>
          ) : (
            <span className="muted">not estimated</span>
          )}
        </dd>
        {block.subscribers_per_ip_max !== null && (
          <>
            <dt>Sharing one public IP</dt>
            <dd data-testid="port-subscribers">
              ≤ {block.subscribers_per_ip_max.toLocaleString()} subscribers per public IP{' '}
              <EpistemicBadge status="inferred" />
            </dd>
          </>
        )}
      </dl>
      {block.evidence.length > 0 && (
        <ul className="bullets small">
          {block.evidence.map((e, i) => (
            <li key={i}>{e}</li>
          ))}
        </ul>
      )}
    </div>
  );
}

export function DnsCard({ resolver }: { resolver: ResolverIdentity | null }) {
  if (!resolver) {
    return (
      <section className="card" aria-labelledby="infra-dns-h">
        <h2 id="infra-dns-h">DNS</h2>
        <p className="muted">Resolver identification was not run.</p>
      </section>
    );
  }
  const msg = interceptionMessage(resolver.interception);
  return (
    <section className="card" aria-labelledby="infra-dns-h">
      <h2 id="infra-dns-h">DNS</h2>
      <dl className="kv">
        <dt>Configured resolvers</dt>
        <dd>
          {resolver.configured.length ? (
            <span className="mono">{resolver.configured.join(', ')}</span>
          ) : (
            <span className="muted">none reported</span>
          )}{' '}
          <Observed />
        </dd>
        <dt>Actual (egress) resolver</dt>
        <dd>
          {resolver.egress_ips.length ? (
            <span className="mono">{resolver.egress_ips.join(', ')}</span>
          ) : (
            <span className="muted">not identified</span>
          )}
          {resolver.egress_asn && (
            <div>
              <AsnLine asn={resolver.egress_asn} />
            </div>
          )}
        </dd>
        <dt>Interception</dt>
        <dd>
          <div className={`interception interception-${msg.tone}`} data-testid="interception">
            <span aria-hidden="true">{msg.icon}</span> <strong>{msg.label}</strong>
            <div className="small">{msg.explanation}</div>
          </div>
        </dd>
      </dl>
      {resolver.evidence.length > 0 && (
        <>
          <h3 className="section-gap">Evidence</h3>
          <ul className="bullets">
            {resolver.evidence.map((e, i) => (
              <li key={i}>{e}</li>
            ))}
          </ul>
        </>
      )}
    </section>
  );
}
