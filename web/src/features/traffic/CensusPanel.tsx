import { HwAddr } from '../../components/HwAddr';
import { redactHw } from '../intelligence/intelligence';
import { ApiProblem } from '../../api/problem';
import { formatCount, useBroadcastCensus } from '../../api/traffic';
import type { ArpIntent, BroadcastCensus, BroadcastSender } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { ErrorNote, Loading } from '../../components/QueryState';
import { formatDateTime } from '../sessions/format';

export const CENSUS_NOTE =
  'Devices heard announcing themselves to everyone on the network. Silence proves nothing: many devices rarely broadcast, so this is not a full device list.';

/** Traffic → "Heard on the network" tab: broadcast/multicast census. */
export function CensusPanel({ networkId, minutes }: { networkId: string; minutes: number }) {
  const q = useBroadcastCensus(networkId, minutes);
  const notFound = q.error instanceof ApiProblem && q.error.status === 404;
  return (
    <section aria-labelledby="census-h">
      <h2 id="census-h">Heard on the network</h2>
      <p className="small muted">{CENSUS_NOTE}</p>
      {q.isPending ? (
        <Loading what="the broadcast census" />
      ) : notFound ? (
        <p className="muted">Nothing heard in this period.</p>
      ) : q.isError ? (
        <ErrorNote error={q.error} what="the broadcast census" />
      ) : (
        <CensusView census={q.data} />
      )}
    </section>
  );
}

export function CensusView({ census }: { census: BroadcastCensus }) {
  return (
    <>
      <h3>
        Senders <EpistemicBadge status="observed" />
      </h3>
      <SendersTable senders={census.senders} />
      <h3 className="section-gap">
        Who asked for whom (ARP) <EpistemicBadge status="observed" />
      </h3>
      <ArpIntents intents={census.arp_intents} />
      <p className="small muted">
        {formatDateTime(census.start)} – {formatDateTime(census.end)}
      </p>
    </>
  );
}

function SendersTable({ senders }: { senders: BroadcastSender[] }) {
  if (senders.length === 0) return <p className="muted">No senders heard in this period.</p>;
  const sorted = [...senders].sort((a, b) => b.packets - a.packets);
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">MAC</th>
            <th scope="col">IP</th>
            <th scope="col">Names announced</th>
            <th scope="col">Protocols</th>
            <th scope="col">Packets</th>
            <th scope="col">First heard</th>
            <th scope="col">Last heard</th>
          </tr>
        </thead>
        <tbody>
          {sorted.map((s) => (
            <tr key={s.mac} data-testid="sender-row">
              <td><HwAddr value={s.mac} className="mono small" /></td>
              <td className="mono small">{s.ip ?? <span className="muted">—</span>}</td>
              <td className="small">{s.names.length ? redactHw(s.names.join(', ')) : <span className="muted">—</span>}</td>
              <td>
                {s.protocols.map((p) => (
                  <span key={p} className="chip chip-observe proto-chip">
                    {p}
                  </span>
                ))}
              </td>
              <td>{formatCount(s.packets)}</td>
              <td className="small">{formatDateTime(s.first)}</td>
              <td className="small">{formatDateTime(s.last)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

/** "A (mac) asked for B ×n", most frequent first. */
function ArpIntents({ intents }: { intents: ArpIntent[] }) {
  if (intents.length === 0) return <p className="muted">No ARP requests heard in this period.</p>;
  const sorted = [...intents].sort((a, b) => b.count - a.count);
  return (
    <ul className="bullets small">
      {sorted.map((a) => (
        <li key={`${a.sender_mac}-${a.sender_ip}-${a.target_ip}`} data-testid="arp-intent">
          <span className="mono">{a.sender_ip}</span> <span className="muted mono">(<HwAddr value={a.sender_mac} className="" />)</span> asked for{' '}
          <span className="mono">{a.target_ip}</span> ×{a.count}
        </li>
      ))}
    </ul>
  );
}
