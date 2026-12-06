import { HwAddr } from '../../components/HwAddr';
import type { ReactNode } from 'react';
import type { InterfaceSnapshot, WlanInfo } from '../../api/types';
import { EpistemicBadge } from '../../components/EpistemicBadge';
import { formatDateTime, formatRate, ifTypeLabel } from './format';

/** One dt/dd pair. Present values are "observed"; missing ones are shown as "unknown". */
function Fact({ label, value, mono = false }: { label: string; value: ReactNode; mono?: boolean }) {
  const missing =
    value === null || value === undefined || value === '' || (Array.isArray(value) && value.length === 0);
  return (
    <>
      <dt>{label}</dt>
      <dd>
        {missing ? (
          <>
            <EpistemicBadge status="unknown" /> <span className="muted">not reported</span>
          </>
        ) : (
          <>
            <EpistemicBadge status="observed" />{' '}
            <span className={mono ? 'mono' : undefined}>{value}</span>
          </>
        )}
      </dd>
    </>
  );
}

function list(values: string[]): ReactNode {
  if (values.length === 0) return null;
  return values.map((v) => (
    <div key={v} className="mono">
      {v}
    </div>
  ));
}

const CATEGORY_LABEL: Record<InterfaceSnapshot['category'], string> = {
  public: 'Public',
  private: 'Private',
  domain: 'Domain',
  unknown: 'Unknown',
};

export function SnapshotView({ snapshot }: { snapshot: InterfaceSnapshot }) {
  return (
    <>
      <p className="muted small">Snapshot observed {formatDateTime(snapshot.observed_at)}</p>
      <dl className="kv">
        <Fact
          label="Interface"
          value={
            <>
              {snapshot.interface}
              {snapshot.description && <div className="muted small">{snapshot.description}</div>}
            </>
          }
        />
        <Fact label="Type" value={ifTypeLabel(snapshot.if_type)} />
        <Fact
          label="MAC"
          value={
            snapshot.mac && (
              <>
                <HwAddr value={snapshot.mac} />{' '}
                {snapshot.mac_randomized && <RandomizedPill />}
              </>
            )
          }
        />
        <Fact label="IPv4" value={list(snapshot.ipv4)} />
        <Fact label="IPv6" value={list(snapshot.ipv6)} />
        <Fact label="Gateways" value={list(snapshot.gateways)} />
        <Fact label="DNS servers" value={list(snapshot.dns)} />
        <Fact
          label="Network category"
          value={snapshot.category === 'unknown' ? null : CATEGORY_LABEL[snapshot.category]}
        />
      </dl>

      {snapshot.wlan && <WlanView wlan={snapshot.wlan} />}
    </>
  );
}

export function RandomizedPill() {
  return (
    <span className="tag tag-info" title="Locally administered (randomized / private) MAC address">
      randomized
    </span>
  );
}

function WlanView({ wlan }: { wlan: WlanInfo }) {
  const rssi =
    wlan.rssi_dbm === null
      ? null
      : `${wlan.rssi_dbm} dBm${wlan.signal_quality !== null ? ` (signal quality ${wlan.signal_quality}%)` : ''}`;
  return (
    <section className="subsection" aria-labelledby="wlan-h">
      <h3 id="wlan-h">Wi-Fi</h3>
      <dl className="kv">
        <Fact label="SSID" value={wlan.ssid} />
        <Fact label="BSSID" value={wlan.bssid && <HwAddr value={wlan.bssid} />} />
        <Fact label="RSSI" value={rssi} />
        <Fact label="Channel" value={wlan.channel} />
        <Fact label="PHY" value={wlan.phy} />
        <Fact label="Receive rate" value={formatRate(wlan.rx_rate_kbps)} />
        <Fact label="Transmit rate" value={formatRate(wlan.tx_rate_kbps)} />
        <Fact
          label="BSS Load"
          value={
            wlan.bss_load && (
              <>
                {wlan.bss_load.stations} devices associated to this access point (reported by the AP)
                <div className="muted small">
                  Channel utilization {wlan.bss_load.utilization_pct}%
                </div>
              </>
            )
          }
        />
      </dl>
    </section>
  );
}
