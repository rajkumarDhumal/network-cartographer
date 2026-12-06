import { useDeferredValue, useState } from 'react';
import { useDevices } from '../api/devices';
import { networkName, useNetworks } from '../api/networks';
import { ErrorNote, Loading } from '../components/QueryState';
import type { DeviceClass } from '../api/types';
import { DEVICE_CLASSES, classLabel, matchesClass } from '../features/devices/deviceClasses';
import { DevicesTable, IDENTITY_NOTE } from '../features/devices/DevicesTable';

/** /devices — discovered devices, live-updated via SSE device.discovered / device.updated. */
export function DevicesPage() {
  const [q, setQ] = useState('');
  const [networkId, setNetworkId] = useState('');
  const [cls, setCls] = useState<DeviceClass | ''>('');
  const deferredQ = useDeferredValue(q);
  const networks = useNetworks();
  const devices = useDevices({ q: deferredQ, network_id: networkId || undefined });

  return (
    <section className="page">
      <header className="page-header">
        <h1>Devices</h1>
      </header>
      <p className="banner banner-info small">{IDENTITY_NOTE}</p>
      <div className="toolbar">
        <input
          type="search"
          placeholder="Search name, IP, MAC, vendor…"
          aria-label="Search devices"
          value={q}
          onChange={(e) => setQ(e.target.value)}
        />
        <label className="small">
          Network{' '}
          <select value={networkId} onChange={(e) => setNetworkId(e.target.value)} aria-label="Network filter">
            <option value="">All networks</option>
            {networks.data?.items.map((n) => (
              <option key={n.id} value={n.id}>
                {networkName(n)}
              </option>
            ))}
          </select>
        </label>
        <label className="small">
          Type{' '}
          <select
            value={cls}
            onChange={(e) => setCls(e.target.value as DeviceClass | '')}
            aria-label="Device type filter"
          >
            <option value="">All types</option>
            {DEVICE_CLASSES.map((c) => (
              <option key={c} value={c}>
                {c === 'unknown' ? 'Unknown / not identified' : classLabel(c)}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="card">
        {devices.isPending ? (
          <Loading what="devices" />
        ) : devices.isError ? (
          <ErrorNote error={devices.error} what="devices" />
        ) : (
          <DevicesTable devices={devices.data.items.filter((d) => matchesClass(d, cls))} />
        )}
      </div>
    </section>
  );
}
