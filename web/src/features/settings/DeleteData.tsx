import { type FormEvent, useId, useState } from 'react';
import { networkName, useNetworks } from '../../api/networks';
import { DELETE_CONFIRM_WORD, type DeleteDataResult, useDeleteData } from '../../api/privacy';
import { ActionError } from '../../components/QueryState';

export const DELETE_DATA_WHAT_GOES = [
  'Everything recorded about the chosen network: observations, devices and their addresses and names, findings, map snapshots, sessions and authorizations.',
  'Choosing all networks also clears the audit log.',
];
export const DELETE_DATA_WHAT_STAYS =
  'Your settings and consents, downloaded reference databases and synthetic Research Lab experiments are kept.';
export const DELETE_DATA_REFUSAL =
  'Deletion is refused while a session, passive capture, the presence monitor, an inference run or an enterprise run is active. Stop them first.';

const ALL = '__all__';

/** Settings → Delete my data: pick a network (or all), type DELETE, confirm. Cannot be undone. */
export function DeleteData() {
  const uid = useId();
  const networks = useNetworks();
  const del = useDeleteData();
  const [target, setTarget] = useState<string>('');
  const [typed, setTyped] = useState('');
  const [done, setDone] = useState<DeleteDataResult | null>(null);

  const items = networks.data?.items ?? [];
  const chosen = target || (items[0]?.id ?? ALL);
  const chosenNet = items.find((n) => n.id === chosen);
  const chosenName = chosen === ALL ? 'all networks' : chosenNet ? networkName(chosenNet) : 'this network';
  const confirmed = typed === DELETE_CONFIRM_WORD;

  const submit = (e: FormEvent) => {
    e.preventDefault();
    if (!confirmed || del.isPending) return;
    setDone(null);
    del.mutate(chosen === ALL ? { kind: 'all' } : { kind: 'network', networkId: chosen }, {
      onSuccess: (r) => {
        setDone(r);
        setTyped('');
        setTarget('');
      },
    });
  };

  return (
    <section className="section-gap-bottom" aria-labelledby={`${uid}-h`}>
      <h2 id={`${uid}-h`}>Delete my data</h2>
      <form className="card" onSubmit={submit} data-testid="delete-data">
        <ul className="bullets small">
          {DELETE_DATA_WHAT_GOES.map((t) => (
            <li key={t}>{t}</li>
          ))}
          <li>{DELETE_DATA_WHAT_STAYS}</li>
          <li>{DELETE_DATA_REFUSAL}</li>
        </ul>
        <p className="banner banner-warning small">This cannot be undone. There is no backup inside the app.</p>
        <label htmlFor={`${uid}-target`}>Data to delete</label>{' '}
        <select
          id={`${uid}-target`}
          value={chosen}
          onChange={(e) => {
            setTarget(e.target.value);
            setDone(null);
          }}
        >
          {items.map((n) => (
            <option key={n.id} value={n.id}>
              {networkName(n)}
            </option>
          ))}
          <option value={ALL}>All networks (everything collected)</option>
        </select>
        <div className="section-gap">
          <label htmlFor={`${uid}-confirm`}>
            Type <strong className="mono">{DELETE_CONFIRM_WORD}</strong> to confirm
          </label>{' '}
          <input
            id={`${uid}-confirm`}
            type="text"
            autoComplete="off"
            spellCheck={false}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
            aria-describedby={`${uid}-hint`}
          />
          <div id={`${uid}-hint`} className="small muted">
            Exactly as shown, in capitals.
          </div>
        </div>
        <div className="actions">
          <button type="submit" className="btn btn-danger" disabled={!confirmed || del.isPending}>
            {del.isPending ? 'Deleting…' : `Delete data for ${chosenName}`}
          </button>
        </div>
        {del.isError && <ActionError error={del.error} action="Could not delete" />}
        {done && (
          <p role="status" className="banner banner-info small" data-testid="delete-result">
            Deleted {done.scope === 'all' ? 'all collected data' : 'the network’s data'}: {done.networks} network
            {done.networks === 1 ? '' : 's'}, {done.sessions} session{done.sessions === 1 ? '' : 's'},{' '}
            {done.scope === 'all' ? 'about ' : ''}
            {done.observations} observation{done.observations === 1 ? '' : 's'}, {done.devices} device
            {done.devices === 1 ? '' : 's'}, {done.findings} finding{done.findings === 1 ? '' : 's'}.
          </p>
        )}
      </form>
    </section>
  );
}
