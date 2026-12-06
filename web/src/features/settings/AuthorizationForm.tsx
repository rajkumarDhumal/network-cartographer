import { useId, useState } from 'react';
import { useCreateAuthorization } from '../../api/networks';
import { ApiProblem } from '../../api/problem';
import type { Network } from '../../api/types';
import { ActionError } from '../../components/QueryState';
import {
  ATTESTATION_TEXT,
  DEFAULT_EXPIRY_HOURS,
  DEFAULT_RATE_PPS,
  EXPIRY_OPTIONS,
  MAX_RATE_PPS,
  toRequest,
  validateAuthorizationForm,
  type AuthorizationFormErrors,
  type AuthorizationFormValues,
} from './authorization';

export const LEGAL_HINT =
  'Scanning a network without permission may be illegal (e.g. India IT Act s.43/66, US CFAA, UK Computer Misuse Act) and may break acceptable-use policies. On work networks, get IT/security sign-off first.';

function expiryLabel(h: number): string {
  return h % 24 === 0 ? `${h / 24} day${h === 24 ? '' : 's'}` : `${h} h`;
}

/** "Authorize active discovery" form for one network (plan §14). */
export function AuthorizationForm({ network, onDone }: { network: Network; onDone?: () => void }) {
  const uid = useId();
  const create = useCreateAuthorization(network.id);
  const [values, setValues] = useState<AuthorizationFormValues>({
    tier: 'discover',
    scope: network.fingerprint.subnet ?? '',
    rate: String(DEFAULT_RATE_PPS),
    expiryHours: DEFAULT_EXPIRY_HOURS,
    attested: false,
    note: '',
  });
  const [errors, setErrors] = useState<AuthorizationFormErrors>({});
  const set = <K extends keyof AuthorizationFormValues>(k: K, v: AuthorizationFormValues[K]) =>
    setValues((s) => ({ ...s, [k]: v }));

  const problem = create.error instanceof ApiProblem ? create.error : null;
  const scopeProblem = problem?.code === 'scope-invalid';
  const statementProblem = problem?.code === 'statement-required';

  return (
    <form
      className="auth-form"
      noValidate
      aria-label={`Authorize active discovery on ${network.label ?? network.fingerprint.ssid ?? 'this network'}`}
      onSubmit={(e) => {
        e.preventDefault();
        const errs = validateAuthorizationForm(values);
        setErrors(errs);
        if (Object.keys(errs).length > 0) return;
        create.mutate(toRequest(values), { onSuccess: () => onDone?.() });
      }}
    >
      <p className="banner banner-warning small" role="note">
        <strong>Legal:</strong> {LEGAL_HINT}
      </p>

      <fieldset>
        <legend>Tier</legend>
        <label className="radio">
          <input
            type="radio"
            name={`${uid}-tier`}
            value="discover"
            checked={values.tier === 'discover'}
            onChange={() => set('tier', 'discover')}
          />{' '}
          <strong>Discover</strong> — multicast queries (mDNS, SSDP, WS-Discovery, NetBIOS) and a
          rate-limited ARP sweep of your subnet.
        </label>
        <label className="radio">
          <input
            type="radio"
            name={`${uid}-tier`}
            value="probe"
            checked={values.tier === 'probe'}
            onChange={() => set('tier', 'probe')}
          />{' '}
          <strong>Probe</strong> — everything in Discover, plus ICMP pings and TCP connection probes
          of a small list of common ports.
        </label>
      </fieldset>

      <div className="field">
        <label htmlFor={`${uid}-scope`}>Scope (CIDRs, comma or newline separated)</label>
        <textarea
          id={`${uid}-scope`}
          rows={2}
          value={values.scope}
          aria-invalid={errors.scope || scopeProblem ? true : undefined}
          onChange={(e) => set('scope', e.target.value)}
        />
        {errors.scope && <div className="field-error">{errors.scope}</div>}
        {scopeProblem && <ActionError error={create.error} action="Scope rejected" />}
      </div>

      <div className="field-row">
        <div className="field">
          <label htmlFor={`${uid}-rate`}>Rate limit (probes/s, max {MAX_RATE_PPS})</label>
          <input
            id={`${uid}-rate`}
            type="number"
            min={1}
            max={MAX_RATE_PPS}
            value={values.rate}
            aria-invalid={errors.rate ? true : undefined}
            onChange={(e) => set('rate', e.target.value)}
          />
          {errors.rate && <div className="field-error">{errors.rate}</div>}
        </div>
        <div className="field">
          <label htmlFor={`${uid}-exp`}>Expires after</label>
          <select
            id={`${uid}-exp`}
            value={values.expiryHours}
            onChange={(e) => set('expiryHours', Number(e.target.value))}
          >
            {EXPIRY_OPTIONS.map((h) => (
              <option key={h} value={h}>
                {expiryLabel(h)}
              </option>
            ))}
          </select>
        </div>
      </div>

      <div className="field">
        <label className="checkbox">
          <input
            type="checkbox"
            checked={values.attested}
            aria-invalid={errors.attested ? true : undefined}
            onChange={(e) => set('attested', e.target.checked)}
          />{' '}
          {ATTESTATION_TEXT} <span className="muted">(required)</span>
        </label>
        {errors.attested && <div className="field-error">{errors.attested}</div>}
        <label htmlFor={`${uid}-note`} className="small">
          Note (optional, stored with the statement — e.g. who gave permission)
        </label>
        <textarea id={`${uid}-note`} rows={2} value={values.note} onChange={(e) => set('note', e.target.value)} />
        {statementProblem && <ActionError error={create.error} action="Statement rejected" />}
      </div>

      <div className="actions">
        <button type="submit" className="btn btn-primary" disabled={create.isPending}>
          {create.isPending ? 'Authorizing…' : 'Authorize'}
        </button>
        {onDone && (
          <button type="button" className="btn" onClick={onDone}>
            Cancel
          </button>
        )}
      </div>
      {create.isError && !scopeProblem && !statementProblem && (
        <ActionError error={create.error} action="Could not authorize" />
      )}
    </form>
  );
}
