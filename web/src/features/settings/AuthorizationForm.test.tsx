import { fireEvent, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { Network } from '../../api/types';
import { jsonResponse, mockFetch, renderWithProviders } from '../../test/render';
import { AuthorizationForm, LEGAL_HINT } from './AuthorizationForm';
import {
  ATTESTATION_TEXT,
  buildStatement,
  isValidCidr,
  toRequest,
  validateAuthorizationForm,
  type AuthorizationFormValues,
} from './authorization';

const network: Network = {
  id: 'net-1',
  label: null,
  fingerprint: { ssid: 'HomeNet', subnet: '192.168.1.0/24', gateway: '192.168.1.1' },
  first_seen: '2026-12-01T10:00:00Z',
  last_seen: '2026-12-05T10:00:00Z',
  active_authorization: null,
};

const base: AuthorizationFormValues = {
  tier: 'discover',
  scope: '192.168.1.0/24',
  rate: '50',
  expiryHours: 24,
  attested: true,
  note: '',
};

afterEach(() => vi.unstubAllGlobals());

describe('authorization validation', () => {
  it('accepts IPv4/IPv6 CIDRs and rejects malformed ones', () => {
    expect(isValidCidr('192.168.1.0/24')).toBe(true);
    expect(isValidCidr('10.0.0.0/8')).toBe(true);
    expect(isValidCidr('fd00::/64')).toBe(true);
    expect(isValidCidr('192.168.1.0')).toBe(false);
    expect(isValidCidr('192.168.1.300/24')).toBe(false);
    expect(isValidCidr('192.168.1.0/33')).toBe(false);
    expect(isValidCidr('home/24')).toBe(false);
  });

  it('requires the attestation', () => {
    expect(validateAuthorizationForm({ ...base, attested: false }).attested).toMatch(/must confirm/);
    expect(validateAuthorizationForm(base)).toEqual({});
  });

  it('checks scope and rate limit', () => {
    expect(validateAuthorizationForm({ ...base, scope: '' }).scope).toMatch(/at least one/);
    expect(validateAuthorizationForm({ ...base, scope: '192.168.1.0/24, nope' }).scope).toMatch(/nope/);
    expect(validateAuthorizationForm({ ...base, rate: '201' }).rate).toMatch(/1 to 200/);
    expect(validateAuthorizationForm({ ...base, rate: '0' }).rate).toBeDefined();
    expect(validateAuthorizationForm({ ...base, rate: '200' }).rate).toBeUndefined();
  });

  it('builds the statement from the attestation text plus the note', () => {
    expect(buildStatement('  ')).toBe(ATTESTATION_TEXT);
    expect(toRequest({ ...base, scope: '10.0.0.0/24\n10.0.1.0/24', note: 'My flat.' })).toEqual({
      tier: 'discover',
      scope_cidrs: ['10.0.0.0/24', '10.0.1.0/24'],
      rate_limit_pps: 50,
      statement: `${ATTESTATION_TEXT} My flat.`,
      expires_in_hours: 24,
    });
  });
});

describe('AuthorizationForm', () => {
  it('prefills the subnet, shows the legal hint and blocks submit without attestation', async () => {
    const fetchMock = mockFetch(() => undefined);
    renderWithProviders(<AuthorizationForm network={network} />);
    expect(screen.getByLabelText(/Scope/)).toHaveValue('192.168.1.0/24');
    expect(screen.getByLabelText(/Rate limit/)).toHaveValue(50);
    expect(screen.getByText(LEGAL_HINT)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: 'Authorize' }));
    expect(await screen.findByText(/must confirm/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('shows a CIDR format error inline', async () => {
    const fetchMock = mockFetch(() => undefined);
    renderWithProviders(<AuthorizationForm network={network} />);
    fireEvent.change(screen.getByLabelText(/Scope/), { target: { value: '192.168.1/24' } });
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Authorize' }));
    expect(await screen.findByText(/Not a valid CIDR: 192.168.1\/24/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('posts the request and renders a 422 scope-invalid problem inline', async () => {
    const fetchMock = mockFetch((m, p) =>
      m === 'POST' && p === '/networks/net-1/authorizations'
        ? jsonResponse(
            {
              type: 'about:blank',
              title: 'Invalid scope',
              status: 422,
              code: 'scope-invalid',
              detail: '8.8.8.0/24 is a public range.',
            },
            422,
          )
        : undefined,
    );
    renderWithProviders(<AuthorizationForm network={network} />);
    fireEvent.click(screen.getByLabelText(/Probe/));
    fireEvent.click(screen.getByRole('checkbox'));
    fireEvent.click(screen.getByRole('button', { name: 'Authorize' }));

    const alert = await screen.findByRole('alert');
    expect(alert).toHaveTextContent('Scope rejected: Invalid scope — 8.8.8.0/24 is a public range. (scope-invalid)');
    await waitFor(() => expect(fetchMock).toHaveBeenCalledTimes(1));
    const body = JSON.parse(String(fetchMock.mock.calls[0]![1]!.body));
    expect(body).toMatchObject({ tier: 'probe', scope_cidrs: ['192.168.1.0/24'], rate_limit_pps: 50, expires_in_hours: 24 });
    expect(body.statement).toBe(ATTESTATION_TEXT);
  });
});
