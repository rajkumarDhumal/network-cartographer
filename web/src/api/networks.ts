import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { apiFetch } from './client';
import type { ApiProblem } from './problem';
import type { Authorization, AuthorizationRequest, ItemList, Network, Tier } from './types';

export const networkKeys = {
  all: ['networks'] as const,
  list: ['networks', 'list'] as const,
  authorizations: (id: string) => ['networks', 'by-id', id, 'authorizations'] as const,
};

const enc = encodeURIComponent;

export function useNetworks() {
  return useQuery({
    queryKey: networkKeys.list,
    queryFn: ({ signal }) => apiFetch<ItemList<Network>>('/networks', { signal }),
  });
}

export function useAuthorizations(networkId: string, enabled = true) {
  return useQuery({
    queryKey: networkKeys.authorizations(networkId),
    queryFn: ({ signal }) =>
      apiFetch<ItemList<Authorization>>(`/networks/${enc(networkId)}/authorizations`, { signal }),
    enabled,
  });
}

export function useCreateAuthorization(networkId: string) {
  const queryClient = useQueryClient();
  return useMutation<Authorization, ApiProblem, AuthorizationRequest>({
    mutationFn: (body) =>
      apiFetch<Authorization>(`/networks/${enc(networkId)}/authorizations`, {
        method: 'POST',
        body: JSON.stringify(body),
      }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: networkKeys.all }),
  });
}

export function useRevokeAuthorization() {
  const queryClient = useQueryClient();
  return useMutation<void, ApiProblem, string>({
    mutationFn: (id) => apiFetch<void>(`/authorizations/${enc(id)}`, { method: 'DELETE' }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: networkKeys.all }),
  });
}

/** Display name: label, else SSID, else subnet. */
export function networkName(n: Network): string {
  return n.label || n.fingerprint.ssid || n.fingerprint.subnet || 'Unnamed network';
}

/**
 * The network this computer is on now. The capabilities endpoint carries no network id,
 * so we take the most recently seen network.
 */
export function pickCurrentNetwork(networks: Network[]): Network | null {
  let best: Network | null = null;
  for (const n of networks) {
    if (!best || Date.parse(n.last_seen) > Date.parse(best.last_seen)) best = n;
  }
  return best;
}

/** Not revoked and not expired at `now`. */
export function isAuthorizationActive(a: Authorization | null, now = Date.now()): a is Authorization {
  if (!a || a.revoked_at !== null) return false;
  if (a.expires_at !== null && Date.parse(a.expires_at) <= now) return false;
  return true;
}

export const TIER_RANK: Record<Tier, number> = { observe: 0, discover: 1, probe: 2 };

/** Does a session/authorization of tier `have` cover work that requires `need`? */
export function tierCovers(have: Tier, need: Tier): boolean {
  return TIER_RANK[have] >= TIER_RANK[need];
}

/** Whether `tier` may be used on a network with this authorization. Observe is always allowed. */
export function tierAllowed(tier: Tier, auth: Authorization | null, now = Date.now()): boolean {
  if (tier === 'observe') return true;
  return isAuthorizationActive(auth, now) && tierCovers(auth.tier, tier);
}
