import type { Epistemic, VisibilityProfile } from '../../api/types';

export interface Finding {
  id: string;
  text: string;
  /** null for free-text server notes, which carry no status of their own. */
  status: Epistemic | null;
}

function plural(n: number, one: string, many = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`;
}

/** Plain-language reading of a visibility profile, most important first. */
export function visibilityFindings(p: VisibilityProfile): Finding[] {
  const out: Finding[] = [];

  out.push({
    id: 'hosts',
    text: `${plural(p.hosts_found, 'host')} answered discovery.`,
    status: 'observed',
  });

  if (p.isolation_suspected) {
    out.push({
      id: 'isolation',
      text:
        p.ap_reported_stations !== null
          ? `Only the router answered although the access point reports ${plural(p.ap_reported_stations, 'station')} — client isolation is likely.`
          : 'Only the router answered — client isolation is likely, so other devices are hidden from this computer.',
      status: 'inferred',
    });
  } else if (p.ap_reported_stations !== null) {
    out.push({
      id: 'ap-stations',
      text: `The access point reports ${plural(p.ap_reported_stations, 'associated station')}.`,
      status: 'observed',
    });
  }

  if (p.unseen_estimate !== null && p.unseen_estimate > 0) {
    out.push({
      id: 'unseen',
      text: `≥ ${plural(p.unseen_estimate, 'device')} present but not found.`,
      status: 'inferred',
    });
  }

  if (p.proxy_arp_macs.length > 0) {
    out.push({
      id: 'proxy-arp',
      text: `${plural(p.proxy_arp_macs.length, 'MAC address', 'MAC addresses')} answered ARP for many IPs (proxy ARP: ${p.proxy_arp_macs.join(', ')}) — the router may answer on behalf of other devices, so IP-to-device mapping is uncertain.`,
      status: 'inferred',
    });
  }

  if (!p.announcements_seen) {
    out.push({
      id: 'no-announcements',
      text: 'No multicast announcements (mDNS/SSDP) were seen — multicast may be filtered on this network or by the firewall.',
      status: 'inferred',
    });
  }

  if (p.captive_portal_suspected) {
    out.push({
      id: 'captive-portal',
      text: 'A captive portal seems to intercept traffic — results may be incomplete until you sign in.',
      status: 'inferred',
    });
  }

  p.notes.forEach((note, i) => out.push({ id: `note-${i}`, text: note, status: null }));
  return out;
}
