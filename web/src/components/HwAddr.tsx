import { redactHw } from '../features/intelligence/intelligence';

export const HW_REDACTED_TITLE =
  'Shortened to the vendor prefix for privacy. The full address is shown only on the device page (owner-only view).';

/**
 * A MAC or BSSID in a list, card or table that may end up in a screenshot or shared view: always redacted to the
 * first three octets ("aa:bb:cc:xx:xx:xx"). Owner-only detail views (the device page) render the raw value instead.
 */
export function HwAddr({ value, className = 'mono' }: { value: string; className?: string }) {
  return (
    <span className={className} title={HW_REDACTED_TITLE}>
      {redactHw(value)}
    </span>
  );
}
