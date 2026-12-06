import type { SessionTier } from '../../api/types';
import { TIER_DESCRIPTION, TIER_LABEL } from './format';

export function TierBadge({ tier }: { tier: SessionTier }) {
  return (
    <span className={`tag tier tier-${tier}`} title={TIER_DESCRIPTION[tier]}>
      {TIER_LABEL[tier] ?? tier}
    </span>
  );
}
