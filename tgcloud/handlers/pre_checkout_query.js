// tgcloud/handlers/pre_checkout_query.js
// Trust-Weighted Economic Routing validation before Stars settlement

import { api } from 'sdk';
import { ensureEntityAndVector } from '../lib/vector.js';
import { computeEconomicRouting } from '../lib/stars.js';

export default async function (pcq) {
  const from = pcq?.from;
  if (!from) {
    await api.answerPreCheckoutQuery({
      pre_checkout_query_id: pcq.id,
      ok: false,
      error_message: 'Missing payer identity',
    });
    return;
  }

  const { entity, vector } = await ensureEntityAndVector({
    telegramId: from.id,
    entityType: 'user',
    username: from.username,
    displayName: [from.first_name, from.last_name].filter(Boolean).join(' '),
  });

  const routing = computeEconomicRouting({ entity, vector });
  if (routing.routingTier === 'blocked') {
    await api.answerPreCheckoutQuery({
      pre_checkout_query_id: pcq.id,
      ok: false,
      error_message: `TrustKey Economic Routing Blocked: ${routing.reason}`,
    });
    return;
  }

  await api.answerPreCheckoutQuery({
    pre_checkout_query_id: pcq.id,
    ok: true,
  });
}
