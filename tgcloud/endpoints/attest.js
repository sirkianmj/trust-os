// tgcloud/endpoints/attest.js
// Stake-Weighted Sovereign Attestations + Telegram Stars (XTR) Invoice Links

import { api, db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import { entities } from '../schema.js';
import { ensureEntityAndVector } from '../lib/vector.js';
import { issueSovereignAttestation } from '../lib/attestation.js';
import { createPurchaseIntent } from '../lib/purchases.js';

export default async function (input = {}, ctx = {}) {
  const tgUser = ctx?.initData?.user;
  if (!tgUser?.id) {
    throw new EndpointError('Unauthorized', { code: 'UNAUTHORIZED' });
  }

  const { entity: attesterEntity } = await ensureEntityAndVector({
    telegramId: tgUser.id,
    entityType: 'user',
    username: tgUser.username || null,
    displayName: [tgUser.first_name, tgUser.last_name].filter(Boolean).join(' '),
  });

  const targetQuery = String(input.targetQuery || '').trim();
  if (!targetQuery) {
    throw new EndpointError('targetQuery (@username or telegramId) is required', { code: 'BAD_INPUT' });
  }

  let targetEntity = null;
  if (/^-?\d+$/.test(targetQuery)) {
    targetEntity = await db
      .select()
      .from(entities)
      .where(eq(entities.telegramId, Number(targetQuery)))
      .get();
  } else {
    const clean = targetQuery.replace(/^@/, '').toLowerCase();
    const all = await db.select().from(entities).all();
    targetEntity = all.find((e) => (e.username || '').toLowerCase() === clean) || null;
  }

  if (!targetEntity) {
    throw new EndpointError('Target entity not found in TrustKey', { code: 'NOT_FOUND' });
  }

  const polarity = input.polarity || 'positive';

  if (polarity !== 'positive' && polarity !== 'negative') {
    throw new EndpointError('Polarity must be positive or negative.', {
      code: 'BAD_INPUT',
    });
  }

  const contextType = input.contextType || 'artifact';
  const contextRef = String(input.contextRef || '').trim();

  if (polarity === 'negative') {
    if (contextRef.length < 8) {
      throw new EndpointError(
        'Lock 3 Violation: Negative dissent requires a specific artifact/interaction (min 8 chars)',
        { code: 'LOCK3_VIOLATION' }
      );
    }

    if (!['artifact', 'interaction', 'referral'].includes(contextType)) {
      throw new EndpointError('Invalid context type.', { code: 'BAD_INPUT' });
    }

    const purchase = await createPurchaseIntent({
      payerTelegramId: Number(tgUser.id),
      entityId: attesterEntity.id,
      purpose: 'negative_bond',
      expectedStars: 10,
      metadata: {
        targetEntityId: targetEntity.id,
        contextType,
        contextRef,
      },
    });

    const invoiceUrl = await api.createInvoiceLink({
      title: 'TrustKey Dissent Bond (Lock 1)',
      description: `10⭐ bond for contextual dissent on ${targetEntity.username || targetEntity.telegramId}`,
      payload: purchase.invoicePayload,
      provider_token: '',
      currency: 'XTR',
      prices: [{ label: 'Lock 1 Stars Bond', amount: 10 }],
    });

    return {
      requiresStarsBond: true,
      invoiceUrl,
      stakeStars: 10,
    };
  }

  try {
    const res = await issueSovereignAttestation({
      attesterEntity,
      targetEntity,
      polarity: 'positive',
      contextType,
      contextRef,
      stakeStars: 0,
    });
    return {
      requiresStarsBond: false,
      attestation: res.attestation,
      targetVector: res.targetVector,
    };
  } catch (err) {
    throw new EndpointError(err.message, { code: 'ATTESTATION_FAILED' });
  }
}
