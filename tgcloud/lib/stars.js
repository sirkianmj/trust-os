// tgcloud/lib/stars.js
// Trust-Weighted Economic Routing & Telegram Stars (XTR) Affiliate Commission Modulation

import { api, db } from 'sdk';
import { eq } from 'sdk/db';
import { economicEvents, entities, trustVectors } from '../schema.js';
import { recomputeTrustVector } from './vector.js';

/**
 * Computes the dynamic economic routing tier and commission_permille
 * from the entity's live Trust State Vector and Continuity Mesh state.
 */
export function computeEconomicRouting({ entity, vector }) {
  if (!entity || !vector) {
    return {
      routingTier: 'escrow',
      commissionPermille: 75,
      reason: 'Missing trust vector; defaulted to escrow settlement',
    };
  }

  // Broken continuity or high Sybil risk -> blocked / zero commission
  if (entity.continuityState === 'broken' || vector.sybilRisk >= 0.70) {
    return {
      routingTier: 'blocked',
      commissionPermille: 0,
      reason:
        entity.continuityState === 'broken'
          ? 'Continuity Mesh state is BROKEN'
          : `Sybil risk too high (${vector.sybilRisk})`,
    };
  }

  // High confidence across identity + behavioral + creation/provenance -> instant low-friction
  const highIdentity = (vector.identity?.value ?? 0) >= 0.70;
  const continuous = entity.continuityState === 'continuous';
  const strongProof =
    (vector.creationScore ?? 0) >= 0.45 || (vector.provenance?.value ?? 0) >= 0.55;

  if (highIdentity && continuous && strongProof && vector.sybilRisk < 0.45) {
    return {
      routingTier: 'instant',
      commissionPermille: 150, // 15.0% standard affiliate share
      reason: 'High confidence continuous trust state — instant settlement & 15% Stars routing',
    };
  }

  // Mixed confidence (e.g., brand-new entity or drifting) -> escrow / delayed settlement
  return {
    routingTier: 'escrow',
    commissionPermille: 75, // 7.5% reduced commission until higher confidence
    reason: 'Mixed confidence state — escrow settlement with 75 permille commission',
  };
}

/**
 * Sends a Telegram Stars (XTR) invoice for negative-attestation bonds or ProofPack tips.
 */
export async function sendStarsInvoice({
  chatId,
  title,
  description,
  payloadObj,
  starsAmount,
}) {
  return api.sendInvoice({
    chat_id: chatId,
    title,
    description,
    payload: JSON.stringify(payloadObj),
    currency: 'XTR', // Telegram Stars currency code
    provider_token: '', // Empty string required for Telegram Stars
    prices: [{ label: title, amount: Math.max(1, Math.round(starsAmount)) }],
  });
}

/**
 * Records a settled Stars payment and computes affiliate commission attribution.
 */
export async function recordStarsSettlement({
  entityId,
  payerTelegramId,
  chargeId,
  purpose,
  starsAmount,
  metadata = {},
}) {
  const existing = await db
    .select()
    .from(economicEvents)
    .where(eq(economicEvents.chargeId, chargeId))
    .get();
  if (existing) return existing;

  const entity = await db.select().from(entities).where(eq(entities.id, entityId)).get();
  const vector = await db.select().from(trustVectors).where(eq(trustVectors.entityId, entityId)).get();
  const routing = computeEconomicRouting({ entity, vector });

  const referrerEntityId = entity?.referredByEntityId || null;
  const referrerStars = referrerEntityId
    ? Math.floor((starsAmount * routing.commissionPermille) / 1000)
    : 0;

  const [recorded] = await db
    .insert(economicEvents)
    .values({
      entityId,
      payerTelegramId,
      chargeId,
      purpose,
      starsAmount,
      commissionPermille: routing.commissionPermille,
      referrerEntityId,
      referrerStars,
      routingTier: routing.routingTier,
      metadata,
    })
    .returning()
    .run();

  await recomputeTrustVector(entityId);
  return { event: recorded, routing };
}
