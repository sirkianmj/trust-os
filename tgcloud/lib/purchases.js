// tgcloud/lib/purchases.js
// Server-authoritative purchase intent creation and validation.
// This module does not settle payments or fulfill rewards.

import { db } from 'sdk';
import { and, eq } from 'sdk/db';
import { purchaseIntents, economicEvents, entities } from '../schema.js';
import { randomSalt } from './ed25519.js';
import { recordStarsSettlement } from './stars.js';
import { getAllCosmeticTiers, upgradeEntityCosmetic } from './cosmetics.js';
import { issueSovereignAttestation } from './attestation.js';

const ALLOWED_PURPOSES = new Set([
  'buy_cosmetic',
  'negative_bond',
]);

const PURCHASE_TTL_SECONDS = 15 * 60;

function isPositiveSafeInteger(value) {
  return Number.isSafeInteger(Number(value)) && Number(value) > 0;
}

function isPlainObject(value) {
  return value !== null &&
    typeof value === 'object' &&
    !Array.isArray(value);
}

export async function createPurchaseIntent({
  payerTelegramId,
  entityId,
  purpose,
  expectedStars,
  metadata = {},
  ttlSeconds = PURCHASE_TTL_SECONDS,
}) {
  const payer = Number(payerTelegramId);
  const recipient = Number(entityId);
  const amount = Number(expectedStars);
  const ttl = Number(ttlSeconds);

  if (!isPositiveSafeInteger(payer)) {
    throw new Error('INVALID_PURCHASE_PAYER');
  }
  if (!isPositiveSafeInteger(recipient)) {
    throw new Error('INVALID_PURCHASE_ENTITY');
  }
  if (!ALLOWED_PURPOSES.has(purpose)) {
    throw new Error('UNSUPPORTED_PURCHASE_PURPOSE');
  }
  if (!Number.isSafeInteger(amount) || amount < 1) {
    throw new Error('INVALID_PURCHASE_AMOUNT');
  }
  if (!isPlainObject(metadata)) {
    throw new Error('INVALID_PURCHASE_METADATA');
  }
  if (!Number.isSafeInteger(ttl) || ttl < 60 || ttl > 3600) {
    throw new Error('INVALID_PURCHASE_EXPIRATION');
  }

  const purchaseId = `tkp_${randomSalt(24)}`;
  const now = Math.floor(Date.now() / 1000);
  const expiresAt = now + ttl;

  const values = {
    purchaseId,
    payerTelegramId: payer,
    entityId: recipient,
    purpose,
    expectedStars: amount,
    currency: 'XTR',
    metadata,
    status: 'pending',
    expiresAt,
  };

  const [intent] = await db
    .insert(purchaseIntents)
    .values(values)
    .returning()
    .run();

  if (!intent) {
    throw new Error('PURCHASE_INTENT_CREATION_FAILED');
  }

  return {
    intent,
    invoicePayload: JSON.stringify({
      version: 1,
      purchaseId,
    }),
  };
}

export function parsePurchasePayload(invoicePayload) {
  if (typeof invoicePayload !== 'string' || invoicePayload.length > 512) {
    return null;
  }

  try {
    const parsed = JSON.parse(invoicePayload);

    if (
      !isPlainObject(parsed) ||
      parsed.version !== 1 ||
      typeof parsed.purchaseId !== 'string' ||
      parsed.purchaseId.length < 12 ||
      parsed.purchaseId.length > 200
    ) {
      return null;
    }

    return parsed;
  } catch {
    return null;
  }
}

export async function validatePurchaseIntent({
  invoicePayload,
  payerTelegramId,
  currency,
  totalAmount,
  nowSeconds = Math.floor(Date.now() / 1000),
}) {
  const payload = parsePurchasePayload(invoicePayload);

  if (!payload) {
    return { ok: false, reason: 'INVALID_INVOICE_PAYLOAD' };
  }

  const payer = Number(payerTelegramId);
  const amount = Number(totalAmount);

  if (!isPositiveSafeInteger(payer)) {
    return { ok: false, reason: 'INVALID_PAYER' };
  }

  if (currency !== 'XTR') {
    return { ok: false, reason: 'INVALID_CURRENCY' };
  }

  if (!Number.isSafeInteger(amount) || amount < 1) {
    return { ok: false, reason: 'INVALID_AMOUNT' };
  }

  const intent = await db
    .select()
    .from(purchaseIntents)
    .where(eq(purchaseIntents.purchaseId, payload.purchaseId))
    .get();

  if (!intent) {
    return { ok: false, reason: 'PURCHASE_NOT_FOUND' };
  }

  if (intent.status !== 'pending') {
    return { ok: false, reason: 'PURCHASE_NOT_PENDING' };
  }

  if (Number(intent.payerTelegramId) !== payer) {
    return { ok: false, reason: 'PURCHASER_MISMATCH' };
  }

  if (intent.currency !== currency) {
    return { ok: false, reason: 'PURCHASE_CURRENCY_MISMATCH' };
  }

  if (Number(intent.expectedStars) !== amount) {
    return { ok: false, reason: 'PURCHASE_AMOUNT_MISMATCH' };
  }

  if (Number(intent.expiresAt) <= Number(nowSeconds)) {
    return { ok: false, reason: 'PURCHASE_EXPIRED' };
  }

  return { ok: true, intent };
}


// Validate and record a Telegram successful payment against its
// server-created purchase intent. This function records settlement only;
// reward fulfillment is a separate recoverable operation.
export async function acceptSuccessfulPayment({
  successfulPayment,
  payerTelegramId,
}) {
  const sp = successfulPayment;

  if (!sp || typeof sp !== 'object') {
    throw new Error('SUCCESSFUL_PAYMENT_MISSING');
  }

  const payload = parsePurchasePayload(sp.invoice_payload);
  if (!payload) {
    throw new Error('INVALID_SUCCESSFUL_PAYMENT_PAYLOAD');
  }

  const payer = Number(payerTelegramId);
  const amount = Number(sp.total_amount);
  const chargeId = sp.telegram_payment_charge_id;

  if (!isPositiveSafeInteger(payer)) {
    throw new Error('INVALID_SUCCESSFUL_PAYMENT_PAYER');
  }

  if (sp.currency !== 'XTR') {
    throw new Error('INVALID_SUCCESSFUL_PAYMENT_CURRENCY');
  }

  if (!Number.isSafeInteger(amount) || amount < 1) {
    throw new Error('INVALID_SUCCESSFUL_PAYMENT_AMOUNT');
  }

  if (
    typeof chargeId !== 'string' ||
    chargeId.length < 1 ||
    chargeId.length > 256
  ) {
    throw new Error('INVALID_TELEGRAM_CHARGE_ID');
  }

  const intent = await db
    .select()
    .from(purchaseIntents)
    .where(eq(purchaseIntents.purchaseId, payload.purchaseId))
    .get();

  if (!intent) {
    throw new Error('PURCHASE_NOT_FOUND');
  }

  if (Number(intent.payerTelegramId) !== payer) {
    throw new Error('SUCCESSFUL_PAYMENT_PAYER_MISMATCH');
  }

  if (intent.currency !== sp.currency) {
    throw new Error('SUCCESSFUL_PAYMENT_CURRENCY_MISMATCH');
  }

  if (Number(intent.expectedStars) !== amount) {
    throw new Error('SUCCESSFUL_PAYMENT_AMOUNT_MISMATCH');
  }

  if (intent.status === 'fulfilled') {
    if (intent.chargeId !== chargeId) {
      throw new Error('PURCHASE_ALREADY_BOUND_TO_ANOTHER_CHARGE');
    }
    return { intent, alreadyFulfilled: true };
  }

  if (intent.status === 'pending') {
    const [claimed] = await db
      .update(purchaseIntents)
      .set({
        status: 'paid',
        chargeId,
      })
      .where(and(
        eq(purchaseIntents.id, intent.id),
        eq(purchaseIntents.status, 'pending')
      ))
      .returning()
      .run();

    if (!claimed) {
      // Another delivery may have claimed this purchase. Re-read it
      // and accept only the same Telegram charge.
      const latest = await db
        .select()
        .from(purchaseIntents)
        .where(eq(purchaseIntents.id, intent.id))
        .get();

      if (
        !latest ||
        latest.status !== 'paid' ||
        latest.chargeId !== chargeId
      ) {
        throw new Error('PURCHASE_CLAIM_CONFLICT');
      }
    }
  } else if (intent.status === 'paid') {
    if (intent.chargeId !== chargeId) {
      throw new Error('PURCHASE_ALREADY_BOUND_TO_ANOTHER_CHARGE');
    }
  } else {
    throw new Error('PURCHASE_STATE_NOT_SETTLEABLE');
  }

  // A charge identifier must never be reused for a different purchase.
  const existingEvent = await db
    .select()
    .from(economicEvents)
    .where(eq(economicEvents.chargeId, chargeId))
    .get();

  if (existingEvent) {
    const existingPurchaseId =
      existingEvent.metadata?.purchaseId;

    if (
      existingPurchaseId !== intent.purchaseId ||
      Number(existingEvent.entityId) !== Number(intent.entityId) ||
      Number(existingEvent.payerTelegramId) !== payer ||
      existingEvent.purpose !== intent.purpose ||
      Number(existingEvent.starsAmount) !== amount
    ) {
      throw new Error('TELEGRAM_CHARGE_ALREADY_USED');
    }
  } else {
    try {
      await recordStarsSettlement({
        entityId: intent.entityId,
        payerTelegramId: payer,
        chargeId,
        purpose: intent.purpose,
        starsAmount: amount,
        metadata: {
          ...intent.metadata,
          purchaseId: intent.purchaseId,
        },
      });
    } catch (error) {
      // A concurrent delivery may have inserted this charge first.
      const racedEvent = await db
        .select()
        .from(economicEvents)
        .where(eq(economicEvents.chargeId, chargeId))
        .get();

      if (!racedEvent) throw error;
    }

    // recordStarsSettlement may return an existing event, or another
    // delivery may win the unique-index race. Verify the stored record.
    const settledEvent = await db
      .select()
      .from(economicEvents)
      .where(eq(economicEvents.chargeId, chargeId))
      .get();

    if (
      !settledEvent ||
      settledEvent.metadata?.purchaseId !== intent.purchaseId ||
      Number(settledEvent.entityId) !== Number(intent.entityId) ||
      Number(settledEvent.payerTelegramId) !== payer ||
      settledEvent.purpose !== intent.purpose ||
      Number(settledEvent.starsAmount) !== amount
    ) {
      throw new Error('TELEGRAM_CHARGE_ALREADY_USED');
    }
  }

  return {
    intent,
    alreadyFulfilled: false,
    settlementRecorded: true,
  };
}


// Apply a paid cosmetic purchase from its server-side purchase record.
// The operation is deterministic for a given entity and tier, allowing
// a paid-but-not-fulfilled purchase to be retried after an interrupted run.
export async function fulfillCosmeticPurchase(purchaseId) {
  if (typeof purchaseId !== 'string' || !purchaseId) {
    throw new Error('COSMETIC_PURCHASE_ID_REQUIRED');
  }

  const intent = await db
    .select()
    .from(purchaseIntents)
    .where(eq(purchaseIntents.purchaseId, purchaseId))
    .get();

  if (!intent) {
    throw new Error('COSMETIC_PURCHASE_NOT_FOUND');
  }

  if (intent.purpose !== 'buy_cosmetic') {
    throw new Error('COSMETIC_PURCHASE_WRONG_PURPOSE');
  }

  if (intent.status === 'fulfilled') {
    return { alreadyFulfilled: true, intent };
  }

  if (intent.status !== 'paid' || !intent.chargeId) {
    throw new Error('COSMETIC_PURCHASE_NOT_PAID');
  }

  const tierKey = intent.metadata?.tierKey;

  if (typeof tierKey !== 'string' || !tierKey) {
    throw new Error('COSMETIC_PURCHASE_TIER_MISSING');
  }

  const tiers = await getAllCosmeticTiers();
  const tier = tiers[tierKey];

  if (!tier) {
    throw new Error('COSMETIC_PURCHASE_TIER_NOT_FOUND');
  }

  if (tier.isCreatorOnly || Number(tier.stars) < 1) {
    throw new Error('COSMETIC_PURCHASE_TIER_NOT_PURCHASABLE');
  }

  if (Number(tier.stars) !== Number(intent.expectedStars)) {
    throw new Error('COSMETIC_PURCHASE_PRICE_MISMATCH');
  }

  // Recheck the settlement before applying a reward.
  const settlement = await db
    .select()
    .from(economicEvents)
    .where(eq(economicEvents.chargeId, intent.chargeId))
    .get();

  if (
    !settlement ||
    settlement.purpose !== 'buy_cosmetic' ||
    Number(settlement.entityId) !== Number(intent.entityId) ||
    Number(settlement.payerTelegramId) !== Number(intent.payerTelegramId) ||
    Number(settlement.starsAmount) !== Number(intent.expectedStars) ||
    settlement.metadata?.purchaseId !== intent.purchaseId
  ) {
    throw new Error('COSMETIC_PURCHASE_SETTLEMENT_NOT_VERIFIED');
  }

  const result = await upgradeEntityCosmetic({
    entityId: intent.entityId,
    tierKey,
  });

  const [updated] = await db
    .update(purchaseIntents)
    .set({
      status: 'fulfilled',
      fulfilledAt: new Date(),
    })
    .where(and(
      eq(purchaseIntents.id, intent.id),
      eq(purchaseIntents.status, 'paid'),
      eq(purchaseIntents.chargeId, intent.chargeId)
    ))
    .returning()
    .run();

  // Another delivery may have completed the same deterministic reward.
  if (!updated) {
    const latest = await db
      .select()
      .from(purchaseIntents)
      .where(eq(purchaseIntents.id, intent.id))
      .get();

    if (!latest || latest.status !== 'fulfilled') {
      throw new Error('COSMETIC_PURCHASE_FINALIZATION_FAILED');
    }
  }

  return {
    alreadyFulfilled: false,
    tier: result.tier,
    famePoints: result.famePoints,
    intent: updated || intent,
  };
}


// Fulfill a paid negative-bond purchase exclusively from its stored intent.
// The unique attestation purchase_id index protects against duplicate issuance.
export async function fulfillNegativeBondPurchase(purchaseId) {
  if (typeof purchaseId !== 'string' || !purchaseId) {
    throw new Error('NEGATIVE_BOND_PURCHASE_ID_REQUIRED');
  }

  const intent = await db
    .select()
    .from(purchaseIntents)
    .where(eq(purchaseIntents.purchaseId, purchaseId))
    .get();

  if (!intent) {
    throw new Error('NEGATIVE_BOND_PURCHASE_NOT_FOUND');
  }

  if (intent.purpose !== 'negative_bond') {
    throw new Error('NEGATIVE_BOND_WRONG_PURPOSE');
  }

  if (intent.status === 'fulfilled') {
    return { alreadyFulfilled: true, intent };
  }

  if (intent.status !== 'paid' || !intent.chargeId) {
    throw new Error('NEGATIVE_BOND_PURCHASE_NOT_PAID');
  }

  if (Number(intent.expectedStars) !== 10) {
    throw new Error('NEGATIVE_BOND_EXPECTED_AMOUNT_INVALID');
  }

  const metadata = intent.metadata || {};
  const targetEntityId = Number(metadata.targetEntityId);
  const contextType = metadata.contextType;
  const contextRef = String(metadata.contextRef || '').trim();

  if (!isPositiveSafeInteger(targetEntityId)) {
    throw new Error('NEGATIVE_BOND_TARGET_INVALID');
  }

  if (!['artifact', 'interaction', 'referral'].includes(contextType)) {
    throw new Error('NEGATIVE_BOND_CONTEXT_TYPE_INVALID');
  }

  if (contextRef.length < 8) {
    throw new Error('NEGATIVE_BOND_CONTEXT_REFERENCE_INVALID');
  }

  const settlement = await db
    .select()
    .from(economicEvents)
    .where(eq(economicEvents.chargeId, intent.chargeId))
    .get();

  if (
    !settlement ||
    settlement.purpose !== 'negative_bond' ||
    Number(settlement.entityId) !== Number(intent.entityId) ||
    Number(settlement.payerTelegramId) !== Number(intent.payerTelegramId) ||
    Number(settlement.starsAmount) !== Number(intent.expectedStars) ||
    settlement.metadata?.purchaseId !== intent.purchaseId
  ) {
    throw new Error('NEGATIVE_BOND_SETTLEMENT_NOT_VERIFIED');
  }

  const attesterEntity = await db
    .select()
    .from(entities)
    .where(eq(entities.id, intent.entityId))
    .get();

  const targetEntity = await db
    .select()
    .from(entities)
    .where(eq(entities.id, targetEntityId))
    .get();

  if (!attesterEntity || !targetEntity) {
    throw new Error('NEGATIVE_BOND_ENTITY_NOT_FOUND');
  }

  const result = await issueSovereignAttestation({
    attesterEntity,
    targetEntity,
    polarity: 'negative',
    contextType,
    contextRef,
    stakeStars: Number(intent.expectedStars),
    purchaseId: intent.purchaseId,
  });

  const [updated] = await db
    .update(purchaseIntents)
    .set({
      status: 'fulfilled',
      fulfilledAt: new Date(),
    })
    .where(and(
      eq(purchaseIntents.id, intent.id),
      eq(purchaseIntents.status, 'paid'),
      eq(purchaseIntents.chargeId, intent.chargeId)
    ))
    .returning()
    .run();

  if (!updated) {
    const latest = await db
      .select()
      .from(purchaseIntents)
      .where(eq(purchaseIntents.id, intent.id))
      .get();

    if (!latest || latest.status !== 'fulfilled') {
      throw new Error('NEGATIVE_BOND_FINALIZATION_FAILED');
    }

    return {
      alreadyFulfilled: true,
      attestation: result.attestation,
      intent: latest,
    };
  }

  return {
    alreadyFulfilled: Boolean(result.alreadyIssued),
    attestation: result.attestation,
    slashed: result.slashed,
    intent: updated,
  };
}
