// tgcloud/lib/attestation.js
// Stake-Weighted Sovereign Attestation (3 Cryptoeconomic Locks)

import { db } from 'sdk';
import { eq, desc } from 'sdk/db';
import { attestations, entities, trustVectors } from '../schema.js';
import { canonicalJson, sha256Hex } from './ed25519.js';
import { clamp, detectManufactureRiskXai } from './xai.js';
import { recomputeTrustVector } from './vector.js';

const VALID_CONTEXT_TYPES = new Set(['artifact', 'interaction', 'referral']);

/**
 * Computes an attester's sovereign weight from their own Trust State Vector.
 * Low-trust / Sybil accounts carry near-zero weight.
 */
export function computeAttesterWeight({ attesterEntity, attesterVector, stakeStars = 0 }) {
  if (!attesterEntity || !attesterVector) return 0.01;
  if (attesterEntity.continuityState === 'broken') return 0.0;

  const idVal = attesterVector.identity?.value ?? 0.2;
  const behVal = attesterVector.behavioral?.value ?? 0.3;
  const creationVal = attesterVector.creationScore ?? 0;
  const provVal = attesterVector.provenance?.value ?? 0.05;
  const sybilSafety = 1 - (attesterVector.sybilRisk ?? 0.5);

  const baseStrength =
    idVal * 0.25 +
    behVal * 0.20 +
    Math.max(creationVal, provVal) * 0.30 +
    sybilSafety * 0.25;

  const stakeBoost = stakeStars > 0 ? 1 + Math.min(0.6, Math.log10(1 + stakeStars) * 0.25) : 1.0;
  return Number(clamp(baseStrength * stakeBoost, 0.01, 1.25).toFixed(4));
}

/**
 * Issues a Sovereign Attestation enforcing all 3 Locks.
 */
export async function issueSovereignAttestation({
  attesterEntity,
  targetEntity,
  polarity = 'positive',
  contextType = 'artifact',
  contextRef = '',
  stakeStars = 0,
  purchaseId = null,
}) {
  if (!attesterEntity || !targetEntity) {
    throw new Error('Both attester and target entities are required');
  }
  if (attesterEntity.id === targetEntity.id) {
    throw new Error('Cannot issue an attestation to yourself');
  }
  if (polarity !== 'positive' && polarity !== 'negative') {
    throw new Error('Polarity must be "positive" or "negative"');
  }
  if (!VALID_CONTEXT_TYPES.has(contextType)) {
    throw new Error('contextType must be "artifact", "interaction", or "referral"');
  }

  // Lock 3: Contextual Binding — must reference a concrete artifact or interaction
  const cleanRef = String(contextRef || '').trim();
  if (cleanRef.length < 8) {
    throw new Error(
      'Lock 3 Violation: Attestation must bind to a specific artifact or interaction (min 8 chars)'
    );
  }

  // Lock 1: Negative attestations require a Stars bond
  const cleanStake = Math.max(0, Math.round(Number(stakeStars) || 0));
  if (polarity === 'negative' && cleanStake < 10) {
    throw new Error(
      'Lock 1 Violation: Negative attestations require a bond of at least 10 Telegram Stars'
    );
  }

  if (purchaseId !== null) {
    if (typeof purchaseId !== 'string' || !purchaseId) {
      throw new Error('INVALID_ATTESTATION_PURCHASE_ID');
    }

    const existingPurchaseAttestation = await db
      .select()
      .from(attestations)
      .where(eq(attestations.purchaseId, purchaseId))
      .get();

    if (existingPurchaseAttestation) {
      return {
        attestation: existingPurchaseAttestation,
        slashed: existingPurchaseAttestation.slashed,
        targetVector: await recomputeTrustVector(targetEntity.id),
        alreadyIssued: true,
      };
    }
  }

  const attesterVector = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, attesterEntity.id))
    .get();

  const existingTargetAtts = await db
    .select()
    .from(attestations)
    .where(eq(attestations.targetEntityId, targetEntity.id))
    .orderBy(desc(attestations.createdAt))
    .limit(50)
    .all();

  // Lock 2: Sovereign Scope weight
  const weight = computeAttesterWeight({
    attesterEntity,
    attesterVector,
    stakeStars: cleanStake,
  });

  // Pure XAI cluster/smear manufacture-risk check
  const riskEval = detectManufactureRiskXai({
    contextRef: cleanRef,
    attesterVector,
    existingTargetAttestations: existingTargetAtts,
  });

  const autoSlashed = polarity === 'negative' && riskEval.flaggedAsCoordinated;
  const contextHash = await sha256Hex(
    canonicalJson({
      attester: attesterEntity.telegramId,
      target: targetEntity.telegramId,
      polarity,
      contextType,
      contextRef: cleanRef,
    })
  );

  let created;
  let alreadyIssued = false;

  try {
    const [inserted] = await db
      .insert(attestations)
      .values({
        attesterEntityId: attesterEntity.id,
        targetEntityId: targetEntity.id,
        polarity,
        contextType,
        contextRef: cleanRef,
        contextHash,
        purchaseId,
        stakeStars: cleanStake,
        weight: autoSlashed ? 0 : weight,
        manufactureRisk: riskEval.manufactureRisk,
        xaiExplanation: riskEval.explanation,
        slashed: autoSlashed,
        status: autoSlashed ? 'slashed' : 'active',
      })
      .returning()
      .run();

    created = inserted;
  } catch (error) {
    // The unique database index arbitrates concurrent retries.
    if (purchaseId) {
      const existingPurchaseAttestation = await db
        .select()
        .from(attestations)
        .where(eq(attestations.purchaseId, purchaseId))
        .get();

      if (existingPurchaseAttestation) {
        created = existingPurchaseAttestation;
        alreadyIssued = true;
      } else {
        throw error;
      }
    } else {
      throw error;
    }
  }

  const updatedTargetVector = await recomputeTrustVector(targetEntity.id);

  return {
    attestation: created,
    slashed: Boolean(created.slashed),
    alreadyIssued,
    targetVector: updatedTargetVector,
  };
}
