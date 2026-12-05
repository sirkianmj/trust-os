// tgcloud/lib/vector.js
// Multi-Dimensional Trust State Vector Engine (Avatar Sync + Safe Kinematics)

import { db } from 'sdk';
import { eq, and, desc, lte, sql } from 'sdk/db';
import {
  attestations,
  behavioralProfiles,
  continuityEvents,
  creationEdges,
  creationNodes,
  economicEvents,
  entities,
  linkedAccounts,
  trustVectors,
} from '../schema.js';
import { estimateAccountAge, sha256Hex } from './ed25519.js';
import { clamp } from './xai.js';

export const PROVISIONAL_ID_CEILING = -800_000_000_000_000;

export function isProvisionalEntity(entity) {
  return Number(entity?.telegramId || 0) <= PROVISIONAL_ID_CEILING;
}

function makeAxis(value, confidence, velocity = 0, acceleration = 0, nowSec = Math.floor(Date.now() / 1000)) {
  return {
    value: Number(clamp(value, 0, 0.99).toFixed(4)),
    confidence: Number(clamp(confidence, 0, 0.99).toFixed(4)),
    velocity: Number(velocity.toFixed(5)),
    acceleration: Number(acceleration.toFixed(5)),
    lastVerifiedAt: nowSec,
  };
}

function updateAxisKinematics(prevAxis, nextVal, nextConf, nowSec) {
  if (!prevAxis) return makeAxis(nextVal, nextConf, 0, 0, nowSec);
  const dtHours = Math.max(1 / 60, (nowSec - (prevAxis.lastVerifiedAt || nowSec)) / 3600);
  const velocity = (nextVal - prevAxis.value) / dtHours;
  const acceleration = (velocity - (prevAxis.velocity || 0)) / dtHours;
  return makeAxis(nextVal, nextConf, velocity, acceleration, nowSec);
}

export async function ensureEntityAndVector({
  telegramId,
  entityType = 'user',
  username = null,
  displayName = null,
  photoUrl = null,
  referralCodeUsed = null,
  isProvisional = false,
}) {
  const nowSec = Math.floor(Date.now() / 1000);
  const cleanId = Number(telegramId);
  if (!cleanId) throw new Error('Valid numeric telegramId is required');

  let entity = await db
    .select()
    .from(entities)
    .where(eq(entities.telegramId, cleanId))
    .get();

  if (!entity && !isProvisional && username) {
    const targetLower = username.toLowerCase();
    const provisionalMatch = await db
      .select()
      .from(entities)
      .where(
        and(
          lte(entities.telegramId, PROVISIONAL_ID_CEILING),
          sql`lower(${entities.username}) = ${targetLower}`
        )
      )
      .get();
    if (provisionalMatch) {
      const ageInfo = estimateAccountAge(cleanId);
      const [claimed] = await db
        .update(entities)
        .set({
          telegramId: cleanId,
          entityType,
          displayName: displayName || provisionalMatch.displayName,
          photoUrl: photoUrl || provisionalMatch.photoUrl,
          accountAgeEstimate: ageInfo.score,
          referralCode: `tk_${cleanId.toString(36)}`,
          hasStartedBot: true,
          lastVerifiedAt: new Date(nowSec * 1000),
        })
        .where(eq(entities.id, provisionalMatch.id))
        .returning()
        .run();
      entity = claimed;
      await recomputeTrustVector(entity.id);
    }
  }

  let newlyCreated = false;
  let referrerEntity = null;

  if (!entity) {
    newlyCreated = true;

    if (referralCodeUsed && !isProvisional) {
      referrerEntity = await db
        .select()
        .from(entities)
        .where(eq(entities.referralCode, String(referralCodeUsed).trim()))
        .get();
      if (referrerEntity && referrerEntity.telegramId === cleanId) {
        referrerEntity = null;
      }
    }

    const ownRefCode = isProvisional
      ? `tk_p_${Math.abs(cleanId).toString(36)}`
      : `tk_${Math.abs(cleanId).toString(36)}`;
    const ageInfo = isProvisional ? { score: 0.25 } : estimateAccountAge(cleanId);

    const [inserted] = await db
      .insert(entities)
      .values({
        telegramId: cleanId,
        entityType,
        username: username || null,
        displayName: displayName || null,
        photoUrl: photoUrl || null,
        accountAgeEstimate: ageInfo.score,
        continuityState: 'continuous',
        foundingBuilder: false,
        hasStartedBot: !isProvisional,
        referredByEntityId: referrerEntity ? referrerEntity.id : null,
        referralCode: ownRefCode,
        lastVerifiedAt: new Date(nowSec * 1000),
        createdAt: new Date(nowSec * 1000),
      })
      .returning()
      .run();

    entity = inserted;

    const idScore = isProvisional ? 0.42 : clamp(0.65 + ageInfo.score * 0.32, 0.5, 0.97);
    const idConf = isProvisional ? 0.45 : 0.90;
    const initialVouch = referrerEntity ? 0.22 : 0.0;
    const initialVouchConf = referrerEntity ? 0.35 : 0.05;

    await db
      .insert(trustVectors)
      .values({
        entityId: entity.id,
        identity: makeAxis(idScore, idConf, 0, 0, nowSec),
        provenance: makeAxis(0.05, 0.10, 0, 0, nowSec),
        behavioral: makeAxis(0.50, 0.15, 0, 0, nowSec),
        economic: makeAxis(0.0, 0.05, 0, 0, nowSec),
        vouch: makeAxis(initialVouch, initialVouchConf, 0, 0, nowSec),
        creation: makeAxis(0.0, 0.05, 0, 0, nowSec),
        sybil: makeAxis(isProvisional ? 0.35 : 0.48, 0.25, 0, 0, nowSec),
        creationScore: 0.0,
        sybilRisk: isProvisional ? 0.65 : 0.52,
        diversityIndex: 0.18,
        updatedAt: new Date(nowSec * 1000),
      })
      .run();

    if (referrerEntity) {
      const contextRef = `referral:${referrerEntity.telegramId}->${cleanId}`;
      const contextHash = await sha256Hex(contextRef);

      await db
        .insert(attestations)
        .values([
          {
            attesterEntityId: referrerEntity.id,
            targetEntityId: entity.id,
            polarity: 'positive',
            contextType: 'referral',
            contextRef,
            contextHash,
            stakeStars: 0,
            weight: 0.18,
            manufactureRisk: 0.05,
            xaiExplanation: { model: 'ReferralDeepLink', boost: 'permanent_vouch_seed' },
            slashed: false,
            status: 'active',
            createdAt: new Date(nowSec * 1000),
          },
          {
            attesterEntityId: entity.id,
            targetEntityId: referrerEntity.id,
            polarity: 'positive',
            contextType: 'referral',
            contextRef: `onboarded_by:${cleanId}`,
            contextHash: await sha256Hex(`onboarded_by:${cleanId}`),
            stakeStars: 0,
            weight: 0.12,
            manufactureRisk: 0.05,
            xaiExplanation: { model: 'ReferralDeepLink', boost: 'permanent_referrer_reward' },
            slashed: false,
            status: 'active',
            createdAt: new Date(nowSec * 1000),
          },
        ])
        .run();

      await recomputeTrustVector(referrerEntity.id);
    }
  } else {
    const updates = {};
    if (username && username !== entity.username) updates.username = username;
    if (displayName && displayName !== entity.displayName) updates.displayName = displayName;
    if (photoUrl && photoUrl !== entity.photoUrl) updates.photoUrl = photoUrl;
    if (!entity.hasStartedBot && !isProvisional) updates.hasStartedBot = true;

    if (Object.keys(updates).length > 0) {
      updates.lastVerifiedAt = new Date(nowSec * 1000);
      const [updated] = await db
        .update(entities)
        .set(updates)
        .where(eq(entities.id, entity.id))
        .returning()
        .run();
      entity = updated;
    }
  }

  const vector = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, entity.id))
    .get();

  return { entity, vector, newlyCreated, referrerEntity };
}

export async function recomputeTrustVector(entityId) {
  const nowSec = Math.floor(Date.now() / 1000);
  const entity = await db.select().from(entities).where(eq(entities.id, entityId)).get();
  if (!entity) throw new Error(`Entity ${entityId} not found`);

  const prev = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, entityId))
    .get();

  const [nodes, edges, incomingAtts, econRows, profile, latestContinuity, linked] =
    await Promise.all([
      db.select().from(creationNodes).where(eq(creationNodes.entityId, entityId)).all(),
      db.select().from(creationEdges).where(eq(creationEdges.entityId, entityId)).all(),
      db.select().from(attestations).where(eq(attestations.targetEntityId, entityId)).all(),
      db.select().from(economicEvents).where(eq(economicEvents.entityId, entityId)).all(),
      db.select().from(behavioralProfiles).where(eq(behavioralProfiles.entityId, entityId)).get(),
      db
        .select()
        .from(continuityEvents)
        .where(eq(continuityEvents.entityId, entityId))
        .orderBy(desc(continuityEvents.observedAt))
        .limit(10)
        .all(),
      db.select().from(linkedAccounts).where(eq(linkedAccounts.ownerEntityId, entityId)).all(),
    ]);

  const activeAtts = incomingAtts.filter((a) => a.status === 'active' && !a.slashed);
  const slashedNegCount = incomingAtts.filter((a) => a.slashed).length;

  const provisional = isProvisionalEntity(entity);
  const ageInfo = provisional ? { score: 0.25 } : estimateAccountAge(entity.telegramId);
  const verifiedDomainOrOrcid = nodes.some(
    (n) => n.verified && (n.anchorType === 'orcid' || n.anchorType === 'domain')
  );
  const verifiedAssetsCount = linked.filter((l) => l.verified).length;

  const idVal = provisional
    ? 0.42
    : clamp(0.65 + ageInfo.score * 0.28 + (verifiedDomainOrOrcid ? 0.05 : 0), 0.5, 0.98);
  const idConf = provisional
    ? 0.45
    : clamp(0.88 + (verifiedDomainOrOrcid ? 0.08 : 0), 0, 0.98);

  const sampleCount = profile?.sampleCount || 0;
  const groupDiversity = profile?.topologyStats?.groups?.length || 0;
  const assetBonus = Math.min(0.28, verifiedAssetsCount * 0.09);
  const provVal = clamp(
    0.05 +
      0.5 * (1 - Math.exp(-sampleCount / 25)) +
      0.25 * (1 - Math.exp(-groupDiversity / 5)) +
      assetBonus,
    0.05,
    0.96
  );
  const provConf = clamp(
    0.1 + 0.75 * (1 - Math.exp(-sampleCount / 20)) + Math.min(0.15, verifiedAssetsCount * 0.06),
    0.1,
    0.95
  );

  let avgSim = 0.5;
  if (latestContinuity.length > 0) {
    avgSim = latestContinuity.reduce((s, e) => s + e.similarity, 0) / latestContinuity.length;
  }
  const statePenalty =
    entity.continuityState === 'broken' ? 0.45 : entity.continuityState === 'drifting' ? 0.18 : 0;
  const behVal = clamp(avgSim - statePenalty, 0.05, 0.97);
  const behConf = clamp(0.15 + 0.8 * (1 - Math.exp(-latestContinuity.length / 8)), 0.15, 0.95);

  const totalStars = econRows.reduce((s, r) => s + (r.routingTier !== 'blocked' ? r.starsAmount : 0), 0);
  const econVal = totalStars > 0 ? clamp(0.2 + 0.75 * (1 - Math.exp(-totalStars / 500)), 0, 0.97) : 0.0;
  const econConf = econRows.length > 0 ? clamp(0.35 + 0.6 * (1 - Math.exp(-econRows.length / 5)), 0, 0.95) : 0.05;

  let vouchSum = 0;
  const distinctAttesters = new Set();
  for (const att of activeAtts) {
    distinctAttesters.add(att.attesterEntityId);
    const sign = att.polarity === 'negative' ? -1.2 : 1.0;
    const riskDamp = 1 - clamp(att.manufactureRisk || 0, 0, 0.95);
    vouchSum += sign * att.weight * riskDamp;
  }
  const vouchVal = clamp(0.5 * Math.tanh(vouchSum) + (vouchSum > 0 ? 0.45 * (1 - Math.exp(-distinctAttesters.size / 4)) : 0), 0, 0.97);
  const vouchConf = activeAtts.length > 0 ? clamp(0.2 + 0.75 * (1 - Math.exp(-distinctAttesters.size / 5)), 0.1, 0.95) : 0.05;

  const verifiedNodes = nodes.filter((n) => n.verified);
  const uniqueAnchorTypes = new Set(verifiedNodes.map((n) => n.anchorType));
  const avgCoherence =
    edges.length > 0
      ? edges.reduce((s, e) => s + e.coherenceScore, 0) / edges.length
      : verifiedNodes.length >= 2
      ? 0.25
      : 0.5;
  const nodeStrength = 1 - Math.exp(-verifiedNodes.length / 2.2);
  const typeBonus = Math.min(0.25, uniqueAnchorTypes.size * 0.08);
  const edgeBonus = edges.length > 0 ? 0.2 * avgCoherence : 0;
  const creationVal =
    verifiedNodes.length > 0
      ? clamp(0.35 * nodeStrength + typeBonus + edgeBonus + 0.22 * (verifiedNodes.length >= 1 ? 1 : 0), 0, 0.97)
      : 0.0;
  const creationConf =
    verifiedNodes.length > 0
      ? clamp(0.45 + 0.5 * (1 - Math.exp(-verifiedNodes.length / 3)), 0.1, 0.96)
      : 0.05;

  const activeContexts =
    (verifiedNodes.length > 0 ? 1 : 0) +
    (uniqueAnchorTypes.size >= 2 ? 1 : 0) +
    (groupDiversity >= 2 ? 1 : 0) +
    (distinctAttesters.size >= 1 ? 1 : 0) +
    (totalStars > 0 ? 1 : 0) +
    (verifiedAssetsCount > 0 ? 1 : 0) +
    (!provisional && ageInfo.score >= 0.35 ? 1 : 0);

  const baseSybilSafety = provisional ? 0.36 : 0.44;
  const continuityPenalty = entity.continuityState === 'broken' ? -0.35 : entity.continuityState === 'drifting' ? -0.10 : 0.04;
  const sybilResVal = clamp(
    baseSybilSafety + activeContexts * 0.075 + continuityPenalty - slashedNegCount * 0.15,
    0.05,
    0.97
  );
  const sybilResConf = clamp(0.25 + activeContexts * 0.10, 0.2, 0.95);
  const sybilRisk = clamp(1 - sybilResVal, 0.03, 0.95);

  const axisVals = [idVal, provVal, behVal, econVal, vouchVal, creationVal, sybilResVal];
  const axisSum = axisVals.reduce((a, b) => a + b, 0) || 1;
  let shannon = 0;
  for (const v of axisVals) {
    const p = v / axisSum;
    if (p > 0) shannon -= p * Math.log(p);
  }
  const diversityIndex = Number(clamp(shannon / Math.log(7)).toFixed(4));

  const nextVector = {
    identity: updateAxisKinematics(prev?.identity, idVal, idConf, nowSec),
    provenance: updateAxisKinematics(prev?.provenance, provVal, provConf, nowSec),
    behavioral: updateAxisKinematics(prev?.behavioral, behVal, behConf, nowSec),
    economic: updateAxisKinematics(prev?.economic, econVal, econConf, nowSec),
    vouch: updateAxisKinematics(prev?.vouch, vouchVal, vouchConf, nowSec),
    creation: updateAxisKinematics(prev?.creation, creationVal, creationConf, nowSec),
    sybil: updateAxisKinematics(prev?.sybil, sybilResVal, sybilResConf, nowSec),
    creationScore: Number(creationVal.toFixed(4)),
    sybilRisk: Number(sybilRisk.toFixed(4)),
    diversityIndex,
    updatedAt: new Date(nowSec * 1000),
  };

  if (!prev) {
    const [inserted] = await db
      .insert(trustVectors)
      .values({ entityId, ...nextVector })
      .returning()
      .run();
    return inserted;
  }

  const [updated] = await db
    .update(trustVectors)
    .set(nextVector)
    .where(eq(trustVectors.entityId, entityId))
    .returning()
    .run();

  return updated;
}
