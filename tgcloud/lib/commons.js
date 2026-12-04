// tgcloud/lib/commons.js
// Trust Commons: Open Schema Registry, Dispute Layer, and Quadratic Diversity Governance

import { db } from 'sdk';
import { eq, and } from 'sdk/db';
import {
  attestations,
  disputes,
  governanceVotes,
  schemaRegistry,
  trustVectors,
} from '../schema.js';
import { detectManufactureRiskXai } from './xai.js';
import { recomputeTrustVector } from './vector.js';

/**
 * Registers a W3C VC JSON-LD schema openly (permissionless Trust Commons registry).
 */
export async function registerCredentialSchema({
  schemaKey,
  issuerEntityId,
  jsonLdContext,
  version = '1.0.0',
}) {
  const cleanKey = String(schemaKey || '').trim().toLowerCase();
  if (!/^[a-z0-9_.-]{3,64}$/.test(cleanKey)) {
    throw new Error('schemaKey must be 3-64 alphanumeric/._- characters');
  }
  const existing = await db
    .select()
    .from(schemaRegistry)
    .where(eq(schemaRegistry.schemaKey, cleanKey))
    .get();
  if (existing) {
    throw new Error(`Schema "${cleanKey}" already registered`);
  }

  const [created] = await db
    .insert(schemaRegistry)
    .values({
      schemaKey: cleanKey,
      issuerEntityId,
      jsonLdContext,
      version,
    })
    .returning()
    .run();
  return created;
}

/**
 * Contests an attestation, escalating it to a stake-weighted jury with a Pure XAI risk trace.
 */
export async function openAttestationDispute({ attestationId, challengerEntityId, reason }) {
  const att = await db
    .select()
    .from(attestations)
    .where(eq(attestations.id, Number(attestationId)))
    .get();
  if (!att) throw new Error('Attestation not found');
  if (att.status === 'slashed') throw new Error('Attestation is already slashed');

  const attesterVector = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, att.attesterEntityId))
    .get();

  const peerAtts = await db
    .select()
    .from(attestations)
    .where(eq(attestations.targetEntityId, att.targetEntityId))
    .all();

  const xaiAudit = detectManufactureRiskXai({
    contextRef: att.contextRef,
    attesterVector,
    existingTargetAttestations: peerAtts.filter((a) => a.id !== att.id),
  });

  await db
    .update(attestations)
    .set({ status: 'contested' })
    .where(eq(attestations.id, att.id))
    .run();

  const [dispute] = await db
    .insert(disputes)
    .values({
      attestationId: att.id,
      challengerEntityId,
      reason: String(reason || 'Contested attestation').slice(0, 500),
      xaiManufactureRisk: xaiAudit.manufactureRisk,
      xaiTrace: xaiAudit.explanation,
      status: 'open',
      upholdWeight: 0,
      slashWeight: 0,
    })
    .returning()
    .run();

  return dispute;
}

/**
 * Casts a Quadratic Governance vote weighted by Trust State Vector diversity.
 * Prevents any single whale from capturing the protocol.
 */
export async function castQuadraticVote({ disputeId, voterEntityId, decision }) {
  if (decision !== 'uphold' && decision !== 'slash') {
    throw new Error('Decision must be "uphold" or "slash"');
  }

  const dispute = await db
    .select()
    .from(disputes)
    .where(eq(disputes.id, Number(disputeId)))
    .get();
  if (!dispute) throw new Error('Dispute not found');
  if (dispute.status !== 'open') throw new Error(`Dispute is already ${dispute.status}`);

  const voterVec = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, voterEntityId))
    .get();
  if (!voterVec) throw new Error('Voter has no Trust State Vector');

  // Quadratic diversity-weighted voting power
  const rawStrength =
    (voterVec.diversityIndex || 0.1) *
    (voterVec.identity?.value || 0.5) *
    (1 - (voterVec.sybilRisk || 0.5));
  const quadraticWeight = Number(Math.sqrt(Math.max(0.01, rawStrength)).toFixed(4));

  const existingVote = await db
    .select()
    .from(governanceVotes)
    .where(
      and(
        eq(governanceVotes.disputeId, dispute.id),
        eq(governanceVotes.voterEntityId, voterEntityId)
      )
    )
    .get();
  if (existingVote) throw new Error('Entity has already voted on this dispute');

  await db
    .insert(governanceVotes)
    .values({
      disputeId: dispute.id,
      voterEntityId,
      decision,
      quadraticWeight,
    })
    .run();

  const nextUphold =
    dispute.upholdWeight + (decision === 'uphold' ? quadraticWeight : 0);
  const nextSlash =
    dispute.slashWeight + (decision === 'slash' ? quadraticWeight : 0);

  let nextStatus = 'open';
  const totalWeight = nextUphold + nextSlash;
  if (totalWeight >= 1.5) {
    nextStatus = nextSlash > nextUphold ? 'slashed' : 'upheld';
  }

  const [updatedDispute] = await db
    .update(disputes)
    .set({
      upholdWeight: Number(nextUphold.toFixed(4)),
      slashWeight: Number(nextSlash.toFixed(4)),
      status: nextStatus,
    })
    .where(eq(disputes.id, dispute.id))
    .returning()
    .run();

  if (nextStatus !== 'open') {
    const att = await db
      .select()
      .from(attestations)
      .where(eq(attestations.id, dispute.attestationId))
      .get();
    if (att) {
      await db
        .update(attestations)
        .set({
          status: nextStatus === 'slashed' ? 'slashed' : 'active',
          slashed: nextStatus === 'slashed',
        })
        .where(eq(attestations.id, att.id))
        .run();
      await recomputeTrustVector(att.targetEntityId);
    }
  }

  return { dispute: updatedDispute, quadraticWeight };
}
