import { db, EndpointError } from 'sdk';
import { eq, desc } from 'sdk/db';
import { attestations, disputes, entities, schemaRegistry } from '../schema.js';
import { ensureEntityAndVector } from '../lib/vector.js';
import {
  castQuadraticVote,
  openAttestationDispute,
  registerCredentialSchema,
} from '../lib/commons.js';

export default async function (input = {}, ctx = {}) {
  const tgUser = ctx?.initData?.user;
  if (!tgUser?.id) {
    throw new EndpointError('Unauthorized', { code: 'UNAUTHORIZED' });
  }

  const { entity } = await ensureEntityAndVector({
    telegramId: tgUser.id,
    entityType: 'user',
    username: tgUser.username || null,
    displayName: [tgUser.first_name, tgUser.last_name].filter(Boolean).join(' '),
  });

  const action = input?.action || 'list';

  if (action === 'open_dispute') {
    const attestationId = Number(input.attestationId);
    if (!Number.isSafeInteger(attestationId) || attestationId < 1) {
      throw new EndpointError('Valid attestationId is required', { code: 'BAD_INPUT' });
    }
    try {
      const dispute = await openAttestationDispute({
        attestationId,
        challengerEntityId: entity.id,
        reason: input.reason || 'Contested attestation',
      });
      return { ok: true, dispute };
    } catch (err) {
      throw new EndpointError(err.message, { code: 'DISPUTE_FAILED' });
    }
  }

  if (action === 'vote') {
    const disputeId = Number(input.disputeId);
    const decision = String(input.decision || '').toLowerCase();
    if (!Number.isSafeInteger(disputeId) || disputeId < 1) {
      throw new EndpointError('Valid disputeId is required', { code: 'BAD_INPUT' });
    }
    try {
      const result = await castQuadraticVote({
        disputeId,
        voterEntityId: entity.id,
        decision,
      });
      return { ok: true, ...result };
    } catch (err) {
      throw new EndpointError(err.message, { code: 'VOTE_FAILED' });
    }
  }

  if (action === 'register_schema') {
    if (!input.schemaKey || !input.jsonLdContext) {
      throw new EndpointError('schemaKey and jsonLdContext are required', { code: 'BAD_INPUT' });
    }
    try {
      const schema = await registerCredentialSchema({
        schemaKey: input.schemaKey,
        issuerEntityId: entity.id,
        jsonLdContext: input.jsonLdContext,
        version: input.version || '1.0.0',
      });
      return { ok: true, schema };
    } catch (err) {
      throw new EndpointError(err.message, { code: 'SCHEMA_REGISTER_FAILED' });
    }
  }

  const [openDisputes, schemas, recentAttestations] = await Promise.all([
    db.select().from(disputes).orderBy(desc(disputes.createdAt)).limit(20).all(),
    db.select().from(schemaRegistry).orderBy(desc(schemaRegistry.createdAt)).limit(20).all(),
    db.select().from(attestations).orderBy(desc(attestations.createdAt)).limit(20).all(),
  ]);

  const enrichedDisputes = [];
  for (const d of openDisputes) {
    const att = await db
      .select()
      .from(attestations)
      .where(eq(attestations.id, d.attestationId))
      .get();
    const target = att
      ? await db.select().from(entities).where(eq(entities.id, att.targetEntityId)).get()
      : null;
    enrichedDisputes.push({
      ...d,
      attestation: att || null,
      targetLabel: target?.username ? `@${target.username}` : target?.displayName || `Entity #${att?.targetEntityId || '?'}`,
    });
  }

  return {
    disputes: enrichedDisputes,
    schemas,
    recentAttestations,
  };
}
