// tgcloud/endpoints/resolve.js
// Cross-Protocol Trust Resolver: W3C VC 2.0 + SD-JWT + Ed25519 + Forwardable Text Certificate

import { api, db, EndpointError } from 'sdk';
import { eq, desc } from 'sdk/db';
import { creationNodes, credentials, entities, trustVectors } from '../schema.js';
import { ensureEntityAndVector, recomputeTrustVector } from '../lib/vector.js';
import {
  buildSelectivePresentation,
  issueVerifiableCredential,
  verifySdJwtPresentation,
} from '../lib/vc.js';
import { verifyTelegramInitData } from '../lib/ed25519.js';
import { computeEconomicRouting } from '../lib/stars.js';
import { buildForwardableCertificateHtml } from '../lib/certificate.js';

export default async function (input = {}, ctx = {}) {
  const action = input?.action || 'issue';

  if (action === 'verify') {
    if (input.presentation) {
      return verifySdJwtPresentation(input.presentation);
    }
    if (input.rawInitData && input.botId) {
      return verifyTelegramInitData(input.rawInitData, String(input.botId));
    }
    throw new EndpointError('Provide presentation or (rawInitData + botId)', { code: 'BAD_INPUT' });
  }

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

  if (action === 'certificate') {
const requestedTelegramId =
      input.telegramId == null ? Number(tgUser.id) : Number(input.telegramId);

    if (
      !Number.isSafeInteger(requestedTelegramId) ||
      requestedTelegramId <= 0 ||
      requestedTelegramId !== Number(tgUser.id)
    ) {
      throw new Error('FORBIDDEN: credential issuance is restricted to the authenticated user.');
    }

    const targetTelegramId = requestedTelegramId;
    const targetEntity =
      (await db.select().from(entities).where(eq(entities.telegramId, targetTelegramId)).get()) ||
      entity;
    const vector = await recomputeTrustVector(targetEntity.id);
    const routing = computeEconomicRouting({ entity: targetEntity, vector });
    const nodes = await db
      .select()
      .from(creationNodes)
      .where(eq(creationNodes.entityId, targetEntity.id))
      .all();
    let botUsername = 'VerifyMeTrustOSBot';
    try {
      const me = await api.getMe();
      if (me?.username) botUsername = me.username;
    } catch {}
    return {
      certificateHtml: buildForwardableCertificateHtml({
        entity: targetEntity,
        vector,
        routing,
        creationNodes: nodes,
        botUsername,
      }),
    };
  }

  if (action === 'present') {
    throw new EndpointError(
      'Credential presentation is disabled until issuer signatures are implemented.',
      { code: 'ISSUER_SIGNING_NOT_IMPLEMENTED' }
    );

    const revealKeys =
      Array.isArray(input.revealKeys) && input.revealKeys.length > 0
        ? input.revealKeys
        : ['predicate:creation_gte_0_5', 'predicate:continuity_continuous'];

    let latestCred = await db
      .select()
      .from(credentials)
      .where(eq(credentials.entityId, entity.id))
      .orderBy(desc(credentials.issuedAt))
      .limit(1)
      .get();

    if (!latestCred) {
      const vector = await recomputeTrustVector(entity.id);
      const nodes = await db
        .select()
        .from(creationNodes)
        .where(eq(creationNodes.entityId, entity.id))
        .all();
      const vc = await issueVerifiableCredential({
        entity,
        vector,
        credentialType: 'vector',
        evidenceItems: nodes.map((n) => ({ kind: 'creation_node', proofHash: n.proofHash })),
      });
      const [inserted] = await db
        .insert(credentials)
        .values({
          entityId: entity.id,
          credentialType: 'vector',
          payload: vc.vcPayload,
          sdJwt: vc.sdJwt,
          merkleRoot: vc.merkleRoot,
          issuedAt: vc.issuedAt,
          expiresAt: vc.expiresAt,
        })
        .returning()
        .run();
      latestCred = inserted;
    }

    const presentation = buildSelectivePresentation(latestCred.sdJwt, revealKeys);
    const verifiedPreview = await verifySdJwtPresentation(presentation);

    return {
      revealKeys,
      merkleRoot: latestCred.merkleRoot,
      presentation,
      verifiedPreview,
    };
  }

const requestedTelegramId =
      input.telegramId == null ? Number(tgUser.id) : Number(input.telegramId);

    if (
      !Number.isSafeInteger(requestedTelegramId) ||
      requestedTelegramId <= 0 ||
      requestedTelegramId !== Number(tgUser.id)
    ) {
      throw new Error('FORBIDDEN: credential issuance is restricted to the authenticated user.');
    }

    const targetTelegramId = requestedTelegramId;
  const targetEntity = await db
    .select()
    .from(entities)
    .where(eq(entities.telegramId, targetTelegramId))
    .get();
  if (!targetEntity) {
    throw new EndpointError('Entity not found', { code: 'NOT_FOUND' });
  }

  const vector = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, targetEntity.id))
    .get();
  const nodes = await db
    .select()
    .from(creationNodes)
    .where(eq(creationNodes.entityId, targetEntity.id))
    .all();

  const vc = await issueVerifiableCredential({
    entity: targetEntity,
    vector,
    credentialType: 'vector',
    evidenceItems: nodes.map((n) => ({
      kind: 'creation_node',
      type: n.anchorType,
      proofHash: n.proofHash,
    })),
  });

  await db
    .insert(credentials)
    .values({
      entityId: targetEntity.id,
      credentialType: 'vector',
      payload: vc.vcPayload,
      sdJwt: vc.sdJwt,
      merkleRoot: vc.merkleRoot,
      issuedAt: vc.issuedAt,
      expiresAt: vc.expiresAt,
    })
    .run();

  return {
    vcPayload: vc.vcPayload,
    sdJwt: vc.sdJwt,
    merkleRoot: vc.merkleRoot,
    disclosableKeys: vc.disclosures.map((d) => d.key),
  };
}
