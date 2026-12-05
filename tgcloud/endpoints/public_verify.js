import { api, db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import {
  attestations,
  creationNodes,
  entities,
  issuerKeyRegistry,
  trustVectors,
} from '../schema.js';
import { resolveAnyTelegramEntity } from '../lib/resolver.js';
import { recomputeTrustVector } from '../lib/vector.js';
import { getPortfolioForEntity } from '../lib/portfolio.js';
import { issueVerifiableCredential, renderProofPackSvg, verifySdJwtPresentation } from '../lib/vc.js';
import { COSMETIC_TIERS, calculateUserLevel } from '../lib/cosmetics.js';

export default async function (input = {}) {
  const query = String(input.query || input.telegramId || '').trim();
  if (!query) {
    throw new EndpointError('Provide a Telegram ID or @username to verify', { code: 'BAD_INPUT' });
  }

  const resolved = await resolveAnyTelegramEntity(query);
  if (!resolved?.entity) {
    throw new EndpointError('Passport subject not found', { code: 'NOT_FOUND' });
  }

  const target = resolved.entity;
  if (target.isBanned) {
    throw new EndpointError('This passport has been suspended', { code: 'FORBIDDEN' });
  }

  const vector = await recomputeTrustVector(target.id);
  const [nodes, portfolio, incomingAtts] = await Promise.all([
    db.select().from(creationNodes).where(eq(creationNodes.entityId, target.id)).all(),
    getPortfolioForEntity(target.id),
    db.select().from(attestations).where(eq(attestations.targetEntityId, target.id)).all(),
  ]);

  const verifiedNodes = nodes.filter((n) => n.verified).map((n) => ({
    anchorType: n.anchorType,
    anchorValue: n.anchorValue,
    title: n.title,
    proofHash: n.proofHash,
    url: n.metadata?.url || null,
  }));

  const verifiedAssets = portfolio.filter((p) => p.link.verified).map((p) => ({
    relationType: p.link.relationType,
    proofMethod: p.link.proofMethod,
    username: p.target.username || null,
    displayName: p.target.displayName || null,
  }));

  // Unified Identity Binding Merkle Tree over all verified external anchors AND linked Telegram assets
  const unifiedEvidence = [
    ...verifiedNodes.map((n) => ({ kind: 'external_anchor', type: n.anchorType, value: n.anchorValue, proofHash: n.proofHash })),
    ...verifiedAssets.map((a) => ({ kind: 'telegram_asset', type: a.relationType, username: a.username, proofMethod: a.proofMethod })),
  ];

  const vc = await issueVerifiableCredential({
    entity: target,
    vector,
    credentialType: 'passport',
    evidenceItems: unifiedEvidence,
  });

  const regRow = await db
    .select()
    .from(issuerKeyRegistry)
    .where(eq(issuerKeyRegistry.keyId, vc.keyId))
    .get();

  const verification = await verifySdJwtPresentation(vc.sdJwt, null, regRow || null);

  let botUsername = 'VerifyMeTrustOSBot';
  try {
    const me = await api.getMe();
    if (me?.username) botUsername = me.username;
  } catch {}

  const tier = COSMETIC_TIERS[target.cosmeticTier] || COSMETIC_TIERS.standard;
  const verifiedBadges = [
    ...verifiedNodes.map((n) => n.title),
    ...verifiedAssets.map((a) => (a.username ? `@${a.username}` : a.displayName)),
  ];

  const proofPackSvg = await renderProofPackSvg({
    entity: target,
    vector,
    merkleRoot: vc.merkleRoot,
    botUsername,
    verifiedBadges,
    sdJwt: vc.sdJwt,
  });

  return {
    verified: verification.valid,
    algorithm: vc.algorithm,
    keyId: vc.keyId,
    merkleRoot: vc.merkleRoot,
    pqcRoot: vc.pqcCommitment.pqcRoot,
    sdJwt: vc.sdJwt,
    subject: {
      did: `did:telegram:${target.entityType}:${target.telegramId}`,
      telegramId: target.telegramId,
      username: target.username || null,
      displayName: target.displayName || null,
      continuityState: target.continuityState,
      level: calculateUserLevel(target.famePoints),
      famePoints: target.famePoints || 0,
      tier: tier.title,
    },
    vector,
    verifiedNodes,
    verifiedAssets,
    activeVouchesCount: incomingAtts.filter((a) => a.status === 'active' && !a.slashed && a.polarity === 'positive').length,
    proofPackSvg,
  };
}
