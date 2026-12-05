import { api, db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import {
  entities,
  trustVectors,
  creationNodes,
  credentials,
  issuerKeyRegistry,
} from '../schema.js';
import {
  verifyTelegramInitDataForIssuance,
  canonicalJson,
  bytesToBase64Url,
} from '../lib/ed25519.js';
import { recomputeTrustVector } from '../lib/vector.js';
import { getRuntimeIssuerKeySet } from '../lib/issuer_keys.js';
import { signPqcMessage } from '../lib/pqc.js';
import { issueVerifiableCredential } from '../lib/vc.js';

const ISSUER_ID = 'did:web:trustkey.tgcloud.ai';

async function ensureActiveRegistryEntry(keySet) {
  const existing = await db
    .select()
    .from(issuerKeyRegistry)
    .where(eq(issuerKeyRegistry.keyId, keySet.keyId))
    .get();

  if (!existing) {
    await db
      .insert(issuerKeyRegistry)
      .values({
        id: `reg_${keySet.keyId}`,
        issuerDid: ISSUER_ID,
        keyId: keySet.keyId,
        algorithm: keySet.algorithm,
        ed25519PublicKey: keySet.ed25519PublicKeySpki,
        mlDsa65PublicKey: keySet.mlDsa65PublicKeyBase64Url,
        status: 'active',
        activatedAt: new Date(),
      })
      .run();
  }
}

export default async function (input = {}, ctx = {}) {
  const bot = await api.getMe();
  if (!Number.isSafeInteger(Number(bot?.id)) || Number(bot.id) <= 0) {
    throw new EndpointError('Unable to establish issuer bot identity', {
      code: 'ISSUER_CONFIGURATION_ERROR',
    });
  }

  const keySet = await getRuntimeIssuerKeySet(`${ISSUER_ID}:${bot.id}`);
  await ensureActiveRegistryEntry(keySet);

  const action = input?.action || 'issue';

  if (action === 'keys') {
    return {
      ok: true,
      keys: [
        {
          keyId: keySet.keyId,
          algorithm: 'ML-DSA-65',
          hybridAlgorithm: keySet.algorithm,
          standard: 'FIPS 204',
          publicKey: keySet.mlDsa65PublicKeyBase64Url,
          ed25519PublicKey: keySet.ed25519PublicKeySpki,
        },
      ],
    };
  }

  const rawInitData = input?.rawInitData;
  let telegramUserId = null;

  if (typeof rawInitData === 'string' && rawInitData.length >= 20 && rawInitData.length <= 16384) {
    const authentication = await verifyTelegramInitDataForIssuance(
      rawInitData,
      String(bot.id)
    );

    if (!authentication?.ok) {
      const reason = authentication?.error || 'UNKNOWN_AUTHENTICATION_ERROR';
      const messages = {
        MISSING_INIT_DATA: 'Telegram initialization data is missing',
        MISSING_BOT_ID: 'Telegram bot identity is unavailable',
        MISSING_ED25519_SIGNATURE: 'Telegram signature is missing',
        INVALID_AUTH_DATE: 'Telegram authentication date is invalid',
        AUTH_DATE_IN_FUTURE: 'Telegram authentication date is in the future',
        INIT_DATA_EXPIRED: 'Telegram session expired. Reopen the Mini App.',
        SIGNATURE_INVALID: 'Telegram signature verification failed',
        VERIFICATION_ERROR: 'Telegram signature verification encountered an error',
      };
      throw new EndpointError(messages[reason] || 'Telegram authentication failed', {
        code: reason,
      });
    }

    telegramUserId = Number(authentication.user?.id);
  } else if (ctx?.initData?.user?.id) {
    telegramUserId = Number(ctx.initData.user.id);
  } else {
    throw new EndpointError('Invalid Telegram initialization data', {
      code: 'BAD_INPUT',
    });
  }

  if (!Number.isSafeInteger(telegramUserId) || telegramUserId <= 0) {
    throw new EndpointError('Invalid authenticated Telegram identity', {
      code: 'INVALID_TELEGRAM_IDENTITY',
    });
  }

  const entity = await db
    .select()
    .from(entities)
    .where(eq(entities.telegramId, telegramUserId))
    .get();

  if (!entity || entity.entityType !== 'user') {
    throw new EndpointError('TrustKey user profile not found', {
      code: 'NOT_FOUND',
    });
  }

  if (entity.isBanned) {
    throw new EndpointError('This account is not eligible for credentials', {
      code: 'FORBIDDEN',
    });
  }

  await recomputeTrustVector(entity.id);

  const vector = await db
    .select()
    .from(trustVectors)
    .where(eq(trustVectors.entityId, entity.id))
    .get();

  if (!vector) {
    throw new EndpointError('Trust vector is unavailable', {
      code: 'NOT_FOUND',
    });
  }

  const nodes = await db
    .select()
    .from(creationNodes)
    .where(eq(creationNodes.entityId, entity.id))
    .all();

  const evidenceItems = nodes
    .filter((node) => node.verified === true)
    .map((node) => ({
      nodeId: node.id,
      anchorType: node.anchorType,
      proofHash: node.proofHash,
    }))
    .sort((a, b) => a.nodeId - b.nodeId);

  const vc = await issueVerifiableCredential({
    entity,
    vector,
    credentialType: 'vector',
    evidenceItems,
    issuerKeySet: keySet,
  });

  const payload = {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://trustkey.tgcloud.ai/contexts/v1',
    ],
    type: ['VerifiableCredential', 'TrustKeyTrustProfile'],
    issuer: { id: ISSUER_ID },
    validFrom: vc.vcPayload.validFrom,
    validUntil: vc.vcPayload.validUntil,
    credentialSubject: {
      id: `did:telegram:user:${telegramUserId}`,
      entityType: entity.entityType,
      username: entity.username || null,
      displayName: entity.displayName || null,
      continuityState: entity.continuityState,
      trustProfile: {
        identity: vector.identity,
        provenance: vector.provenance,
        behavioral: vector.behavioral,
        economic: vector.economic,
        vouch: vector.vouch,
        creation: vector.creation,
        sybil: vector.sybil,
        creationScore: Number(vector.creationScore) || 0,
        sybilRisk: Number(vector.sybilRisk) || 0,
        diversityIndex: Number(vector.diversityIndex) || 0,
      },
      evidence: {
        merkleRoot: vc.merkleRoot,
        pqcRoot: vc.pqcCommitment.pqcRoot,
        verifiedArtifactCount: evidenceItems.length,
        hashAlgorithm: 'SHA-256',
      },
    },
  };

  const canonicalPayload = canonicalJson(payload);
  const mlDsaSignature = signPqcMessage(canonicalPayload, keySet.mlDsa65SecretKey);

  await db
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
    .run();

  return {
    ok: true,
    telegramUserId,
    algorithm: 'ML-DSA-65',
    standard: 'FIPS 204',
    keyId: keySet.keyId,
    publicKey: keySet.mlDsa65PublicKeyBase64Url,
    ed25519PublicKey: keySet.ed25519PublicKeySpki,
    payload,
    signature: bytesToBase64Url(mlDsaSignature),
    sdJwt: vc.sdJwt,
    merkleRoot: vc.merkleRoot,
  };
}
