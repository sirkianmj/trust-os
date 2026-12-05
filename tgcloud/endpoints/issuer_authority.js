import { api, db, EndpointError } from 'sdk';
import { eq } from 'sdk/db';
import { entities, trustVectors, creationNodes } from '../schema.js';
import {
  verifyTelegramInitDataForIssuance,
  buildMerkleTree,
} from '../lib/ed25519.js';
import { recomputeTrustVector } from '../lib/vector.js';

const ISSUER_ID = 'did:web:trustkey.tgcloud.ai';
const CREDENTIAL_LIFETIME_SECONDS = 90 * 24 * 60 * 60;

function safeNumber(value, fallback = 0) {
  const number = Number(value);
  return Number.isFinite(number) ? number : fallback;
}

export default async function (input = {}) {
  const rawInitData = input?.rawInitData;

  if (
    typeof rawInitData !== 'string' ||
    rawInitData.length < 20 ||
    rawInitData.length > 16384
  ) {
    throw new EndpointError('Invalid Telegram initialization data', {
      code: 'BAD_INPUT',
    });
  }

  const bot = await api.getMe();

  if (!Number.isSafeInteger(Number(bot?.id)) || Number(bot.id) <= 0) {
    throw new EndpointError('Unable to establish issuer bot identity', {
      code: 'ISSUER_CONFIGURATION_ERROR',
    });
  }

  const authentication = await verifyTelegramInitDataForIssuance(
    rawInitData,
    String(bot.id)
  );

  if (!authentication?.ok) {
    const reason = authentication?.error || 'UNKNOWN_AUTHENTICATION_ERROR';

    console.error('[TrustKey Telegram authentication failure]', {
      reason,
            authDate: authentication?.authDate || null,
      serverTime: authentication?.nowSec || null,
    });

    const messages = {
      MISSING_INIT_DATA: 'Telegram initialization data is missing',
      MISSING_BOT_ID: 'Telegram bot identity is unavailable',
      MISSING_ED25519_SIGNATURE: 'Telegram signature is missing',
      INVALID_AUTH_DATE: 'Telegram authentication date is invalid',
      AUTH_DATE_IN_FUTURE: 'Telegram authentication date is in the future',
      INIT_DATA_EXPIRED: 'Telegram session expired. Reopen the Mini App.',
      SIGNATURE_INVALID: 'Telegram signature verification failed',
      VERIFICATION_ERROR: `Telegram signature verification encountered an error`,
    };

    throw new EndpointError(
      messages[reason] || 'Telegram authentication failed',
      { code: reason }
    );
  }

  if (!authentication.user?.id) {
    throw new EndpointError('Authenticated Telegram user is missing', {
      code: 'INVALID_TELEGRAM_IDENTITY',
    });
  }

  const telegramUserId = Number(authentication.user.id);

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

  if (evidenceItems.length === 0) {
    throw new EndpointError(
      'At least one verified creation artifact is required',
      { code: 'INSUFFICIENT_VERIFIED_EVIDENCE' }
    );
  }

  const merkleTree = await buildMerkleTree(evidenceItems);

  if (
    !merkleTree ||
    typeof merkleTree.root !== 'string' ||
    !merkleTree.root
  ) {
    throw new EndpointError('Evidence Merkle tree construction failed', {
      code: 'EVIDENCE_INTEGRITY_ERROR',
    });
  }

  const now = Math.floor(Date.now() / 1000);
  const issuedAt = new Date(now * 1000).toISOString();
  const expiresAt = new Date(
    (now + CREDENTIAL_LIFETIME_SECONDS) * 1000
  ).toISOString();

  const credentialPayload = {
    '@context': [
      'https://www.w3.org/ns/credentials/v2',
      'https://trustkey.tgcloud.ai/contexts/v1',
    ],
    type: ['VerifiableCredential', 'TrustKeyTrustProfile'],
    issuer: { id: ISSUER_ID },
    validFrom: issuedAt,
    validUntil: expiresAt,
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
        creationScore: safeNumber(vector.creationScore),
        sybilRisk: safeNumber(vector.sybilRisk),
        diversityIndex: safeNumber(vector.diversityIndex),
      },
      evidence: {
        merkleRoot: merkleTree.root,
        verifiedArtifactCount: evidenceItems.length,
        hashAlgorithm: 'SHA-256',
      },
    },
  };

  return {
    ok: true,
    telegramUserId,
    credentialPayload,
  };
}
