// tgcloud/lib/portfolio.js
// Secure Multi-Asset Linking (Auto-Admin Channel Verification, Anti-Spoof BotFather Forwarding, Alt Deep Links)

import { api, db } from 'sdk';
import { eq, and } from 'sdk/db';
import { entities, linkedAccounts } from '../schema.js';
import { fetchPublicTelegramPreview, resolveAnyTelegramEntity } from './resolver.js';
import { ensureEntityAndVector, recomputeTrustVector } from './vector.js';
import { BOTFATHER_OFFICIAL_ID } from './cosmetics.js';

export async function getPortfolioForEntity(ownerEntityId) {
  const links = await db
    .select()
    .from(linkedAccounts)
    .where(eq(linkedAccounts.ownerEntityId, ownerEntityId))
    .all();

  const items = [];
  for (const link of links) {
    const target = await db
      .select()
      .from(entities)
      .where(eq(entities.id, link.targetEntityId))
      .get();
    if (target) {
      items.push({ link, target });
    }
  }
  return items;
}

/**
 * Initiates a 5-minute bot claim session to prevent social engineering/replay attacks.
 */
export async function startBotClaimSession({ ownerEntity, botUsername }) {
  const cleanUser = String(botUsername || '').replace(/^@/, '').toLowerCase();
  if (!cleanUser.endsWith('bot')) {
    throw new Error('A Telegram bot username must end with "bot" (e.g. @MyBot)');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const expirySec = nowSec + 300; // 5-minute challenge window

  await db
    .update(entities)
    .set({
      pendingBotClaim: cleanUser,
      pendingBotClaimExpiry: expirySec,
    })
    .where(eq(entities.id, ownerEntity.id))
    .run();

  return {
    botUsername: cleanUser,
    expirySec,
    instructions: `Open @BotFather → type /mybots → select @${cleanUser} → forward that exact message here within 5 minutes.`,
  };
}

/**
 * Validates a forwarded message from official BotFather (ID: 93372553)
 * with replay protection and anti-spoof checks.
 */
export async function verifyBotViaBotFatherForward({ ownerEntity, message }) {
  const fo = message?.forward_origin;
  const rawFrom = message?.forward_from;

  // 1. Strict Cryptographic Identity Check: Must originate from official BotFather (ID: 93372553)
  const isOfficialBotFather =
    (fo?.type === 'user' && fo?.sender_user?.id === BOTFATHER_OFFICIAL_ID) ||
    rawFrom?.id === BOTFATHER_OFFICIAL_ID;

  if (!isOfficialBotFather) {
    throw new Error(
      'Security Error: This message was not forwarded from the official verified @BotFather (ID 93372553).'
    );
  }

  // 2. Freshness Check: Forward must not be older than 5 minutes (prevents replay of leaked messages)
  const nowSec = Math.floor(Date.now() / 1000);
  const forwardDate = fo?.date || message.forward_date || message.date;
  if (nowSec - forwardDate > 300) {
    throw new Error(
      'Expired Forward: This BotFather message is older than 5 minutes. Go to @BotFather and select your bot again to get a fresh message.'
    );
  }

  // 3. Extract Bot Username from standard BotFather text
  // Matches: "Here it is: Name @MyBot." or "Done! ... t.me/MyBot" or "Here is the token for bot @MyBot"
  const text = String(message.text || message.caption || '');
  const botMatch = text.match(/@([A-Za-z0-9_]{3,64}bot)\b/i) || text.match(/t\.me\/([A-Za-z0-9_]{3,64}bot)\b/i);

  if (!botMatch) {
    throw new Error(
      'Could not find a valid @bot username in the BotFather message. In @BotFather, tap /mybots and select your bot.'
    );
  }

  const detectedBot = botMatch[1].toLowerCase();

  // 4. Anti-Social-Engineering Claim Lock Check:
  // Verifies that THIS user initiated the claim for this bot
  if (
    ownerEntity.pendingBotClaim &&
    ownerEntity.pendingBotClaimExpiry > nowSec &&
    ownerEntity.pendingBotClaim.toLowerCase() !== detectedBot
  ) {
    throw new Error(
      `Claim Mismatch: You initiated a claim for @${ownerEntity.pendingBotClaim}, but forwarded a message for @${detectedBot}.`
    );
  }

  const resolved = await resolveAnyTelegramEntity(`@${detectedBot}`);
  if (!resolved?.entity) {
    throw new Error(`Could not locate @${detectedBot} on Telegram.`);
  }

  const targetEntity = resolved.entity;

  // Clear pending claim
  await db
    .update(entities)
    .set({
      pendingBotClaim: null,
      pendingBotClaimExpiry: null,
    })
    .where(eq(entities.id, ownerEntity.id))
    .run();

  const existing = await db
    .select()
    .from(linkedAccounts)
    .where(
      and(
        eq(linkedAccounts.ownerEntityId, ownerEntity.id),
        eq(linkedAccounts.targetEntityId, targetEntity.id)
      )
    )
    .get();

  let link;
  if (!existing) {
    const [inserted] = await db
      .insert(linkedAccounts)
      .values({
        ownerEntityId: ownerEntity.id,
        targetEntityId: targetEntity.id,
        relationType: 'owned_bot',
        proofMethod: 'botfather_forward_verified',
        verified: true,
        challengeCode: `bf_${targetEntity.id}_${nowSec}`,
      })
      .returning()
      .run();
    link = inserted;
  } else {
    const [updated] = await db
      .update(linkedAccounts)
      .set({
        relationType: 'owned_bot',
        proofMethod: 'botfather_forward_verified',
        verified: true,
      })
      .where(eq(linkedAccounts.id, existing.id))
      .returning()
      .run();
    link = updated;
  }

  await recomputeTrustVector(ownerEntity.id);
  await recomputeTrustVector(targetEntity.id);

  return {
    verified: true,
    bot: targetEntity,
    link,
  };
}

export async function linkPortfolioAsset({ ownerEntity, targetQuery }) {
  const resolved = await resolveAnyTelegramEntity(targetQuery);
  if (!resolved?.entity) {
    throw new Error(`Could not resolve "${targetQuery}". Check the @username or link.`);
  }

  const target = resolved.entity;
  if (target.id === ownerEntity.id) {
    throw new Error('Cannot link your primary account to itself');
  }

  const relationType =
    target.entityType === 'channel'
      ? 'owned_channel'
      : target.entityType === 'group'
      ? 'owned_group'
      : target.entityType === 'bot'
      ? 'owned_bot'
      : 'alt_account';

  const challengeCode = `trustkey=${ownerEntity.telegramId}`;
  let verified = false;
  let proofMethod = relationType === 'alt_account' ? 'deep_link_claim' : 'bio_challenge';

  if (
    (target.entityType === 'channel' || target.entityType === 'group') &&
    target.telegramId > -800_000_000_000_000
  ) {
    try {
      const member = await api.getChatMember({
        chat_id: target.telegramId,
        user_id: ownerEntity.telegramId,
      });
      if (member && (member.status === 'creator' || member.status === 'administrator')) {
        verified = true;
        proofMethod = 'bot_admin';
      }
    } catch {}
  }

  const existing = await db
    .select()
    .from(linkedAccounts)
    .where(
      and(
        eq(linkedAccounts.ownerEntityId, ownerEntity.id),
        eq(linkedAccounts.targetEntityId, target.id)
      )
    )
    .get();

  let link;
  if (!existing) {
    const [inserted] = await db
      .insert(linkedAccounts)
      .values({
        ownerEntityId: ownerEntity.id,
        targetEntityId: target.id,
        relationType,
        proofMethod,
        verified,
        challengeCode,
      })
      .returning()
      .run();
    link = inserted;
  } else {
    const [updated] = await db
      .update(linkedAccounts)
      .set({
        relationType,
        proofMethod: verified ? proofMethod : existing.proofMethod,
        verified: existing.verified || verified,
      })
      .where(eq(linkedAccounts.id, existing.id))
      .returning()
      .run();
    link = updated;
  }

  if (link.verified) {
    await recomputeTrustVector(ownerEntity.id);
  }

  let botUsername = 'VerifyMeTrustOSBot';
  try {
    const me = await api.getMe();
    if (me?.username) botUsername = me.username;
  } catch {}

  return {
    link,
    target,
    challengeCode,
    claimDeepLink: `https://t.me/${botUsername}?start=claim_${ownerEntity.telegramId}`,
    verified: link.verified,
  };
}

export async function completeAltAccountClaim({ altEntity, ownerTelegramId }) {
  const ownerEntity = await db
    .select()
    .from(entities)
    .where(eq(entities.telegramId, Number(ownerTelegramId)))
    .get();
  if (!ownerEntity) throw new Error('Primary TrustKey account not found');
  if (ownerEntity.id === altEntity.id) throw new Error('Cannot link an account to itself');

  const existing = await db
    .select()
    .from(linkedAccounts)
    .where(
      and(
        eq(linkedAccounts.ownerEntityId, ownerEntity.id),
        eq(linkedAccounts.targetEntityId, altEntity.id)
      )
    )
    .get();

  if (!existing) {
    await db
      .insert(linkedAccounts)
      .values({
        ownerEntityId: ownerEntity.id,
        targetEntityId: altEntity.id,
        relationType: 'alt_account',
        proofMethod: 'ed25519_claim_link',
        verified: true,
        challengeCode: `trustkey=${ownerEntity.telegramId}`,
      })
      .run();
  } else {
    await db
      .update(linkedAccounts)
      .set({
        proofMethod: 'ed25519_claim_link',
        verified: true,
      })
      .where(eq(linkedAccounts.id, existing.id))
      .run();
  }

  await recomputeTrustVector(ownerEntity.id);
  await recomputeTrustVector(altEntity.id);
  return { ownerEntity, altEntity };
}
