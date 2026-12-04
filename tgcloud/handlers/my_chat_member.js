// tgcloud/handlers/my_chat_member.js
// Auto-verify Channel / Group ownership the second you add @VerifyMeTrustOSBot as Administrator

import { api, db } from 'sdk';
import { eq, and } from 'sdk/db';
import { entities, linkedAccounts } from '../schema.js';
import { ensureEntityAndVector, recomputeTrustVector } from '../lib/vector.js';

export default async function (update) {
  const chat = update?.chat;
  const from = update?.from;
  const newMember = update?.new_chat_member;
  if (!chat || !from || !newMember) return;

  const isAdmin =
    newMember.status === 'administrator' || newMember.status === 'creator';
  if (!isAdmin) return;

  const chatType = chat.type === 'channel' ? 'channel' : 'group';
  const relationType = chatType === 'channel' ? 'owned_channel' : 'owned_group';

  // Ensure owner entity exists
  const { entity: ownerEntity } = await ensureEntityAndVector({
    telegramId: from.id,
    entityType: 'user',
    username: from.username || null,
    displayName: [from.first_name, from.last_name].filter(Boolean).join(' '),
  });

  // Ensure channel/group entity exists
  const { entity: targetEntity } = await ensureEntityAndVector({
    telegramId: chat.id,
    entityType: chatType,
    username: chat.username || null,
    displayName: chat.title || `Chat ${chat.id}`,
  });

  // Check if someone else had a pending claim; real admin overrides it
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

  if (!existing) {
    await db
      .insert(linkedAccounts)
      .values({
        ownerEntityId: ownerEntity.id,
        targetEntityId: targetEntity.id,
        relationType,
        proofMethod: 'bot_admin_auto',
        verified: true,
        challengeCode: `admin_auto_${chat.id}`,
      })
      .run();
  } else {
    await db
      .update(linkedAccounts)
      .set({
        verified: true,
        proofMethod: 'bot_admin_auto',
      })
      .where(eq(linkedAccounts.id, existing.id))
      .run();
  }

  await recomputeTrustVector(ownerEntity.id);
  await recomputeTrustVector(targetEntity.id);

  // Send a confirmation to the owner in their private chat
  try {
    const channelName = chat.username ? `@${chat.username}` : (chat.title || 'Channel');
    await api.sendMessage({
      chat_id: from.id,
      parse_mode: 'HTML',
      text:
        `✅ <b>Ownership Verified!</b>\n` +
        `You added me as administrator in <b>${channelName}</b>.\n` +
        `This ${chatType} is now linked to your TrustKey profile.`,
    });
  } catch {
    // Owner hasn't started private chat with bot yet; record is still saved in DB
  }
}
