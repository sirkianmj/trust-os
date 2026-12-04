// tgcloud/handlers/channel_post.js
// Adversarial Continuity Mesh for Telegram Channels

import { ensureEntityAndVector, recomputeTrustVector } from '../lib/vector.js';
import { observeEntityBehavior } from '../lib/continuity.js';

export default async function (post) {
  const chat = post?.chat;
  if (!chat) return;

  const { entity } = await ensureEntityAndVector({
    telegramId: chat.id,
    entityType: 'channel',
    username: chat.username || null,
    displayName: chat.title || `Channel ${chat.id}`,
  });

  const text = (post.text || post.caption || '').trim();
  if (!text) return;

  const continuity = await observeEntityBehavior({
    entityId: entity.id,
    text,
    groupId: chat.id,
    isReply: false,
    isForward: Boolean(post.forward_origin || post.forward_date),
    timestampSec: post.date || Math.floor(Date.now() / 1000),
  });

  await recomputeTrustVector(entity.id);

  return {
    channelId: chat.id,
    state: continuity.state,
    similarity: continuity.similarity,
  };
}
