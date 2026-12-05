// tgcloud/lib/resolver.js
// Universal Telegram Entity Resolver (Bot API getChat + t.me/<user> + t.me/s/<user> + Privacy-Shielded fallback)

import { api, db, fetch } from 'sdk';
import { eq, like, or, sql } from 'sdk/db';
import { creationNodes, entities } from '../schema.js';
import { sha256Hex } from './ed25519.js';
import { ensureEntityAndVector, recomputeTrustVector } from './vector.js';
import { observeEntityBehavior } from './continuity.js';

export const PROVISIONAL_ID_CEILING = -800_000_000_000_000;

function decodeHtml(str) {
  return String(str || '')
    .replace(/&amp;/g, '&')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&#039;/g, "'")
    .replace(/<br\s*\/?>/gi, '\n')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

export function normalizeTargetQuery(raw) {
  const q = String(raw || '').trim();
  if (!q) return { kind: 'empty', clean: '' };

  const tmeMatch = q.match(/(?:https?:\/\/)?(?:www\.)?(?:t\.me|telegram\.me)\/(?:s\/)?([A-Za-z0-9_]{3,64})/i);
  if (tmeMatch) {
    return { kind: 'username', clean: tmeMatch[1] };
  }

  if (/^-?\d+$/.test(q)) {
    return { kind: 'id', clean: q, numericId: Number(q) };
  }

  const uname = q.replace(/^@/, '').trim();
  if (/^[A-Za-z0-9_]{3,64}$/.test(uname)) {
    return { kind: 'username', clean: uname };
  }

  return { kind: 'search', clean: q };
}

async function computeProvisionalId(username) {
  const hex = await sha256Hex(`trustkey_provisional:@${username.toLowerCase()}`);
  const offset = parseInt(hex.slice(0, 10), 16) % 90_000_000_000;
  return PROVISIONAL_ID_CEILING - offset;
}

export async function fetchPublicTelegramPreview(username) {
  try {
    const res = await fetch(`https://t.me/${encodeURIComponent(username)}`, {
      method: 'GET',
      headers: {
        'User-Agent': 'Mozilla/5.0 (compatible; TrustKey/1.0)',
        'Accept-Language': 'en-US,en;q=0.9',
      },
    });
    if (!res.ok) return { exists: false, privacyShielded: true };
    const html = await res.text();

    const titleMatch = html.match(/<div[^>]*class="[^"]*tgme_page_title[^"]*"[^>]*>([\s\S]*?)<\/div>/i);
    const ogTitleMatch = html.match(/<meta[^>]*property="og:title"[^>]*content="([^"]*)"/i);
    const ogDescMatch = html.match(/<meta[^>]*property="og:description"[^>]*content="([^"]*)"/i);

    const ogTitle = ogTitleMatch ? decodeHtml(ogTitleMatch[1]) : '';
    const hasResolveBtn = html.includes('tgme_action_button_new');
    const isPrivacyShielded =
      !titleMatch && (!ogTitle || /^Telegram:\s*(Contact|Join Group)/i.test(ogTitle));

    if (isPrivacyShielded) {
      return {
        exists: hasResolveBtn,
        privacyShielded: true,
        username,
        displayName: `@${username}`,
        bio: '',
        extra: '',
        entityType: /bot$/i.test(username) ? 'bot' : 'user',
      };
    }

    const displayName = titleMatch ? decodeHtml(titleMatch[1]) : ogTitle || username;
    const descMatch = html.match(/<div[^>]*class="[^"]*tgme_page_description[^"]*"[^>]*>([\s\S]*?)<\/div>/i);
    const bio = descMatch ? decodeHtml(descMatch[1]) : ogDescMatch ? decodeHtml(ogDescMatch[1]) : '';

    const extraMatch = html.match(/<div[^>]*class="[^"]*tgme_page_extra[^"]*"[^>]*>([\s\S]*?)<\/div>/i);
    const extra = extraMatch ? decodeHtml(extraMatch[1]) : '';

    let entityType = 'user';
    if (/subscribers/i.test(extra) || /Preview channel/i.test(html)) {
      entityType = 'channel';
    } else if (/members/i.test(extra)) {
      entityType = 'group';
    } else if (/bot$/i.test(username) || /Start Bot/i.test(html) || /monthly users/i.test(extra)) {
      entityType = 'bot';
    }

    return {
      exists: true,
      privacyShielded: false,
      username,
      displayName,
      bio,
      extra,
      entityType,
    };
  } catch {
    return {
      exists: true,
      privacyShielded: true,
      username,
      displayName: `@${username}`,
      bio: '',
      extra: '',
      entityType: /bot$/i.test(username) ? 'bot' : 'user',
    };
  }
}

async function fetchPublicChannelPosts(username) {
  try {
    const res = await fetch(`https://t.me/s/${encodeURIComponent(username)}`, {
      method: 'GET',
      headers: { 'User-Agent': 'Mozilla/5.0 (compatible; TrustKey/1.0)' },
    });
    if (!res.ok) return [];
    const html = await res.text();
    const posts = [];
    const regex = /<div[^>]*class="[^"]*tgme_widget_message_text[^"]*"[^>]*>([\s\S]*?)<\/div>/gi;
    let m;
    while ((m = regex.exec(html)) !== null && posts.length < 10) {
      const txt = decodeHtml(m[1]);
      if (txt.length >= 8) posts.push(txt);
    }
    return posts;
  } catch {
    return [];
  }
}

export async function resolveAnyTelegramEntity(rawQuery) {
  const norm = normalizeTargetQuery(rawQuery);
  if (norm.kind === 'empty') return null;

  if (norm.kind === 'id') {
    const local = await db
      .select()
      .from(entities)
      .where(eq(entities.telegramId, norm.numericId))
      .get();
    if (local) return { entity: local, source: 'cache' };
  }

  if (norm.kind === 'username') {
    const targetLower = norm.clean.toLowerCase();
    const local = await db
      .select()
      .from(entities)
      .where(sql`lower(${entities.username}) = ${targetLower}`)
      .get();
    if (local) return { entity: local, source: 'cache' };
  }

  if (norm.kind === 'search') {
    const pattern = `%${norm.clean.toLowerCase()}%`;
    const byName = await db
      .select()
      .from(entities)
      .where(
        or(
          like(sql`lower(${entities.username})`, pattern),
          like(sql`lower(${entities.displayName})`, pattern)
        )
      )
      .limit(1)
      .get();
    if (byName) return { entity: byName, source: 'cache' };

    const nodeMatch = await db
      .select()
      .from(creationNodes)
      .where(like(sql`lower(${creationNodes.anchorValue})`, pattern))
      .limit(1)
      .get();
    if (nodeMatch) {
      const ent = await db
        .select()
        .from(entities)
        .where(eq(entities.id, nodeMatch.entityId))
        .get();
      if (ent) return { entity: ent, source: 'creation_anchor' };
    }
    return null;
  }

  // Try Bot API getChat (resolves public channels, groups, and known users)
  const chatRef = norm.kind === 'id' ? norm.numericId : `@${norm.clean}`;
  let apiChat = null;
  try {
    apiChat = await api.getChat({ chat_id: chatRef });
  } catch {
    apiChat = null;
  }

  if (apiChat && apiChat.id) {
    let entityType = 'user';
    if (apiChat.type === 'channel') entityType = 'channel';
    else if (apiChat.type === 'group' || apiChat.type === 'supergroup') entityType = 'group';
    else if ((apiChat.username || '').toLowerCase().endsWith('bot')) entityType = 'bot';

    const displayName =
      apiChat.title ||
      [apiChat.first_name, apiChat.last_name].filter(Boolean).join(' ') ||
      apiChat.username ||
      String(apiChat.id);

    const { entity } = await ensureEntityAndVector({
      telegramId: apiChat.id,
      entityType,
      username: apiChat.username || null,
      displayName,
      isProvisional: false,
    });

    if (apiChat.username && (entityType === 'channel' || entityType === 'group')) {
      const posts = await fetchPublicChannelPosts(apiChat.username);
      for (const postText of posts.slice(0, 6)) {
        await observeEntityBehavior({
          entityId: entity.id,
          text: postText,
          groupId: apiChat.id,
        });
      }
      if (posts.length > 0) await recomputeTrustVector(entity.id);
    }

    const fresh = await db.select().from(entities).where(eq(entities.id, entity.id)).get();
    return {
      entity: fresh,
      source: 'telegram_bot_api',
      publicBio: apiChat.bio || apiChat.description || '',
    };
  }

  // Fallback: Public Web Surface OR Privacy-Shielded Handle
  if (norm.kind === 'username') {
    const preview = await fetchPublicTelegramPreview(norm.clean);
    const provisionalId = await computeProvisionalId(norm.clean);

    const { entity } = await ensureEntityAndVector({
      telegramId: provisionalId,
      entityType: preview?.entityType || (/bot$/i.test(norm.clean) ? 'bot' : 'user'),
      username: norm.clean,
      displayName: preview?.displayName || `@${norm.clean}`,
      isProvisional: true,
    });

    if (preview && !preview.privacyShielded) {
      if (preview.entityType === 'channel') {
        const posts = await fetchPublicChannelPosts(norm.clean);
        for (const postText of posts.slice(0, 6)) {
          await observeEntityBehavior({
            entityId: entity.id,
            text: postText,
            groupId: provisionalId,
          });
        }
      } else if (preview.bio) {
        await observeEntityBehavior({
          entityId: entity.id,
          text: preview.bio,
          groupId: null,
        });
      }
    }

    await recomputeTrustVector(entity.id);
    const fresh = await db.select().from(entities).where(eq(entities.id, entity.id)).get();

    return {
      entity: fresh,
      source: preview?.privacyShielded ? 'privacy_shielded_handle' : 'telegram_public_surface',
      provisional: true,
      privacyShielded: Boolean(preview?.privacyShielded),
      publicBio: preview?.bio || '',
      publicExtra: preview?.extra || '',
    };
  }

  return null;
}
