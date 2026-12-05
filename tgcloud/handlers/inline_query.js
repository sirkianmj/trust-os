// tgcloud/handlers/inline_query.js
// Resolves TrustKey profiles inline with Luxury Cosmetic Badges

import { api, db } from 'sdk';
import { eq, desc, like, or, sql } from 'sdk/db';
import { creationNodes, entities, trustVectors } from '../schema.js';
import { resolveAnyTelegramEntity } from '../lib/resolver.js';
import { COSMETIC_TIERS } from '../lib/cosmetics.js';

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function pct(v) {
  return `${Math.round((Number(v) || 0) * 100)}%`;
}

export default async function (iq) {
  const rawQ = String(iq?.query || '').trim();
  const q = rawQ.replace(/^@/, '').toLowerCase();
  let matches = [];
  if (!q) {
    matches = await db
      .select()
      .from(entities)
      .where(eq(entities.isBanned, false))
      .orderBy(desc(entities.famePoints))
      .limit(10)
      .all();
  } else {
    const pattern = `%${q}%`;
    const conditions = [
      like(sql`lower(${entities.username})`, pattern),
      like(sql`lower(${entities.displayName})`, pattern),
    ];
    if (/^-?\d+$/.test(q)) {
      conditions.push(eq(entities.telegramId, Number(q)));
    }
    matches = await db
      .select()
      .from(entities)
      .where(or(...conditions))
      .limit(10)
      .all();

    if (matches.length === 0) {
      const matchedNode = await db
        .select()
        .from(creationNodes)
        .where(like(sql`lower(${creationNodes.anchorValue})`, pattern))
        .limit(1)
        .get();
      if (matchedNode) {
        const ent = await db
          .select()
          .from(entities)
          .where(eq(entities.id, matchedNode.entityId))
          .get();
        if (ent) matches = [ent];
      }
    }

    if (matches.length === 0 && /^[a-z0-9_]{3,64}$/i.test(q)) {
      const resolved = await resolveAnyTelegramEntity(rawQ);
      if (resolved?.entity) {
        matches = [resolved.entity];
      }
    }
  }

  const results = [];
  for (const ent of matches.slice(0, 10)) {
    const vec = await db
      .select()
      .from(trustVectors)
      .where(eq(trustVectors.entityId, ent.id))
      .get();

    const tier = COSMETIC_TIERS[ent.cosmeticTier] || COSMETIC_TIERS.standard;
    const crown = tier.key !== 'standard' ? '👑 ' : '';
    const title = `${crown}${ent.username ? '@' + ent.username : ent.displayName || ent.telegramId}`;
    const desc = `${tier.name} · ${ent.famePoints || 0} Fame · Work: ${pct(vec?.creationScore)} · ID: ${pct(vec?.identity?.value)}`;

    results.push({
      type: 'article',
      id: `tk_${ent.id}`,
      title,
      description: desc,
      input_message_content: {
        message_text:
          `🔑 <b>TrustKey Verified Profile</b>\n` +
          `Entity: <b>${crown}${esc(ent.username ? '@' + ent.username : ent.displayName || ent.telegramId)}</b>\n` +
          `Status: <b>${esc(ent.continuityState.toUpperCase())}</b> · Tier: <b>${esc(tier.title)}</b>\n` +
          `Fame: <b>${ent.famePoints || 0} pts</b>\n` +
          `Identity: <b>${pct(vec?.identity?.value)}</b> · Work: <b>${pct(vec?.creationScore)}</b> · Behavior: <b>${pct(vec?.behavioral?.value)}</b>\n` +
          `<code>did:telegram:${esc(ent.entityType)}:${ent.telegramId}</code>`,
        parse_mode: 'HTML',
      },
    });
  }

  await api.answerInlineQuery({
    inline_query_id: iq.id,
    results,
    cache_time: 15,
    is_personal: false,
  });
}
