// tgcloud/handlers/inline_query.js
// Resolves TrustKey profiles inline with Luxury Cosmetic Badges

import { api, db } from 'sdk';
import { eq } from 'sdk/db';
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
  const allEntities = await db.select().from(entities).all();

  let matches = allEntities;
  if (q) {
    matches = allEntities.filter(
      (e) =>
        String(e.telegramId) === q ||
        (e.username && e.username.toLowerCase().includes(q)) ||
        (e.displayName && e.displayName.toLowerCase().includes(q))
    );

    if (matches.length === 0) {
      const nodes = await db.select().from(creationNodes).all();
      const matchedNode = nodes.find((n) => n.anchorValue.toLowerCase().includes(q));
      if (matchedNode) {
        matches = allEntities.filter((e) => e.id === matchedNode.entityId);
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
