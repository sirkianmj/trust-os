// tgcloud/handlers/callback_query.js
import { api, db, InputFile } from 'sdk';
import { eq, desc } from 'sdk/db';
import { creationNodes, credentials, entities } from '../schema.js';
import { ensureEntityAndVector, recomputeTrustVector } from '../lib/vector.js';
import { issueVerifiableCredential, renderProofPackSvg } from '../lib/vc.js';
import { getPortfolioForEntity } from '../lib/portfolio.js';
import { COSMETIC_TIERS, getHallOfFame } from '../lib/cosmetics.js';
import { sendStarsInvoice } from '../lib/stars.js';

export default async function (cq) {
  const from = cq?.from;
  const chatId = cq?.message?.chat?.id;
  const data = String(cq?.data || '');
  if (!from || !chatId) return;

  const { entity } = await ensureEntityAndVector({
    telegramId: from.id,
    entityType: 'user',
    username: from.username,
    displayName: [from.first_name, from.last_name].filter(Boolean).join(' '),
  });

  if (data === 'cert:text') {
    await api.answerCallbackQuery({ callback_query_id: cq.id, text: 'Preparing certificate...' });
    const vector = await recomputeTrustVector(entity.id);
    const nodes = await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all();
    const portfolio = await getPortfolioForEntity(entity.id);
    const me = await api.getMe();
    const verifiedNodes = nodes.filter((n) => n.verified);
    const verifiedAssets = portfolio.filter((p) => p.link.verified);
    const p = (v) => `${Math.round((Number(v) || 0) * 100)}%`;
    const tier = COSMETIC_TIERS[entity.cosmeticTier] || COSMETIC_TIERS.standard;

    const workLines = verifiedNodes.length ? verifiedNodes.map((n) => `• ${n.title}`).join('\n') : '• No external work linked yet';
    const assetLines = verifiedAssets.length ? verifiedAssets.map((a) => `• ${a.target.username ? '@' + a.target.username : a.target.displayName}`).join('\n') : '• Primary account only';
    const label = entity.username ? `@${entity.username}` : entity.displayName;
    const crown = tier.key !== 'standard' ? `👑 <b>${tier.title}</b> · ` : '';

    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      text:
        `<b>TRUSTKEY PROFILE SNAPSHOT</b>\n` +
        `<i>Informational profile snapshot. It is not a cryptographically signed credential.</i>\n\n` +
        `<blockquote><b>Account:</b> ${crown}${label}\n<b>Continuity:</b> ${String(entity.continuityState || 'unknown').toUpperCase()} · <b>${entity.famePoints || 0} FAME</b>\n` +
        `<b>Identity:</b> ${p(vector.identity.value)}  |  <b>Work:</b> ${p(vector.creation.value)}  |  <b>Behavior:</b> ${p(vector.behavioral.value)}</blockquote>\n\n` +
        `<blockquote expandable><b>Verified Work:</b>\n${workLines}\n\n<b>Linked Assets:</b>\n${assetLines}</blockquote>\n\n` +
        `🔎 <a href="https://t.me/${me.username}?start=verify_${entity.telegramId}">Verify live with @${me.username}</a>`,
    });
    return;
  }

  if (data === 'fame:list') {
    await api.answerCallbackQuery({ callback_query_id: cq.id });
    const fame = await getHallOfFame(10);
    const lines = fame.map((f) => {
      const crown = f.tier.key !== 'standard' ? '👑 ' : '';
      const name = f.entity.username ? `@${f.entity.username}` : f.entity.displayName;
      return `${f.rank}. ${crown}<b>${name}</b> — <code>${f.famePoints} pts</code> (${f.tier.name})`;
    }).join('\n');

    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      text: `🏆 <b>TrustKey Hall of Fame</b>\n\n${lines}`,
    });
    return;
  }

  if (data === 'cosmetics:menu') {
    await api.answerCallbackQuery({ callback_query_id: cq.id });
    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      text:
        `👑 <b>Select Your Luxury Cosmetic:</b>\n` +
        `• <b>Aurum Gold (50⭐):</b> 24K Brushed Gold Aura\n` +
        `• <b>Platinum Cipher (150⭐):</b> Holographic Cybernetic Glow\n` +
        `• <b>Celestial Noir (350⭐):</b> Starlight Void Aura\n` +
        `• <b>Sovereign Archon (750⭐):</b> Imperial Gold Crown`,
      reply_markup: {
        inline_keyboard: [
          [{ text: '🟡 Aurum Gold (50⭐)', callback_data: 'buy:aurum' }],
          [{ text: '🔷 Platinum Cipher (150⭐)', callback_data: 'buy:platinum' }],
          [{ text: '🟣 Celestial Noir (350⭐)', callback_data: 'buy:celestial' }],
          [{ text: '👑 Sovereign Archon (750⭐)', callback_data: 'buy:archon' }],
        ],
      },
    });
    return;
  }

  if (data.startsWith('buy:')) {
    const tierKey = data.slice(4);

    try {
      const allTiers = await getAllCosmeticTiers();
      const tier = allTiers[tierKey];

      if (
        !tier ||
        tier.active === false ||
        tier.isCreatorOnly ||
        !Number.isSafeInteger(Number(tier.stars)) ||
        Number(tier.stars) < 1
      ) {
        await api.answerCallbackQuery({
          callback_query_id: cq.id,
          text: 'This cosmetic tier is unavailable.',
          show_alert: true,
        });
        return;
      }

      const purchase = await createPurchaseIntent({
        payerTelegramId: cq.from?.id,
        entityId: entity.id,
        purpose: 'buy_cosmetic',
        expectedStars: Number(tier.stars),
        metadata: { tierKey },
      });

      await api.answerCallbackQuery({
        callback_query_id: cq.id,
      });

      await sendStarsInvoice({
        chatId,
        title: `TrustKey: ${tier.name}`,
        description: `${tier.description} (+${tier.fameBonus} Fame Points)`,
        payloadObj: JSON.parse(purchase.invoicePayload),
        starsAmount: Number(tier.stars),
      });
      return;
    } catch (error) {
      console.error('[TrustKey] Cosmetic purchase initialization failed:', error);
      try {
        await api.answerCallbackQuery({
          callback_query_id: cq.id,
          text: 'Purchase could not be initialized. Please try again.',
          show_alert: true,
        });
      } catch (answerError) {
        console.error('[TrustKey] Callback error response failed:', answerError);
      }
      return;
    }
  }

  if (data === 'proof:pack') {
    await api.answerCallbackQuery({
      callback_query_id: cq.id,
      text: 'Authenticated credentials are temporarily unavailable.',
      show_alert: true,
    });
    return;
  }

  await api.answerCallbackQuery({ callback_query_id: cq.id });
}
