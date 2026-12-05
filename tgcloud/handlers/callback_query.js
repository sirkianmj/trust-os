import { api, db, InputFile } from 'sdk';
import { eq } from 'sdk/db';
import { creationNodes } from '../schema.js';
import { ensureEntityAndVector, recomputeTrustVector } from '../lib/vector.js';
import { issueVerifiableCredential, renderProofPackSvg } from '../lib/vc.js';
import { getPortfolioForEntity } from '../lib/portfolio.js';
import { COSMETIC_TIERS, getAllCosmeticTiers, getHallOfFame } from '../lib/cosmetics.js';
import { sendStarsInvoice } from '../lib/stars.js';
import { createPurchaseIntent } from '../lib/purchases.js';

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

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

    const workLines = verifiedNodes.length ? verifiedNodes.map((n) => `• ${esc(n.title)}`).join('\n') : '• No external work linked yet';
    const assetLines = verifiedAssets.length ? verifiedAssets.map((a) => `• ${a.target.username ? '@' + esc(a.target.username) : esc(a.target.displayName)}`).join('\n') : '• Primary account only';
    const label = entity.username ? `@${esc(entity.username)}` : esc(entity.displayName || entity.telegramId);
    const crown = tier.key !== 'standard' ? `👑 <b>${esc(tier.title)}</b> · ` : '';

    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      text:
        `<b>TRUSTKEY PROFILE SNAPSHOT</b>\n` +
        `<blockquote><b>Account:</b> ${crown}${label}\n<b>Continuity:</b> ${esc(String(entity.continuityState || 'continuous').toUpperCase())} · <b>${(entity.famePoints || 0).toLocaleString()} FAME</b>\n` +
        `<b>Identity:</b> ${p(vector.identity.value)}  |  <b>Work:</b> ${p(vector.creation.value)}  |  <b>Behavior:</b> ${p(vector.behavioral.value)}</blockquote>\n\n` +
        `<blockquote expandable><b>Verified Work:</b>\n${workLines}\n\n<b>Linked Assets:</b>\n${assetLines}</blockquote>\n\n` +
        `🔎 <a href="https://t.me/${esc(me.username)}?start=verify_${entity.telegramId}">Verify live with @${esc(me.username)}</a>`,
    });
    return;
  }

  if (data === 'fame:list') {
    await api.answerCallbackQuery({ callback_query_id: cq.id });
    const fame = await getHallOfFame(10);
    const lines = fame.length
      ? fame.map((f) => {
          const crown = f.tier.key !== 'standard' ? '👑 ' : '';
          return `${f.rank}. ${crown}<b>${esc(f.publicName)}</b> — <code>${f.famePoints.toLocaleString()} pts</code> (LVL ${f.level})`;
        }).join('\n')
      : 'No entries yet.';

    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      text: `🏆 <b>TrustKey Imperial Vault</b>\n\n${lines}`,
    });
    return;
  }

  if (data === 'cosmetics:menu') {
    await api.answerCallbackQuery({ callback_query_id: cq.id });
    await api.sendMessage({
      chat_id: chatId,
      parse_mode: 'HTML',
      text:
        `👑 <b>TrustKey Luxury Collectibles &amp; Auras</b>\n` +
        `• <b>Aurum Sovereign (250⭐):</b> 24K Brushed Gold Aura\n` +
        `• <b>Platinum Cipher (1,000⭐):</b> Holographic Cybernetic Platinum Glow\n` +
        `• <b>Celestial Diamond (5,000⭐):</b> Radiant Diamond Constellation\n` +
        `• <b>Imperial Monarch (25,000⭐):</b> Royal Emerald &amp; Gold Crest\n` +
        `• <b>Cosmic Mythic Sovereign (100,000⭐):</b> Cosmic Ruby Radiance\n` +
        `• <b>Hyperion Solar Flare (250,000⭐):</b> Blinding Solar Flare`,
      reply_markup: {
        inline_keyboard: [
          [{ text: '🟡 Aurum Sovereign (250⭐)', callback_data: 'buy:aurum' }],
          [{ text: '🔷 Platinum Cipher (1,000⭐)', callback_data: 'buy:platinum' }],
          [{ text: '🟣 Celestial Diamond (5,000⭐)', callback_data: 'buy:celestial' }],
          [{ text: '🟢 Imperial Monarch (25,000⭐)', callback_data: 'buy:monarch' }],
          [{ text: '🔴 Cosmic Mythic (100,000⭐)', callback_data: 'buy:mythic' }],
          [{ text: '🟠 Hyperion Solar Flare (250,000⭐)', callback_data: 'buy:hyperion' }],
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
        description: `${tier.description} (+${tier.fameBonus.toLocaleString()} Fame Points)`,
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
      } catch {}
      return;
    }
  }

  if (data === 'proof:pack') {
    await api.answerCallbackQuery({ callback_query_id: cq.id, text: 'Signing Proof Pack...' });
    const vector = await recomputeTrustVector(entity.id);
    const nodes = await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all();
    const portfolio = await getPortfolioForEntity(entity.id);
    const me = await api.getMe();
    const verifiedBadges = [
      ...nodes.filter((n) => n.verified).map((n) => n.title),
      ...portfolio.filter((p) => p.link.verified).map((p) => (p.target.username ? `@${p.target.username}` : p.target.displayName)),
    ];
    const vc = await issueVerifiableCredential({
      entity,
      vector,
      credentialType: 'vector',
      evidenceItems: nodes.filter((n) => n.verified).map((n) => ({ nodeId: n.id, anchorType: n.anchorType, proofHash: n.proofHash })),
    });
    const svg = await renderProofPackSvg({
      entity,
      vector,
      merkleRoot: vc.merkleRoot,
      botUsername: me?.username || 'VerifyMeTrustOSBot',
      verifiedBadges,
      sdJwt: vc.sdJwt,
    });
    const bytes = new TextEncoder().encode(svg);
    await api.sendDocument({
      chat_id: chatId,
      document: new InputFile(bytes, `trustkey-proof-pack-${entity.telegramId}.svg`, { type: 'image/svg+xml' }),
      caption: `🛡️ <b>TrustKey Signed Proof Pack</b>\nW3C VC 2.0 · SD-JWT · Ed25519 + FIPS 204 ML-DSA-65\nKey ID: <code>${esc(vc.keyId)}</code>`,
      parse_mode: 'HTML',
    });
    return;
  }

  await api.answerCallbackQuery({ callback_query_id: cq.id });
}
