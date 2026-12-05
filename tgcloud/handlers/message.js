import {
  acceptSuccessfulPayment,
  fulfillCosmeticPurchase,
  fulfillNegativeBondPurchase,
} from '../lib/purchases.js';
// tgcloud/handlers/message.js
import { api, db, InputFile } from 'sdk';
import { eq, desc } from 'sdk/db';
import {
  continuityEvents,
  creationNodes,
  credentials,
  entities,
  trustVectors,
} from '../schema.js';
import { ensureEntityAndVector, isProvisionalEntity, recomputeTrustVector } from '../lib/vector.js';
import { observeEntityBehavior } from '../lib/continuity.js';
import { addCreationArtifact } from '../lib/provenance.js';
import { issueSovereignAttestation } from '../lib/attestation.js';
import { issueVerifiableCredential, renderProofPackSvg } from '../lib/vc.js';
import { buildForwardableCertificateHtml } from '../lib/certificate.js';
import {
  computeEconomicRouting,
  recordStarsSettlement,
  sendStarsInvoice,
} from '../lib/stars.js';
import { resolveAnyTelegramEntity } from '../lib/resolver.js';
import {
  completeAltAccountClaim,
  getPortfolioForEntity,
  linkPortfolioAsset,
  startBotClaimSession,
  verifyBotViaBotFatherForward,
} from '../lib/portfolio.js';
import {
  COSMETIC_TIERS,
  calculateUserLevel,
  getHallOfFame,
  upgradeEntityCosmetic,
} from '../lib/cosmetics.js';
import { TRANSPARENCY_SPECS } from '../endpoints/profile.js';

const MINI_APP_URL = 'https://app9013598020.tgcloud.ai/';

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function pct(val) {
  return `${Math.round((Number(val) || 0) * 100)}%`;
}

function formatVectorMessage(entity, vector, routing, extraNote = '') {
  const tier = COSMETIC_TIERS[entity.cosmeticTier] || COSMETIC_TIERS.standard;
  const crown = entity.customTitle
    ? `⚡ <b>[${esc(entity.customTitle)}]</b> `
    : tier.key !== 'standard'
    ? `👑 <b>[${tier.title}]</b> `
    : '';
  const label = entity.username ? `@${esc(entity.username)}` : esc(entity.displayName || entity.telegramId);
  const badge = entity.foundingBuilder ? ' · 🏅 <b>Founding Builder</b>' : '';
  const provisionalTag = isProvisionalEntity(entity)
    ? '\n⚠️ <i>Unclaimed Handle</I>'
    : '';
  const stateIcon =
    entity.continuityState === 'continuous'
      ? '● Authentic'
      : entity.continuityState === 'drifting'
      ? '◐ Minor Activity Drift'
      : '○ High-Risk Pattern';

  return (
    `🔑 <b>TrustKey Profile</b> — ${crown}${label}${badge}${provisionalTag}\n` +
    `Status: <b>${stateIcon}</b> · Level: <b>${calculateUserLevel(entity.famePoints)}</b> · Fame: <b>${(entity.famePoints || 0).toLocaleString()} pts</b>\n\n` +
    `• <b>Identity Anchor:</b> ${pct(vector.identity.value)}\n` +
    `• <b>Verified Work:</b> ${pct(vector.creation.value)}\n` +
    `• <b>Behavior Consistency:</b> ${pct(vector.behavioral.value)}\n` +
    `• <b>Account History:</b> ${pct(vector.provenance.value)}\n` +
    `• <b>Community Vouches:</b> ${pct(vector.vouch.value)}\n` +
    `• <b>Safety Score:</b> ${pct(vector.sybil.value)}\n` +
    (extraNote ? `\n${extraNote}` : '')
  );
}

export default async function (message) {
  const chat = message?.chat;
  const from = message?.from;
  if (!chat || !from) return;

  // 1. Telegram Stars Successful Payment
  if (message.successful_payment) {
    const sp = message.successful_payment;

    try {
      const paymentResult = await acceptSuccessfulPayment({
        successfulPayment: sp,
        payerTelegramId: from.id,
      });

      const intent = paymentResult.intent;

      if (intent.purpose === 'buy_cosmetic') {
        const reward = await fulfillCosmeticPurchase(intent.purchaseId);

        await api.sendMessage({
          chat_id: chat.id,
          text: reward.alreadyFulfilled
            ? 'Your cosmetic purchase has already been fulfilled.'
            : `Cosmetic purchase fulfilled successfully. Fame Points: ${reward.famePoints}`,
        });
        return;
      }

      if (intent.purpose === 'negative_bond') {
        const result = await fulfillNegativeBondPurchase(intent.purchaseId);

        await api.sendMessage({
          chat_id: chat.id,
          text: result.alreadyFulfilled
            ? 'Your negative attestation purchase has already been fulfilled.'
            : result.slashed
              ? 'Your 10-Star bond was verified. The attestation was issued but automatically slashed by the coordination-risk check.'
              : 'Your 10-Star bond was verified and your contextual negative attestation was issued.',
        });
        return;
      }

      await api.sendMessage({
        chat_id: chat.id,
        text: 'Payment was verified, but this purchase type has no fulfillment handler. Please contact the administrator.',
      });
    } catch (error) {
      console.error('TRUSTKEY_PAYMENT_PROCESSING_ERROR:', error?.message || error);

      await api.sendMessage({
        chat_id: chat.id,
        text:
          'Your payment update could not be fully processed automatically. ' +
          'Please contact the bot administrator with your Telegram payment receipt.',
      });
    }

    return;
  }

  const text = (message.text || message.caption || '').trim();
  const fullName = [from.first_name, from.last_name].filter(Boolean).join(' ');

  let referralCodeUsed = null;
  let claimOwnerId = null;
  let verifyTargetId = null;

  if (text.startsWith('/start')) {
    const arg = text.split(/\s+/)[1] || '';
    if (arg.startsWith('ref_')) referralCodeUsed = arg.slice(4);
    else if (arg.startsWith('claim_')) claimOwnerId = arg.slice(6);
    else if (arg.startsWith('verify_')) verifyTargetId = arg.slice(7);
  }

  const { entity, vector, newlyCreated, referrerEntity } = await ensureEntityAndVector({
    telegramId: from.id,
    entityType: 'user',
    username: from.username,
    displayName: fullName,
    referralCodeUsed,
  });

  if (newlyCreated && referrerEntity && chat.type === 'private') {
    const refLabel = referrerEntity.username ? '@' + esc(referrerEntity.username) : esc(referrerEntity.displayName || referrerEntity.telegramId);
    try {
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text: `🤝 <b>Referral Vouch Seeded:</b> You joined via <b>${refLabel}</b>. Mutual cryptographic provenance has been initialized on your Trust State Vector.`,
      });
    } catch {}
  }

  // Certificate links resolve to a live informational profile snapshot.
  if (verifyTargetId !== null) {
    const resolved = await resolveAnyTelegramEntity(String(verifyTargetId));
    if (!resolved?.entity) {
      await api.sendMessage({ chat_id: chat.id, text: 'Passport subject not found.' });
      return;
    }
    const target = resolved.entity;
    const vec = await recomputeTrustVector(target.id);
    const [nodes, portfolio, incomingAtts] = await Promise.all([
      db.select().from(creationNodes).where(eq(creationNodes.entityId, target.id)).all(),
      getPortfolioForEntity(target.id),
      db.select().from(attestations).where(eq(attestations.targetEntityId, target.id)).all(),
    ]);

    const verifiedNodes = nodes.filter((n) => n.verified);
    const verifiedAssets = portfolio.filter((a) => a.link?.verified);
    const activeVouches = incomingAtts.filter((a) => a.status === 'active' && !a.slashed && a.polarity === 'positive');

    const unifiedEvidence = [
      ...verifiedNodes.map((n) => ({ kind: 'external_anchor', type: n.anchorType, value: n.anchorValue, proofHash: n.proofHash })),
      ...verifiedAssets.map((a) => ({ kind: 'telegram_asset', type: a.link.relationType, username: a.target?.username || '', proofMethod: a.link.proofMethod })),
    ];

    const vc = await issueVerifiableCredential({
      entity: target,
      vector: vec,
      credentialType: 'passport',
      evidenceItems: unifiedEvidence,
    });

    const sigCheck = await verifySdJwtPresentation(vc.sdJwt);
    if (!sigCheck.valid) {
      await api.sendMessage({
        chat_id: chat.id,
        text: `❌ Cryptographic Passport Verification Failed: ${sigCheck.error}`,
      });
      return;
    }

    const lvl = calculateUserLevel(target.famePoints);
    const tLabel = target.username ? '@' + esc(target.username) : esc(target.displayName || target.telegramId);
    const customTag = target.customTitle ? `[⚡ ${esc(target.customTitle)}] ` : '';
    const founderTag = target.foundingBuilder ? ' · 🏅 Founding Builder' : '';

    const anchorLines = verifiedNodes.length
      ? verifiedNodes.map((n) => {
          const url = n.metadata?.url || '';
          const linkPart = url ? `<a href="${esc(url)}">${esc(n.title)}</a>` : esc(n.title);
          return `  • <b>${esc(n.anchorType.toUpperCase())}:</b> ${linkPart} (<code>${esc(n.proofHash.slice(0, 12))}…</code>)`;
        }).join('\n')
      : '  • Primary Telegram Ed25519 Identity Anchor';

    const assetLines = verifiedAssets.length
      ? '\n\n<b>Verified Telegram Assets:</b>\n' + verifiedAssets.map((a) => {
          const label = a.target?.username ? '@' + esc(a.target.username) : esc(a.target?.displayName || '');
          return `  • ${label} (${esc(String(a.link.relationType || '').replace('owned_', '').toUpperCase())})`;
        }).join('\n')
      : '';

    const passportBundle = {
      sdJwt: vc.sdJwt,
      anchors: verifiedNodes.map((n) => ({
        type: n.anchorType,
        value: n.anchorValue,
        title: n.title,
        hash: n.proofHash,
        url: n.metadata?.url || '',
      })),
      assets: verifiedAssets.map((a) => ({
        rel: a.link.relationType,
        method: a.link.proofMethod,
        username: a.target?.username || '',
        name: a.target?.displayName || '',
      })),
    };

    const bundleB64 = Buffer.from(JSON.stringify(passportBundle), 'utf8').toString('base64url');
    const webVerifierUrl = `https://app9013598020.tgcloud.ai/#passport=${bundleB64}`;

    const verifiedBadges = [
      ...verifiedNodes.map((n) => n.title),
      ...verifiedAssets.map((a) => (a.target?.username ? `@${a.target.username}` : a.target?.displayName)),
    ];

    let botUsername = 'VerifyMeTrustOSBot';
    try {
      const me = await api.getMe();
      if (me?.username) botUsername = me.username;
    } catch {}

    const svgString = await renderProofPackSvg({
      entity: target,
      vector: vec,
      merkleRoot: vc.merkleRoot,
      botUsername,
      verifiedBadges,
      sdJwt: vc.sdJwt,
    });

    const reportText =
      `🛡️ <b>SOVEREIGN DIGITAL PASSPORT — CRYPTOGRAPHICALLY VERIFIED</b>\n` +
      `<b>Subject:</b> ${customTag}${tLabel}${founderTag}\n` +
      `<b>DID:</b> <code>did:telegram:${esc(target.entityType)}:${target.telegramId}</code>\n` +
      `<b>Status:</b> ● ${esc(String(target.continuityState || 'continuous').toUpperCase())} · Level ${lvl} · ${(target.famePoints || 0).toLocaleString()} Fame\n\n` +
      `<b>Cryptographic Proof Envelope:</b>\n` +
      `• <b>Standard:</b> W3C VC 2.0 (<code>vc+sd-jwt</code>)\n` +
      `• <b>Signatures:</b> Ed25519 + NIST FIPS 204 ML-DSA-65 (<b>VALID ✓</b>)\n` +
      `• <b>Issuer Key ID:</b> <code>${esc(vc.keyId)}</code>\n` +
      `• <b>Master Merkle Root:</b> <code>${esc(vc.merkleRoot.slice(0, 24))}…</code>\n` +
      `• <b>PQC Lattice Root:</b> <code>${esc(vc.pqcCommitment.pqcRoot.slice(0, 24))}…</code>\n\n` +
      `<b>Trust Vector Telemetry:</b>\n` +
      `• Identity: <b>${((vec?.identity?.value ?? 0) * 100).toFixed(0)}%</b> · Verified Work: <b>${((vec?.creationScore ?? 0) * 100).toFixed(0)}%</b> · Behavior: <b>${((vec?.behavioral?.value ?? 0) * 100).toFixed(0)}%</b>\n` +
      `• Vouches: <b>${activeVouches.length}</b> · Sybil Safety: <b>${((vec?.sybil?.value ?? 0) * 100).toFixed(0)}%</b>\n\n` +
      `<b>Cryptographically Bound Proofs (${verifiedNodes.length}):</b>\n${anchorLines}${assetLines}`;

    const replyMarkup = webVerifierUrl.length <= 2048
      ? {
          inline_keyboard: [
            [{ text: '🌐 Open Zero-Login Web Verifier', url: webVerifierUrl }],
            [{ text: '🛡️ Open Passport Mini App', web_app: { url: 'https://app9013598020.tgcloud.ai/' } }],
          ],
        }
      : {
          inline_keyboard: [
            [{ text: '🛡️ Open Passport Mini App', web_app: { url: 'https://app9013598020.tgcloud.ai/' } }],
          ],
        };

    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      text: reportText,
      reply_markup: replyMarkup,
    });

    await api.sendDocument({
      chat_id: chat.id,
      document: new InputFile(
        new TextEncoder().encode(svgString),
        `trustkey-passport-${target.telegramId}.svg`,
        { type: 'image/svg+xml' }
      ),
      caption: `W3C VC 2.0 Sovereign Passport · Signed Ed25519 + FIPS 204 ML-DSA-65 · Key ${vc.keyId}`,
    });
    return;
  }

  // 2. Verified Bot Linking via BotFather Forward
  if (chat.type === 'private' && (message.forward_origin || message.forward_from)) {
    try {
      const res = await verifyBotViaBotFatherForward({ ownerEntity: entity, message });
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text:
          `✅ <b>Bot Ownership Verified via @BotFather!</b>\n` +
          `Bot: <b>${esc(res.bot.displayName)}</b> (@${esc(res.bot.username)})\n` +
          `Locked to your TrustKey portfolio with cryptographic forward validation.`,
      });
      return;
    } catch (err) {
      if (!err.message.includes('official verified @BotFather')) {
        await api.sendMessage({ chat_id: chat.id, parse_mode: 'HTML', text: `❌ <b>Bot Verification Failed:</b> ${esc(err.message)}` });
        return;
      }
    }

    // Standard forwarded message inspection
    const fo = message.forward_origin;
    let targetEnt = null;
    if (fo?.type === 'user' && fo.sender_user) {
      const su = fo.sender_user;
      const res = await ensureEntityAndVector({
        telegramId: su.id,
        entityType: su.is_bot ? 'bot' : 'user',
        username: su.username || null,
        displayName: [su.first_name, su.last_name].filter(Boolean).join(' '),
      });
      targetEnt = res.entity;
    } else if (fo?.type === 'channel' && fo.chat) {
      const fc = fo.chat;
      const res = await ensureEntityAndVector({
        telegramId: fc.id,
        entityType: 'channel',
        username: fc.username || null,
        displayName: fc.title || `Channel ${fc.id}`,
      });
      targetEnt = res.entity;
    }

    if (targetEnt) {
      if (text) {
        await observeEntityBehavior({
          entityId: targetEnt.id,
          text,
          groupId: fo.chat?.id || null,
          isForward: true,
        });
      }
      const freshVec = await recomputeTrustVector(targetEnt.id);
      const freshEnt = await db.select().from(entities).where(eq(entities.id, targetEnt.id)).get();
      const routing = computeEconomicRouting({ entity: freshEnt, vector: freshVec });
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text: formatVectorMessage(freshEnt, freshVec, routing, '📨 <i>Verified from forwarded message</i>'),
      });
      return;
    }
  }

  if (claimOwnerId) {
    try {
      const res = await completeAltAccountClaim({ altEntity: entity, ownerTelegramId: claimOwnerId });
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text: `✅ <b>Account Linked!</b> Connected to <b>${res.ownerEntity.username ? '@' + esc(res.ownerEntity.username) : res.ownerEntity.telegramId}</b>.`,
      });
      return;
    } catch (err) {
      await api.sendMessage({ chat_id: chat.id, text: `❌ ${err.message}` });
      return;
    }
  }

  const [cmdRaw, ...restParts] = text.split(/\s+/);
  const cmd = (cmdRaw || '').split('@')[0].toLowerCase();

  if (cmd === '/start') {
    const routing = computeEconomicRouting({ entity, vector });
    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      text:
        `🔑 <b>Welcome to TrustKey</b>\n` +
        `Verify anyone on Telegram by what they built and how they behave.\n\n` +
        `• <b>Link a Bot:</b> Run <code>/claim_bot @mybot</code> then forward its message from @BotFather\n` +
        `• <b>Link a Channel:</b> Add @VerifyMeTrustOSBot as Administrator (auto-verified!)\n` +
        `• <b>Inspect Math:</b> Send <code>/transparency</code> to see live glass-box formulas\n\n` +
        formatVectorMessage(entity, vector, routing),
      reply_markup: {
        inline_keyboard: [
          [{ text: '🚀 Open TrustKey App', web_app: { url: MINI_APP_URL } }],
          [
            { text: '📜 Certificate', callback_data: 'cert:text' },
            { text: '🏆 Imperial Vault', callback_data: 'fame:list' },
          ],
          [
            { text: '👑 Luxury Store', callback_data: 'cosmetics:menu' },
            { text: '🔬 Transparency', callback_data: 'math:spec' },
          ],
        ],
      },
    });
    return;
  }

  if (cmd === '/transparency' || cmd === '/math') {
    const lines = TRANSPARENCY_SPECS.axes.map((ax) => `• <b>${esc(ax.name)}:</b> <code>${esc(ax.formula)}</code>\n  <i>${esc(ax.explanation)}</i>`).join('\n\n');
    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      text:
        `🔬 <b>TrustKey Glass-Box Transparency Engine</b>\n` +
        `<b>Version:</b> ${esc(TRANSPARENCY_SPECS.version)}\n` +
        `<b>Rule:</b> ${esc(TRANSPARENCY_SPECS.dataModel)}\n\n` +
        `${lines}\n\n` +
        `<i>No black-box models. 100% reproducible and verifiable math.</I>`,
    });
    return;
  }

  if (cmd === '/claim_bot') {
    const targetBot = restParts[0];
    if (!targetBot) {
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text: `Usage: <code>/claim_bot @MyBot</code>\nThen forward the confirmation from @BotFather.`,
      });
      return;
    }
    try {
      const session = await startBotClaimSession({ ownerEntity: entity, botUsername: targetBot });
      await api.sendMessage({
        chat_id: chat.id,
        parse_mode: 'HTML',
        text:
          `🛡️ <b>Anti-Spoof Claim Challenge Started for @${esc(session.botUsername)}</b>\n\n` +
          `1. Open @BotFather in Telegram.\n` +
          `2. Send <code>/mybots</code> and tap <b>@${esc(session.botUsername)}</b>.\n` +
          `3. Forward the message (<i>"Here it is: ..."</i>) directly to me within 5 minutes.`,
      });
    } catch (err) {
      await api.sendMessage({ chat_id: chat.id, text: `❌ ${err.message}` });
    }
    return;
  }

  if (cmd === '/cosmetics' || cmd === '/store' || cmd === '/shop') {
    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      text:
        `👑 <b>TrustKey Luxury Collectibles &amp; Auras</b>\n` +
        `Prestige auras and vector crowns across all Telegram chats:\n\n` +
        `• <b>Aurum Sovereign (250⭐):</b> 24K Brushed Gold Aura\n` +
        `• <b>Platinum Cipher (1,000⭐):</b> Cybernetic Platinum Glow\n` +
        `• <b>Celestial Diamond (5,000⭐):</b> Radiant Diamond Constellation\n` +
        `• <b>Imperial Monarch (25,000⭐):</b> Royal Emerald &amp; Gold Crest\n` +
        `• <b>Cosmic Mythic (100,000⭐):</b> Cosmic Ruby Radiance\n` +
        `• <b>Hyperion Solar Flare (250,000⭐):</b> Blinding Solar Flare`,
      reply_markup: {
        inline_keyboard: [
          [{ text: '🟡 Aurum Sovereign (250⭐)', callback_data: 'buy:aurum' }],
          [{ text: '🔷 Platinum Cipher (1,000⭐)', callback_data: 'buy:platinum' }],
          [{ text: '🟣 Celestial Diamond (5,000⭐)', callback_data: 'buy:celestial' }],
          [{ text: '🟢 Imperial Monarch (25,000⭐)', callback_data: 'buy:monarch' }],
          [{ text: '🔴 Cosmic Mythic (100,000⭐)', callback_data: 'buy:mythic' }],
        ],
      },
    });
    return;
  }

  if (cmd === '/fame' || cmd === '/leaderboard') {
    const fame = await getHallOfFame(10);
    const lines = fame.map((f) => {
      const crown = f.tier.key !== 'standard' ? '👑 ' : '';
      return `${f.rank}. ${crown}<b>${esc(f.publicName)}</b> — <code>${f.famePoints.toLocaleString()} pts</code> (LVL ${f.level})`;
    }).join('\n');

    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      text: `🏆 <b>TrustKey Imperial Vault</b>\nTop verified reputations on Telegram:\n\n${lines}`,
    });
    return;
  }

  if (cmd === '/certificate' || cmd === '/cert') {
    const freshVec = await recomputeTrustVector(entity.id);
    const freshEnt = await db.select().from(entities).where(eq(entities.id, entity.id)).get();
    const me = await api.getMe();
    const nodes = await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all();
    const routing = computeEconomicRouting({ entity: freshEnt, vector: freshVec });
    const html = buildForwardableCertificateHtml({
      entity: freshEnt,
      vector: freshVec,
      routing,
      creationNodes: nodes.filter((n) => n.verified),
      botUsername: me?.username || 'VerifyMeTrustOSBot',
    });
    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      text: html,
    });
    return;
  }

  if (cmd === '/verify') {
    const query = restParts[0];
    if (!query) {
      await api.sendMessage({ chat_id: chat.id, text: 'Type /verify @username or forward their message.' });
      return;
    }
    const resolved = await resolveAnyTelegramEntity(query);
    if (!resolved?.entity) {
      await api.sendMessage({ chat_id: chat.id, text: `Could not find "${query}".` });
      return;
    }
    const targetVec = await db.select().from(trustVectors).where(eq(trustVectors.entityId, resolved.entity.id)).get();
    const routing = computeEconomicRouting({ entity: resolved.entity, vector: targetVec });
    await api.sendMessage({
      chat_id: chat.id,
      parse_mode: 'HTML',
      text: formatVectorMessage(resolved.entity, targetVec, routing),
    });
    return;
  }

  if (cmd === '/proofpack') {
    const freshVec = await recomputeTrustVector(entity.id);
    const nodes = await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all();
    const portfolio = await getPortfolioForEntity(entity.id);
    const me = await api.getMe();
    const verifiedBadges = [
      ...nodes.filter((n) => n.verified).map((n) => n.title),
      ...portfolio.filter((p) => p.link.verified).map((p) => (p.target.username ? `@${p.target.username}` : p.target.displayName)),
    ];
    const vc = await issueVerifiableCredential({
      entity,
      vector: freshVec,
      credentialType: 'vector',
      evidenceItems: nodes.filter((n) => n.verified).map((n) => ({ nodeId: n.id, anchorType: n.anchorType, proofHash: n.proofHash })),
    });
    const svg = await renderProofPackSvg({
      entity,
      vector: freshVec,
      merkleRoot: vc.merkleRoot,
      botUsername: me?.username || 'VerifyMeTrustOSBot',
      verifiedBadges,
      sdJwt: vc.sdJwt,
    });
    const bytes = new TextEncoder().encode(svg);
    await api.sendDocument({
      chat_id: chat.id,
      document: new InputFile(bytes, `trustkey-proof-pack-${entity.telegramId}.svg`, { type: 'image/svg+xml' }),
      caption: `🛡️ <b>TrustKey Signed Proof Pack</b>\nW3C VC 2.0 · SD-JWT · Ed25519 + FIPS 204 ML-DSA-65\nKey ID: <code>${esc(vc.keyId)}</code>`,
      parse_mode: 'HTML',
    });
    return;
  }

  // Non-command message: observe continuity across private chats and groups (statistical features only, zero raw text stored)
  if (text && !text.startsWith('/')) {
    if (chat.type === 'private' && /^@[A-Za-z0-9_]{3,64}$/.test(text)) {
      const resolved = await resolveAnyTelegramEntity(text);
      if (resolved?.entity) {
        const targetVec = await db.select().from(trustVectors).where(eq(trustVectors.entityId, resolved.entity.id)).get();
        const routing = computeEconomicRouting({ entity: resolved.entity, vector: targetVec });
        await api.sendMessage({
          chat_id: chat.id,
          parse_mode: 'HTML',
          text: formatVectorMessage(resolved.entity, targetVec, routing),
        });
        return;
      }
    }

    const isGroupChat = chat.type === 'group' || chat.type === 'supergroup';
    await observeEntityBehavior({
      entityId: entity.id,
      text,
      groupId: isGroupChat ? chat.id : null,
      isReply: Boolean(message.reply_to_message),
      isForward: Boolean(message.forward_origin || message.forward_date),
    });
    await recomputeTrustVector(entity.id);
  }
}
