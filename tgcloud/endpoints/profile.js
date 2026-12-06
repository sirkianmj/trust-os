function pureBase64ToBytes(b64) {
  const clean = String(b64 || '').replace(/[^A-Za-z0-9+/=]/g, '');
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  const lookup = new Uint8Array(256);
  for (let i = 0; i < chars.length; i++) lookup[chars.charCodeAt(i)] = i;
  const pad = clean.endsWith('==') ? 2 : clean.endsWith('=') ? 1 : 0;
  const outLen = ((clean.length * 3) >> 2) - pad;
  const out = new Uint8Array(outLen);
  let p = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c1 = lookup[clean.charCodeAt(i)];
    const c2 = lookup[clean.charCodeAt(i + 1)];
    const c3 = lookup[clean.charCodeAt(i + 2)];
    const c4 = lookup[clean.charCodeAt(i + 3)];
    out[p++] = (c1 << 2) | (c2 >> 4);
    if (p < outLen) out[p++] = ((c2 & 15) << 4) | (c3 >> 2);
    if (p < outLen) out[p++] = ((c3 & 3) << 6) | c4;
  }
  return out;
}
function escHtml(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}
import { stringToBase64Url } from '../lib/ed25519.js';
// tgcloud/endpoints/profile.js
import { api, db, EndpointError, InputFile } from 'sdk';
import { eq, desc } from 'sdk/db';
import {
  attestations,
  continuityEvents,
  creationEdges,
  creationNodes,
  entities,
} from '../schema.js';
import { ensureEntityAndVector, isProvisionalEntity, recomputeTrustVector } from '../lib/vector.js';
import { addCreationArtifact } from '../lib/provenance.js';
import { observeEntityBehavior } from '../lib/continuity.js';
import { computeEconomicRouting } from '../lib/stars.js';
import { issueVerifiableCredential, renderProofPackSvg } from '../lib/vc.js';
import { resolveAnyTelegramEntity } from '../lib/resolver.js';
import {
  getPortfolioForEntity,
  linkPortfolioAsset,
  startBotClaimSession,
} from '../lib/portfolio.js';
import {
  calculateUserLevel,
  computeFamePoints,
  getAllCosmeticTiers,
  getHallOfFame,
  upgradeEntityCosmetic,
  MASTER_CREATOR_IDS,
} from '../lib/cosmetics.js';
import { bytesToBase64, base64UrlToBytes } from '../lib/ed25519.js';

export const TRANSPARENCY_SPECS = {
  version: '3.2.0',
  architecture: 'Telegram Serverless (V8 Isolates) + Post-Quantum WOTS16 + W3C VC 2.0 SD-JWT',
  dataModel: 'Zero raw private message storage. Statistical Welford state & hash commitments only.',
  axes: [
    {
      name: 'Identity Anchor',
      formula: '0.65 + 0.28 * accountAgeCohort(tgId) + 0.05 * domain/orcid',
      range: '0.50 – 0.98',
      explanation: 'Verifies real Telegram user anchor without centralized login. Account age estimated from ID cohorts.',
    },
    {
      name: 'Creation Score (DAG)',
      formula: '0.35 * (1 - exp(-N/2.2)) + 0.08 * uniqueTypes + 0.2 * avgEdgeCoherence',
      range: '0.00 – 0.97',
      explanation: 'Strong on Day 1. Evaluates verified nodes (GitHub, DOI, ORCID) and term cosine coherence across artifacts.',
    },
    {
      name: 'Behavioral XAI (Continuity)',
      formula: '1 - max(0.85 * selfDivergence, 0.95 * sigmoid(logOdds))',
      range: '0.05 – 0.97',
      explanation: 'Pure glass-box feature attribution. Tracks entropy, formality, word length cadence, and ecosystem hijack patterns.',
    },
    {
      name: 'Provenance Depth',
      formula: '0.05 + 0.5 * (1 - exp(-samples/25)) + 0.25 * (1 - exp(-groups/5)) + linkedAssetBonus',
      range: '0.05 – 0.96',
      explanation: 'Accumulated public interaction span and verified channel portfolio depth.',
    },
    {
      name: 'Vouch Graph',
      formula: '0.5 * tanh(sum(weight * polarity * (1 - manufactureRisk))) + 0.45 * (1 - exp(-attesters/4))',
      range: '0.00 – 0.97',
      explanation: '3-Lock sovereign vouching. Low-trust accounts have zero weight; negative smears are slashed.',
    },
    {
      name: 'Economic Settlement',
      formula: '0.2 + 0.75 * (1 - exp(-stars/500))',
      range: '0.00 – 0.97',
      explanation: 'Costly commitments via Telegram Stars transactions and affiliate commission settlements.',
    },
    {
      name: 'Fake-Account (Sybil) Protection',
      formula: '0.44 + 0.075 * activeContexts + continuityBonus - slashedNegPenalty',
      range: '0.05 – 0.97',
      explanation: 'Evaluates independent cross-context footprint diversity to separate genuine entities from automated botnets.',
    },
  ],
};

export default async function (input = {}, ctx = {}) {
  const tgUser = ctx?.initData?.user;
  if (!tgUser?.id) {
    throw new EndpointError('Missing verified Telegram user', { code: 'UNAUTHORIZED' });
  }

  const userId = Number(tgUser.id);
  const isMasterCreator = MASTER_CREATOR_IDS.has(userId);

  // Only the master creator receives administrative privileges.
  const isAdmin = isMasterCreator;
  const isCreator = isMasterCreator;

  const startParam = ctx?.initData?.start_param || '';
  const referralCodeUsed = startParam.startsWith('ref_') ? startParam.slice(4) : null;
  const photoUrl = tgUser.photo_url || null;

  const { entity } = await ensureEntityAndVector({
    telegramId: userId,
    entityType: 'user',
    username: tgUser.username || null,
    displayName: [tgUser.first_name, tgUser.last_name].filter(Boolean).join(' '),
    photoUrl,
    referralCodeUsed,
  });

  const todayStr = new Date().toISOString().slice(0, 10);
  if (entity.lastStreakDate !== todayStr) {
    const yesterday = new Date(Date.now() - 86400000).toISOString().slice(0, 10);
    const newStreak = entity.lastStreakDate === yesterday ? (entity.streakDays || 1) + 1 : 1;
    await db
      .update(entities)
      .set({
        streakDays: newStreak,
        lastStreakDate: todayStr,
        hasStartedBot: true,
      })
      .where(eq(entities.id, entity.id))
      .run();
    entity.streakDays = newStreak;
    entity.hasStartedBot = true;
  }

  const action = input?.action || 'get';
  let linkAssetResult = null;
  let botClaimSession = null;

  if (action === 'start_bot_claim') {
    const botUsername = String(input.botUsername || '').trim();
    if (!botUsername) throw new EndpointError('Enter @bot username', { code: 'BAD_INPUT' });
    try {
      botClaimSession = await startBotClaimSession({ ownerEntity: entity, botUsername });
    } catch (err) {
      throw new EndpointError(err.message, { code: 'BOT_CLAIM_ERROR' });
    }
  } else if (action === 'link_artifact') {
    const anchorType = String(input.anchorType || '').toLowerCase();
    const anchorValue = String(input.anchorValue || '').trim();
    if (!anchorType || !anchorValue) throw new EndpointError('Enter link or ID', { code: 'BAD_INPUT' });
    try {
      await addCreationArtifact({ entity, anchorType, anchorValue });
    } catch (err) {
      throw new EndpointError(err.message, { code: 'ARTIFACT_VERIFY_FAILED' });
    }
  } else if (action === 'link_asset') {
    const targetQuery = String(input.targetQuery || '').trim();
    if (!targetQuery) throw new EndpointError('Enter @channel, @bot, or @alt', { code: 'BAD_INPUT' });
    try {
      linkAssetResult = await linkPortfolioAsset({ ownerEntity: entity, targetQuery });
    } catch (err) {
      throw new EndpointError(err.message, { code: 'PORTFOLIO_LINK_FAILED' });
    }
  } else if (action === 'buy_cosmetic') {
    const tierKey = String(input.tier || '').toLowerCase();
    const allTiers = await getAllCosmeticTiers();
    const tier = allTiers[tierKey];

    if (isCreator) {
      const upgraded = await upgradeEntityCosmetic({
        entityId: entity.id,
        tierKey,
      });
      return {
        freeEquipped: true,
        tier: upgraded.tier,
        famePoints: upgraded.famePoints,
      };
    }

    if (
      !tier ||
      tier.active === false ||
      tier.isCreatorOnly ||
      !Number.isSafeInteger(Number(tier.stars)) ||
      Number(tier.stars) < 1
    ) {
      throw new EndpointError('This tier cannot be purchased.', {
        code: 'BAD_INPUT',
      });
    }

    const payerTelegramId = Number(ctx.initData.user.id);
    if (!Number.isSafeInteger(payerTelegramId) || payerTelegramId < 1) {
      throw new EndpointError('Authenticated Telegram identity is unavailable.', {
        code: 'AUTH_REQUIRED',
      });
    }

    const purchase = await createPurchaseIntent({
      payerTelegramId,
      entityId: entity.id,
      purpose: 'buy_cosmetic',
      expectedStars: Number(tier.stars),
      metadata: { tierKey },
    });

    const invoiceUrl = await api.createInvoiceLink({
      title: `TrustKey: ${tier.name}`,
      description: `${tier.description} (+${tier.fameBonus.toLocaleString()} Fame Points)`,
      payload: purchase.invoicePayload,
      provider_token: '',
      currency: 'XTR',
      prices: [{ label: tier.name, amount: Number(tier.stars) }],
    });

    return { invoiceUrl, tier };
  } else if (action === 'get_fame') {
    const fameList = await getHallOfFame(30);
    return { fameList };
  } else if (action === 'get_transparency') {
    return { specs: TRANSPARENCY_SPECS };
  } else if (action === 'send_badge_to_chat') {
    const vector = await recomputeTrustVector(entity.id);
    const nodes = await db.select().from(creationNodes)
      .where(eq(creationNodes.entityId, entity.id)).all();
    const portfolio = await getPortfolioForEntity(entity.id);
    const verifiedNodes = nodes.filter((n) => n.verified);
    const verifiedAssets = portfolio.filter((p) => p.link?.verified);

    const vc = await issueVerifiableCredential({
      entity,
      vector,
      credentialType: 'vector',
      evidenceItems: verifiedNodes.map((n) => ({
        nodeId: n.id,
        anchorType: n.anchorType,
        proofHash: n.proofHash,
      })),
    });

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
    const bundleB64 = stringToBase64Url(JSON.stringify(passportBundle));
    const fullVerifierUrl = `https://app9013598020.tgcloud.ai/verify.html#passport=${bundleB64}`;
    const compactVerifierUrl = `https://app9013598020.tgcloud.ai/verify.html#q=${vc.sdJwt}`;
    const webVerifierUrl = fullVerifierUrl.length <= 1024 ? fullVerifierUrl : compactVerifierUrl;

    const caption =
      `🛡️ <b>TRUSTKEY SOVEREIGN DIGITAL PASSPORT</b>\n` +
      `<b>Holder:</b> ${escHtml(entity.displayName || entity.username || entity.telegramId)}\n` +
      `<b>Authority:</b> @VerifyMeTrustOSBot · W3C VC 2.0\n` +
      `<b>Cryptography:</b> Ed25519 + NIST FIPS 204 ML-DSA-65\n` +
      `<b>Key ID:</b> <code>${escHtml(vc.keyId)}</code>\n` +
      `<b>Merkle Root:</b> <code>${escHtml(vc.merkleRoot.slice(0, 24))}…</code>`;

    const replyMarkup = webVerifierUrl.length <= 1024
      ? { inline_keyboard: [[{ text: '🌐 Open Verified Web Dossier', url: webVerifierUrl }]] }
      : undefined;

    try {
      if (typeof input.pngBase64 === 'string' && input.pngBase64.length > 100) {
        const pngBytes = pureBase64ToBytes(input.pngBase64);
        await api.sendPhoto({
          chat_id: tgUser.id,
          photo: new InputFile(pngBytes, `trustkey-passport-${entity.telegramId}.png`),
          caption,
          parse_mode: 'HTML',
          reply_markup: replyMarkup,
        });
        if (input.asDocument) {
          await api.sendDocument({
            chat_id: tgUser.id,
            document: new InputFile(pngBytes, `trustkey-passport-${entity.telegramId}-HD.png`),
            caption: 'Uncompressed Retina PNG · Embedded Portrait & LSB Cryptographic Watermark',
          });
        }
      } else {
        await api.sendMessage({
          chat_id: tgUser.id,
          text: caption,
          parse_mode: 'HTML',
          disable_web_page_preview: true,
          reply_markup: replyMarkup,
        });
      }
    } catch (tgErr) {
      throw new EndpointError('Telegram delivery error: ' + (tgErr?.description || tgErr?.message || String(tgErr)));
    }

    return {
      success: true,
      delivered: 'signed_dossier',
      keyId: vc.keyId,
      merkleRoot: vc.merkleRoot,
      verifyUrl: webVerifierUrl,
    };
  } else if (action === 'send_certificate') {
    const vector = await recomputeTrustVector(entity.id);
    const freshEnt = await db.select().from(entities).where(eq(entities.id, entity.id)).get();
    const me = await api.getMe();
    const nodes = await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all();
    const portfolio = await getPortfolioForEntity(entity.id);
    const verifiedNodes = nodes.filter((n) => n.verified);
    const verifiedAssets = portfolio.filter((p) => p.link.verified);
    const allTiers = await getAllCosmeticTiers();
    const tier = allTiers[freshEnt.cosmeticTier] || allTiers.standard;

    const escHtml = (s) => String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    const p = (v) => `${Math.round((Number(v) || 0) * 100)}%`;

    const label = freshEnt.username ? `@${escHtml(freshEnt.username)}` : escHtml(freshEnt.displayName || freshEnt.telegramId);
    const workLines = verifiedNodes.length ? verifiedNodes.map((n) => `• ${escHtml(n.title)}`).join('\n') : '• No external work linked yet';
    const assetLines = verifiedAssets.length ? verifiedAssets.map((a) => `• ${a.target.username ? '@' + escHtml(a.target.username) : escHtml(a.target.displayName)}`).join('\n') : '• Primary account only';
    const verifyLink = `https://t.me/${me.username}?start=verify_${freshEnt.telegramId}`;
    const crown = freshEnt.customTitle ? `⚡ <b>[${escHtml(freshEnt.customTitle)}]</b> ` : (tier.key !== 'standard' ? `👑 <b>[${tier.title}]</b> ` : '');

    await api.sendMessage({
      chat_id: tgUser.id,
      parse_mode: 'HTML',
      disable_web_page_preview: true,
      text:
        `<b>TRUSTKEY PROFILE SNAPSHOT</b>\n` +
        `<i>Informational reputation snapshot. This is not a cryptographically signed credential.</i>\n\n` +
        `<blockquote><b>Account:</b> ${crown}${label}\n<b>Continuity:</b> ${escHtml(freshEnt.continuityState || 'unknown').toUpperCase()} · <b>LVL ${calculateUserLevel(freshEnt.famePoints)} (${freshEnt.famePoints.toLocaleString()} FAME)</b>\n` +
        `<b>Identity:</b> ${p(vector.identity.value)}  |  <b>Work:</b> ${p(vector.creation.value)}  |  <b>Behavior:</b> ${p(vector.behavioral.value)}</blockquote>\n\n` +
        `<blockquote expandable><b>Verified Work &amp; Creations:</b>\n${workLines}\n\n<b>Linked Channels &amp; Accounts:</b>\n${assetLines}</blockquote>\n\n` +
        `🔎 <a href="${verifyLink}">Verify live with @${escHtml(me.username)}</a>`,
    });
    return { success: true };
  }

  let targetEntity = entity;
  let resolvedMeta = null;

  if (input?.targetQuery) {
    const resolved = await resolveAnyTelegramEntity(input.targetQuery);
    if (!resolved?.entity) {
      throw new EndpointError(`Could not find "${input.targetQuery}". Try forwarding their message to the bot.`, { code: 'NOT_FOUND' });
    }
    targetEntity = resolved.entity;
    resolvedMeta = {
      source: resolved.source,
      privacyShielded: Boolean(resolved.privacyShielded),
      publicBio: resolved.publicBio || '',
      publicExtra: resolved.publicExtra || '',
    };
  } else {
    targetEntity = await db.select().from(entities).where(eq(entities.id, entity.id)).get();
  }

  const vector = await recomputeTrustVector(targetEntity.id);
  const routing = computeEconomicRouting({ entity: targetEntity, vector });

  const [nodes, edges, events, atts, portfolio, allCosmetics] = await Promise.all([
    db.select().from(creationNodes).where(eq(creationNodes.entityId, targetEntity.id)).all(),
    db.select().from(creationEdges).where(eq(creationEdges.entityId, targetEntity.id)).all(),
    db.select().from(continuityEvents).where(eq(continuityEvents.entityId, targetEntity.id)).orderBy(desc(continuityEvents.observedAt)).limit(10).all(),
    db.select().from(attestations).where(eq(attestations.targetEntityId, targetEntity.id)).orderBy(desc(attestations.createdAt)).limit(20).all(),
    getPortfolioForEntity(targetEntity.id),
    getAllCosmeticTiers(),
  ]);

  const activeFame = computeFamePoints({
    entity: targetEntity,
    vector,
    creationCount: nodes.filter((n) => n.verified).length,
    linkedCount: portfolio.filter((p) => p.link.verified).length,
  });

  if (activeFame !== targetEntity.famePoints) {
    await db.update(entities).set({ famePoints: activeFame }).where(eq(entities.id, targetEntity.id)).run();
    targetEntity.famePoints = activeFame;
  }

  let botUsername = null;
  try {
    const me = await api.getMe();
    botUsername = me?.username || null;
  } catch {
    botUsername = null;
  }

  const verifiedBadges = [
    ...nodes.filter((n) => n.verified).map((n) => n.title),
    ...portfolio.filter((p) => p.link.verified).map((p) => p.target.username ? `@${p.target.username}` : p.target.displayName),
  ];

  let embeddedAvatarDataUri = null;
  try {
    const photoResult = await api.getUserProfilePhotos({ user_id: targetEntity.telegramId, limit: 1 });
    if (photoResult?.photos?.length > 0 && photoResult.photos[0].length > 0) {
      const bestPhoto = photoResult.photos[0][photoResult.photos[0].length - 1];
      const photoBytes = await api.getFileContent(bestPhoto.file_id);
      if (photoBytes && photoBytes.length > 0) {
        embeddedAvatarDataUri = `data:image/jpeg;base64,${bytesToBase64(photoBytes)}`;
      }
    }
  } catch {}

  const proofPackSvg = await renderProofPackSvg({
    entity: targetEntity,
    vector,
    merkleRoot: nodes[0]?.proofHash || `tk_${targetEntity.telegramId}`,
    botUsername: botUsername || 'VerifyMeTrustOSBot',
    verifiedBadges,
    embeddedAvatarDataUri,
  });

  return {
    viewerId: entity.id,
    viewerTelegramId: entity.telegramId,
    isAdmin,
    isCreator,
    userLevel: calculateUserLevel(targetEntity.famePoints),
    streakDays: targetEntity.streakDays || 1,
    isSelf: targetEntity.id === entity.id,
    isProvisional: isProvisionalEntity(targetEntity),
    botUsername,
    entity: targetEntity,
    resolvedMeta,
    linkAssetResult,
    botClaimSession,
    vector,
    routing,
    creationNodes: nodes,
    creationEdges: edges,
    continuityEvents: events,
    attestations: atts,
    portfolio,
    cosmeticTiers: allCosmetics,
    transparencySpecs: TRANSPARENCY_SPECS,
    proofPackSvg,
  };
}
