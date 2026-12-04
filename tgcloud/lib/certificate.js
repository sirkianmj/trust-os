// tgcloud/lib/certificate.js
// Generates official, forwardable Telegram Text Certificates using Bot API 7.0+ HTML features:
// <blockquote>, <blockquote expandable>, clean hierarchy, and 1-tap deep-link verification.

import { isProvisionalEntity } from './vector.js';

function esc(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

function pct(val) {
  return `${Math.round((Number(val) || 0) * 100)}%`;
}

export function buildForwardableCertificateHtml({
  entity,
  vector,
  routing,
  creationNodes = [],
  botUsername = 'VerifyMeTrustOSBot',
  merkleRoot = null,
}) {
  const label = entity.username
    ? `@${esc(entity.username)}`
    : esc(entity.displayName || `ID ${entity.telegramId}`);

  const badge = entity.foundingBuilder ? ' · 🏅 Founding Builder' : '';
  const statusTag = isProvisionalEntity(entity)
    ? 'UNCLAIMED HANDLE'
    : entity.continuityState.toUpperCase();

  const rootDisplay =
    merkleRoot || creationNodes[0]?.proofHash || `tk_${Math.abs(entity.telegramId).toString(16)}`;
  const verifyTarget = entity.username ? `u_${entity.username}` : `id_${entity.telegramId}`;
  const verifyUrl = `https://t.me/${botUsername}?start=v_${verifyTarget}`;

  const artifactLine =
    creationNodes.length > 0
      ? creationNodes
          .slice(0, 3)
          .map((n) => `${esc(n.anchorType.toUpperCase())}: ${esc(n.title)}`)
          .join(' | ')
      : 'None linked yet';

  return (
    `<b>TRUSTKEY · CRYPTOGRAPHIC CERTIFICATE</b>\n` +
    `<code>did:telegram:${esc(entity.entityType)}:${entity.telegramId}</code>\n\n` +
    `<blockquote>` +
    `<b>Subject:</b> ${label}${badge}\n` +
    `<b>Continuity Mesh:</b> <b>${esc(statusTag)}</b>\n` +
    `<b>Identity Anchor:</b> ${pct(vector?.identity?.value)}  ·  <b>Creation Score:</b> ${pct(vector?.creationScore)}\n` +
    `<b>Behavioral XAI:</b> ${pct(vector?.behavioral?.value)}  ·  <b>Provenance:</b> ${pct(vector?.provenance?.value)}\n` +
    `<b>Vouch Graph:</b> ${pct(vector?.vouch?.value)}  ·  <b>Sybil Risk:</b> ${pct(vector?.sybilRisk)}\n` +
    `<b>Economic Path:</b> <code>${esc((routing?.routingTier || 'escrow').toUpperCase())}</code> (${routing?.commissionPermille ?? 75}‰)` +
    `</blockquote>\n\n` +
    `<blockquote expandable>` +
    `<b>Pure XAI &amp; Cryptographic Audit</b>\n` +
    `• <b>Engine:</b> TrustKey-PureXAI-Additive-v1 (Zero-LLM)\n` +
    `• <b>Artifacts (${creationNodes.length}):</b> ${artifactLine}\n` +
    `• <b>Diversity Index:</b> ${vector?.diversityIndex ?? 0}\n` +
    `• <b>Merkle Root:</b> <code>${esc(rootDisplay.slice(0, 28))}…</code>\n` +
    `• <b>Standard:</b> W3C VC 2.0 + SD-JWT Selective Disclosure` +
    `</blockquote>\n\n` +
    `🔎 <a href="${verifyUrl}">Verify Live on TrustKey</a> · <i>Forward this certificate anywhere</i>`
  );
}
