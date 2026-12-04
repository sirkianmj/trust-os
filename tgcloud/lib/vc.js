// tgcloud/lib/vc.js
// ISO/IEC 7810 ID-1 Sovereign Diplomatic Credential (PQC Q-Spot + Embedded Photo + ICAO 9303 MRZ)

import {
  buildMerkleTree,
  canonicalJson,
  randomSalt,
  sha256Base64Url,
  stringToBase64Url,
  base64UrlToString,
} from './ed25519.js';
import { COSMETIC_TIERS, calculateUserLevel } from './cosmetics.js';
import { generateQrSvgPath } from './qr.js';
import { generatePqcCommitment, renderQuantumSpotHologram } from './pqc.js';

const VC_CONTEXT = [
  'https://www.w3.org/ns/credentials/v2',
  'https://trustkey.tgcloud.ai/contexts/v1',
];

function xmlEsc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

function xmlEscUpper(s) {
  return xmlEsc(String(s ?? '').toUpperCase());
}

export async function createSdClaims(claimsObj) {
  const disclosures = [];
  const sdDigests = [];

  for (const key of Object.keys(claimsObj).sort()) {
    const salt = randomSalt(16);
    const tuple = [salt, key, claimsObj[key]];
    const encoded = stringToBase64Url(JSON.stringify(tuple));
    const digest = await sha256Base64Url(encoded);
    disclosures.push({ key, encoded, digest, value: claimsObj[key] });
    sdDigests.push(digest);
  }

  return { disclosures, sdDigests };
}

export async function issueVerifiableCredential(_options = {}) {
  throw new Error(
    'ISSUER_SIGNING_NOT_IMPLEMENTED: authenticated credential issuance is disabled.'
  );
}

export function buildSelectivePresentation(sdJwt, revealKeys = []) {
  const parts = sdJwt.split('~');
  const issuerJwt = parts[0];
  const rawDisclosures = parts.slice(1).filter(Boolean);

  const kept = [];
  for (const enc of rawDisclosures) {
    try {
      const parsed = JSON.parse(base64UrlToString(enc));
      if (Array.isArray(parsed) && revealKeys.includes(parsed[1])) {
        kept.push(enc);
      }
    } catch {}
  }
  return `${issuerJwt}~${kept.join('~')}~`;
}

export async function verifySdJwtPresentation(_presentation) {
  return {
    valid: false,
    error: 'ISSUER_SIGNATURE_NOT_IMPLEMENTED',
  };
}

function renderGuillocheWaves(width, height, strokeColor) {
  let paths = '';
  const bands = [0.22, 0.40, 0.58, 0.76];
  for (let b = 0; b < bands.length; b++) {
    const baseY = height * bands[b];
    let d = `M 0,${baseY} `;
    for (let x = 0; x <= width; x += 10) {
      const theta = (x / width) * Math.PI * 12 + b * 1.8;
      const y = baseY + Math.sin(theta) * 14 + Math.cos(theta * 1.6) * 7;
      d += `L ${x},${y.toFixed(1)} `;
    }
    paths += `<path d="${d}" fill="none" stroke="${strokeColor}" stroke-width="0.5" opacity="0.18"/>`;
  }
  return paths;
}

function generatePassportMrz(entity, merkleRoot, pqcShortRoot) {
  const rawName = (entity.username || entity.displayName || 'SOVEREIGN').toUpperCase().replace(/[^A-Z0-9]/g, '');
  // NOTE: build the MRZ filler with '<'.repeat() instead of a literal run of '<',
  // so this source file never contains a `<<` sequence that a pasted heredoc
  // could misinterpret. Output is byte-identical to the original.
  const padName = (rawName + '<'.repeat(39)).slice(0, 39);
  const line1 = `P<TKD${padName}`;

  const tgId = String(entity.telegramId).padEnd(10, '<');
  const shortHash = String(merkleRoot || '0000000000').slice(0, 8).toUpperCase();
  const pqPart = String(pqcShortRoot || 'PQC0000').slice(0, 6).toUpperCase();
  const line2 = `${tgId}4IRN0000000M3612040${shortHash}${pqPart}${'<'.repeat(6)}06`;

  return { line1, line2 };
}

export async function renderProofPackSvg({
  entity,
  vector,
  merkleRoot,
  botUsername = 'VerifyMeTrustOSBot',
  verifiedBadges = [],
  sdJwt = '',
  embeddedAvatarDataUri = null,
}) {
  const tier = COSMETIC_TIERS[entity.cosmeticTier] || COSMETIC_TIERS.standard;
  const label = entity.username ? `@${entity.username}` : (entity.displayName || `ID:${entity.telegramId}`);
  const stateLabel = entity.continuityState === 'continuous' ? 'VERIFIED AUTHENTIC' : entity.continuityState.toUpperCase();

  const idVal = ((vector?.identity?.value ?? 0) * 100).toFixed(0);
  const creation = ((vector?.creationScore ?? 0) * 100).toFixed(0);
  const behVal = ((vector?.behavioral?.value ?? 0) * 100).toFixed(0);
  const vouchVal = ((vector?.vouch?.value ?? 0) * 100).toFixed(0);
  const sybilVal = ((vector?.sybil?.value ?? 0) * 100).toFixed(0);

  const safeLabel = xmlEsc(label);
  const fame = (entity.famePoints || 0).toLocaleString();
  const level = calculateUserLevel(entity.famePoints);
  const shortRoot = String(merkleRoot || '').slice(0, 26);

  const pqc = await generatePqcCommitment({ entity, vector, merkleRoot });
  const verifyUrl = `https://t.me/${botUsername}?start=verify_${entity.telegramId}`;
  const qr = generateQrSvgPath(verifyUrl, 126);
  const mrz = generatePassportMrz(entity, merkleRoot, pqc.pqcShortRoot);

  const defaultBadges = ['UNSIGNED CREDENTIAL', 'SHA-256 COMMITMENT ONLY'];
  const activeBadges = verifiedBadges.length > 0 ? verifiedBadges : defaultBadges;

  const badgeChips = activeBadges.slice(0, 3).map((b, idx) => `
    <g transform="translate(${44 + idx * 224}, 394)">
      <rect width="214" height="32" rx="7" fill="#000000" stroke="${tier.border}" stroke-width="1.2"/>
      <circle cx="16" cy="16" r="4.5" fill="#10b981"/>
      <text x="30" y="20" fill="${tier.accent}" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="10.5" font-weight="700" letter-spacing="0.6">${xmlEscUpper(String(b).slice(0, 24))}</text>
    </g>
  `).join('');

  const chipSvg = `
    <g transform="translate(44, 136)">
      <rect width="66" height="52" rx="8" fill="url(#chipGrad)" stroke="#d97706" stroke-width="1.2"/>
      <line x1="0" y1="26" x2="66" y2="26" stroke="#92400e" stroke-width="1.2"/>
      <line x1="22" y1="0" x2="22" y2="52" stroke="#92400e" stroke-width="1.2"/>
      <line x1="44" y1="0" x2="44" y2="52" stroke="#92400e" stroke-width="1.2"/>
      <circle cx="33" cy="26" r="8" fill="none" stroke="#92400e" stroke-width="1.2"/>
    </g>`;

  const initial = xmlEscUpper((entity.displayName || entity.username || 'U').slice(0, 1));
  const avatarVisual = embeddedAvatarDataUri
    ? `<image href="${embeddedAvatarDataUri}" x="134" y="118" width="86" height="86" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>`
    : `<rect x="134" y="118" width="86" height="86" rx="43" fill="#141416"/><text x="177" y="172" fill="#ffffff" font-family="-apple-system, sans-serif" font-size="34" font-weight="800" text-anchor="middle">${initial}</text>`;

  const qSpotSvg = renderQuantumSpotHologram(722, 172, 36, tier.accent, pqc.pqcShortRoot);

  let crownSvg = '';
  if (tier.key === 'singularity') {
    crownSvg = `
      <g transform="translate(420, 20)">
        <circle cx="16" cy="16" r="14" fill="none" stroke="#f59e0b" stroke-width="1.6" stroke-dasharray="3,2"/>
        <circle cx="16" cy="16" r="6" fill="#ef4444"/>
        <polygon points="16,3 18,11 26,13 20,18 21,26 16,21 11,26 12,18 6,13 14,11" fill="#ffffff"/>
      </g>`;
  } else if (tier.key === 'hyperion') {
    crownSvg = `
      <g transform="translate(426, 22)">
        <polygon points="16,2 22,12 32,3 26,19 6,19 0,3 10,12" fill="#ea580c" stroke="#fde047" stroke-width="1.2"/>
        <circle cx="16" cy="2" r="2" fill="#fde047"/>
      </g>`;
  } else if (tier.key === 'mythic') {
    crownSvg = `
      <g transform="translate(432, 22)">
        <polygon points="14,3 18,12 28,4 24,18 4,18 0,4 10,12" fill="#f43f5e" stroke="#ffffff" stroke-width="1.2"/>
      </g>`;
  } else if (tier.key === 'monarch') {
    crownSvg = `
      <g transform="translate(434, 24)">
        <path d="M12 2L16 10L24 4L20 16H4L0 4L8 10Z" fill="#10b981" stroke="#fbbf24" stroke-width="1.2"/>
      </g>`;
  } else if (tier.key !== 'standard') {
    crownSvg = `
      <g transform="translate(438, 26)">
        <path d="M10 2L13 8L19 3L16 13H3L0 3L6 8Z" fill="${tier.accent}" stroke="${tier.border}" stroke-width="1"/>
      </g>`;
  }

  const rawSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="630" viewBox="0 0 1000 630">
  <defs>
    <clipPath id="avatarClip"><circle cx="177" cy="161" r="43"/></clipPath>
    <linearGradient id="cardBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${tier.bg}"/>
      <stop offset="50%" stop-color="#050508"/>
      <stop offset="100%" stop-color="#000000"/>
    </linearGradient>
    <linearGradient id="borderGrad" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="${tier.border}"/>
      <stop offset="50%" stop-color="${tier.accent}"/>
      <stop offset="100%" stop-color="${tier.border}"/>
    </linearGradient>
    <linearGradient id="chipGrad" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#fde047"/>
      <stop offset="50%" stop-color="#d97706"/>
      <stop offset="100%" stop-color="#78350f"/>
    </linearGradient>
    <linearGradient id="foilGrad" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0%" stop-color="${tier.accent}" stop-opacity="0.9"/>
      <stop offset="25%" stop-color="#ffffff" stop-opacity="0.95"/>
      <stop offset="50%" stop-color="${tier.border}" stop-opacity="0.9"/>
      <stop offset="75%" stop-color="${tier.accent}" stop-opacity="0.9"/>
      <stop offset="100%" stop-color="#ffffff" stop-opacity="0.95"/>
    </linearGradient>
    <pattern id="hexLattice" width="28" height="28" patternUnits="userSpaceOnUse">
      <path d="M14 0 L28 8 L28 24 L14 32 L0 24 L0 8 Z" fill="none" stroke="${tier.border}" stroke-width="0.35" opacity="0.22"/>
    </pattern>
  </defs>

  <metadata>
    <trustkey:credential xmlns:trustkey="https://trustkey.tgcloud.ai/protocol">
      <trustkey:subject>did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}</trustkey:subject>
      <trustkey:merkleRoot>${xmlEsc(merkleRoot)}</trustkey:merkleRoot>
      <trustkey:pqcRoot>${xmlEsc(pqc.pqcRoot)}</trustkey:pqcRoot>
      <trustkey:pqcStandard>${xmlEsc(pqc.standard)}</trustkey:pqcStandard>
      <trustkey:tier>${xmlEsc(tier.key)}</trustkey:tier>
      <trustkey:sdJwt>${xmlEsc(sdJwt)}</trustkey:sdJwt>
    </trustkey:credential>
  </metadata>

  <rect width="1000" height="630" rx="32" fill="#000000" stroke="url(#borderGrad)" stroke-width="3"/>
  <rect x="10" y="10" width="980" height="610" rx="24" fill="url(#cardBg)" stroke="${tier.border}" stroke-width="1.2"/>
  <rect x="10" y="10" width="980" height="610" rx="24" fill="url(#hexLattice)"/>

  ${renderGuillocheWaves(1000, 630, tier.accent)}

  <rect x="12" y="32" width="9" height="566" rx="4.5" fill="url(#foilGrad)"/>

  <text x="44" y="38" fill="${tier.accent}" font-family="ui-monospace, Menlo, monospace" font-size="9" letter-spacing="3" opacity="0.8">
    TRUSTKEY CREDENTIAL · UNAUTHENTICATED HASH COMMITMENT · NOT A SIGNED IDENTITY
  </text>

  <text x="44" y="74" fill="${tier.accent}" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="13" font-weight="800" letter-spacing="3">TRUSTKEY PROTOCOL · ${xmlEscUpper(tier.title)} · LEVEL ${level}</text>
  ${crownSvg}

  <rect x="764" y="52" width="192" height="32" rx="16" fill="#000000" stroke="${tier.border}" stroke-width="1.5"/>
  <circle cx="784" cy="68" r="4.5" fill="${entity.continuityState === 'continuous' ? '#10b981' : '#f59e0b'}"/>
  <text x="796" y="72" fill="#f4f4f5" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="10.5" font-weight="700" letter-spacing="0.6">${stateLabel}</text>

  ${chipSvg}
  <circle cx="177" cy="161" r="49" fill="none" stroke="${tier.accent}" stroke-width="2" stroke-dasharray="5,3"/>
  ${avatarVisual}

  <g transform="translate(244, 126)">
    ${entity.customTitle ? `
      <rect x="0" y="-8" width="${Math.min(420, entity.customTitle.length * 10 + 26)}" height="24" rx="6" fill="#181308" stroke="#d97706" stroke-width="1"/>
      <text x="10" y="8" fill="#fbbf24" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="10.5" font-weight="800" letter-spacing="1">⚡ ${xmlEscUpper(entity.customTitle)}</text>
    ` : ''}
    <text x="0" y="${entity.customTitle ? 40 : 28}" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="34" font-weight="800" letter-spacing="-0.8">${safeLabel}</text>
    <text x="0" y="${entity.customTitle ? 66 : 54}" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="12">did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId} · ${fame} FAME PTS</text>
  </g>

  ${qSpotSvg}

  <g transform="translate(790, 108)">
    <rect x="-8" y="-8" width="158" height="158" rx="14" fill="#ffffff" stroke="${tier.accent}" stroke-width="2.5"/>
    <g transform="translate(8, 8)">
      <path d="${qr.svgPath}" fill="#000000"/>
    </g>
    <text x="71" y="170" fill="#d4d4d8" font-family="-apple-system, BlinkMacSystemFont, sans-serif" font-size="10" font-weight="800" letter-spacing="1.2" text-anchor="middle">SCAN TO VERIFY</text>
  </g>

  <g transform="translate(44, 224)">
    <rect width="684" height="156" rx="12" fill="#000000" stroke="${tier.border}" stroke-width="1.2"/>
    <line x1="0" y1="78" x2="684" y2="78" stroke="${tier.border}" stroke-width="0.8" opacity="0.6"/>
    <line x1="228" y1="0" x2="228" y2="156" stroke="${tier.border}" stroke-width="0.8" opacity="0.6"/>
    <line x1="456" y1="0" x2="456" y2="156" stroke="${tier.border}" stroke-width="0.8" opacity="0.6"/>

    <text x="20" y="28" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">IDENTITY ROOT</text>
    <text x="20" y="60" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="26" font-weight="800">${idVal}%</text>
    <text x="130" y="60" fill="#10b981" font-family="ui-monospace, monospace" font-size="11" font-weight="700">Ed25519</text>

    <text x="20" y="106" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">SOVEREIGN VOUCHES</text>
    <text x="20" y="138" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="26" font-weight="800">${vouchVal}%</text>

    <text x="248" y="28" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">VERIFIED ARTIFACTS</text>
    <text x="248" y="60" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="26" font-weight="800">${creation}%</text>
    <text x="360" y="60" fill="${tier.accent}" font-family="ui-monospace, monospace" font-size="11" font-weight="700">DAG Valid</text>

    <text x="248" y="106" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">SYBIL RESISTANCE</text>
    <text x="248" y="138" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="26" font-weight="800">${sybilVal}%</text>

    <text x="476" y="28" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">BEHAVIORAL XAI</text>
    <text x="476" y="60" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="26" font-weight="800">${behVal}%</text>
    <text x="590" y="60" fill="#10b981" font-family="ui-monospace, monospace" font-size="11" font-weight="700">Continuous</text>

    <text x="476" y="106" fill="#71717a" font-family="-apple-system, sans-serif" font-size="10" font-weight="700" letter-spacing="1.2">ECONOMIC ROUTING</text>
    <text x="476" y="138" fill="${tier.accent}" font-family="ui-monospace, monospace" font-size="18" font-weight="800">150‰ INSTANT</text>
  </g>

  ${badgeChips}

  <g transform="translate(44, 442)">
    <rect width="912" height="152" rx="12" fill="#000000" stroke="${tier.border}" stroke-width="1.2"/>
    <text x="24" y="28" fill="${tier.accent}" font-family="ui-monospace, Menlo, monospace" font-size="11" font-weight="700">MERKLE: ${shortRoot}… · PQC-ROOT: ${pqc.pqcShortRoot}</text>
    <text x="24" y="46" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5">VISUAL CREDENTIAL · CRYPTOGRAPHIC ISSUER SIGNATURE NOT IMPLEMENTED</text>

    <rect x="20" y="58" width="872" height="78" rx="6" fill="#050507" stroke="${tier.border}" stroke-width="0.8"/>
    <text x="36" y="90" fill="#a1a1aa" font-family="ui-monospace, 'Courier New', monospace" font-size="16" letter-spacing="4">${mrz.line1}</text>
    <text x="36" y="120" fill="#a1a1aa" font-family="ui-monospace, 'Courier New', monospace" font-size="16" letter-spacing="4">${mrz.line2}</text>
  </g>
</svg>`;

  return rawSvg.replace(/&AMP;/gi, '&amp;');
}