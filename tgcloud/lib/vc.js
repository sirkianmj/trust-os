import {
  buildMerkleTree,
  canonicalJson,
  randomSalt,
  sha256Base64Url,
  stringToBase64Url,
  base64UrlToString,
  bytesToBase64Url,
  base64UrlToBytes,
} from './ed25519.js';
import { COSMETIC_TIERS, calculateUserLevel } from './cosmetics.js';
import { generateQrSvgPath } from './qr.js';
import {
  generatePqcCommitment,
  renderQuantumSpotHologram,
  signHybridMessage,
  verifyHybridMessage,
} from './pqc.js';
import { getRuntimeIssuerKeySet } from './issuer_keys.js';
import { computeEconomicRouting } from './stars.js';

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

export async function issueVerifiableCredential({
  entity,
  vector,
  credentialType = 'vector',
  evidenceItems = [],
  issuerKeySet = null,
  lifetimeSeconds = 90 * 24 * 60 * 60,
} = {}) {
  if (!entity?.telegramId) {
    throw new Error('Valid entity is required to issue a verifiable credential');
  }

  const keySet = issuerKeySet || (await getRuntimeIssuerKeySet());
  const nowSec = Math.floor(Date.now() / 1000);
  const validFrom = new Date(nowSec * 1000).toISOString();
  const validUntil = new Date((nowSec + lifetimeSeconds) * 1000).toISOString();

  const merkleTree = await buildMerkleTree(evidenceItems);
  const pqcCommitment = await generatePqcCommitment({
    entity,
    merkleRoot: merkleTree.root,
    pqcSecretKey: keySet.mlDsa65SecretKey,
    pqcPublicKey: keySet.mlDsa65PublicKey,
    timestampSec: nowSec,
  });

  const disclosableClaims = {
    'predicate:creation_gte_0_5': Number(vector?.creationScore || 0) >= 0.5,
    'predicate:continuity_continuous': entity.continuityState === 'continuous',
    'predicate:sybil_safe': Number(vector?.sybilRisk ?? 1) < 0.5,
    identityScore: Number(vector?.identity?.value ?? 0),
    creationScore: Number(vector?.creationScore ?? 0),
    behavioralScore: Number(vector?.behavioral?.value ?? 0),
    provenanceScore: Number(vector?.provenance?.value ?? 0),
    vouchScore: Number(vector?.vouch?.value ?? 0),
    economicScore: Number(vector?.economic?.value ?? 0),
    sybilScore: Number(vector?.sybil?.value ?? 0),
    famePoints: Number(entity.famePoints || 0),
  };

  const { disclosures, sdDigests } = await createSdClaims(disclosableClaims);

  const vcPayload = {
    '@context': VC_CONTEXT,
    type: ['VerifiableCredential', 'TrustKeyTrustProfile'],
    issuer: {
      id: 'did:web:trustkey.tgcloud.ai',
      keyId: keySet.keyId,
    },
    validFrom,
    validUntil,
    credentialSubject: {
      id: `did:${entity.entityType === 'user' ? 'telegram:user' : `telegram:${entity.entityType}`}:${entity.telegramId}`,
      username: entity.username || null,
      displayName: entity.displayName || null,
      continuityState: entity.continuityState || 'continuous',
      _sd_alg: 'sha-256',
      _sd: sdDigests,
      evidence: {
        merkleRoot: merkleTree.root,
        pqcRoot: pqcCommitment.pqcRoot,
        pqcStandard: pqcCommitment.standard,
        verifiedArtifactCount: evidenceItems.length,
        hashAlgorithm: 'SHA-256',
      },
    },
  };

  const header = {
    alg: 'Ed25519+ML-DSA-65',
    typ: 'vc+sd-jwt',
    kid: keySet.keyId,
  };

  const encodedHeader = stringToBase64Url(canonicalJson(header));
  const encodedPayload = stringToBase64Url(canonicalJson(vcPayload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const hybridSig = await signHybridMessage(
    signingInput,
    keySet.ed25519PrivateKey,
    keySet.mlDsa65SecretKey
  );

  const signatureEnvelope = stringToBase64Url(
    canonicalJson({
      alg: hybridSig.algorithm,
      v: hybridSig.version,
      ed25519: bytesToBase64Url(hybridSig.ed25519Signature),
      mldsa65: bytesToBase64Url(hybridSig.mlDsa65Signature),
    })
  );

  const issuerJwt = `${signingInput}.${signatureEnvelope}`;
  const sdJwt = `${issuerJwt}~${disclosures.map((d) => d.encoded).join('~')}~`;

  return {
    vcPayload,
    sdJwt,
    merkleRoot: merkleTree.root,
    pqcCommitment,
    disclosures,
    keyId: keySet.keyId,
    algorithm: keySet.algorithm,
    ed25519PublicKey: keySet.ed25519PublicKeySpki,
    mlDsa65PublicKey: keySet.mlDsa65PublicKeyBase64Url,
    issuedAt: new Date(nowSec * 1000),
    expiresAt: new Date((nowSec + lifetimeSeconds) * 1000),
  };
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

export async function verifySdJwtPresentation(presentation, issuerKeySet = null) {
  try {
    if (typeof presentation !== 'string' || !presentation.includes('.')) {
      return { valid: false, error: 'MALFORMED_SD_JWT' };
    }

    const parts = presentation.split('~');
    const issuerJwt = parts[0];
    const disclosureParts = parts.slice(1).filter(Boolean);

    const jwtSegments = issuerJwt.split('.');
    if (jwtSegments.length !== 3) {
      return { valid: false, error: 'INVALID_JWT_SEGMENTS' };
    }

    const [encodedHeader, encodedPayload, encodedSigEnvelope] = jwtSegments;
    const header = JSON.parse(base64UrlToString(encodedHeader));
    const payload = JSON.parse(base64UrlToString(encodedPayload));
    const sigEnv = JSON.parse(base64UrlToString(encodedSigEnvelope));

    const keySet = issuerKeySet || (await getRuntimeIssuerKeySet());
    if (header.kid && header.kid !== keySet.keyId) {
      return { valid: false, error: 'UNKNOWN_ISSUER_KEY_ID' };
    }

    const signingInput = `${encodedHeader}.${encodedPayload}`;
    const hybridValid = await verifyHybridMessage(
      signingInput,
      {
        algorithm: sigEnv.alg,
        version: sigEnv.v,
        ed25519Signature: base64UrlToBytes(sigEnv.ed25519),
        mlDsa65Signature: base64UrlToBytes(sigEnv.mldsa65),
      },
      keySet.ed25519PublicKey,
      keySet.mlDsa65PublicKey
    );

    if (!hybridValid) {
      return { valid: false, error: 'HYBRID_SIGNATURE_INVALID' };
    }

    const nowMs = Date.now();
    if (payload.validUntil && Date.parse(payload.validUntil) <= nowMs) {
      return { valid: false, error: 'CREDENTIAL_EXPIRED' };
    }

    const allowedDigests = new Set(payload?.credentialSubject?._sd || []);
    const disclosedClaims = {};

    for (const enc of disclosureParts) {
      const digest = await sha256Base64Url(enc);
      if (!allowedDigests.has(digest)) {
        return { valid: false, error: 'DISCLOSURE_DIGEST_MISMATCH' };
      }
      const tuple = JSON.parse(base64UrlToString(enc));
      if (!Array.isArray(tuple) || tuple.length !== 3) {
        return { valid: false, error: 'INVALID_DISCLOSURE_TUPLE' };
      }
      disclosedClaims[tuple[1]] = tuple[2];
    }

    return {
      valid: true,
      algorithm: 'Ed25519+ML-DSA-65',
      keyId: keySet.keyId,
      issuer: payload.issuer?.id,
      subject: payload.credentialSubject?.id,
      merkleRoot: payload.credentialSubject?.evidence?.merkleRoot || null,
      pqcRoot: payload.credentialSubject?.evidence?.pqcRoot || null,
      disclosedClaims,
    };
  } catch (err) {
    return {
      valid: false,
      error: err?.message || 'VERIFICATION_FAILED',
    };
  }
}

function renderCardRadarGeometry(vector, accentColor) {
  const axes = [
    { key: 'identity', label: 'ID' },
    { key: 'creation', label: 'WORK' },
    { key: 'behavioral', label: 'BEH' },
    { key: 'provenance', label: 'HIST' },
    { key: 'vouch', label: 'VOUCH' },
    { key: 'economic', label: 'XTR' },
    { key: 'sybil', label: 'SAFE' },
  ];
  const cx = 846;
  const cy = 324;
  const r = 64;
  const n = axes.length;

  const rings = [0.33, 0.66, 1].map((scale) => {
    const pts = axes.map((_, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return `${(cx + r * scale * Math.cos(a)).toFixed(1)},${(cy + r * scale * Math.sin(a)).toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="0.9"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + r * Math.cos(a);
    const y2 = cy + r * Math.sin(a);
    const lx = cx + (r + 18) * Math.cos(a);
    const ly = cy + (r + 18) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.07)" stroke-width="0.9"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8" font-weight="600" letter-spacing="0.6" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.08, Number(vector?.[ax.key]?.value || 0));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + r * v * Math.cos(a), cy + r * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.5" fill="${accentColor}"/>`).join('');

  return `
    <g>
      <rect x="742" y="216" width="208" height="206" rx="16" fill="#09090b" stroke="rgba(255,255,255,0.10)" stroke-width="1"/>
      <text x="846" y="238" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" font-weight="600" letter-spacing="1.4" text-anchor="middle">TRUST TOPOLOGY</text>
      ${rings}
      ${spokes}
      <polygon points="${polyPts}" fill="${accentColor}" fill-opacity="0.16" stroke="${accentColor}" stroke-width="1.6"/>
      ${dots}
    </g>
  `;
}

function generateCryptographicProofStrip(entity, merkleRoot, pqcShortRoot, keyId) {
  const subjectDid = `DID:TELEGRAM:${String(entity.entityType || 'USER').toUpperCase()}:${entity.telegramId}`;
  const rootHex = String(merkleRoot || '0'.repeat(32)).slice(0, 24).toUpperCase();
  const pqHex = String(pqcShortRoot || '0'.repeat(16)).slice(0, 16).toUpperCase();
  const kid = String(keyId || 'TK1-UNBOUND').toUpperCase();
  return {
    line1: `${subjectDid}  ·  KEY ${kid}`,
    line2: `MERKLE ${rootHex}  ·  FIPS-204 ML-DSA-65 ${pqHex}`,
  };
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
  const accent = tier.key === 'standard' ? '#e4e4e7' : tier.accent;
  const border = tier.key === 'standard' ? 'rgba(255,255,255,0.14)' : tier.border;

  const label = entity.username ? `@${entity.username}` : (entity.displayName || `ID ${entity.telegramId}`);
  const continuityRaw = String(entity.continuityState || 'CONTINUOUS').toUpperCase();

  const idVal = ((vector?.identity?.value ?? 0) * 100).toFixed(0);
  const creation = ((vector?.creationScore ?? 0) * 100).toFixed(0);
  const behVal = ((vector?.behavioral?.value ?? 0) * 100).toFixed(0);
  const vouchVal = ((vector?.vouch?.value ?? 0) * 100).toFixed(0);
  const sybilVal = ((vector?.sybil?.value ?? 0) * 100).toFixed(0);

  const safeLabel = xmlEsc(label);
  const fame = (entity.famePoints || 0).toLocaleString();
  const level = calculateUserLevel(entity.famePoints);
  const routing = computeEconomicRouting({ entity, vector });
  const routingDisplay = `${routing.commissionPermille}‰ ${String(routing.routingTier || 'escrow').toUpperCase()}`;

  const keySet = await getRuntimeIssuerKeySet();
  const pqc = await generatePqcCommitment({
    entity,
    merkleRoot: merkleRoot || `tk_${entity.telegramId}`,
    pqcSecretKey: keySet.mlDsa65SecretKey,
    pqcPublicKey: keySet.mlDsa65PublicKey,
  });

  const verifyUrl = `https://t.me/${botUsername}?start=verify_${entity.telegramId}`;
  const qr = generateQrSvgPath(verifyUrl, 120);
  const mrz = generateCryptographicProofStrip(entity, merkleRoot, pqc.pqcShortRoot, keySet.keyId);

  const defaultBadges = ['ED25519 + ML-DSA-65', 'W3C VC 2.0 · SD-JWT'];
  const activeBadges = verifiedBadges.length > 0 ? verifiedBadges : defaultBadges;

  const badgePills = activeBadges.slice(0, 3).map((b, idx) => `
    <g transform="translate(${50 + idx * 226}, 442)">
      <rect width="214" height="30" rx="8" fill="#09090b" stroke="rgba(255,255,255,0.12)" stroke-width="1"/>
      <circle cx="15" cy="15" r="3.5" fill="#10b981"/>
      <text x="28" y="19" fill="#d4d4d8" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif" font-size="10.5" font-weight="600" letter-spacing="0.4">${xmlEscUpper(String(b).slice(0, 23))}</text>
    </g>
  `).join('');

  const initial = xmlEscUpper((entity.displayName || entity.username || 'U').replace(/^@/, '').slice(0, 1));
  const avatarVisual = embeddedAvatarDataUri
    ? `<image href="${embeddedAvatarDataUri}" x="50" y="96" width="84" height="84" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>`
    : `<rect x="50" y="96" width="84" height="84" rx="42" fill="#18181b"/><text x="92" y="149" fill="#f4f4f5" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="32" font-weight="700" text-anchor="middle">${initial}</text>`;

  const radarSvg = renderCardRadarGeometry(vector, accent);

  const rawSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="630" viewBox="0 0 1000 630">
  <defs>
    <clipPath id="avatarClip"><circle cx="92" cy="138" r="42"/></clipPath>
    <linearGradient id="titaniumBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="#121215"/>
      <stop offset="55%" stop-color="#09090b"/>
      <stop offset="100%" stop-color="#040405"/>
    </linearGradient>
    <linearGradient id="rimLight" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${accent}" stop-opacity="0.65"/>
      <stop offset="50%" stop-color="rgba(255,255,255,0.16)"/>
      <stop offset="100%" stop-color="${border}"/>
    </linearGradient>
    <pattern id="microDot" width="16" height="16" patternUnits="userSpaceOnUse">
      <circle cx="1" cy="1" r="0.6" fill="rgba(255,255,255,0.06)"/>
    </pattern>
  </defs>

  <metadata>
    <trustkey:credential xmlns:trustkey="https://trustkey.tgcloud.ai/protocol">
      <trustkey:subject>did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}</trustkey:subject>
      <trustkey:keyId>${xmlEsc(keySet.keyId)}</trustkey:keyId>
      <trustkey:merkleRoot>${xmlEsc(merkleRoot)}</trustkey:merkleRoot>
      <trustkey:pqcRoot>${xmlEsc(pqc.pqcRoot)}</trustkey:pqcRoot>
      <trustkey:pqcStandard>${xmlEsc(pqc.standard)}</trustkey:pqcStandard>
      <trustkey:pqcSignature>${xmlEsc(pqc.signatureBase64Url || '')}</trustkey:pqcSignature>
      <trustkey:tier>${xmlEsc(tier.key)}</trustkey:tier>
      <trustkey:sdJwt>${xmlEsc(sdJwt)}</trustkey:sdJwt>
    </trustkey:credential>
  </metadata>

  <!-- Outer Titanium Chassis -->
  <rect width="1000" height="630" rx="28" fill="#050507"/>
  <rect x="1" y="1" width="998" height="628" rx="27" fill="url(#titaniumBg)" stroke="url(#rimLight)" stroke-width="1.5"/>
  <rect x="1" y="1" width="998" height="628" rx="27" fill="url(#microDot)"/>

  <!-- Top Editorial Header -->
  <text x="50" y="52" fill="#a1a1aa" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="11.5" font-weight="700" letter-spacing="3.2">TRUSTKEY  ·  SOVEREIGN DIGITAL PASSPORT</text>
  <text x="50" y="70" fill="#52525b" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" letter-spacing="1.4">W3C VC 2.0  ·  SD-JWT  ·  HYBRID ED25519 + NIST FIPS 204 ML-DSA-65</text>

  <!-- Continuity Status Pill -->
  <rect x="752" y="36" width="198" height="30" rx="15" fill="#09090b" stroke="rgba(255,255,255,0.12)" stroke-width="1"/>
  <circle cx="770" cy="51" r="4" fill="#10b981"/>
  <text x="783" y="55" fill="#e4e4e7" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" font-weight="600" letter-spacing="0.8">${continuityRaw}</text>

  <!-- Subject Identity Block -->
  <circle cx="92" cy="138" r="46" fill="none" stroke="${accent}" stroke-width="1.5" opacity="0.85"/>
  ${avatarVisual}

  <g transform="translate(158, 108)">
    <text x="0" y="0" fill="${accent}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10.5" font-weight="700" letter-spacing="1.8">${xmlEscUpper(entity.customTitle || tier.title)}  ·  LEVEL ${level}</text>
    <text x="0" y="34" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="34" font-weight="700" letter-spacing="-0.8">${safeLabel}</text>
    <text x="0" y="58" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5">did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}  ·  ${fame} FAME</text>
  </g>

  <!-- Minimalist QR Verification Plate -->
  <g transform="translate(812, 74)">
    <rect x="-14" y="-14" width="148" height="148" rx="14" fill="#ffffff"/>
    <path d="${qr.svgPath}" fill="#000000" shape-rendering="crispEdges"/>
  </g>

  <!-- 6-Cell Precision Telemetry Grid -->
  <g transform="translate(50, 216)">
    <rect width="672" height="206" rx="16" fill="#09090b" stroke="rgba(255,255,255,0.10)" stroke-width="1"/>
    <line x1="0" y1="103" x2="672" y2="103" stroke="rgba(255,255,255,0.07)" stroke-width="1"/>
    <line x1="224" y1="0" x2="224" y2="206" stroke="rgba(255,255,255,0.07)" stroke-width="1"/>
    <line x1="448" y1="0" x2="448" y2="206" stroke="rgba(255,255,255,0.07)" stroke-width="1"/>

    <!-- Row 1 -->
    <text x="24" y="34" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">IDENTITY ANCHOR</text>
    <text x="24" y="74" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${idVal}%</text>
    <text x="122" y="74" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="10.5" font-weight="600">Ed25519</text>

    <text x="248" y="34" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">VERIFIED WORK</text>
    <text x="248" y="74" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${creation}%</text>
    <text x="346" y="74" fill="${accent}" font-family="ui-monospace, Menlo, monospace" font-size="10.5" font-weight="600">DAG</text>

    <text x="472" y="34" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">BEHAVIORAL XAI</text>
    <text x="472" y="74" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${behVal}%</text>
    <text x="570" y="74" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="10.5" font-weight="600">Welford</text>

    <!-- Row 2 -->
    <text x="24" y="137" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">SOVEREIGN VOUCHES</text>
    <text x="24" y="177" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${vouchVal}%</text>

    <text x="248" y="137" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">SYBIL SAFETY</text>
    <text x="248" y="177" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${sybilVal}%</text>

    <text x="472" y="137" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.2">ECONOMIC ROUTING</text>
    <text x="472" y="176" fill="${accent}" font-family="ui-monospace, Menlo, monospace" font-size="18" font-weight="700">${xmlEsc(routingDisplay)}</text>
  </g>

  ${radarSvg}
  ${badgePills}

  <!-- Bottom Cryptographic Signature Strip -->
  <g transform="translate(50, 492)">
    <rect width="900" height="96" rx="14" fill="#09090b" stroke="rgba(255,255,255,0.10)" stroke-width="1"/>
    <text x="24" y="34" fill="#e4e4e7" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12.5" font-weight="600" letter-spacing="1.2">${xmlEsc(mrz.line1)}</text>
    <line x1="24" y1="48" x2="876" y2="48" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
    <text x="24" y="72" fill="#a1a1aa" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="12.5" letter-spacing="1.2">${xmlEsc(mrz.line2)}</text>
  </g>
</svg>`;

  return rawSvg.replace(/&AMP;/gi, '&amp;');
}
