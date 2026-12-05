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

function formatCleanBadgeLabel(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  if (s.startsWith('GitHub:')) {
    return s.replace(/^GitHub:\s*/i, 'GH · ');
  }
  if (s.startsWith('ORCID:')) {
    return 'ORCID · VERIFIED';
  }
  if (s.startsWith('Domain:')) {
    return s.replace(/^Domain:\s*/i, 'DNS · ');
  }
  if (s.startsWith('Wikidata:')) {
    const m = s.match(/\((Q\d+)\)/);
    return m ? `WIKIDATA · ${m[1]}` : 'WIKIDATA · VERIFIED';
  }
  if (s.startsWith('Zenodo:')) {
    return 'ZENODO · ARCHIVED';
  }
  if (s.startsWith('@')) {
    return s.toUpperCase();
  }
  const upper = s.toUpperCase();
  if (upper.length <= 22) return upper;
  return upper.slice(0, 21).trim() + '…';
}

function renderCardRadarGeometry(vector, accentColor, borderColor) {
  const axes = [
    { key: 'identity', label: 'ID' },
    { key: 'creation', label: 'WORK' },
    { key: 'behavioral', label: 'BEH' },
    { key: 'provenance', label: 'HIST' },
    { key: 'vouch', label: 'VOUCH' },
    { key: 'economic', label: 'ECON' },
    { key: 'sybil', label: 'SAFE' },
  ];
  const cx = 838;
  const cy = 358;
  const r = 56;
  const n = axes.length;

  const rings = [0.35, 0.7, 1].map((scale) => {
    const pts = axes.map((_, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return `${(cx + r * scale * Math.cos(a)).toFixed(1)},${(cy + r * scale * Math.sin(a)).toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.08)" stroke-width="0.8"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + r * Math.cos(a);
    const y2 = cy + r * Math.sin(a);
    const lx = cx + (r + 17) * Math.cos(a);
    const ly = cy + (r + 17) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.07)" stroke-width="0.8"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8" font-weight="600" letter-spacing="0.5" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.08, Number(vector?.[ax.key]?.value || 0));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + r * v * Math.cos(a), cy + r * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.6" fill="${accentColor}"/>`).join('');

  return `
    <g>
      <rect x="728" y="236" width="220" height="212" rx="18" fill="rgba(255,255,255,0.02)" stroke="${borderColor}" stroke-width="1"/>
      <text x="838" y="260" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" font-weight="600" letter-spacing="1.8" text-anchor="middle">TRUST TOPOLOGY</text>
      ${rings}
      ${spokes}
      <polygon points="${polyPts}" fill="${accentColor}" fill-opacity="0.18" stroke="${accentColor}" stroke-width="1.8"/>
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
    line1: `${subjectDid}   ·   KEY ${kid}`,
    line2: `MERKLE ${rootHex}   ·   FIPS-204 ML-DSA-65 ${pqHex}`,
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
  const isDefaultTier = tier.key === 'standard';
  const bgStart = isDefaultTier ? '#16161a' : tier.bg;
  const accent = isDefaultTier ? '#f4f4f5' : tier.accent;
  const border = isDefaultTier ? 'rgba(255,255,255,0.14)' : tier.border;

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
  const feePct = (routing.commissionPermille / 10).toFixed(1).replace(/\.0$/, '');
  const routingDisplay = `${feePct}% FEE · ${String(routing.routingTier || 'escrow').toUpperCase()}`;

  const keySet = await getRuntimeIssuerKeySet();
  const pqc = await generatePqcCommitment({
    entity,
    merkleRoot: merkleRoot || `tk_${entity.telegramId}`,
    pqcSecretKey: keySet.mlDsa65SecretKey,
    pqcPublicKey: keySet.mlDsa65PublicKey,
  });

  const verifyUrl = `https://t.me/${botUsername}?start=verify_${entity.telegramId}`;
  const qr = generateQrSvgPath(verifyUrl, 110);
  const mrz = generateCryptographicProofStrip(entity, merkleRoot, pqc.pqcShortRoot, keySet.keyId);

  const defaultBadges = ['ED25519 + ML-DSA-65', 'W3C VC 2.0 · SD-JWT'];
  const rawBadges = verifiedBadges.length > 0 ? verifiedBadges : defaultBadges;
  const cleanBadges = rawBadges.map(formatCleanBadgeLabel).filter(Boolean).slice(0, 3);

  const badgePills = cleanBadges.map((b, idx) => `
    <g transform="translate(${52 + idx * 224}, 466)">
      <rect width="212" height="30" rx="15" fill="rgba(255,255,255,0.03)" stroke="${border}" stroke-width="1"/>
      <circle cx="16" cy="15" r="3.5" fill="#10b981"/>
      <text x="29" y="19" fill="#e4e4e7" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="0.6">${xmlEsc(b)}</text>
    </g>
  `).join('');

  const initial = xmlEscUpper((entity.displayName || entity.username || 'U').replace(/^@/, '').slice(0, 1));
  const avatarVisual = embeddedAvatarDataUri
    ? `<image href="${embeddedAvatarDataUri}" x="52" y="106" width="84" height="84" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>`
    : `<rect x="52" y="106" width="84" height="84" rx="42" fill="#18181b"/><text x="94" y="159" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="32" font-weight="700" text-anchor="middle">${initial}</text>`;

  const radarSvg = renderCardRadarGeometry(vector, accent, border);

  const rawSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="1000" height="630" viewBox="0 0 1000 630">
  <defs>
    <clipPath id="avatarClip"><circle cx="94" cy="148" r="42"/></clipPath>
    <linearGradient id="titaniumSurface" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${bgStart}"/>
      <stop offset="48%" stop-color="#0a0a0d"/>
      <stop offset="100%" stop-color="#050507"/>
    </linearGradient>
    <linearGradient id="ambientGlow" x1="0" y1="0" x2="1" y2="0">
      <stop offset="0%" stop-color="${accent}" stop-opacity="0.14"/>
      <stop offset="50%" stop-color="${accent}" stop-opacity="0.02"/>
      <stop offset="100%" stop-color="${accent}" stop-opacity="0.10"/>
    </linearGradient>
    <linearGradient id="chassisRim" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${accent}" stop-opacity="0.75"/>
      <stop offset="50%" stop-color="rgba(255,255,255,0.16)"/>
      <stop offset="100%" stop-color="${border}"/>
    </linearGradient>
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

  <rect width="1000" height="630" rx="30" fill="#040406"/>
  <rect x="1.5" y="1.5" width="997" height="627" rx="28.5" fill="url(#titaniumSurface)" stroke="url(#chassisRim)" stroke-width="1.5"/>
  <rect x="1.5" y="1.5" width="997" height="627" rx="28.5" fill="url(#ambientGlow)"/>

  <text x="52" y="54" fill="${accent}" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="11.5" font-weight="700" letter-spacing="3.5">TRUSTKEY  ·  SOVEREIGN DIGITAL PASSPORT</text>
  <text x="52" y="74" fill="#71717a" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" letter-spacing="1.4">W3C VC 2.0  ·  SD-JWT  ·  ED25519 + NIST FIPS 204 ML-DSA-65  ·  ${xmlEscUpper(tier.title)} EDITION</text>

  <g transform="translate(822, 46)">
    <rect x="-12" y="-12" width="134" height="134" rx="16" fill="#ffffff"/>
    <path d="${qr.svgPath}" fill="#000000" shape-rendering="crispEdges"/>
    <text x="55" y="140" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="7.5" font-weight="600" letter-spacing="1.4" text-anchor="middle">SCAN TO VERIFY</text>
  </g>

  <circle cx="94" cy="148" r="46" fill="none" stroke="${accent}" stroke-width="1.5" opacity="0.9"/>
  ${avatarVisual}

  <g transform="translate(162, 114)">
    <g>
      <circle cx="5" cy="-4" r="3.8" fill="#10b981"/>
      <text x="15" y="0" fill="${accent}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" font-weight="700" letter-spacing="1.6">${continuityRaw}  ·  ${xmlEscUpper(entity.customTitle || tier.title)}  ·  LEVEL ${level}</text>
    </g>
    <text x="0" y="36" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="36" font-weight="700" letter-spacing="-0.9">${safeLabel}</text>
    <text x="0" y="62" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5">did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}   ·   ${fame} FAME</text>
  </g>

  <g transform="translate(52, 236)">
    <rect width="656" height="212" rx="18" fill="rgba(255,255,255,0.02)" stroke="${border}" stroke-width="1"/>
    <line x1="0" y1="106" x2="656" y2="106" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
    <line x1="218" y1="0" x2="218" y2="212" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
    <line x1="437" y1="0" x2="437" y2="212" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>

    <text x="24" y="36" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">IDENTITY ANCHOR</text>
    <text x="24" y="76" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${idVal}%</text>
    <text x="116" y="76" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="10" font-weight="600">Ed25519</text>

    <text x="242" y="36" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">VERIFIED WORK</text>
    <text x="242" y="76" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${creation}%</text>
    <text x="334" y="76" fill="${accent}" font-family="ui-monospace, Menlo, monospace" font-size="10" font-weight="600">Merkle DAG</text>

    <text x="461" y="36" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">BEHAVIORAL XAI</text>
    <text x="461" y="76" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${behVal}%</text>
    <text x="553" y="76" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="10" font-weight="600">Welford</text>

    <text x="24" y="142" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">SOVEREIGN VOUCHES</text>
    <text x="24" y="182" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${vouchVal}%</text>

    <text x="242" y="142" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">SYBIL RESISTANCE</text>
    <text x="242" y="182" fill="#ffffff" font-family="-apple-system, 'SF Pro Display', sans-serif" font-size="30" font-weight="700">${sybilVal}%</text>

    <text x="461" y="142" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.4">SETTLEMENT TIER</text>
    <text x="461" y="180" fill="${accent}" font-family="ui-monospace, Menlo, monospace" font-size="15.5" font-weight="700">${xmlEsc(routingDisplay)}</text>
  </g>

  ${radarSvg}
  ${badgePills}

  <g transform="translate(52, 514)">
    <rect width="896" height="78" rx="14" fill="rgba(255,255,255,0.02)" stroke="${border}" stroke-width="1"/>
    <text x="22" y="30" fill="#e4e4e7" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5" font-weight="600" letter-spacing="1.1">${xmlEsc(mrz.line1)}</text>
    <line x1="22" y1="41" x2="874" y2="41" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>
    <text x="22" y="62" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="11.5" letter-spacing="1.1">${xmlEsc(mrz.line2)}</text>
  </g>
</svg>`;

  return rawSvg.replace(/&AMP;/gi, '&amp;');
}
