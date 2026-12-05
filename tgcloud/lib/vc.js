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
  signHybridMessage,
  verifyHybridMessage,
} from './pqc.js';
import { getRuntimeIssuerKeySet } from './issuer_keys.js';

const VC_CONTEXT = [
  'https://www.w3.org/ns/credentials/v2',
  'https://trustkey.tgcloud.ai/contexts/v1',
];

const PUBLIC_WEB_ORIGIN = 'https://app9013598020.tgcloud.ai/verify.html';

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

function computeIcaoCheckDigit(input) {
  const weights = [7, 3, 1];
  const clean = String(input || '').toUpperCase().replace(/[^A-Z0-9<]/g, '<');
  let sum = 0;
  for (let i = 0; i < clean.length; i++) {
    const ch = clean[i];
    let val = 0;
    if (ch >= '0' && ch <= '9') val = ch.charCodeAt(0) - 48;
    else if (ch >= 'A' && ch <= 'Z') val = ch.charCodeAt(0) - 55;
    sum += val * weights[i % 3];
  }
  return String(sum % 10);
}

function formatMrzField(str, len) {
  return String(str || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '<')
    .padEnd(len, '<')
    .slice(0, len);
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
  credentialType = 'passport',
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
    type: ['VerifiableCredential', 'TrustKeySovereignPassport'],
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
      customTitle: entity.customTitle || null,
      cosmeticTier: entity.cosmeticTier || 'standard',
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

export async function verifySdJwtPresentation(
  presentation,
  issuerKeySet = null,
  registryRecord = null
) {
  try {
    if (typeof presentation !== 'string' || !presentation.includes('.')) {
      return { valid: false, error: 'MALFORMED_SD_JWT' };
    }

    if (registryRecord) {
      if (registryRecord.status === 'revoked' || registryRecord.revokedAt) {
        return { valid: false, error: 'ISSUER_KEY_REVOKED' };
      }
      if (registryRecord.expiresAt) {
        const expMs =
          registryRecord.expiresAt instanceof Date
            ? registryRecord.expiresAt.getTime()
            : Number(registryRecord.expiresAt) * 1000;
        if (Number.isFinite(expMs) && expMs <= Date.now()) {
          return { valid: false, error: 'ISSUER_KEY_EXPIRED' };
        }
      }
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
    if (payload.validFrom && Date.parse(payload.validFrom) > nowMs + 30000) {
      return { valid: false, error: 'CREDENTIAL_NOT_YET_VALID' };
    }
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

function normalizeStructuredAnchors(verifiedBadges) {
  return (Array.isArray(verifiedBadges) ? verifiedBadges : []).slice(0, 8).map((item) => {
    if (item && typeof item === 'object') {
      return {
        type: String(item.type || 'anchor'),
        title: String(item.title || item.value || '').slice(0, 56),
        value: String(item.value || '').slice(0, 64),
        url: String(item.url || '').slice(0, 110),
        hash: String(item.hash || '').slice(0, 24),
      };
    }
    const raw = String(item || '').trim();
    if (/^GitHub:/i.test(raw)) {
      const slug = raw.replace(/^GitHub:\s*@?/i, '');
      return { type: 'git_commit', title: raw, value: slug, url: 'https://github.com/' + slug };
    }
    if (/^ORCID:/i.test(raw)) {
      const id = raw.replace(/^ORCID:\s*/i, '');
      return { type: 'orcid', title: raw, value: id, url: 'https://orcid.org/' + id };
    }
    if (/^Domain:/i.test(raw)) {
      const dom = raw.replace(/^Domain:\s*/i, '');
      return { type: 'domain', title: raw, value: dom, url: 'https://' + dom };
    }
    if (/^Wikidata:/i.test(raw)) {
      const m = raw.match(/\((Q\d+)\)/);
      return { type: 'wikidata', title: raw, value: m ? m[1] : raw, url: m ? 'https://www.wikidata.org/wiki/' + m[1] : '' };
    }
    if (/^Zenodo:/i.test(raw)) {
      const id = raw.replace(/^.*zenodo\./i, '');
      return { type: 'zenodo', title: raw, value: id, url: 'https://zenodo.org/records/' + id };
    }
    if (raw.startsWith('@')) {
      return { type: 'telegram', title: raw, value: raw.slice(1), url: 'https://t.me/' + raw.slice(1) };
    }
    return { type: 'verified_anchor', title: raw.slice(0, 56), value: raw.slice(0, 56), url: '' };
  });
}

async function createCompactQrVerificationUrl(entity, vector, merkleRoot, pqcRoot, verifiedBadges, keySet) {
  const structuredAnchors = normalizeStructuredAnchors(verifiedBadges);
  const idScore = Number(vector?.identity?.value ?? 0);
  const sybilScore = Number(vector?.sybil?.value ?? 0);
  const routing = idScore >= 0.85 && sybilScore >= 0.75
    ? { routingTier: 'instant', commissionPermille: 15 }
    : idScore >= 0.65
      ? { routingTier: 'fast', commissionPermille: 50 }
      : { routingTier: 'escrow', commissionPermille: 150 };

  // Compact signed payload carrying ALL 7 TrustOS vector dimensions + routing + structured anchor links
  const compactClaims = {
    v: 3,
    k: keySet.keyId,
    id: Number(entity.telegramId),
    u: entity.username || '',
    n: entity.displayName || '',
    t: entity.customTitle || '',
    c: entity.cosmeticTier || 'standard',
    st: entity.continuityState || 'continuous',
    f: Number(entity.famePoints || 0),
    l: calculateUserLevel(entity.famePoints),
    vec: [
      Math.round((vector?.identity?.value ?? 0) * 100),
      Math.round((vector?.creationScore ?? 0) * 100),
      Math.round((vector?.behavioral?.value ?? 0) * 100),
      Math.round((vector?.provenance?.value ?? 0) * 100),
      Math.round((vector?.vouch?.value ?? 0) * 100),
      Math.round((vector?.economic?.value ?? 0) * 100),
      Math.round((vector?.sybil?.value ?? 0) * 100),
    ],
    rt: routing.routingTier || 'escrow',
    fee: routing.commissionPermille || 150,
    m: String(merkleRoot || '').slice(0, 32),
    pq: String(pqcRoot || '').slice(0, 32),
    a: structuredAnchors,
    ts: Math.floor(Date.now() / 1000),
  };

  const payloadB64 = stringToBase64Url(canonicalJson(compactClaims));
  const domain = new TextEncoder().encode('TRUSTKEY-QR-PASSPORT-V2\0');
  const payloadBytes = new TextEncoder().encode(payloadB64);
  const msg = new Uint8Array(domain.length + payloadBytes.length);
  msg.set(domain, 0);
  msg.set(payloadBytes, domain.length);

  const sigBuf = await crypto.subtle.sign('Ed25519', keySet.ed25519PrivateKey, msg);
  const sigB64 = bytesToBase64Url(new Uint8Array(sigBuf));

  return `${PUBLIC_WEB_ORIGIN}#q=${payloadB64}.${sigB64}`;
}

function formatExecutiveAnchorSeal(input) {
  const raw = input && typeof input === 'object' ? (input.title || input.value || '') : input;
  const s = String(raw || '').trim();
  if (!s) return null;
  if (/^GitHub:/i.test(s)) {
    const slug = s.replace(/^GitHub:\s*@?/i, '').toUpperCase();
    return { kind: 'GITHUB', label: slug.length > 22 ? slug.slice(0, 21) + '…' : slug };
  }
  if (/^ORCID:/i.test(s)) {
    return { kind: 'ORCID', label: 'VERIFIED RESEARCHER' };
  }
  if (/^Domain:/i.test(s)) {
    const dom = s.replace(/^Domain:\s*/i, '').toUpperCase();
    return { kind: 'DNSSEC', label: dom.length > 22 ? dom.slice(0, 21) + '…' : dom };
  }
  if (/^Wikidata:/i.test(s)) {
    const m = s.match(/\((Q\d+)\)/);
    return { kind: 'WIKIDATA', label: m ? m[1] : 'KNOWLEDGE GRAPH' };
  }
  if (/^Zenodo:/i.test(s)) {
    return { kind: 'ZENODO', label: 'CERN ARCHIVE' };
  }
  if (s.startsWith('@')) {
    return { kind: 'TELEGRAM', label: s.toUpperCase() };
  }
  const upper = s.toUpperCase();
  return {
    kind: 'VERIFIED',
    label: upper.length > 22 ? upper.slice(0, 21).trim() + '…' : upper,
  };
}

// Parametric Guilloché Security Rosette (Authentic Sovereign Passport Engraving)
function renderPassportGuillocheRosette(cx, cy, accentColor) {
  let paths = '';
  const rings = [
    { R: 128, r: 22, d: 18, op: 0.11 },
    { R: 102, r: 17, d: 14, op: 0.14 },
    { R: 76,  r: 13, d: 11, op: 0.16 },
  ];
  for (const cfg of rings) {
    let d = '';
    const steps = 240;
    for (let i = 0; i <= steps; i++) {
      const t = (i / steps) * Math.PI * 2;
      const x = cx + (cfg.R - cfg.r) * Math.cos(t) + cfg.d * Math.cos(((cfg.R - cfg.r) / cfg.r) * t);
      const y = cy + (cfg.R - cfg.r) * Math.sin(t) - cfg.d * Math.sin(((cfg.R - cfg.r) / cfg.r) * t);
      d += (i === 0 ? `M ${x.toFixed(1)},${y.toFixed(1)} ` : `L ${x.toFixed(1)},${y.toFixed(1)} `);
    }
    paths += `<path d="${d}Z" fill="none" stroke="${accentColor}" stroke-width="0.65" opacity="${cfg.op}"/>`;
  }
  return paths;
}

// Precision 7-Axis Trust Vector Radar (Zero Text Collision)
function renderPassportTrustRadar(vector, cx, cy, radius, accentColor) {
  const axes = [
    { key: 'identity', label: 'ID' },
    { key: 'creation', label: 'WORK' },
    { key: 'behavioral', label: 'BEH' },
    { key: 'provenance', label: 'HIST' },
    { key: 'vouch', label: 'VOUCH' },
    { key: 'economic', label: 'ECON' },
    { key: 'sybil', label: 'SAFE' },
  ];
  const n = axes.length;

  const gridRings = [0.33, 0.66, 1].map((s) => {
    const pts = axes.map((_, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return `${(cx + radius * s * Math.cos(a)).toFixed(1)},${(cy + radius * s * Math.sin(a)).toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.09)" stroke-width="0.8"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + radius * Math.cos(a);
    const y2 = cy + radius * Math.sin(a);
    const lx = cx + (radius + 20) * Math.cos(a);
    const ly = cy + (radius + 20) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.08)" stroke-width="0.8"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="8.5" font-weight="700" letter-spacing="0.6" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.08, Number(vector?.[ax.key]?.value || 0));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + radius * v * Math.cos(a), cy + radius * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.8" fill="${accentColor}"/>`).join('');

  return `${gridRings}${spokes}<polygon points="${polyPts}" fill="${accentColor}" fill-opacity="0.20" stroke="${accentColor}" stroke-width="1.8"/>${dots}`;
}

function buildIcaoMrzLines(entity, merkleRoot, pqcShortRoot, keyId) {
  const holderField = formatMrzField(
    entity.username || entity.displayName || `ID${entity.telegramId}`,
    25
  );
  const line1 = `P<TKP${holderField}<<<<<<<<<<<<<<`.slice(0, 44);

  const docNum = formatMrzField(`TK${entity.telegramId}`, 11);
  const docCheck = computeIcaoCheckDigit(docNum);
  const merkleShort = formatMrzField(String(merkleRoot || '0').slice(0, 12), 12);
  const merkleCheck = computeIcaoCheckDigit(merkleShort);
  const pqcShort = formatMrzField(String(pqcShortRoot || '0').slice(0, 10), 10);
  const keyShort = formatMrzField(String(keyId || 'TK1').replace(/^TK1-/, '').slice(0, 6), 6);
  const compositeCheck = computeIcaoCheckDigit(`${docNum}${docCheck}${merkleShort}${merkleCheck}${pqcShort}${keyShort}`);

  const line2 = `${docNum}${docCheck}TKP${merkleShort}${merkleCheck}${pqcShort}${keyShort}${compositeCheck}`.slice(0, 44);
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
  const isDefault = tier.key === 'standard';

  const palette = {
    standard:    { bg1: '#17171c', bg2: '#09090c', accent: '#f4f4f5', secondary: '#a1a1aa', rim: 'rgba(255,255,255,0.22)' },
    obsidian:    { bg1: '#141418', bg2: '#060608', accent: '#e4e4e7', secondary: '#71717a', rim: 'rgba(228,228,231,0.34)' },
    gold:        { bg1: '#231b0e', bg2: '#0c0904', accent: '#fbbf24', secondary: '#d97706', rim: 'rgba(251,191,36,0.52)' },
    aether:      { bg1: '#0e1d26', bg2: '#060b10', accent: '#38bdf8', secondary: '#0284c7', rim: 'rgba(56,189,248,0.48)' },
    crimson:     { bg1: '#240d12', bg2: '#0c0507', accent: '#fb7185', secondary: '#e11d48', rim: 'rgba(251,113,133,0.48)' },
    monarch:     { bg1: '#0c2119', bg2: '#050d09', accent: '#34d399', secondary: '#059669', rim: 'rgba(52,211,153,0.48)' },
    mythic:      { bg1: '#211026', bg2: '#0a050d', accent: '#e879f9', secondary: '#c026d3', rim: 'rgba(232,121,249,0.50)' },
    hyperion:    { bg1: '#261409', bg2: '#0d0603', accent: '#fb923c', secondary: '#ea580c', rim: 'rgba(251,146,60,0.55)' },
    singularity: { bg1: '#1f1629', bg2: '#07050a', accent: '#fde047', secondary: '#f59e0b', rim: 'rgba(253,224,71,0.65)' },
  };
  const pal = palette[tier.key] || {
    bg1: isDefault ? '#17171c' : tier.bg,
    bg2: '#09090c',
    accent: isDefault ? '#f4f4f5' : tier.accent,
    secondary: '#a1a1aa',
    rim: isDefault ? 'rgba(255,255,255,0.22)' : tier.border,
  };

  const primaryName = entity.displayName && entity.displayName.trim().length > 0
    ? entity.displayName.trim()
    : (entity.username ? `@${entity.username}` : `Holder ${entity.telegramId}`);
  const secondaryHandle = entity.username ? `@${entity.username}` : `ID ${entity.telegramId}`;
  const roleSubtitle = entity.customTitle
    ? entity.customTitle.toUpperCase()
    : `${tier.title.toUpperCase()} SOVEREIGN HOLDER`;

  const level = calculateUserLevel(entity.famePoints);
  const fameStr = (entity.famePoints || 0).toLocaleString();
  const compositeScore = Math.round(
    ((Number(vector?.identity?.value || 0) +
      Number(vector?.creationScore || 0) +
      Number(vector?.behavioral?.value || 0) +
      Number(vector?.provenance?.value || 0) +
      Number(vector?.sybil?.value || 0)) /
      5) *
      100
  );

  const keySet = await getRuntimeIssuerKeySet();
  const pqc = await generatePqcCommitment({
    entity,
    merkleRoot: merkleRoot || `tk_${entity.telegramId}`,
    pqcSecretKey: keySet.mlDsa65SecretKey,
    pqcPublicKey: keySet.mlDsa65PublicKey,
  });

  const qrVerifyUrl = await createCompactQrVerificationUrl(
    entity,
    vector,
    merkleRoot,
    pqc.pqcRoot,
    verifiedBadges,
    keySet
  );
  const qr = generateQrSvgPath(qrVerifyUrl, 168);
  const mrz = buildIcaoMrzLines(entity, merkleRoot, pqc.pqcShortRoot, keySet.keyId);

  const defaultSeals = ['ED25519 + ML-DSA-65', 'W3C VC 2.0 · SD-JWT'];
  const rawSeals = verifiedBadges.length > 0 ? verifiedBadges : defaultSeals;
  const formattedSeals = rawSeals.map(formatExecutiveAnchorSeal).filter(Boolean).slice(0, 3);

  const sealCardsSvg = formattedSeals.map((seal, idx) => `
    <g transform="translate(${54 + idx * 298}, 864)">
      <rect width="284" height="62" rx="12" fill="rgba(255,255,255,0.025)" stroke="${pal.rim}" stroke-width="1"/>
      <circle cx="18" cy="21" r="3.5" fill="#10b981"/>
      <text x="30" y="24" fill="${pal.accent}" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="9.5" font-weight="700" letter-spacing="1.5">${xmlEsc(seal.kind)}</text>
      <text x="18" y="46" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Text', sans-serif" font-size="12" font-weight="600" letter-spacing="0.3">${xmlEsc(seal.label)}</text>
    </g>
  `).join('');

  const initial = xmlEscUpper((entity.displayName || entity.username || 'U').replace(/^@/, '').slice(0, 1));
  const avatarVisual = embeddedAvatarDataUri
    ? `<image href="${embeddedAvatarDataUri}" x="54" y="166" width="128" height="128" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>`
    : `<rect x="54" y="166" width="128" height="128" rx="64" fill="rgba(255,255,255,0.05)"/><text x="118" y="246" fill="${pal.accent}" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="52" font-weight="700" text-anchor="middle">${initial}</text>`;

  // Authentic Biometric Sovereign Passport Folio (880 x 1080)
  const rawSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="880" height="1080" viewBox="0 0 880 1080">
  <defs>
    <clipPath id="avatarClip"><circle cx="118" cy="230" r="64"/></clipPath>
    <linearGradient id="folioBg" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${pal.bg1}"/>
      <stop offset="52%" stop-color="${pal.bg2}"/>
      <stop offset="100%" stop-color="#040406"/>
    </linearGradient>
    <linearGradient id="folioRim" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${pal.accent}" stop-opacity="0.88"/>
      <stop offset="50%" stop-color="rgba(255,255,255,0.18)"/>
      <stop offset="100%" stop-color="${pal.rim}"/>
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

  <!-- Sovereign Biometric Passport Cover / Data Page -->
  <rect width="880" height="1080" rx="34" fill="#030305"/>
  <rect x="2" y="2" width="876" height="1076" rx="32" fill="url(#folioBg)" stroke="url(#folioRim)" stroke-width="2"/>
  <rect x="14" y="14" width="852" height="1052" rx="24" fill="none" stroke="rgba(255,255,255,0.06)" stroke-width="1"/>

  <!-- Intaglio Guilloché Security Rosette -->
  ${renderPassportGuillocheRosette(680, 235, pal.accent)}

  <!-- Top Diplomatic Authority Header + Official ICAO 9303 e-Passport Biometric Emblem -->
  <g transform="translate(54, 62)">
    <text x="0" y="0" fill="${pal.accent}" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="13" font-weight="700" letter-spacing="4.2">TRUSTKEY  ·  SOVEREIGN DIGITAL PASSPORT</text>
    <text x="0" y="22" fill="#8e8e93" font-family="ui-monospace, SFMono-Regular, Menlo, monospace" font-size="10" letter-spacing="1.6">TYPE P  ·  CODE TKP  ·  W3C VC 2.0  ·  NIST FIPS 204 ML-DSA-65  ·  ${xmlEscUpper(tier.title)}</text>
  </g>

  <!-- Official ICAO 9303 e-Passport Biometric Symbol (Top Right) -->
  <g transform="translate(766, 48)">
    <rect x="0" y="0" width="58" height="36" rx="6" fill="none" stroke="${pal.accent}" stroke-width="2"/>
    <line x1="0" y1="18" x2="18" y2="18" stroke="${pal.accent}" stroke-width="2"/>
    <line x1="40" y1="18" x2="58" y2="18" stroke="${pal.accent}" stroke-width="2"/>
    <circle cx="29" cy="18" r="10.5" fill="none" stroke="${pal.accent}" stroke-width="2"/>
  </g>

  <line x1="54" y1="116" x2="826" y2="116" stroke="rgba(255,255,255,0.10)" stroke-width="1"/>

  <!-- Holder Biometric Portrait & Identity Data -->
  <circle cx="118" cy="230" r="70" fill="none" stroke="${pal.accent}" stroke-width="1.6" opacity="0.9"/>
  ${avatarVisual}

  <g transform="translate(216, 174)">
    <text x="0" y="0" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="600" letter-spacing="1.6">HOLDER NAME &amp; AUTHORITY CLEARANCE</text>
    <text x="0" y="38" fill="#ffffff" font-family="-apple-system, BlinkMacSystemFont, 'SF Pro Display', sans-serif" font-size="38" font-weight="700" letter-spacing="-0.8">${xmlEsc(primaryName)}</text>
    <text x="0" y="66" fill="${pal.accent}" font-family="ui-monospace, Menlo, monospace" font-size="11.5" font-weight="700" letter-spacing="1.8">${xmlEsc(roleSubtitle)}  ·  CLASS ${level}</text>
    <text x="0" y="92" fill="#a1a1aa" font-family="ui-monospace, Menlo, monospace" font-size="11.5">${xmlEsc(secondaryHandle)}   ·   did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}</text>
  </g>

  <!-- Structured Passport Dossier Metadata Grid -->
  <g transform="translate(54, 336)">
    <line x1="0" y1="0" x2="772" y2="0" stroke="rgba(255,255,255,0.08)" stroke-width="1"/>

    <text x="0" y="28" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.5">ISSUING AUTHORITY</text>
    <text x="0" y="49" fill="#e4e4e7" font-family="ui-monospace, Menlo, monospace" font-size="12" font-weight="600">did:web:trustkey.tgcloud.ai</text>

    <text x="290" y="28" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.5">COMPOSITE TRUST INDEX</text>
    <text x="290" y="49" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="13" font-weight="700">${compositeScore}%  ·  ${fameStr} FAME</text>

    <text x="560" y="28" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.5">CONTINUITY STATUS</text>
    <text x="560" y="49" fill="${pal.accent}" font-family="ui-monospace, Menlo, monospace" font-size="12" font-weight="700">● ${xmlEscUpper(entity.continuityState || 'CONTINUOUS')}</text>

    <text x="0" y="84" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.5">MASTER IDENTITY MERKLE ROOT</text>
    <text x="0" y="105" fill="#e4e4e7" font-family="ui-monospace, Menlo, monospace" font-size="11.5">${xmlEsc(String(merkleRoot || '').slice(0, 32).toUpperCase())}…</text>

    <text x="430" y="84" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="600" letter-spacing="1.5">POST-QUANTUM LATTICE SEAL (FIPS 204)</text>
    <text x="430" y="105" fill="#10b981" font-family="ui-monospace, Menlo, monospace" font-size="11.5" font-weight="600">${xmlEsc(pqc.pqcShortRoot.toUpperCase())} · ML-DSA-65 VALID</text>
  </g>

  <!-- Centerpiece: 7-Axis Trust Vector Radar + High-Contrast Open-Web Verification QR -->
  <g transform="translate(54, 474)">
    <rect width="468" height="332" rx="20" fill="rgba(255,255,255,0.02)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="234" y="30" fill="#8e8e93" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="700" letter-spacing="2" text-anchor="middle">7-AXIS SOVEREIGN TRUST TOPOLOGY</text>
    ${renderPassportTrustRadar(vector, 234, 182, 92, pal.accent)}
  </g>

  <g transform="translate(546, 474)">
    <rect width="280" height="332" rx="20" fill="rgba(255,255,255,0.02)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="140" y="30" fill="#8e8e93" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="700" letter-spacing="2" text-anchor="middle">OPEN-WEB VERIFICATION</text>
    <rect x="42" y="54" width="196" height="196" rx="18" fill="#ffffff"/>
    <g transform="translate(56, 68)">
      <path d="${qr.svgPath}" fill="#000000" shape-rendering="crispEdges"/>
    </g>
    <text x="140" y="278" fill="${pal.accent}" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="700" letter-spacing="1.5" text-anchor="middle">SCAN WITH ANY CAMERA</text>
    <text x="140" y="298" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="8.5" text-anchor="middle">ZERO LOGIN · ED25519 + ML-DSA-65</text>
  </g>

  <!-- Cryptographically Bound Proof Seals -->
  <text x="54" y="846" fill="#71717a" font-family="ui-monospace, Menlo, monospace" font-size="9.5" font-weight="700" letter-spacing="1.8">CRYPTOGRAPHICALLY BOUND CREDENTIALS &amp; WORK</text>
  ${sealCardsSvg}

  <!-- ICAO 9303 Machine-Readable Zone (MRZ) with ISO/IEC 7501-1 Check Digits -->
  <g transform="translate(54, 954)">
    <rect width="772" height="82" rx="14" fill="rgba(0,0,0,0.48)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="22" y="34" fill="#e4e4e7" font-family="ui-monospace, 'Courier New', monospace" font-size="14.5" font-weight="600" letter-spacing="2.2">${xmlEsc(mrz.line1)}</text>
    <text x="22" y="64" fill="${pal.secondary}" font-family="ui-monospace, 'Courier New', monospace" font-size="14.5" font-weight="600" letter-spacing="2.2">${xmlEsc(mrz.line2)}</text>
  </g>
</svg>`;

  return rawSvg.replace(/&AMP;/gi, '&amp;');
}
