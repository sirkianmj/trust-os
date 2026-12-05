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

// ISO/IEC 7501-1 (ICAO 9303) Check Digit Calculation (weights 7, 3, 1)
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
      id: 'did:web:app9013598020.tgcloud.ai',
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

function normalizeCompactAnchors(verifiedBadges) {
  return (Array.isArray(verifiedBadges) ? verifiedBadges : []).slice(0, 5).map((item) => {
    const raw = item && typeof item === 'object' ? String(item.title || item.value || '') : String(item || '');
    const s = raw.trim();
    if (/^GitHub:/i.test(s)) {
      const slug = s.replace(/^GitHub:\s*@?/i, '');
      return { type: 'git_commit', title: `GitHub: ${slug}`, value: slug, url: `https://github.com/${slug}` };
    }
    if (/^ORCID:/i.test(s)) {
      const id = s.replace(/^ORCID:\s*/i, '');
      return { type: 'orcid', title: `ORCID: ${id}`, value: id, url: `https://orcid.org/${id}` };
    }
    if (/^Domain:/i.test(s)) {
      const dom = s.replace(/^Domain:\s*/i, '');
      return { type: 'domain', title: `DNS: ${dom}`, value: dom, url: `https://${dom}` };
    }
    if (/^Wikidata:/i.test(s)) {
      const m = s.match(/\((Q\d+)\)/);
      return { type: 'wikidata', title: s.slice(0, 36), value: m ? m[1] : s, url: m ? `https://www.wikidata.org/wiki/${m[1]}` : '' };
    }
    if (/^Zenodo:/i.test(s)) {
      const id = s.replace(/^.*zenodo\./i, '');
      return { type: 'zenodo', title: `Zenodo: ${id}`, value: id, url: `https://zenodo.org/records/${id}` };
    }
    if (s.startsWith('@')) {
      return { type: 'telegram', title: s, value: s.slice(1), url: `https://t.me/${s.slice(1)}` };
    }
    return { type: 'verified_anchor', title: s.slice(0, 36), value: s.slice(0, 36), url: '' };
  });
}

// Keep QR payload lean & crisp (~320 bytes -> clean, bold low-density matrix that scans effortlessly)
async function createCompactQrVerificationUrl(entity, vector, merkleRoot, pqcRoot, verifiedBadges, keySet) {
  const idScore = Number(vector?.identity?.value ?? 0);
  const sybilScore = Number(vector?.sybil?.value ?? 0);
  const routing = idScore >= 0.85 && sybilScore >= 0.75
    ? { rt: 'instant', fee: 15 }
    : idScore >= 0.65
      ? { rt: 'fast', fee: 50 }
      : { rt: 'escrow', fee: 150 };

  const compactClaims = {
    v: 3,
    k: keySet.keyId,
    id: Number(entity.telegramId),
    u: entity.username || '',
    n: (entity.displayName || '').slice(0, 28),
    t: (entity.customTitle || '').slice(0, 32),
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
    rt: routing.rt,
    fee: routing.fee,
    m: String(merkleRoot || '').slice(0, 24),
    pq: String(pqcRoot || '').slice(0, 24),
    a: normalizeCompactAnchors(verifiedBadges),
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
    return { kind: 'GITHUB VERIFIED', label: slug.length > 20 ? slug.slice(0, 19) + '…' : slug };
  }
  if (/^ORCID:/i.test(s)) {
    const id = s.replace(/^ORCID:\s*/i, '');
    return { kind: 'ORCID RESEARCHER', label: id || 'VERIFIED ID' };
  }
  if (/^Domain:/i.test(s)) {
    const dom = s.replace(/^Domain:\s*/i, '').toUpperCase();
    return { kind: 'DNSSEC DOMAIN', label: dom.length > 20 ? dom.slice(0, 19) + '…' : dom };
  }
  if (/^Wikidata:/i.test(s)) {
    const m = s.match(/\((Q\d+)\)/);
    return { kind: 'WIKIDATA GRAPH', label: m ? m[1] : 'VERIFIED ENTITY' };
  }
  if (/^Zenodo:/i.test(s)) {
    return { kind: 'CERN ZENODO', label: 'ARCHIVED RECORD' };
  }
  if (s.startsWith('@')) {
    return { kind: 'TELEGRAM ASSET', label: s.toUpperCase() };
  }
  const upper = s.toUpperCase();
  return {
    kind: 'MERKLE PROOF',
    label: upper.length > 20 ? upper.slice(0, 19).trim() + '…' : upper,
  };
}

// Cryptographically Seeded Lissajous / Guilloché Interference Field
// Derived directly from the holder's SHA-256 Merkle Root bytes (unique per passport!)
function renderSeededCryptographicGuilloche(cx, cy, merkleRoot, accentColor) {
  const hex = String(merkleRoot || 'a1b2c3d4e5f60718293a4b5c6d7e8f90').replace(/[^0-9a-f]/gi, '0');
  const b0 = parseInt(hex.slice(0, 2), 16) || 170;
  const b1 = parseInt(hex.slice(2, 4), 16) || 85;
  const b2 = parseInt(hex.slice(4, 6), 16) || 204;

  const p = 5 + (b0 % 5);
  const q = 3 + (b1 % 4);
  const phaseShift = ((b2 % 60) / 60) * Math.PI;

  let paths = '';
  const layers = [
    { rx: 146, ry: 146, op: 0.13, w: 0.7 },
    { rx: 118, ry: 118, op: 0.17, w: 0.75 },
    { rx: 90,  ry: 90,  op: 0.21, w: 0.8 },
  ];

  layers.forEach((cfg, idx) => {
    let d = '';
    const steps = 320;
    for (let i = 0; i <= steps; i++) {
      const t = (i / steps) * Math.PI * 2;
      const mod = 1 + 0.16 * Math.sin(p * t + phaseShift + idx * 0.7) * Math.cos(q * t);
      const x = cx + cfg.rx * mod * Math.cos(t);
      const y = cy + cfg.ry * mod * Math.sin(t);
      d += (i === 0 ? `M ${x.toFixed(1)},${y.toFixed(1)} ` : `L ${x.toFixed(1)},${y.toFixed(1)} `);
    }
    paths += `<path d="${d}Z" fill="none" stroke="${accentColor}" stroke-width="${cfg.w}" opacity="${cfg.op}"/>`;
  });

  return paths;
}

// Original Sovereign Astrolabe Crest (Geometric 7-Engine Seal — Zero Copy)

function renderCryptoFingerprintMatrix(merkleRoot, pqcRoot, x, y, accentColor) {
  const hex = (String(merkleRoot || '') + String(pqcRoot || '')).replace(/[^0-9a-f]/gi, 'a').padEnd(64, '5');
  let cells = '';
  const size = 7.5;
  const gap = 2.5;
  // Symmetric 7x7 cryptographic matrix (columns 0..3 mirrored to 6..4)
  for (let row = 0; row < 7; row++) {
    for (let col = 0; col < 4; col++) {
      const idx = (row * 4 + col) % hex.length;
      const nibble = parseInt(hex[idx], 16) || 0;
      const active = (nibble & 1) === 1 || nibble > 9;
      const high = nibble >= 12;
      const drawCell = (c) => {
        const cx = x + c * (size + gap);
        const cy = y + row * (size + gap);
        if (!active) {
          return `<rect x="${cx.toFixed(1)}" y="${cy.toFixed(1)}" width="${size}" height="${size}" rx="1.5" fill="rgba(255,255,255,0.05)"/>`;
        }
        return `<rect x="${cx.toFixed(1)}" y="${cy.toFixed(1)}" width="${size}" height="${size}" rx="1.5" fill="${high ? accentColor : '#10b981'}" opacity="${high ? '0.95' : '0.72'}"/>`;
      };
      cells += drawCell(col);
      if (col < 3) cells += drawCell(6 - col);
    }
  }
  return `<g>${cells}</g>`;
}

function renderTrustKeyAstrolabeCrest(x, y, accentColor) {
  let ticks = '';
  for (let i = 0; i < 24; i++) {
    const a = (i / 24) * Math.PI * 2;
    const r1 = i % 3 === 0 ? 17 : 19;
    const r2 = 22;
    const x1 = 24 + r1 * Math.cos(a);
    const y1 = 24 + r1 * Math.sin(a);
    const x2 = 24 + r2 * Math.cos(a);
    const y2 = 24 + r2 * Math.sin(a);
    ticks += `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="${accentColor}" stroke-width="${i % 3 === 0 ? '1.3' : '0.7'}" opacity="0.8"/>`;
  }
  let heptagon = '';
  for (let i = 0; i < 7; i++) {
    const a = -Math.PI / 2 + (i / 7) * Math.PI * 2;
    const px = 24 + 12 * Math.cos(a);
    const py = 24 + 12 * Math.sin(a);
    heptagon += (i === 0 ? `M ${px.toFixed(1)},${py.toFixed(1)} ` : `L ${px.toFixed(1)},${py.toFixed(1)} `);
  }
  return `
    <g transform="translate(${x}, ${y})">
      <circle cx="24" cy="24" r="23" fill="rgba(255,255,255,0.02)" stroke="${accentColor}" stroke-width="1.2"/>
      ${ticks}
      <path d="${heptagon}Z" fill="none" stroke="${accentColor}" stroke-width="1.2"/>
      <circle cx="24" cy="24" r="4" fill="${accentColor}"/>
    </g>
  `;
}

// Precision 7-Axis Sovereign Trust Vector Radar (Zero Label Overlap)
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
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.10)" stroke-width="0.9"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + radius * Math.cos(a);
    const y2 = cy + radius * Math.sin(a);
    const lx = cx + (radius + 22) * Math.cos(a);
    const ly = cy + (radius + 22) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.09)" stroke-width="0.9"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#a1a1aa" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="9.5" font-weight="700" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.08, Number(vector?.[ax.key]?.value || 0));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + radius * v * Math.cos(a), cy + radius * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.2" fill="${accentColor}"/>`).join('');

  return `${gridRings}${spokes}<polygon points="${polyPts}" fill="${accentColor}" fill-opacity="0.22" stroke="${accentColor}" stroke-width="2"/>${dots}`;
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
    standard:    { bg1: '#1a1b20', bg2: '#0c0d10', accent: '#f4f4f5', secondary: '#a1a1aa', rim: 'rgba(255,255,255,0.24)' },
    obsidian:    { bg1: '#16171d', bg2: '#07080a', accent: '#e4e4e7', secondary: '#71717a', rim: 'rgba(228,228,231,0.36)' },
    gold:        { bg1: '#281f0f', bg2: '#0e0b05', accent: '#fbbf24', secondary: '#d97706', rim: 'rgba(251,191,36,0.55)' },
    aether:      { bg1: '#0f222e', bg2: '#060d12', accent: '#38bdf8', secondary: '#0284c7', rim: 'rgba(56,189,248,0.52)' },
    crimson:     { bg1: '#290e15', bg2: '#0e0508', accent: '#fb7185', secondary: '#e11d48', rim: 'rgba(251,113,133,0.52)' },
    monarch:     { bg1: '#0d261d', bg2: '#050f0b', accent: '#34d399', secondary: '#059669', rim: 'rgba(52,211,153,0.52)' },
    mythic:      { bg1: '#25112b', bg2: '#0b050e', accent: '#e879f9', secondary: '#c026d3', rim: 'rgba(232,121,249,0.55)' },
    hyperion:    { bg1: '#2b1609', bg2: '#0f0703', accent: '#fb923c', secondary: '#ea580c', rim: 'rgba(251,146,60,0.58)' },
    singularity: { bg1: '#241930', bg2: '#08050c', accent: '#fde047', secondary: '#f59e0b', rim: 'rgba(253,224,71,0.68)' },
  };
  const pal = palette[tier.key] || {
    bg1: isDefault ? '#1a1b20' : tier.bg,
    bg2: '#0b0c0f',
    accent: isDefault ? '#f4f4f5' : tier.accent,
    secondary: '#a1a1aa',
    rim: isDefault ? 'rgba(255,255,255,0.24)' : tier.border,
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
  // 184px QR size -> crisp, bold modules that scan immediately
  const qr = generateQrSvgPath(qrVerifyUrl, 184);
  const mrz = buildIcaoMrzLines(entity, merkleRoot, pqc.pqcShortRoot, keySet.keyId);

  const defaultSeals = ['ED25519 + ML-DSA-65', 'W3C VC 2.0 · SD-JWT'];
  const rawSeals = verifiedBadges.length > 0 ? verifiedBadges : defaultSeals;
  const formattedSeals = rawSeals.map(formatExecutiveAnchorSeal).filter(Boolean).slice(0, 3);

  // Exact 3-column grid inside x=56..864 (total inner width = 808px: 3 * 258 + 2 * 17 = 808px — ZERO overflow!)
  const sealCardsSvg = formattedSeals.map((seal, idx) => `
    <g transform="translate(${56 + idx * 275}, 882)">
      <rect width="258" height="66" rx="14" fill="rgba(255,255,255,0.03)" stroke="${pal.rim}" stroke-width="1"/>
      <circle cx="18" cy="22" r="3.8" fill="#10b981"/>
      <text x="30" y="25" fill="${pal.accent}" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.4">${xmlEsc(seal.kind)}</text>
      <text x="18" y="49" fill="#ffffff" font-family="'Helvetica Neue', Arial, sans-serif" font-size="12.5" font-weight="700">${xmlEsc(seal.label)}</text>
    </g>
  `).join('');

  const seedNum = Number(String(entity.telegramId || '193723111').slice(-6)) || 193723;
  const rotA = (seedNum % 360);
  const rotB = ((seedNum * 7) % 360);
  const sigilMarkup = `
    <g transform="translate(122, 232)">
      <circle r="64" fill="rgba(255,255,255,0.03)" stroke="${pal.accent}" stroke-width="1" opacity="0.45"/>
      <circle r="52" fill="none" stroke="${pal.accent}" stroke-width="0.9" stroke-dasharray="4 4" opacity="0.7"/>
      <g transform="rotate(${rotA})">
        <polygon points="0,-44 38,-22 38,22 0,44 -38,22 -38,-22" fill="none" stroke="${pal.accent}" stroke-width="1.3" opacity="0.85"/>
      </g>
      <g transform="rotate(${rotB})">
        <polygon points="0,-36 31,18 -31,18" fill="none" stroke="#ffffff" stroke-width="1.1" opacity="0.65"/>
        <polygon points="0,36 31,-18 -31,-18" fill="none" stroke="${pal.accent}" stroke-width="1.1" opacity="0.65"/>
      </g>
      <circle r="16" fill="rgba(0,0,0,0.55)" stroke="${pal.accent}" stroke-width="1.4"/>
      <circle r="5.5" fill="${pal.accent}"/>
    </g>
  `;
  const avatarVisual = `<g id="passportAvatarSlot">${embeddedAvatarDataUri ? `<image href="${embeddedAvatarDataUri}" x="56" y="166" width="132" height="132" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>` : sigilMarkup}</g>`;

  // Sovereign Cryptographic Identity Instrument (920 x 1120 — exact pixel-locked geometry)
  const rawSvg = `<svg xmlns="http://www.w3.org/2000/svg" width="920" height="1120" viewBox="0 0 920 1120" data-verify-url="${xmlEsc(qrVerifyUrl)}">
  <defs>
    <clipPath id="avatarClip"><circle cx="122" cy="232" r="66"/></clipPath>
    <linearGradient id="instrumentBase" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${pal.bg1}"/>
      <stop offset="50%" stop-color="${pal.bg2}"/>
      <stop offset="100%" stop-color="#050507"/>
    </linearGradient>
    <radialGradient id="topKeyLight" cx="0.25" cy="0.12" r="0.85">
      <stop offset="0%" stop-color="${pal.accent}" stop-opacity="0.16"/>
      <stop offset="55%" stop-color="${pal.accent}" stop-opacity="0.03"/>
      <stop offset="100%" stop-color="#000000" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="chassisBezel" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0%" stop-color="${pal.accent}" stop-opacity="0.92"/>
      <stop offset="48%" stop-color="rgba(255,255,255,0.22)"/>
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

  <!-- Outer Precision Bezel & Layered Metallic Substrate -->
  <rect width="920" height="1120" rx="36" fill="#030305"/>
  <rect x="2" y="2" width="916" height="1116" rx="34" fill="url(#instrumentBase)" stroke="url(#chassisBezel)" stroke-width="2"/>
  <rect x="2" y="2" width="916" height="1116" rx="34" fill="url(#topKeyLight)"/>
  <rect x="16" y="16" width="888" height="1088" rx="24" fill="none" stroke="rgba(255,255,255,0.07)" stroke-width="1"/>

  <!-- Cryptographically Seeded Lissajous Security Interference Engraving -->
  ${renderSeededCryptographicGuilloche(710, 232, merkleRoot, pal.accent)}

  <!-- Top Sovereign Authority Header + Custom Astrolabe Seal -->
  <g transform="translate(56, 66)">
    <text x="0" y="0" fill="${pal.accent}" font-family="'Helvetica Neue', Arial, sans-serif" font-size="14" font-weight="700" letter-spacing="4">TRUSTKEY  ·  SOVEREIGN DIGITAL PASSPORT</text>
    <text x="0" y="22" fill="#9ca3af" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="10.5" letter-spacing="1.4">INSTRUMENT MARK IV  ·  W3C VC 2.0  ·  NIST FIPS 204 ML-DSA-65  ·  ${xmlEscUpper(tier.title)}</text>
  </g>
  ${renderCryptoFingerprintMatrix(merkleRoot, pqc.pqcRoot, 726, 35, pal.accent)}
  ${renderTrustKeyAstrolabeCrest(816, 44, pal.accent)}

  <line x1="56" y1="118" x2="864" y2="118" stroke="rgba(255,255,255,0.12)" stroke-width="1"/>

  <!-- Holder Portrait & Executive Identity Block -->
  <circle cx="122" cy="232" r="72" fill="none" stroke="${pal.accent}" stroke-width="1.8" opacity="0.92"/>
  ${avatarVisual}

  <g transform="translate(222, 174)">
    <text x="0" y="0" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="10" font-weight="700" letter-spacing="1.8">VERIFIED IDENTITY HOLDER &amp; AUTHORITY CLEARANCE</text>
    <text x="0" y="42" fill="#ffffff" font-family="'Helvetica Neue', Arial, sans-serif" font-size="42" font-weight="700" letter-spacing="-0.5">${xmlEsc(primaryName)}</text>
    <text x="0" y="72" fill="${pal.accent}" font-family="'Helvetica Neue', Arial, sans-serif" font-size="12.5" font-weight="700" letter-spacing="1.8">${xmlEsc(roleSubtitle)}  ·  CLASS ${level}</text>
    <text x="0" y="98" fill="#a1a1aa" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="12">${xmlEsc(secondaryHandle)}   ·   did:telegram:${xmlEsc(entity.entityType)}:${entity.telegramId}</text>
  </g>

  <!-- Cryptographic Telemetry & Root Strip -->
  <g transform="translate(56, 344)">
    <line x1="0" y1="0" x2="808" y2="0" stroke="rgba(255,255,255,0.10)" stroke-width="1"/>

    <text x="0" y="28" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.5">VERIFIED AUTHORITY</text>
    <text x="0" y="50" fill="#f4f4f5" font-family="'Helvetica Neue', Arial, sans-serif" font-size="13.5" font-weight="700">@VerifyMeTrustOSBot</text>

    <text x="310" y="28" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.5">COMPOSITE TRUST INDEX</text>
    <text x="310" y="50" fill="#10b981" font-family="'Helvetica Neue', Arial, sans-serif" font-size="14" font-weight="700">${compositeScore}%  ·  ${fameStr} FAME</text>

    <text x="592" y="28" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.5">CONTINUITY STATE</text>
    <text x="592" y="50" fill="${pal.accent}" font-family="'Helvetica Neue', Arial, sans-serif" font-size="13" font-weight="700">● ${xmlEscUpper(entity.continuityState || 'CONTINUOUS')}</text>

    <text x="0" y="86" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.5">MASTER IDENTITY MERKLE ROOT (SHA-256)</text>
    <text x="0" y="108" fill="#e4e4e7" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="12">${xmlEsc(String(merkleRoot || '').slice(0, 34).toUpperCase())}…</text>

    <text x="456" y="86" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="9.5" font-weight="700" letter-spacing="1.5">POST-QUANTUM LATTICE SEAL (FIPS 204)</text>
    <text x="456" y="108" fill="#10b981" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="12" font-weight="700">${xmlEsc(pqc.pqcShortRoot.toUpperCase())} · ML-DSA-65 VALID</text>
  </g>

  <!-- Centerpiece: 7-Axis Trust Vector Radar (x=56..544) + Crisp Open-Web QR Plate (x=568..864) -->
  <g transform="translate(56, 484)">
    <rect width="488" height="346" rx="22" fill="rgba(255,255,255,0.025)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="244" y="32" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="10" font-weight="700" letter-spacing="2" text-anchor="middle">7-AXIS SOVEREIGN TRUST TOPOLOGY</text>
    ${renderPassportTrustRadar(vector, 244, 190, 96, pal.accent)}
  </g>

  <g transform="translate(568, 484)">
    <rect width="296" height="346" rx="22" fill="rgba(255,255,255,0.025)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="148" y="32" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="10" font-weight="700" letter-spacing="2" text-anchor="middle">OPEN-WEB VERIFICATION</text>
    <rect x="42" y="54" width="212" height="212" rx="18" fill="#ffffff"/>
    <g transform="translate(56, 68)">
      <path d="${qr.svgPath}" fill="#000000" shape-rendering="crispEdges"/>
    </g>
    <text x="148" y="294" fill="${pal.accent}" font-family="'Helvetica Neue', Arial, sans-serif" font-size="10" font-weight="700" letter-spacing="1.5" text-anchor="middle">SCAN WITH ANY CAMERA</text>
    <text x="148" y="314" fill="#9ca3af" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="9" text-anchor="middle">ZERO LOGIN · ED25519 + ML-DSA-65</text>
  </g>

  <!-- Cryptographically Bound Credentials & Work (Exact 808px 3-Column Grid) -->
  <text x="56" y="864" fill="#9ca3af" font-family="'Helvetica Neue', Arial, sans-serif" font-size="10" font-weight="700" letter-spacing="1.8">CRYPTOGRAPHICALLY BOUND CREDENTIALS &amp; WORK</text>
  ${sealCardsSvg}

  <!-- ICAO 9303 Machine-Readable Zone (Exact textLength=764 to prevent any horizontal overflow) -->
  <g transform="translate(56, 976)">
    <rect width="808" height="86" rx="16" fill="rgba(0,0,0,0.52)" stroke="${pal.rim}" stroke-width="1"/>
    <text x="22" y="36" fill="#f4f4f5" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="14" font-weight="700" textLength="764" lengthAdjust="spacing">${xmlEsc(mrz.line1)}</text>
    <text x="22" y="66" fill="${pal.secondary}" font-family="'Menlo', 'DejaVu Sans Mono', monospace" font-size="14" font-weight="700" textLength="764" lengthAdjust="spacing">${xmlEsc(mrz.line2)}</text>
  </g>
</svg>`;

  return rawSvg.replace(/&AMP;/gi, '&amp;');
}
