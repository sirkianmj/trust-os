// tgcloud/lib/ed25519.js
// Single-declaration WebCrypto Ed25519 verification, Base64 & SHA-256

export const TELEGRAM_ED25519_PUBLIC_KEY_PROD_HEX =
  'e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d';

export const TELEGRAM_ED25519_PUBLIC_KEY_TEST_HEX =
  '40055058a4ee38156a06562e52eece92a771bcd8346a8c4615cb7376eddf72ec';

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';

export function hexToBytes(hex) {
  const clean = hex.trim().toLowerCase();
  if (clean.length % 2 !== 0) throw new Error('Invalid hex string length');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function bytesToBase64(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const b0 = bytes[i];
    const has1 = i + 1 < bytes.length;
    const has2 = i + 2 < bytes.length;
    const b1 = has1 ? bytes[i + 1] : 0;
    const b2 = has2 ? bytes[i + 2] : 0;
    const triple = (b0 << 16) | (b1 << 8) | b2;
    out += B64_CHARS[(triple >> 18) & 0x3f];
    out += B64_CHARS[(triple >> 12) & 0x3f];
    out += has1 ? B64_CHARS[(triple >> 6) & 0x3f] : '=';
    out += has2 ? B64_CHARS[triple & 0x3f] : '=';
  }
  return out;
}

export function bytesToBase64Url(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function base64UrlToBytes(str) {
  const clean = String(str).replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
  const len = clean.length;
  const outLen = Math.floor((len * 3) / 4);
  const bytes = new Uint8Array(outLen);

  let p = 0;
  for (let i = 0; i < len; i += 4) {
    const c0 = B64_CHARS.indexOf(clean[i]);
    const c1 = B64_CHARS.indexOf(clean[i + 1]);
    const c2 = i + 2 < len ? B64_CHARS.indexOf(clean[i + 2]) : 0;
    const c3 = i + 3 < len ? B64_CHARS.indexOf(clean[i + 3]) : 0;
    const triple = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;

    if (p < outLen) bytes[p++] = (triple >> 16) & 0xff;
    if (p < outLen) bytes[p++] = (triple >> 8) & 0xff;
    if (p < outLen) bytes[p++] = triple & 0xff;
  }
  return bytes;
}

export function stringToBase64Url(str) {
  return bytesToBase64Url(textEncoder.encode(str));
}

export function base64UrlToString(str) {
  return textDecoder.decode(base64UrlToBytes(str));
}

export function canonicalJson(value) {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return '[' + value.map(canonicalJson).join(',') + ']';
  }
  const keys = Object.keys(value).sort();
  return (
    '{' +
    keys.map((k) => JSON.stringify(k) + ':' + canonicalJson(value[k])).join(',') +
    '}'
  );
}

export async function sha256Hex(input) {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

export async function sha256Base64Url(input) {
  const data = typeof input === 'string' ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest('SHA-256', data);
  return bytesToBase64Url(new Uint8Array(digest));
}

export function randomSalt(byteLength = 16) {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return bytesToBase64Url(bytes);
}

export async function verifyTelegramInitData(
  rawInitData,
  botId,
  { maxAgeSeconds = 86400, maxFutureSkewSeconds = 30, useTestEnv = false } = {}
) {
  try {
    if (!rawInitData || typeof rawInitData !== 'string') return { ok: false, error: 'MISSING_INIT_DATA' };
    if (!botId) return { ok: false, error: 'MISSING_BOT_ID' };

    // TGCloud-compatible query parser (URLSearchParams is unavailable).
    const params = rawInitData.split('&').map(part => {
      const index = part.indexOf('=');
      const rawKey = index === -1 ? part : part.slice(0, index);
      const rawValue = index === -1 ? '' : part.slice(index + 1);

      const decode = value =>
        decodeURIComponent(value.replace(/\+/g, ' '));

      return [decode(rawKey), decode(rawValue)];
    });

    const getParam = name => {
      const entry = params.find(([key]) => key === name);
      return entry ? entry[1] : null;
    };

    const signatureB64 = getParam('signature');
    if (!signatureB64) return { ok: false, error: 'MISSING_ED25519_SIGNATURE' };

    const authDateRaw = getParam('auth_date');
    const authDate = Number(authDateRaw);
    const nowSec = Math.floor(Date.now() / 1000);

    if (
      !authDateRaw ||
      !Number.isSafeInteger(authDate) ||
      authDate <= 0
    ) {
      return { ok: false, error: 'INVALID_AUTH_DATE', authDate, nowSec };
    }

    if (authDate > nowSec + maxFutureSkewSeconds) {
      return { ok: false, error: 'AUTH_DATE_IN_FUTURE', authDate, nowSec };
    }

    if (maxAgeSeconds > 0 && nowSec - authDate > maxAgeSeconds) {
      return { ok: false, error: 'INIT_DATA_EXPIRED', authDate, nowSec };
    }

    const fields = {};
    const checkPairs = [];
    for (const [k, v] of params) {
      fields[k] = v;
      if (k !== 'hash' && k !== 'signature') checkPairs.push([k, v]);
    }

    checkPairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    const dataCheckString = `${botId}:WebAppData\n` + checkPairs.map(([k, v]) => `${k}=${v}`).join('\n');

    const pubHex = useTestEnv ? TELEGRAM_ED25519_PUBLIC_KEY_TEST_HEX : TELEGRAM_ED25519_PUBLIC_KEY_PROD_HEX;
    const publicKeyBytes = hexToBytes(pubHex);
    const signatureBytes = base64UrlToBytes(signatureB64);
    const messageBytes = textEncoder.encode(dataCheckString);

    const key = await crypto.subtle.importKey('raw', publicKeyBytes, { name: 'Ed25519' }, false, ['verify']);
    const valid = await crypto.subtle.verify('Ed25519', key, signatureBytes, messageBytes);
    if (!valid) return { ok: false, error: 'SIGNATURE_INVALID' };

    let user = null;
    if (fields.user) {
      try { user = JSON.parse(fields.user); } catch { user = null; }
    }

    return { ok: true, authDate, user, fields, dataCheckHash: await sha256Hex(dataCheckString) };
  } catch (err) {
    return { ok: false, error: 'VERIFICATION_ERROR', detail: err.message };
  }
}

export function estimateAccountAge(telegramId) {
  const id = Math.abs(Number(telegramId) || 0);
  if (id === 0) return { score: 0.1, cohort: 'unknown' };
  if (id < 100_000_000) return { score: 0.96, cohort: 'early_pioneer' };
  if (id < 450_000_000) return { score: 0.90, cohort: 'veteran' };
  if (id < 1_100_000_000) return { score: 0.82, cohort: 'established' };
  if (id < 2_500_000_000) return { score: 0.70, cohort: 'mature' };
  if (id < 5_800_000_000) return { score: 0.55, cohort: 'standard' };
  if (id < 7_600_000_000) return { score: 0.38, cohort: 'recent' };
  return { score: 0.22, cohort: 'new_cohort' };
}

export async function buildMerkleTree(items) {
  if (!items || items.length === 0) {
    const emptyRoot = await sha256Hex('TRUSTKEY_EMPTY_MERKLE');
    return { root: emptyRoot, leaves: [], layers: [[emptyRoot]] };
  }

  const leaves = [];
  for (const item of items) leaves.push(await sha256Hex(canonicalJson(item)));

  const layers = [leaves];
  let current = leaves;
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = i + 1 < current.length ? current[i + 1] : current[i];
      next.push(await sha256Hex(left + ':' + right));
    }
    layers.push(next);
    current = next;
  }

  return { root: current[0], leaves, layers };
}

export function getMerkleProof(tree, leafIndex) {
  const proof = [];
  let idx = leafIndex;
  for (let level = 0; level < tree.layers.length - 1; level++) {
    const layer = tree.layers[level];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = siblingIdx < layer.length ? layer[siblingIdx] : layer[idx];
    proof.push({ position: isRight ? 'left' : 'right', hash: sibling });
    idx = Math.floor(idx / 2);
  }
  return proof;
}

export async function verifyMerkleProof(item, proof, expectedRoot) {
  let hash = await sha256Hex(canonicalJson(item));
  for (const step of proof) {
    hash =
      step.position === 'left'
        ? await sha256Hex(step.hash + ':' + hash)
        : await sha256Hex(hash + ':' + step.hash);
  }
  return hash === expectedRoot;
}
// Strict Telegram authentication for credential issuance.
// This is intentionally stricter than the general verification default.
export async function verifyTelegramInitDataForIssuance(rawInitData, botId) {
  return verifyTelegramInitData(rawInitData, botId, {
    maxAgeSeconds: 300,
    maxFutureSkewSeconds: 30,
  });
}
