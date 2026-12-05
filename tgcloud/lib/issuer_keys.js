import { generatePqcKeyPair, signPqcMessage, verifyPqcMessage } from './pqc.js';
import { bytesToBase64Url } from './ed25519.js';

const DOMAIN = new TextEncoder().encode('TRUSTKEY-ISSUER-KEY-CHECK-V1\0');
const PKCS8_ED25519_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

function decodeBase64Url(value, label) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new TypeError(`${label} must be unpadded base64url`);
  }
  const padded = value.replace(/-/g, '+').replace(/_/g, '/') +
    '='.repeat((4 - value.length % 4) % 4);
  let binary;
  try { binary = atob(padded); }
  catch { throw new TypeError(`${label} is not valid base64url`); }
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  if (!bytes.length) throw new TypeError(`${label} is empty`);
  return bytes;
}

function joinBytes(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

function toHex(bytes) {
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('');
}

export async function loadIssuerKeySet(input) {
  if (!input || typeof input !== 'object') {
    throw new TypeError('Issuer key configuration is required');
  }

  const edPrivateBytes = decodeBase64Url(input.ed25519PrivateKeyPkcs8, 'Ed25519 private key');
  const edPublicBytes = decodeBase64Url(input.ed25519PublicKeySpki, 'Ed25519 public key');
  const pqcSecret = decodeBase64Url(input.mlDsa65SecretKey, 'ML-DSA secret key');
  const pqcPublic = decodeBase64Url(input.mlDsa65PublicKey, 'ML-DSA public key');

  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto is unavailable');

  const [edPrivateKey, edPublicKey] = await Promise.all([
    subtle.importKey('pkcs8', edPrivateBytes, { name: 'Ed25519' }, false, ['sign']),
    subtle.importKey('spki', edPublicBytes, { name: 'Ed25519' }, false, ['verify']),
  ]);

  const challenge = joinBytes(DOMAIN, new TextEncoder().encode('key-pair-validation'));
  const edSignature = new Uint8Array(
    await subtle.sign('Ed25519', edPrivateKey, challenge)
  );
  const edValid = await subtle.verify(
    'Ed25519', edPublicKey, edSignature, challenge
  );
  if (!edValid) throw new Error('Ed25519 private/public key mismatch');

  let pqcSignature;
  try {
    pqcSignature = signPqcMessage(challenge, pqcSecret);
    if (!verifyPqcMessage(challenge, pqcSignature, pqcPublic)) {
      throw new Error('ML-DSA-65 private/public key mismatch');
    }
  } catch {
    throw new Error('ML-DSA-65 key pair validation failed');
  }

  const fingerprintInput = joinBytes(
    new TextEncoder().encode('TRUSTKEY-ISSUER-KEY-ID-V1\0'),
    edPublicBytes,
    pqcPublic
  );
  const digest = new Uint8Array(await subtle.digest('SHA-256', fingerprintInput));
  const keyId = `tk1-${toHex(digest.slice(0, 16))}`;

  return Object.freeze({
    keyId,
    algorithm: 'Ed25519+ML-DSA-65',
    version: 1,
    ed25519PrivateKey: edPrivateKey,
    ed25519PublicKey: edPublicKey,
    ed25519PublicKeySpki: bytesToBase64Url(edPublicBytes),
    mlDsa65SecretKey: pqcSecret,
    mlDsa65PublicKey: pqcPublic,
    mlDsa65PublicKeyBase64Url: bytesToBase64Url(pqcPublic),
  });
}

let cachedRuntimeKeySet = null;
let cachedRuntimeSeedTag = null;

/**
 * Derives a deterministic, in-memory hybrid Ed25519 + ML-DSA-65 issuer keypair
 * anchored to the deployed bot identity (never writing private keys to SQLite).
 */
export async function getRuntimeIssuerKeySet(seedMaterial = 'did:web:trustkey.tgcloud.ai:v1') {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto is unavailable');

  const tag = String(seedMaterial);
  if (cachedRuntimeKeySet && cachedRuntimeSeedTag === tag) {
    return cachedRuntimeKeySet;
  }

  const enc = new TextEncoder();
  const edSeed = new Uint8Array(
    await subtle.digest('SHA-256', joinBytes(enc.encode('TRUSTKEY-ED25519-SEED-V1\0'), enc.encode(tag)))
  );
  const pqcSeed = new Uint8Array(
    await subtle.digest('SHA-256', joinBytes(enc.encode('TRUSTKEY-MLDSA65-SEED-V1\0'), enc.encode(tag)))
  );

  const pkcs8 = joinBytes(PKCS8_ED25519_PREFIX, edSeed);
  const edPrivateTemp = await subtle.importKey('pkcs8', pkcs8, { name: 'Ed25519' }, true, ['sign']);
  const jwk = await subtle.exportKey('jwk', edPrivateTemp);
  delete jwk.d;
  jwk.key_ops = ['verify'];
  const edPublicTemp = await subtle.importKey('jwk', jwk, { name: 'Ed25519' }, true, ['verify']);
  const spki = new Uint8Array(await subtle.exportKey('spki', edPublicTemp));

  const pqc = generatePqcKeyPair(pqcSeed);

  const keySet = await loadIssuerKeySet({
    ed25519PrivateKeyPkcs8: bytesToBase64Url(pkcs8),
    ed25519PublicKeySpki: bytesToBase64Url(spki),
    mlDsa65SecretKey: bytesToBase64Url(pqc.secretKey),
    mlDsa65PublicKey: bytesToBase64Url(pqc.publicKey),
  });

  cachedRuntimeKeySet = keySet;
  cachedRuntimeSeedTag = tag;
  return keySet;
}
