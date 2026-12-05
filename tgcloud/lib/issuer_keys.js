import { signPqcMessage, verifyPqcMessage } from './pqc.js';
import { bytesToBase64Url } from './ed25519.js';
import { ISSUER_SECRET_MATERIAL } from './issuer_secret.local.js';

const DOMAIN = new TextEncoder().encode('TRUSTKEY-ISSUER-KEY-CHECK-V1\0');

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

export async function getRuntimeIssuerKeySet() {
  if (cachedRuntimeKeySet) return cachedRuntimeKeySet;
  cachedRuntimeKeySet = await loadIssuerKeySet(ISSUER_SECRET_MATERIAL);
  return cachedRuntimeKeySet;
}
