#!/usr/bin/env node
// Standalone Offline Enterprise Verifier for TrustKey Hybrid Ed25519 + FIPS 204 ML-DSA-65 W3C VC 2.0 SD-JWTs
import { webcrypto } from 'node:crypto';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';

globalThis.crypto ??= webcrypto;

const DOMAIN = new TextEncoder().encode('TRUSTKEY-HYBRID-SIGNATURE-V1\0');
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
]);

function b64UrlToBytes(str) {
  return new Uint8Array(Buffer.from(str, 'base64url'));
}

function b64UrlToJson(str) {
  return JSON.parse(Buffer.from(str, 'base64url').toString('utf8'));
}

async function sha256B64Url(str) {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(str));
  return Buffer.from(digest).toString('base64url');
}

export async function verifyOfflineSdJwt(sdJwt, didDocument) {
  const parts = String(sdJwt || '').split('~');
  const jwtParts = parts[0].split('.');
  if (jwtParts.length !== 3) throw new Error('Invalid SD-JWT format');

  const [encHeader, encPayload, encSig] = jwtParts;
  const header = b64UrlToJson(encHeader);
  const payload = b64UrlToJson(encPayload);
  const sigEnv = b64UrlToJson(encSig);

  const vm = (didDocument?.verificationMethod || []).find(
    (m) => m.id === `${payload.issuer?.id}#${header.kid}`
  );
  if (!vm) throw new Error(`Key ID ${header.kid} not found in DID Document`);

  const spki = b64UrlToBytes(vm.ed25519PublicKeySpki);
  const rawEd = spki.length === 44 && ED25519_SPKI_PREFIX.every((b, i) => spki[i] === b)
    ? spki.slice(12)
    : spki;
  const pqcPub = b64UrlToBytes(vm.mlDsa65PublicKeyBase64Url);

  const signingInput = new TextEncoder().encode(`${encHeader}.${encPayload}`);
  const msg = new Uint8Array(DOMAIN.length + signingInput.length);
  msg.set(DOMAIN, 0);
  msg.set(signingInput, DOMAIN.length);

  const edKey = await crypto.subtle.importKey('raw', rawEd, { name: 'Ed25519' }, false, ['verify']);
  const edOk = await crypto.subtle.verify('Ed25519', edKey, b64UrlToBytes(sigEnv.ed25519), msg);
  const pqcOk = ml_dsa65.verify(b64UrlToBytes(sigEnv.mldsa65), msg, pqcPub) === true;

  if (!edOk || !pqcOk) {
    throw new Error(`Cryptographic verification failed (ed25519=${edOk}, mldsa65=${pqcOk})`);
  }

  if (payload.validUntil && Date.parse(payload.validUntil) <= Date.now()) {
    throw new Error('Credential expired');
  }

  const allowedDigests = new Set(payload?.credentialSubject?._sd || []);
  const disclosedClaims = {};
  for (const disc of parts.slice(1).filter(Boolean)) {
    const digest = await sha256B64Url(disc);
    if (!allowedDigests.has(digest)) throw new Error('Selective disclosure digest mismatch');
    const [, key, val] = b64UrlToJson(disc);
    disclosedClaims[key] = val;
  }

  return {
    verified: true,
    issuer: payload.issuer?.id,
    subject: payload.credentialSubject?.id,
    keyId: header.kid,
    algorithm: 'Ed25519+ML-DSA-65',
    merkleRoot: payload.credentialSubject?.evidence?.merkleRoot,
    pqcRoot: payload.credentialSubject?.evidence?.pqcRoot,
    disclosedClaims,
  };
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const [sdJwtArg, didUrl = 'https://app9013598020.tgcloud.ai/did.json'] = process.argv.slice(2);
  if (!sdJwtArg) {
    console.error('Usage: node tooling/verify-credential.mjs <SD_JWT> [DID_JSON_URL]');
    process.exit(1);
  }
  const didDoc = await (await fetch(didUrl)).json();
  const result = await verifyOfflineSdJwt(sdJwtArg, didDoc);
  console.log(JSON.stringify(result, null, 2));
}
