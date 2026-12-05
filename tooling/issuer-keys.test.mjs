import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';

globalThis.crypto ??= webcrypto;

const { loadIssuerKeySet } = await import('../tgcloud/lib/issuer_keys.js');
const { ml_dsa65 } = await import('@noble/post-quantum/ml-dsa.js');

function b64(bytes) {
  return Buffer.from(bytes).toString('base64url');
}

async function makeKeys() {
  const ed = await crypto.subtle.generateKey(
    { name: 'Ed25519' }, true, ['sign', 'verify']
  );
  const pqc = ml_dsa65.keygen();
  return {
    ed25519PrivateKeyPkcs8: b64(await crypto.subtle.exportKey('pkcs8', ed.privateKey)),
    ed25519PublicKeySpki: b64(await crypto.subtle.exportKey('spki', ed.publicKey)),
    mlDsa65SecretKey: b64(pqc.secretKey),
    mlDsa65PublicKey: b64(pqc.publicKey),
  };
}

test('loads valid hybrid issuer keys and derives stable key ID', async () => {
  const keys = await makeKeys();
  const a = await loadIssuerKeySet(keys);
  const b = await loadIssuerKeySet(keys);
  assert.equal(a.algorithm, 'Ed25519+ML-DSA-65');
  assert.equal(a.keyId, b.keyId);
  assert.match(a.keyId, /^tk1-[a-f0-9]{32}$/);
});

test('rejects mismatched Ed25519 key pair', async () => {
  const keys = await makeKeys();
  const other = await makeKeys();
  keys.ed25519PublicKeySpki = other.ed25519PublicKeySpki;
  await assert.rejects(() => loadIssuerKeySet(keys), /Ed25519 private\/public key mismatch/);
});

test('rejects mismatched ML-DSA-65 key pair', async () => {
  const keys = await makeKeys();
  const other = await makeKeys();
  keys.mlDsa65PublicKey = other.mlDsa65PublicKey;
  await assert.rejects(() => loadIssuerKeySet(keys), /ML-DSA-65 key pair validation failed/);
});

test('rejects malformed or missing key material', async () => {
  await assert.rejects(() => loadIssuerKeySet({}), /base64url/);
  const keys = await makeKeys();
  keys.mlDsa65SecretKey = '***';
  await assert.rejects(() => loadIssuerKeySet(keys), /base64url/);
});
