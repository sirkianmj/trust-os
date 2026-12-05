import test from 'node:test';
import assert from 'node:assert/strict';

import {
  generatePqcKeyPair,
  signPqcMessage,
  verifyPqcMessage,
} from '../tgcloud/lib/pqc.js';

test('ML-DSA-65 generates a usable key pair', () => {
  const pair = generatePqcKeyPair();
  assert.ok(pair.publicKey instanceof Uint8Array);
  assert.ok(pair.secretKey instanceof Uint8Array);
  assert.equal(pair.algorithm, 'ML-DSA-65');
  assert.ok(pair.publicKey.length > 0);
  assert.ok(pair.secretKey.length > 0);
});

test('ML-DSA-65 signs and verifies a message', () => {
  const pair = generatePqcKeyPair();
  const message = 'TrustKey credential integrity test';
  const signature = signPqcMessage(message, pair.secretKey);

  assert.ok(signature instanceof Uint8Array);
  assert.equal(
    verifyPqcMessage(message, signature, pair.publicKey),
    true
  );
});

test('ML-DSA-65 rejects modified messages', () => {
  const pair = generatePqcKeyPair();
  const message = 'Original credential payload';
  const signature = signPqcMessage(message, pair.secretKey);

  assert.equal(
    verifyPqcMessage('Modified credential payload', signature, pair.publicKey),
    false
  );
});

test('ML-DSA-65 rejects a signature verified against the wrong key', () => {
  const first = generatePqcKeyPair();
  const second = generatePqcKeyPair();
  const message = 'Credential issuer identity test';
  const signature = signPqcMessage(message, first.secretKey);

  assert.equal(
    verifyPqcMessage(message, signature, second.publicKey),
    false
  );
});

test('ML-DSA-65 rejects malformed inputs safely', () => {
  const pair = generatePqcKeyPair();

  assert.equal(
    verifyPqcMessage('message', new Uint8Array([1, 2]), pair.publicKey),
    false
  );

  assert.throws(
    () => signPqcMessage('message', 'not-a-key'),
    /secret key/
  );
});


import { webcrypto } from 'node:crypto';
globalThis.crypto ??= webcrypto;

import {
  signHybridMessage,
  verifyHybridMessage,
} from '../tgcloud/lib/pqc.js';

async function makeHybridKeys() {
  const ed = await globalThis.crypto.subtle.generateKey(
    { name: 'Ed25519' }, true, ['sign', 'verify']
  );
  const pqc = generatePqcKeyPair();
  return { ed, pqc };
}

test('Hybrid signatures require both algorithms and verify successfully', async () => {
  const keys = await makeHybridKeys();
  const message = 'TrustKey hybrid credential payload';

  const signatures = await signHybridMessage(
    message, keys.ed.privateKey, keys.pqc.secretKey
  );

  assert.equal(signatures.algorithm, 'Ed25519+ML-DSA-65');
  assert.equal(signatures.version, 1);

  assert.equal(
    await verifyHybridMessage(
      message, signatures, keys.ed.publicKey, keys.pqc.publicKey
    ),
    true
  );
});

test('Hybrid verification rejects modified payloads', async () => {
  const keys = await makeHybridKeys();
  const signatures = await signHybridMessage(
    'original payload', keys.ed.privateKey, keys.pqc.secretKey
  );

  assert.equal(
    await verifyHybridMessage(
      'modified payload', signatures, keys.ed.publicKey, keys.pqc.publicKey
    ),
    false
  );
});

test('Hybrid verification rejects an incorrect Ed25519 public key', async () => {
  const keys = await makeHybridKeys();
  const wrong = await makeHybridKeys();

  const signatures = await signHybridMessage(
    'issuer identity', keys.ed.privateKey, keys.pqc.secretKey
  );

  assert.equal(
    await verifyHybridMessage(
      'issuer identity', signatures, wrong.ed.publicKey, keys.pqc.publicKey
    ),
    false
  );
});

test('Hybrid verification rejects an incorrect ML-DSA public key', async () => {
  const keys = await makeHybridKeys();
  const wrong = generatePqcKeyPair();

  const signatures = await signHybridMessage(
    'issuer identity', keys.ed.privateKey, keys.pqc.secretKey
  );

  assert.equal(
    await verifyHybridMessage(
      'issuer identity', signatures, keys.ed.publicKey, wrong.publicKey
    ),
    false
  );
});

test('Hybrid verification rejects incomplete and malformed signatures', async () => {
  const keys = await makeHybridKeys();

  assert.equal(
    await verifyHybridMessage(
      'payload', null, keys.ed.publicKey, keys.pqc.publicKey
    ),
    false
  );

  assert.equal(
    await verifyHybridMessage(
      'payload',
      {
        algorithm: 'Ed25519',
        version: 1,
        ed25519Signature: new Uint8Array(64),
        mlDsa65Signature: new Uint8Array(3309),
      },
      keys.ed.publicKey,
      keys.pqc.publicKey
    ),
    false
  );
});
