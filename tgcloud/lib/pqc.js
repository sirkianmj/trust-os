import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { sha256Hex, canonicalJson } from './ed25519.js';

export async function generatePqcCommitment({ entity, vector, merkleRoot, timestampSec = Math.floor(Date.now() / 1000) }) {
  const entropyInput = `PQC:TRUSTKEY:HYBRID:${entity.telegramId}:${merkleRoot}:${timestampSec}`;
  const seedHash = await sha256Hex(entropyInput);
  let currentHash = seedHash;
  const chainRounds = 16;
  const chainLeaves = [];

  for (let i = 0; i < chainRounds; i++) {
    currentHash = await sha256Hex(`PQC_CHAIN:${i}:${currentHash}`);
    chainLeaves.push(currentHash);
  }

  const pqcRoot = await sha256Hex(
    canonicalJson({
      standard: 'SHA-256-CHAIN-COMMITMENT-NOT-PQC',
      classicalRoot: merkleRoot,
      pqcLeaf: currentHash,
      subjectId: entity.telegramId,
      epoch: timestampSec,
    })
  );

  return {
    standard: 'NON-POST-QUANTUM-SHA256-COMMITMENT',
    classicalRoot: merkleRoot,
    pqcRoot,
    pqcShortRoot: pqcRoot.slice(0, 18).toUpperCase(),
    chainDepth: chainRounds,
    quantumResistanceLevel: 'NOT POST-QUANTUM SECURE',
  };
}

export function renderQuantumSpotHologram(x, y, radius, strokeColor, pqcShortRoot) {
  const r = radius;
  return `
    <g transform="translate(${x}, ${y})">
      <circle cx="0" cy="0" r="${r}" fill="#020104" stroke="${strokeColor}" stroke-width="1.8"/>
      <circle cx="0" cy="0" r="${(r * 0.82).toFixed(1)}" fill="none" stroke="${strokeColor}" stroke-width="0.8" stroke-dasharray="4,3" opacity="0.8"/>
      <circle cx="0" cy="0" r="${(r * 0.64).toFixed(1)}" fill="none" stroke="#ffffff" stroke-width="1.2" opacity="0.9"/>
      <circle cx="0" cy="0" r="${(r * 0.46).toFixed(1)}" fill="none" stroke="${strokeColor}" stroke-width="0.8" stroke-dasharray="2,2" opacity="0.7"/>
      <circle cx="0" cy="0" r="${(r * 0.28).toFixed(1)}" fill="${strokeColor}" opacity="0.9"/>
      <line x1="-${r}" y1="0" x2="${r}" y2="0" stroke="${strokeColor}" stroke-width="0.7" opacity="0.6"/>
      <line x1="0" y1="-${r}" x2="0" y2="${r}" stroke="${strokeColor}" stroke-width="0.7" opacity="0.6"/>
      <line x1="-${(r * 0.7).toFixed(1)}" y1="-${(r * 0.7).toFixed(1)}" x2="${(r * 0.7).toFixed(1)}" y2="${(r * 0.7).toFixed(1)}" stroke="#ffffff" stroke-width="0.6" opacity="0.5"/>
      <line x1="-${(r * 0.7).toFixed(1)}" y1="${(r * 0.7).toFixed(1)}" x2="${(r * 0.7).toFixed(1)}" y2="-${(r * 0.7).toFixed(1)}" stroke="#ffffff" stroke-width="0.6" opacity="0.5"/>
      <text x="0" y="${r + 14}" fill="${strokeColor}" font-family="ui-monospace, Menlo, monospace" font-size="8" font-weight="700" letter-spacing="1" text-anchor="middle">PQ-ROOT: ${pqcShortRoot}</text>
    </g>
  `;
}


// TrustKey ML-DSA-65 cryptographic primitives.
// Private keys remain in memory only. Persistence and trust policy
// must be implemented by the issuer-key management layer.

function toPqcMessageBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (typeof value === 'string') return new TextEncoder().encode(value);
  throw new TypeError('PQC message must be a string or Uint8Array');
}

export function generatePqcKeyPair() {
  const pair = ml_dsa65.keygen();

  if (!(pair?.publicKey instanceof Uint8Array) ||
      !(pair?.secretKey instanceof Uint8Array)) {
    throw new Error('ML-DSA key generation returned an invalid key pair');
  }

  return {
    publicKey: pair.publicKey,
    secretKey: pair.secretKey,
    algorithm: 'ML-DSA-65',
  };
}

export function signPqcMessage(message, secretKey) {
  if (!(secretKey instanceof Uint8Array)) {
    throw new TypeError('ML-DSA secret key must be a Uint8Array');
  }

  const signature = ml_dsa65.sign(
    toPqcMessageBytes(message),
    secretKey
  );

  if (!(signature instanceof Uint8Array)) {
    throw new Error('ML-DSA signing returned an invalid signature');
  }

  return signature;
}

export function verifyPqcMessage(message, signature, publicKey) {
  if (!(signature instanceof Uint8Array) ||
      !(publicKey instanceof Uint8Array)) {
    return false;
  }

  try {
    return ml_dsa65.verify(
      signature,
      toPqcMessageBytes(message),
      publicKey
    ) === true;
  } catch {
    return false;
  }
}


// Hybrid signature protocol v1.
// Both Ed25519 and ML-DSA-65 sign the same domain-separated bytes.
// Verification succeeds only when BOTH signatures are valid.

const HYBRID_SIGNATURE_ALGORITHM = 'Ed25519+ML-DSA-65';
const HYBRID_SIGNATURE_DOMAIN = 'TRUSTKEY-HYBRID-SIGNATURE-V1\0';

function hybridMessageBytes(message) {
  const body = toPqcMessageBytes(message);
  const prefix = new TextEncoder().encode(HYBRID_SIGNATURE_DOMAIN);
  const result = new Uint8Array(prefix.length + body.length);
  result.set(prefix, 0);
  result.set(body, prefix.length);
  return result;
}

export async function signHybridMessage(
  message,
  ed25519PrivateKey,
  pqcSecretKey
) {
  if (!ed25519PrivateKey) {
    throw new TypeError('Ed25519 private key is required');
  }

  if (!(pqcSecretKey instanceof Uint8Array)) {
    throw new TypeError('ML-DSA secret key must be a Uint8Array');
  }

  const bytes = hybridMessageBytes(message);

  const ed25519Signature = new Uint8Array(
    await globalThis.crypto.subtle.sign(
      { name: 'Ed25519' },
      ed25519PrivateKey,
      bytes
    )
  );

  const mlDsa65Signature = signPqcMessage(bytes, pqcSecretKey);

  return {
    algorithm: HYBRID_SIGNATURE_ALGORITHM,
    version: 1,
    ed25519Signature,
    mlDsa65Signature,
  };
}

export async function verifyHybridMessage(
  message,
  signatures,
  ed25519PublicKey,
  pqcPublicKey
) {
  if (
    !signatures ||
    signatures.algorithm !== HYBRID_SIGNATURE_ALGORITHM ||
    signatures.version !== 1 ||
    !(signatures.ed25519Signature instanceof Uint8Array) ||
    !(signatures.mlDsa65Signature instanceof Uint8Array) ||
    !ed25519PublicKey ||
    !(pqcPublicKey instanceof Uint8Array)
  ) {
    return false;
  }

  try {
    const bytes = hybridMessageBytes(message);

    const edValid = await globalThis.crypto.subtle.verify(
      { name: 'Ed25519' },
      ed25519PublicKey,
      signatures.ed25519Signature,
      bytes
    );

    if (!edValid) return false;

    return verifyPqcMessage(
      bytes,
      signatures.mlDsa65Signature,
      pqcPublicKey
    );
  } catch {
    return false;
  }
}
