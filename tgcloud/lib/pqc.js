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
