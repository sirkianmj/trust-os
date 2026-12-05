import fs from 'node:fs';
import { webcrypto } from 'node:crypto';
import { loadIssuerKeySet } from '../tgcloud/lib/issuer_keys.js';
import { ISSUER_SECRET_MATERIAL } from '../tgcloud/lib/issuer_secret.js';

globalThis.crypto ??= webcrypto;

const keySet = await loadIssuerKeySet(ISSUER_SECRET_MATERIAL);

const didDocument = {
  '@context': [
    'https://www.w3.org/ns/did/v1',
    'https://w3id.org/security/multikey/v1',
  ],
  id: 'did:web:app9013598020.tgcloud.ai',
  alsoKnownAs: [
    'did:web:app9013598020.tgcloud.ai',
  ],
  verificationMethod: [
    {
      id: `did:web:app9013598020.tgcloud.ai#${keySet.keyId}`,
      type: 'HybridPostQuantumVerificationKey2026',
      controller: 'did:web:app9013598020.tgcloud.ai',
      hybridAlgorithm: keySet.algorithm,
      ed25519PublicKeySpki: keySet.ed25519PublicKeySpki,
      mlDsa65PublicKeyBase64Url: keySet.mlDsa65PublicKeyBase64Url,
      standard: 'FIPS 204',
    },
  ],
  authentication: [`did:web:app9013598020.tgcloud.ai#${keySet.keyId}`],
  assertionMethod: [`did:web:app9013598020.tgcloud.ai#${keySet.keyId}`],
};

fs.rmSync('dist/.well-known', { recursive: true, force: true });
fs.writeFileSync('dist/did.json', JSON.stringify(didDocument, null, 2) + '\n');
console.log(`Generated dist/did.json for keyId ${keySet.keyId}`);
