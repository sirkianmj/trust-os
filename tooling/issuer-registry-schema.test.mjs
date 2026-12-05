import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFile } from 'node:fs/promises';

test('issuer registry stores public trust anchors and lifecycle metadata only', async () => {
  const source = await readFile(
    new URL('../tgcloud/schema.js', import.meta.url), 'utf8'
  );
  assert.match(source, /export const issuerKeyRegistry\s*=\s*table/);
  assert.match(source, /'issuer_key_registry'/);
  assert.match(source, /key_id'\)\.notNull\(\)\.unique\(\)/);
  assert.match(source, /ed25519_public_key/);
  assert.match(source, /ml_dsa65_public_key/);
  assert.match(source, /idx_issuer_keys_did_status/);
  assert.match(source, /idx_issuer_keys_key_status/);
  assert.match(source, /activated_at/);
  assert.match(source, /revoked_at/);
  assert.match(source, /expires_at/);
  assert.doesNotMatch(source, /issuer_private_key|ml_dsa65_secret_key/i);
});
