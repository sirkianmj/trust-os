import { test } from 'node:test';
import assert from 'node:assert/strict';
import { webcrypto } from 'node:crypto';
import { registerHooks } from 'node:module';
import { readFile } from 'node:fs/promises';

globalThis.crypto ??= webcrypto;

const sdkVirtualSource = `
import { DatabaseSync } from 'node:sqlite';

const sqlite = new DatabaseSync(':memory:');
sqlite.exec(\`
  CREATE TABLE entities (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    telegram_id INTEGER NOT NULL UNIQUE,
    entity_type TEXT NOT NULL,
    username TEXT,
    display_name TEXT,
    photo_url TEXT,
    custom_title TEXT,
    account_age_estimate REAL DEFAULT 0,
    continuity_state TEXT NOT NULL DEFAULT 'continuous',
    founding_builder INTEGER NOT NULL DEFAULT 0,
    cosmetic_tier TEXT NOT NULL DEFAULT 'standard',
    fame_points INTEGER NOT NULL DEFAULT 0,
    streak_days INTEGER NOT NULL DEFAULT 1,
    last_streak_date TEXT,
    achievements TEXT,
    has_started_bot INTEGER NOT NULL DEFAULT 0,
    is_banned INTEGER NOT NULL DEFAULT 0,
    pending_bot_claim TEXT,
    pending_bot_claim_expiry INTEGER,
    referred_by_entity_id INTEGER,
    referral_code TEXT UNIQUE,
    last_verified_at INTEGER,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE trust_vectors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL UNIQUE,
    identity TEXT NOT NULL,
    provenance TEXT NOT NULL,
    behavioral TEXT NOT NULL,
    economic TEXT NOT NULL,
    vouch TEXT NOT NULL,
    creation TEXT NOT NULL,
    sybil TEXT NOT NULL,
    creation_score REAL NOT NULL DEFAULT 0,
    sybil_risk REAL NOT NULL DEFAULT 0.5,
    diversity_index REAL NOT NULL DEFAULT 0,
    updated_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE behavioral_profiles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL UNIQUE,
    linguistic_stats TEXT NOT NULL,
    temporal_stats TEXT NOT NULL,
    topology_stats TEXT NOT NULL,
    economic_stats TEXT NOT NULL,
    sample_count INTEGER NOT NULL DEFAULT 0,
    updated_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE continuity_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL,
    source_group_id INTEGER,
    state TEXT NOT NULL,
    similarity REAL NOT NULL,
    anomaly_flags TEXT NOT NULL,
    explanation TEXT NOT NULL,
    observed_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE creation_nodes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL,
    anchor_type TEXT NOT NULL,
    anchor_value TEXT NOT NULL,
    title TEXT,
    metadata TEXT NOT NULL,
    linguistic_profile TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    proof_hash TEXT NOT NULL,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE creation_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL,
    from_node_id INTEGER NOT NULL,
    to_node_id INTEGER NOT NULL,
    relation_type TEXT NOT NULL,
    coherence_score REAL NOT NULL,
    explanation TEXT NOT NULL,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE attestations (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attester_entity_id INTEGER NOT NULL,
    purchase_id TEXT UNIQUE,
    target_entity_id INTEGER NOT NULL,
    polarity TEXT NOT NULL,
    context_type TEXT NOT NULL,
    context_ref TEXT NOT NULL,
    context_hash TEXT NOT NULL,
    stake_stars INTEGER NOT NULL DEFAULT 0,
    weight REAL NOT NULL DEFAULT 0,
    manufacture_risk REAL NOT NULL DEFAULT 0,
    xai_explanation TEXT NOT NULL,
    slashed INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE credentials (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL,
    credential_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    sd_jwt TEXT NOT NULL,
    merkle_root TEXT NOT NULL,
    issued_at INTEGER DEFAULT (unixepoch()),
    expires_at INTEGER
  );
  CREATE TABLE economic_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL,
    payer_telegram_id INTEGER NOT NULL,
    charge_id TEXT NOT NULL UNIQUE,
    purpose TEXT NOT NULL,
    stars_amount INTEGER NOT NULL,
    commission_permille INTEGER NOT NULL DEFAULT 150,
    referrer_entity_id INTEGER,
    referrer_stars INTEGER NOT NULL DEFAULT 0,
    routing_tier TEXT NOT NULL,
    metadata TEXT NOT NULL,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE linked_accounts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    owner_entity_id INTEGER NOT NULL,
    target_entity_id INTEGER NOT NULL,
    relation_type TEXT NOT NULL,
    proof_method TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    challenge_code TEXT NOT NULL,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE custom_shop_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tier_key TEXT NOT NULL UNIQUE,
    name TEXT NOT NULL,
    title TEXT NOT NULL,
    stars INTEGER NOT NULL,
    fame_bonus INTEGER NOT NULL,
    accent_color TEXT NOT NULL,
    border_color TEXT NOT NULL,
    bg_color TEXT NOT NULL,
    description TEXT NOT NULL,
    active INTEGER NOT NULL DEFAULT 1,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE disputes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    attestation_id INTEGER NOT NULL,
    challenger_entity_id INTEGER NOT NULL,
    reason TEXT NOT NULL,
    xai_manufacture_risk REAL NOT NULL,
    xai_trace TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    uphold_weight REAL NOT NULL DEFAULT 0,
    slash_weight REAL NOT NULL DEFAULT 0,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE governance_votes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dispute_id INTEGER NOT NULL,
    voter_entity_id INTEGER NOT NULL,
    decision TEXT NOT NULL,
    quadratic_weight REAL NOT NULL,
    created_at INTEGER DEFAULT (unixepoch())
  );
  CREATE TABLE purchase_intents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    purchase_id TEXT NOT NULL UNIQUE,
    payer_telegram_id INTEGER NOT NULL,
    entity_id INTEGER NOT NULL,
    purpose TEXT NOT NULL,
    expected_stars INTEGER NOT NULL,
    currency TEXT NOT NULL DEFAULT 'XTR',
    metadata TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',
    charge_id TEXT UNIQUE,
    created_at INTEGER DEFAULT (unixepoch()),
    expires_at INTEGER NOT NULL,
    fulfilled_at INTEGER
  );
\`);

function col(name, mode = 'raw') {
  const c = {
    _col: name,
    _mode: mode,
    primaryKey() { return c; },
    notNull() { return c; },
    unique() { return c; },
    default() { return c; },
  };
  return c;
}

export const integer = (n, o) => col(n, o?.mode || 'int');
export const text = (n, o) => col(n, o?.mode || 'text');
export const real = (n) => col(n, 'real');
export const boolean = (n) => col(n, 'boolean');
export const json = (n) => col(n, 'json');
export const index = () => ({ on() { return { where() { return {}; } }; } });
export const uniqueIndex = () => ({ on() { return {}; } });

export function table(tableName, cols) {
  const colToKey = {};
  for (const [k, v] of Object.entries(cols)) {
    v._key = k;
    v._table = tableName;
    colToKey[v._col] = { key: k, mode: v._mode };
  }
  return { _name: tableName, _cols: cols, _colToKey: colToKey, ...cols };
}

export function sql(strings, ...vals) {
  return { _sql: true, strings, vals };
}

function compileExpr(expr, params) {
  if (!expr) return '1=1';
  if (expr._sql) {
    let out = '';
    expr.strings.forEach((s, i) => {
      out += s;
      if (i < expr.vals.length) {
        const v = expr.vals[i];
        if (v && v._col) out += v._col;
        else { params.push(encodeVal(v, 'raw')); out += '?'; }
      }
    });
    return out;
  }
  if (expr.op === 'and') return '(' + expr.args.map(a => compileExpr(a, params)).join(' AND ') + ')';
  if (expr.op === 'or') return '(' + expr.args.map(a => compileExpr(a, params)).join(' OR ') + ')';
  if (expr.op === 'eq') {
    const lhs = expr.col._sql ? compileExpr(expr.col, params) : expr.col._col;
    params.push(encodeVal(expr.val, expr.col._mode));
    return \`\${lhs} = ?\`;
  }
  if (expr.op === 'lte') {
    params.push(encodeVal(expr.val, expr.col._mode));
    return \`\${expr.col._col} <= ?\`;
  }
  if (expr.op === 'like') {
    const lhs = expr.col._sql ? compileExpr(expr.col, params) : expr.col._col;
    params.push(expr.val);
    return \`\${lhs} LIKE ?\`;
  }
  if (expr.op === 'inArray') {
    const ph = expr.vals.map(v => { params.push(v); return '?'; }).join(',');
    return \`\${expr.col._col} IN (\${ph})\`;
  }
  return '1=1';
}

export const eq = (c, val) => ({ op: 'eq', col: c, val });
export const lte = (c, val) => ({ op: 'lte', col: c, val });
export const like = (c, val) => ({ op: 'like', col: c, val });
export const inArray = (c, vals) => ({ op: 'inArray', col: c, vals });
export const and = (...args) => ({ op: 'and', args });
export const or = (...args) => ({ op: 'or', args });
export const desc = (c) => ({ dir: 'DESC', col: c });
export const asc = (c) => ({ dir: 'ASC', col: c });

function encodeVal(v, mode) {
  if (v === null || v === undefined) return null;
  if (mode === 'boolean' || typeof v === 'boolean') return v ? 1 : 0;
  if (mode === 'json') return JSON.stringify(v);
  if (v instanceof Date) return Math.floor(v.getTime() / 1000);
  return v;
}

function decodeRow(tbl, row) {
  if (!row) return null;
  const out = {};
  for (const [colName, rawVal] of Object.entries(row)) {
    const meta = tbl?._colToKey?.[colName];
    if (!meta) { out[colName] = rawVal; continue; }
    if (rawVal === null || rawVal === undefined) { out[meta.key] = null; continue; }
    if (meta.mode === 'boolean') out[meta.key] = Boolean(rawVal);
    else if (meta.mode === 'json') out[meta.key] = typeof rawVal === 'string' ? JSON.parse(rawVal) : rawVal;
    else if (meta.mode === 'timestamp') out[meta.key] = new Date(Number(rawVal) * 1000);
    else out[meta.key] = rawVal;
  }
  return out;
}

export const db = {
  select() {
    let tbl = null, whereExpr = null, orderSpec = null, limitN = null;
    const b = {
      from(t) { tbl = t; return b; },
      where(e) { whereExpr = e; return b; },
      orderBy(o) { orderSpec = o; return b; },
      limit(n) { limitN = n; return b; },
      async all() {
        const params = [];
        let q = \`SELECT * FROM \${tbl._name}\`;
        if (whereExpr) q += \` WHERE \${compileExpr(whereExpr, params)}\`;
        if (orderSpec) q += \` ORDER BY \${orderSpec.col._col} \${orderSpec.dir}\`;
        if (limitN != null) q += \` LIMIT \${Number(limitN)}\`;
        return sqlite.prepare(q).all(...params).map(r => decodeRow(tbl, r));
      },
      async get() {
        const rows = await b.limit(1).all();
        return rows[0] || null;
      },
    };
    return b;
  },
  insert(tbl) {
    let rowsInput = [], ret = false;
    const b = {
      values(v) { rowsInput = Array.isArray(v) ? v : [v]; return b; },
      returning() { ret = true; return b; },
      async run() {
        const inserted = [];
        for (const item of rowsInput) {
          const cols = [], ph = [], params = [];
          for (const [k, def] of Object.entries(tbl._cols)) {
            if (item[k] !== undefined) {
              cols.push(def._col);
              ph.push('?');
              params.push(encodeVal(item[k], def._mode));
            }
          }
          const sqlStr = \`INSERT INTO \${tbl._name} (\${cols.join(',')}) VALUES (\${ph.join(',')})\` + (ret ? ' RETURNING *' : '');
          if (ret) {
            const row = sqlite.prepare(sqlStr).get(...params);
            inserted.push(decodeRow(tbl, row));
          } else {
            sqlite.prepare(sqlStr).run(...params);
          }
        }
        return ret ? inserted : { rowsAffected: rowsInput.length };
      },
    };
    return b;
  },
  update(tbl) {
    let patch = {}, whereExpr = null, ret = false;
    const b = {
      set(p) { patch = p; return b; },
      where(e) { whereExpr = e; return b; },
      returning() { ret = true; return b; },
      async run() {
        const sets = [], params = [];
        for (const [k, v] of Object.entries(patch)) {
          const def = tbl._cols[k];
          if (!def) continue;
          sets.push(\`\${def._col} = ?\`);
          params.push(encodeVal(v, def._mode));
        }
        let sqlStr = \`UPDATE \${tbl._name} SET \${sets.join(', ')}\`;
        if (whereExpr) sqlStr += \` WHERE \${compileExpr(whereExpr, params)}\`;
        if (ret) {
          const rows = sqlite.prepare(sqlStr + ' RETURNING *').all(...params);
          return rows.map(r => decodeRow(tbl, r));
        }
        const res = sqlite.prepare(sqlStr).run(...params);
        return { rowsAffected: res.changes };
      },
    };
    return b;
  },
  delete(tbl) {
    let whereExpr = null;
    const b = {
      where(e) { whereExpr = e; return b; },
      async run() {
        const params = [];
        let sqlStr = \`DELETE FROM \${tbl._name}\`;
        if (whereExpr) sqlStr += \` WHERE \${compileExpr(whereExpr, params)}\`;
        const res = sqlite.prepare(sqlStr).run(...params);
        return { rowsAffected: res.changes };
      },
    };
    return b;
  },
};

export const api = {
  async getMe() { return { id: 9013598020, username: 'VerifyMeTrustOSBot' }; },
};

export async function fetch() {
  throw new Error('Unexpected outbound fetch in offline E2E test');
}

export class EndpointError extends Error {
  constructor(msg, params = {}) {
    super(msg);
    this.parameters = params;
  }
}

export default db;
`;

registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier === 'sdk' || specifier === 'sdk/db') {
      return { url: `virtual:${specifier}`, shortCircuit: true };
    }
    return nextResolve(specifier, context);
  },
  load(url, context, nextLoad) {
    if (url === 'virtual:sdk' || url === 'virtual:sdk/db') {
      return { format: 'module', source: sdkVirtualSource, shortCircuit: true };
    }
    return nextLoad(url, context);
  },
});

test('E2E: DID Document matches active hybrid keypair and SD-JWT selective disclosure verifies', async () => {
  const didRaw = await readFile(new URL('../dist/did.json', import.meta.url), 'utf8');
  const didDoc = JSON.parse(didRaw);
  assert.equal(didDoc.id, 'did:web:app9013598020.tgcloud.ai');
  assert.equal(didDoc.verificationMethod.length, 1);

  const { ensureEntityAndVector, recomputeTrustVector } = await import('../tgcloud/lib/vector.js');
  const { observeEntityBehavior } = await import('../tgcloud/lib/continuity.js');
  const { issueSovereignAttestation } = await import('../tgcloud/lib/attestation.js');
  const { openAttestationDispute, castQuadraticVote } = await import('../tgcloud/lib/commons.js');
  const {
    createPurchaseIntent,
    validatePurchaseIntent,
    acceptSuccessfulPayment,
    fulfillCosmeticPurchase,
  } = await import('../tgcloud/lib/purchases.js');
  const {
    issueVerifiableCredential,
    buildSelectivePresentation,
    verifySdJwtPresentation,
  } = await import('../tgcloud/lib/vc.js');

  // 1. Onboard creator and peer user with referral code
  const creator = await ensureEntityAndVector({
    telegramId: 193723111,
    entityType: 'user',
    username: 'kian_builder',
    displayName: 'Kian',
  });
  const peer = await ensureEntityAndVector({
    telegramId: 555123456,
    entityType: 'user',
    username: 'alice_dev',
    displayName: 'Alice',
    referralCodeUsed: creator.entity.referralCode,
  });
  assert.equal(peer.entity.referredByEntityId, creator.entity.id);

  // 2. Behavioral continuity observation (zero raw text stored)
  const continuity = await observeEntityBehavior({
    entityId: creator.entity.id,
    text: 'Deterministic formal verification and post-quantum signatures eliminate centralized trust.',
    groupId: -100123456789,
  });
  assert.equal(continuity.state, 'continuous');

  // 3. Sovereign attestation + dispute escalation + quadratic jury vote
  const attRes = await issueSovereignAttestation({
    attesterEntity: creator.entity,
    targetEntity: peer.entity,
    polarity: 'positive',
    contextType: 'artifact',
    contextRef: 'Verified cryptographic audit contribution on repository',
  });
  assert.equal(attRes.slashed, false);

  const dispute = await openAttestationDispute({
    attestationId: attRes.attestation.id,
    challengerEntityId: peer.entity.id,
    reason: 'Audit challenge test',
  });
  assert.equal(dispute.status, 'open');

  const vote = await castQuadraticVote({
    disputeId: dispute.id,
    voterEntityId: creator.entity.id,
    decision: 'uphold',
  });
  assert.ok(vote.quadraticWeight > 0);

  // 4. Server-authoritative Telegram Stars purchase intent -> pre-checkout -> settlement -> fulfillment
  const intentRes = await createPurchaseIntent({
    payerTelegramId: 193723111,
    entityId: creator.entity.id,
    purpose: 'buy_cosmetic',
    expectedStars: 250,
    metadata: { tierKey: 'aurum' },
  });
  const preCheckout = await validatePurchaseIntent({
    invoicePayload: intentRes.invoicePayload,
    payerTelegramId: 193723111,
    currency: 'XTR',
    totalAmount: 250,
  });
  assert.equal(preCheckout.ok, true);

  const payment = await acceptSuccessfulPayment({
    payerTelegramId: 193723111,
    successfulPayment: {
      invoice_payload: intentRes.invoicePayload,
      currency: 'XTR',
      total_amount: 250,
      telegram_payment_charge_id: 'tg_charge_e2e_001',
    },
  });
  assert.equal(payment.settlementRecorded, true);

  const fulfilled = await fulfillCosmeticPurchase(intentRes.intent.purchaseId);
  assert.equal(fulfilled.tier.key, 'aurum');

  // 5. Issue Hybrid Ed25519 + ML-DSA-65 W3C VC 2.0 SD-JWT and verify selective disclosure against DID Document
  const freshVec = await recomputeTrustVector(creator.entity.id);
  const vc = await issueVerifiableCredential({
    entity: { ...creator.entity, cosmeticTier: 'aurum', famePoints: fulfilled.famePoints },
    vector: freshVec,
    evidenceItems: [{ nodeId: 1, anchorType: 'git_commit', proofHash: 'e2e_proof_hash_01' }],
  });
  assert.equal(
    didDoc.verificationMethod[0].mlDsa65PublicKeyBase64Url,
    vc.mlDsa65PublicKey
  );

  const presentation = buildSelectivePresentation(vc.sdJwt, [
    'predicate:continuity_continuous',
    'famePoints',
  ]);
  const verified = await verifySdJwtPresentation(presentation);

  assert.equal(verified.valid, true);
  assert.equal(verified.algorithm, 'Ed25519+ML-DSA-65');
  assert.equal(verified.disclosedClaims['predicate:continuity_continuous'], true);
  assert.equal(verified.disclosedClaims.famePoints, fulfilled.famePoints);
  assert.equal(verified.disclosedClaims.identityScore, undefined);
});

test('E2E: Standalone enterprise verifier verifies SD-JWT offline against did.json', async () => {
  const { readFile } = await import('node:fs/promises');
  const { verifyOfflineSdJwt } = await import('./verify-credential.mjs');
  const { issueVerifiableCredential, buildSelectivePresentation } = await import('../tgcloud/lib/vc.js');

  const didDoc = JSON.parse(await readFile(new URL('../dist/did.json', import.meta.url), 'utf8'));
  const vc = await issueVerifiableCredential({
    entity: { id: 1, telegramId: 193723111, entityType: 'user', username: 'kian_builder', continuityState: 'continuous', famePoints: 5000 },
    vector: { identity: { value: 0.95 }, creationScore: 0.85, behavioral: { value: 0.96 }, provenance: { value: 0.8 }, vouch: { value: 0.7 }, economic: { value: 0.6 }, sybil: { value: 0.92 }, sybilRisk: 0.08 },
    evidenceItems: [{ nodeId: 1, anchorType: 'domain', proofHash: 'domain_hash_01' }],
  });

  const pres = buildSelectivePresentation(vc.sdJwt, ['predicate:creation_gte_0_5']);
  const offlineRes = await verifyOfflineSdJwt(pres, didDoc);
  assert.equal(offlineRes.verified, true);
  assert.equal(offlineRes.algorithm, 'Ed25519+ML-DSA-65');
  assert.equal(offlineRes.disclosedClaims['predicate:creation_gte_0_5'], true);
});

test('E2E: ISO/IEC 18004 QR code decodes cleanly via jsQR to the exact verification URL', async () => {
  const { generateQrMatrix } = await import('../tgcloud/lib/qr.js');
  const jsQR = (await import('jsqr')).default;
  const url = 'https://app9013598020.tgcloud.ai/#q=eyJ2IjoyLCJpZCI6MTkzNzIzMTExfQ.sig';
  const { size, modules } = generateQrMatrix(url);

  // Rasterize with 4-module white quiet zone at 6px per module and decode with jsQR
  const quiet = 4;
  const scale = 6;
  const imgSize = (size + quiet * 2) * scale;
  const rgba = new Uint8ClampedArray(imgSize * imgSize * 4);
  rgba.fill(255);

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c] === 1) {
        for (let dy = 0; dy < scale; dy++) {
          for (let dx = 0; dx < scale; dx++) {
            const px = (c + quiet) * scale + dx;
            const py = (r + quiet) * scale + dy;
            const idx = (py * imgSize + px) * 4;
            rgba[idx] = 0;
            rgba[idx + 1] = 0;
            rgba[idx + 2] = 0;
            rgba[idx + 3] = 255;
          }
        }
      }
    }
  }

  const decoded = jsQR(rgba, imgSize, imgSize);
  assert.ok(decoded, 'jsQR must decode the generated QR image');
  assert.equal(decoded.data, url);
});
