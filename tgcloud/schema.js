import {
  table,
  integer,
  text,
  real,
  boolean,
  json,
  index,
  uniqueIndex,
  sql,
} from 'sdk/db';

export const entities = table(
  'entities',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    telegramId: integer('telegram_id').notNull(),
    entityType: text('entity_type').notNull(),
    username: text('username'),
    displayName: text('display_name'),
    photoUrl: text('photo_url'),
    customTitle: text('custom_title'),
    accountAgeEstimate: real('account_age_estimate').default(0),
    continuityState: text('continuity_state').notNull().default('continuous'),
    foundingBuilder: boolean('founding_builder').notNull().default(false),
    cosmeticTier: text('cosmetic_tier').notNull().default('standard'),
    famePoints: integer('fame_points').notNull().default(0),
    streakDays: integer('streak_days').notNull().default(1),
    lastStreakDate: text('last_streak_date'),
    achievements: json('achievements'),
    hasStartedBot: boolean('has_started_bot').notNull().default(false),
    isBanned: boolean('is_banned').notNull().default(false),
    pendingBotClaim: text('pending_bot_claim'),
    pendingBotClaimExpiry: integer('pending_bot_claim_expiry'),
    referredByEntityId: integer('referred_by_entity_id'),
    referralCode: text('referral_code'),
    lastVerifiedAt: integer('last_verified_at', { mode: 'timestamp' }),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxTelegramId: uniqueIndex('uidx_entities_telegram_id').on(t.telegramId),
    uidxReferralCode: uniqueIndex('uidx_entities_referral_code').on(t.referralCode),
    idxUsername: index('idx_entities_username').on(t.username),
    idxType: index('idx_entities_type').on(t.entityType),
    idxFame: index('idx_entities_fame').on(t.famePoints),
  })
);

export const trustVectors = table(
  'trust_vectors',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    identity: json('identity').notNull(),
    provenance: json('provenance').notNull(),
    behavioral: json('behavioral').notNull(),
    economic: json('economic').notNull(),
    vouch: json('vouch').notNull(),
    creation: json('creation').notNull(),
    sybil: json('sybil').notNull(),
    creationScore: real('creation_score').notNull().default(0),
    sybilRisk: real('sybil_risk').notNull().default(0.5),
    diversityIndex: real('diversity_index').notNull().default(0),
    updatedAt: integer('updated_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxEntityVector: uniqueIndex('uidx_trust_vectors_entity').on(t.entityId),
  })
);

export const behavioralProfiles = table(
  'behavioral_profiles',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    linguisticStats: json('linguistic_stats').notNull(),
    temporalStats: json('temporal_stats').notNull(),
    topologyStats: json('topology_stats').notNull(),
    economicStats: json('economic_stats').notNull(),
    sampleCount: integer('sample_count').notNull().default(0),
    updatedAt: integer('updated_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxProfileEntity: uniqueIndex('uidx_behavioral_profiles_entity').on(t.entityId),
  })
);

export const continuityEvents = table(
  'continuity_events',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    sourceGroupId: integer('source_group_id'),
    state: text('state').notNull(),
    similarity: real('similarity').notNull(),
    anomalyFlags: json('anomaly_flags').notNull(),
    explanation: json('explanation').notNull(),
    observedAt: integer('observed_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    idxContEntity: index('idx_continuity_entity').on(t.entityId, t.observedAt),
    idxContState: index('idx_continuity_state').on(t.state),
  })
);

export const creationNodes = table(
  'creation_nodes',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    anchorType: text('anchor_type').notNull(),
    anchorValue: text('anchor_value').notNull(),
    title: text('title'),
    metadata: json('metadata').notNull(),
    linguisticProfile: json('linguistic_profile').notNull(),
    verified: boolean('verified').notNull().default(false),
    proofHash: text('proof_hash').notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    idxNodeEntity: index('idx_creation_nodes_entity').on(t.entityId),
    uidxEntityAnchor: uniqueIndex('uidx_creation_entity_anchor').on(
      t.entityId,
      t.anchorType,
      t.anchorValue
    ),
  })
);

export const creationEdges = table(
  'creation_edges',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    fromNodeId: integer('from_node_id').notNull(),
    toNodeId: integer('to_node_id').notNull(),
    relationType: text('relation_type').notNull(),
    coherenceScore: real('coherence_score').notNull(),
    explanation: json('explanation').notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    idxEdgeEntity: index('idx_creation_edges_entity').on(t.entityId),
  })
);

export const attestations = table(
  'attestations',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    attesterEntityId: integer('attester_entity_id').notNull(),
    purchaseId: text('purchase_id'),
    targetEntityId: integer('target_entity_id').notNull(),
    polarity: text('polarity').notNull(),
    contextType: text('context_type').notNull(),
    contextRef: text('context_ref').notNull(),
    contextHash: text('context_hash').notNull(),
    stakeStars: integer('stake_stars').notNull().default(0),
    weight: real('weight').notNull().default(0),
    manufactureRisk: real('manufacture_risk').notNull().default(0),
    xaiExplanation: json('xai_explanation').notNull(),
    slashed: boolean('slashed').notNull().default(false),
    status: text('status').notNull().default('active'),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    idxAttestTarget: index('idx_attestations_target').on(t.targetEntityId, t.status),
    idxAttestAttester: index('idx_attestations_attester').on(t.attesterEntityId),
    uidxAttestationPurchase: uniqueIndex('uidx_attestations_purchase_id').on(t.purchaseId),
  })
);

export const credentials = table(
  'credentials',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    credentialType: text('credential_type').notNull(),
    payload: json('payload').notNull(),
    sdJwt: text('sd_jwt').notNull(),
    merkleRoot: text('merkle_root').notNull(),
    issuedAt: integer('issued_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
    expiresAt: integer('expires_at', { mode: 'timestamp' }),
  },
  (t) => ({
    idxCredEntity: index('idx_credentials_entity').on(t.entityId, t.credentialType),
  })
);

export const economicEvents = table(
  'economic_events',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    entityId: integer('entity_id').notNull(),
    payerTelegramId: integer('payer_telegram_id').notNull(),
    chargeId: text('charge_id').notNull(),
    purpose: text('purpose').notNull(),
    starsAmount: integer('stars_amount').notNull(),
    commissionPermille: integer('commission_permille').notNull().default(150),
    referrerEntityId: integer('referrer_entity_id'),
    referrerStars: integer('referrer_stars').notNull().default(0),
    routingTier: text('routing_tier').notNull(),
    metadata: json('metadata').notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxChargeId: uniqueIndex('uidx_economic_charge_id').on(t.chargeId),
    idxEconEntity: index('idx_economic_entity').on(t.entityId),
  })
);

export const linkedAccounts = table(
  'linked_accounts',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    ownerEntityId: integer('owner_entity_id').notNull(),
    targetEntityId: integer('target_entity_id').notNull(),
    relationType: text('relation_type').notNull(),
    proofMethod: text('proof_method').notNull(),
    verified: boolean('verified').notNull().default(false),
    challengeCode: text('challenge_code').notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxOwnerTarget: uniqueIndex('uidx_linked_owner_target').on(t.ownerEntityId, t.targetEntityId),
    idxLinkedOwner: index('idx_linked_owner').on(t.ownerEntityId),
  })
);

export const customShopItems = table(
  'custom_shop_items',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    tierKey: text('tier_key').notNull(),
    name: text('name').notNull(),
    title: text('title').notNull(),
    stars: integer('stars').notNull(),
    fameBonus: integer('fame_bonus').notNull(),
    accentColor: text('accent_color').notNull().default('#ffffff'),
    borderColor: text('border_color').notNull().default('#333333'),
    bgColor: text('bg_color').notNull().default('#000000'),
    description: text('description').notNull(),
    active: boolean('active').notNull().default(true),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxShopTierKey: uniqueIndex('uidx_custom_shop_tier_key').on(t.tierKey),
  })
);

export const botAdmins = table(
  'bot_admins',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    telegramId: integer('telegram_id').notNull(),
    role: text('role').notNull().default('admin'),
    addedBy: integer('added_by'),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxAdminTgId: uniqueIndex('uidx_bot_admins_tg_id').on(t.telegramId),
  })
);

export const schemaRegistry = table(
  'schema_registry',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    schemaKey: text('schema_key').notNull(),
    issuerEntityId: integer('issuer_entity_id').notNull(),
    jsonLdContext: json('json_ld_context').notNull(),
    version: text('version').notNull().default('1.0.0'),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxSchemaKey: uniqueIndex('uidx_schema_registry_key').on(t.schemaKey),
  })
);

export const disputes = table(
  'disputes',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    attestationId: integer('attestation_id').notNull(),
    challengerEntityId: integer('challenger_entity_id').notNull(),
    reason: text('reason').notNull(),
    xaiManufactureRisk: real('xai_manufacture_risk').notNull(),
    xaiTrace: json('xai_trace').notNull(),
    status: text('status').notNull().default('open'),
    upholdWeight: real('uphold_weight').notNull().default(0),
    slashWeight: real('slash_weight').notNull().default(0),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    idxDisputeAttest: index('idx_disputes_attestation').on(t.attestationId),
  })
);

export const governanceVotes = table(
  'governance_votes',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    disputeId: integer('dispute_id').notNull(),
    voterEntityId: integer('voter_entity_id').notNull(),
    decision: text('decision').notNull(),
    quadraticWeight: real('quadratic_weight').notNull(),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
  },
  (t) => ({
    uidxVoteUnique: uniqueIndex('uidx_governance_vote_unique').on(t.disputeId, t.voterEntityId),
  })
);


// Server-authoritative Telegram Stars purchase intents.
// Amount, payer, recipient and purpose are stored server-side.
// The Telegram invoice payload contains only purchaseId and version.
export const purchaseIntents = table(
  'purchase_intents',
  {
    id: integer('id').primaryKey({ autoIncrement: true }),
    purchaseId: text('purchase_id').notNull(),
    payerTelegramId: integer('payer_telegram_id').notNull(),
    entityId: integer('entity_id').notNull(),
    purpose: text('purpose').notNull(),
    expectedStars: integer('expected_stars').notNull(),
    currency: text('currency').notNull().default('XTR'),
    metadata: json('metadata').notNull(),
    status: text('status').notNull().default('pending'),
    chargeId: text('charge_id'),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
    expiresAt: integer('expires_at').notNull(),
    fulfilledAt: integer('fulfilled_at', { mode: 'timestamp' }),
  },
  (t) => ({
    uidxPurchaseId: uniqueIndex('uidx_purchase_intents_purchase_id').on(t.purchaseId),
    uidxPurchaseCharge: uniqueIndex('uidx_purchase_intents_charge_id').on(t.chargeId),
    idxPurchasePayer: index('idx_purchase_intents_payer').on(t.payerTelegramId),
    idxPurchaseStatus: index('idx_purchase_intents_status').on(t.status),
  })
);


// Public issuer trust anchors only.
// Private signing keys must remain in a dedicated secret-management system.
export const issuerKeyRegistry = table(
  'issuer_key_registry',
  {
    id: text('id').primaryKey(),
    issuerDid: text('issuer_did').notNull(),
    keyId: text('key_id').notNull().unique(),
    algorithm: text('algorithm').notNull(),
    ed25519PublicKey: text('ed25519_public_key').notNull(),
    mlDsa65PublicKey: text('ml_dsa65_public_key').notNull(),
    status: text('status').notNull().default('pending'),
    createdAt: integer('created_at', { mode: 'timestamp' }).default(sql`(unixepoch())`),
    activatedAt: integer('activated_at', { mode: 'timestamp' }),
    revokedAt: integer('revoked_at', { mode: 'timestamp' }),
    expiresAt: integer('expires_at', { mode: 'timestamp' }),
  },
  (t) => ({
    idxIssuerDidStatus: index('idx_issuer_keys_did_status').on(t.issuerDid, t.status),
    idxIssuerKeyStatus: index('idx_issuer_keys_key_status').on(t.keyId, t.status),
  })
);
