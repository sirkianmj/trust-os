import { db } from 'sdk';
import { eq, desc, and } from 'sdk/db';
import {
  botAdmins,
  creationNodes,
  customShopItems,
  entities,
  linkedAccounts,
  trustVectors,
} from '../schema.js';

export const BOTFATHER_OFFICIAL_ID = 93372553;

export const MASTER_CREATOR_IDS = new Set([
  193723111, // Sole master creator
]);

export const COSMETIC_TIERS = {
  standard: {
    key: 'standard',
    name: 'Obsidian Noir',
    title: 'MEMBER',
    stars: 0,
    fameBonus: 0,
    accent: '#ffffff',
    border: '#27272a',
    bg: '#000000',
    description: 'Clean minimalist noir monochrome aesthetic.',
    isCreatorOnly: false,
  },
  aurum: {
    key: 'aurum',
    name: 'Aurum Sovereign',
    title: 'AURUM SOVEREIGN',
    stars: 250,
    fameBonus: 2500,
    accent: '#fbbf24',
    border: '#d97706',
    bg: '#181308',
    description: '24K brushed gold perimeter aura and luxury gold crown seal.',
    isCreatorOnly: false,
  },
  platinum: {
    key: 'platinum',
    name: 'Platinum Cipher',
    title: 'PLATINUM CIPHER',
    stars: 1000,
    fameBonus: 10000,
    accent: '#38bdf8',
    border: '#0284c7',
    bg: '#041524',
    description: 'Holographic cybernetic platinum glow and diamond tier insignia.',
    isCreatorOnly: false,
  },
  celestial: {
    key: 'celestial',
    name: 'Celestial Diamond',
    title: 'CELESTIAL TITAN',
    stars: 5000,
    fameBonus: 50000,
    accent: '#c084fc',
    border: '#9333ea',
    bg: '#160824',
    description: 'Starlight deep-void aura with radiant violet diamond constellation.',
    isCreatorOnly: false,
  },
  monarch: {
    key: 'monarch',
    name: 'Imperial Monarch',
    title: 'IMPERIAL MONARCH',
    stars: 25000,
    fameBonus: 300000,
    accent: '#10b981',
    border: '#059669',
    bg: '#03170e',
    description: 'Royal Emerald & 24K Gold crest. Dominates all leaderboard filters.',
    isCreatorOnly: false,
  },
  mythic: {
    key: 'mythic',
    name: 'Cosmic Mythic Sovereign',
    title: 'MYTHIC ARCHON',
    stars: 100000,
    fameBonus: 1500000,
    accent: '#f43f5e',
    border: '#e11d48',
    bg: '#1f060c',
    description: 'Ultra-rare cosmic ruby radiance and permanent Hall of Fame VIP placement.',
    isCreatorOnly: false,
  },
  hyperion: {
    key: 'hyperion',
    name: 'Hyperion Solar Flare',
    title: 'HYPERION TITAN',
    stars: 250000,
    fameBonus: 5000000,
    accent: '#ea580c',
    border: '#f97316',
    bg: '#200802',
    description: 'Blinding molten solar flare. Highest collectible prestige tier in the ecosystem.',
    isCreatorOnly: false,
  },
  singularity: {
    key: 'singularity',
    name: 'Singularity Creator Aura',
    title: '⚡ PROTOCOL CREATOR',
    stars: 0,
    fameBonus: 10000000,
    accent: '#f59e0b',
    border: '#ef4444',
    bg: '#140306',
    description: 'Exclusive to the creator. Unlocks the master Singularity theme across the entire bot.',
    isCreatorOnly: true,
  },
};

export const BASE_COSMETIC_TIERS = COSMETIC_TIERS;

export async function getAllCosmeticTiers() {
  const custom = await db.select().from(customShopItems).where(eq(customShopItems.active, true)).all();
  const tiers = { ...COSMETIC_TIERS };
  for (const c of custom) {
    tiers[c.tierKey] = {
      key: c.tierKey,
      name: c.name,
      title: c.title,
      stars: c.stars,
      fameBonus: c.fameBonus,
      accent: c.accentColor,
      border: c.borderColor,
      bg: c.bgColor,
      description: c.description,
      isCreatorOnly: false,
      isCustom: true,
    };
  }
  return tiers;
}

export function calculateUserLevel(famePoints = 0) {
  const pts = Math.max(0, Number(famePoints) || 0);
  return Math.min(50, Math.floor(Math.sqrt(pts / 200)) + 1);
}

export function computeFamePoints({ entity, vector, creationCount = 0, linkedCount = 0 }) {
  const baseFromIdentity = Math.round((vector?.identity?.value || 0.5) * 400);
  const baseFromCreation = Math.round((vector?.creationScore || 0) * 800) + creationCount * 250;
  const baseFromVouches = Math.round((vector?.vouch?.value || 0) * 600);
  const baseFromAssets = linkedCount * 300;
  const streakBonus = (entity?.streakDays || 1) * 35;
  const continuousBonus = entity?.continuityState === 'continuous' ? 200 : 0;
  return baseFromIdentity + baseFromCreation + baseFromVouches + baseFromAssets + streakBonus + continuousBonus;
}

export async function upgradeEntityCosmetic({ entityId, tierKey }) {
  const allTiers = await getAllCosmeticTiers();
  const tier = allTiers[tierKey];
  if (!tier) throw new Error(`Unknown tier "${tierKey}"`);

  const entity = await db.select().from(entities).where(eq(entities.id, entityId)).get();
  if (!entity) throw new Error('Entity not found');

  const [vector, nodes, linked] = await Promise.all([
    db.select().from(trustVectors).where(eq(trustVectors.entityId, entityId)).get(),
    db.select().from(creationNodes).where(eq(creationNodes.entityId, entityId)).all(),
    db.select().from(linkedAccounts).where(eq(linkedAccounts.ownerEntityId, entityId)).all(),
  ]);

  const baseFame = computeFamePoints({
    entity,
    vector,
    creationCount: nodes.filter((n) => n.verified).length,
    linkedCount: linked.filter((l) => l.verified).length,
  });

  const newFame = baseFame + tier.fameBonus;

  const [updated] = await db
    .update(entities)
    .set({
      cosmeticTier: tierKey,
      famePoints: newFame,
      lastVerifiedAt: new Date(),
    })
    .where(eq(entities.id, entityId))
    .returning()
    .run();

  return { entity: updated, tier, famePoints: newFame, level: calculateUserLevel(newFame) };
}

export async function getHallOfFame(limit = 30) {
  const allTiers = await getAllCosmeticTiers();
  const rows = await db
    .select()
    .from(entities)
    .where(and(eq(entities.hasStartedBot, true), eq(entities.isBanned, false)))
    .orderBy(desc(entities.famePoints))
    .limit(limit)
    .all();

  const results = [];
  for (let i = 0; i < rows.length; i++) {
    const ent = rows[i];
    const vec = await db.select().from(trustVectors).where(eq(trustVectors.entityId, ent.id)).get();
    const tier = allTiers[ent.cosmeticTier] || COSMETIC_TIERS.standard;

    const publicDisplayName = ent.username
      ? `@${ent.username}`
      : (ent.displayName ? `${ent.displayName.slice(0, 14)}…` : `Sovereign #${ent.id}`);

    results.push({
      rank: i + 1,
      publicName: publicDisplayName,
      hasUsername: Boolean(ent.username),
      username: ent.username || null,
      customTitle: ent.customTitle || null,
      level: calculateUserLevel(ent.famePoints),
      streakDays: ent.streakDays || 1,
      entityType: ent.entityType,
      continuityState: ent.continuityState,
      foundingBuilder: ent.foundingBuilder,
      tier,
      famePoints: ent.famePoints,
      creationScore: vec?.creationScore || 0,
      identityScore: vec?.identity?.value || 0,
    });
  }
  return results;
}

export async function checkIsAdmin(telegramId) {
  if (MASTER_CREATOR_IDS.has(Number(telegramId))) return true;
  const row = await db.select().from(botAdmins).where(eq(botAdmins.telegramId, Number(telegramId))).get();
  return Boolean(row);
}
