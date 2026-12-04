// tgcloud/endpoints/admin.js
// Creator-Only God Panel with Master ID Registration & Permanent Test User Purge

import { db, EndpointError } from 'sdk';
import { eq, desc } from 'sdk/db';
import {
  botAdmins,
  creationNodes,
  customShopItems,
  entities,
  linkedAccounts,
  trustVectors,
} from '../schema.js';
import { ensureEntityAndVector } from '../lib/vector.js';
import { getAllCosmeticTiers, upgradeEntityCosmetic } from '../lib/cosmetics.js';

export const MASTER_CREATOR_IDS = new Set([
  193723111, // Sole master creator
]);

export default async function (input = {}, ctx = {}) {
  const tgUser = ctx?.initData?.user;
  if (!tgUser?.id) {
    throw new EndpointError('Unauthorized', { code: 'UNAUTHORIZED' });
  }

  const userId = Number(tgUser.id);
  const isMasterCreator = MASTER_CREATOR_IDS.has(userId);

  let currentAdmin = await db
    .select()
    .from(botAdmins)
    .where(eq(botAdmins.telegramId, userId))
    .get();

  if (isMasterCreator && !currentAdmin) {
    const [inserted] = await db
      .insert(botAdmins)
      .values({ telegramId: userId, role: 'creator' })
      .returning()
      .run();
    currentAdmin = inserted;
  }

  if (!isMasterCreator && !currentAdmin) {
    throw new EndpointError('Access Denied: God Panel is restricted strictly to the Creator.', { code: 'FORBIDDEN' });
  }

  const action = input?.action || 'overview';

  // 1. PERMANENT PURGE OF ALL SEEDED / FAKE TEST USERS
  if (action === 'purge_test_users') {
    const fakeIds = [1000101, 1000102, 1000103, 1000104, 1000105, 1000106];
    let purged = 0;
    for (const fid of fakeIds) {
      const ent = await db.select().from(entities).where(eq(entities.telegramId, fid)).get();
      if (ent) {
        await db.delete(creationNodes).where(eq(creationNodes.entityId, ent.id)).run();
        await db.delete(trustVectors).where(eq(trustVectors.entityId, ent.id)).run();
        await db.delete(linkedAccounts).where(eq(linkedAccounts.ownerEntityId, ent.id)).run();
        await db.delete(entities).where(eq(entities.id, ent.id)).run();
        purged++;
      }
    }
    return { success: true, purged, message: `Purged ${purged} fake accounts. Authentic database restored.` };
  }

  // 2. FREE COSMETIC EQUIPPING FOR CREATOR
  if (action === 'equip_free_cosmetic') {
    const tierKey = String(input.tierKey || '').toLowerCase();
    const myEntity = await db.select().from(entities).where(eq(entities.telegramId, userId)).get();
    if (!myEntity) throw new EndpointError('Entity not found', { code: 'NOT_FOUND' });

    const upgraded = await upgradeEntityCosmetic({
      entityId: myEntity.id,
      tierKey,
    });

    return { success: true, tier: upgraded.tier, famePoints: upgraded.famePoints, level: upgraded.level };
  }

  // 3. SUPREME GOD OVERRIDES
  if (action === 'god_edit_user') {
    const targetTgId = Number(input.targetTelegramId);
    if (!targetTgId) throw new EndpointError('Valid targetTelegramId required', { code: 'BAD_INPUT' });

    let targetEnt = await db.select().from(entities).where(eq(entities.telegramId, targetTgId)).get();
    if (!targetEnt) {
      const res = await ensureEntityAndVector({ telegramId: targetTgId, entityType: 'user' });
      targetEnt = res.entity;
    }

    const updates = {};
    if (input.customTitle !== undefined) updates.customTitle = String(input.customTitle || '').trim() || null;
    if (input.famePoints !== undefined) updates.famePoints = Math.max(0, Math.round(Number(input.famePoints)));
    if (input.cosmeticTier !== undefined) updates.cosmeticTier = String(input.cosmeticTier);
    if (input.foundingBuilder !== undefined) updates.foundingBuilder = Boolean(input.foundingBuilder);
    if (input.continuityState !== undefined) updates.continuityState = String(input.continuityState);

    if (Object.keys(updates).length > 0) {
      const [u] = await db.update(entities).set(updates).where(eq(entities.id, targetEnt.id)).returning().run();
      targetEnt = u;
    }

    const vec = await db.select().from(trustVectors).where(eq(trustVectors.entityId, targetEnt.id)).get();
    if (vec && input.vectorOverrides) {
      const ov = input.vectorOverrides;
      const makeAx = (prev, val) => ({
        ...prev,
        value: Number(Math.max(0, Math.min(0.99, Number(val))).toFixed(4)),
        lastVerifiedAt: Math.floor(Date.now() / 1000),
      });

      const vecUpdates = {};
      if (ov.identity !== undefined) vecUpdates.identity = makeAx(vec.identity, ov.identity);
      if (ov.creation !== undefined) {
        vecUpdates.creation = makeAx(vec.creation, ov.creation);
        vecUpdates.creationScore = Number(ov.creation);
      }
      if (ov.behavioral !== undefined) vecUpdates.behavioral = makeAx(vec.behavioral, ov.behavioral);
      if (ov.vouch !== undefined) vecUpdates.vouch = makeAx(vec.vouch, ov.vouch);
      if (ov.sybil !== undefined) vecUpdates.sybil = makeAx(vec.sybil, ov.sybil);

      await db.update(trustVectors).set(vecUpdates).where(eq(trustVectors.entityId, targetEnt.id)).run();
    }

    return { success: true, entity: targetEnt };
  }

  // 4. DYNAMIC SHOP BUILDER
  if (action === 'create_shop_item') {
    const { tierKey, name, title, stars, fameBonus, accentColor, borderColor, bgColor, description } = input;
    if (!tierKey || !name || !stars) throw new EndpointError('tierKey, name, and stars required', { code: 'BAD_INPUT' });

    const cleanKey = String(tierKey).toLowerCase().replace(/[^a-z0-9_]/g, '');
    const [created] = await db
      .insert(customShopItems)
      .values({
        tierKey: cleanKey,
        name: String(name).trim(),
        title: String(title || name).trim().toUpperCase(),
        stars: Math.max(1, Math.round(Number(stars))),
        fameBonus: Math.max(0, Math.round(Number(fameBonus || 0))),
        accentColor: accentColor || '#fbbf24',
        borderColor: borderColor || '#d97706',
        bgColor: bgColor || '#181308',
        description: description || 'Sovereign Collectible Aura',
        active: true,
      })
      .returning()
      .run();

    return { success: true, created };
  }

  // 5. USER MODERATION
  if (action === 'set_user_ban') {
    const targetTgId = Number(input.targetTelegramId);
    const isBanned = Boolean(input.isBanned);
    await db.update(entities).set({ isBanned }).where(eq(entities.telegramId, targetTgId)).run();
    return { success: true, targetTgId, isBanned };
  }

  const [entitiesList, customItems, adminsList] = await Promise.all([
    db.select().from(entities).orderBy(desc(entities.createdAt)).limit(40).all(),
    db.select().from(customShopItems).all(),
    db.select().from(botAdmins).all(),
  ]);

  return {
    currentAdminRole: currentAdmin?.role || 'creator',
    entitiesList,
    customItems,
    adminsList,
    allTiers: await getAllCosmeticTiers(),
  };
}
