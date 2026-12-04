// tgcloud/lib/continuity.js
// Adversarial Continuity Mesh: updates statistical behavioral fingerprints (never storing raw text),
// aggregates cross-group soft signals, and runs Pure XAI continuity checks.

import { db } from 'sdk';
import { eq, desc } from 'sdk/db';
import { behavioralProfiles, continuityEvents, entities } from '../schema.js';
import { assessContinuityXai, extractEventFeatures, updateRunningStat } from './xai.js';

export async function observeEntityBehavior({
  entityId,
  text = '',
  groupId = null,
  isReply = false,
  isForward = false,
  timestampSec = Math.floor(Date.now() / 1000),
}) {
  const features = extractEventFeatures({
    text,
    timestampSec,
    groupId,
    isReply,
    isForward,
  });

  const profile = await db
    .select()
    .from(behavioralProfiles)
    .where(eq(behavioralProfiles.entityId, entityId))
    .get();

  const recentAll = await db
    .select()
    .from(continuityEvents)
    .where(eq(continuityEvents.entityId, entityId))
    .orderBy(desc(continuityEvents.observedAt))
    .limit(20)
    .all();

  const oneHourCutoffMs = (timestampSec - 3600) * 1000;
  const recentEvents = recentAll.filter((ev) => {
    const ms =
      ev.observedAt instanceof Date
        ? ev.observedAt.getTime()
        : Number(ev.observedAt || 0) * 1000;
    return ms >= oneHourCutoffMs;
  });

  const distinctGroups = new Set();
  let crossGroupSignalCount = 0;
  for (const ev of recentEvents) {
    if (ev.sourceGroupId) distinctGroups.add(ev.sourceGroupId);
    if (ev.state !== 'continuous') crossGroupSignalCount++;
  }
  if (groupId) distinctGroups.add(groupId);

  const assessment = assessContinuityXai({
    features,
    profile,
    crossGroupSignalCount,
    recentGroupSpread: distinctGroups.size,
  });

  if (assessment.state !== 'broken') {
    const prevLing = profile?.linguisticStats || {};
    const prevTemp = profile?.temporalStats || {
      hourHist: new Array(24).fill(0),
      peakHour: features.hourUtc,
    };
    const prevTopo = profile?.topologyStats || {
      sampleCount: 0,
      urlMessageCount: 0,
      groups: [],
    };
    const prevEcon = profile?.economicStats || {
      txCount: 0,
      totalStars: 0,
      refundCount: 0,
    };

    const nextLing = {
      charEntropy: updateRunningStat(prevLing.charEntropy, features.charEntropy),
      ttr: updateRunningStat(prevLing.ttr, features.ttr),
      avgWordLen: updateRunningStat(prevLing.avgWordLen, features.avgWordLen),
      formality: updateRunningStat(prevLing.formality, features.formality),
      punctRatio: updateRunningStat(prevLing.punctRatio, features.punctRatio),
      emojiRate: updateRunningStat(prevLing.emojiRate, features.emojiRate),
    };

    const nextHist = [...(prevTemp.hourHist || new Array(24).fill(0))];
    nextHist[features.hourUtc] = (nextHist[features.hourUtc] || 0) + 1;
    let peakHour = 0;
    for (let h = 1; h < 24; h++) {
      if (nextHist[h] > nextHist[peakHour]) peakHour = h;
    }
    const nextTemp = { hourHist: nextHist, peakHour };

    const knownGroups = new Set(prevTopo.groups || []);
    if (groupId) knownGroups.add(groupId);
    const nextTopo = {
      sampleCount: (prevTopo.sampleCount || 0) + 1,
      urlMessageCount: (prevTopo.urlMessageCount || 0) + (features.urlCount > 0 ? 1 : 0),
      groups: [...knownGroups].slice(-50),
    };

    const nextSampleCount = (profile?.sampleCount || 0) + 1;

    if (!profile) {
      await db
        .insert(behavioralProfiles)
        .values({
          entityId,
          linguisticStats: nextLing,
          temporalStats: nextTemp,
          topologyStats: nextTopo,
          economicStats: prevEcon,
          sampleCount: nextSampleCount,
          updatedAt: new Date(timestampSec * 1000),
        })
        .run();
    } else {
      await db
        .update(behavioralProfiles)
        .set({
          linguisticStats: nextLing,
          temporalStats: nextTemp,
          topologyStats: nextTopo,
          sampleCount: nextSampleCount,
          updatedAt: new Date(timestampSec * 1000),
        })
        .where(eq(behavioralProfiles.entityId, entityId))
        .run();
    }
  }

  await db
    .insert(continuityEvents)
    .values({
      entityId,
      sourceGroupId: groupId,
      state: assessment.state,
      similarity: assessment.similarity,
      anomalyFlags: assessment.anomalyFlags,
      explanation: assessment.explanation,
      observedAt: new Date(timestampSec * 1000),
    })
    .run();

  await db
    .update(entities)
    .set({
      continuityState: assessment.state,
      lastVerifiedAt: new Date(timestampSec * 1000),
    })
    .where(eq(entities.id, entityId))
    .run();

  return assessment;
}
