// tgcloud/lib/xai.js
// Pure From-Scratch Glass-Box Explainable AI (XAI) Engine
// Zero LLMs, zero SHAP/LIME, zero external APIs, zero non-standard globals.

const STOPWORDS = new Set([
  'the', 'and', 'for', 'that', 'with', 'this', 'from', 'are', 'was', 'were',
  'have', 'has', 'had', 'not', 'but', 'you', 'your', 'our', 'their', 'they',
  'will', 'can', 'could', 'would', 'should', 'about', 'into', 'over', 'such',
  'than', 'then', 'there', 'these', 'those', 'what', 'when', 'where', 'which',
  'while', 'who', 'why', 'how', 'all', 'any', 'both', 'each', 'more', 'most',
  'other', 'some', 'only', 'also', 'very', 'just', 'like', 'been', 'being',
]);

const URGENT_PHISHING_TOKENS = new Set([
  'airdrop', 'claim', 'urgent', 'verify', 'wallet', 'seed', 'phrase', 'connect',
  'bonus', 'giveaway', 'limited', 'expired', 'suspended', 'reward', 'mint',
  'free', 'winner', 'congratulations', 'double', 'guaranteed', 'drain',
]);

const SHORTENER_DOMAINS = new Set([
  'bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'ow.ly', 'is.gd', 'buff.ly',
  'cutt.ly', 'rb.gy', 'shorturl.at', 'clck.ru',
]);

export function clamp(x, min = 0, max = 1) {
  return Math.max(min, Math.min(max, x));
}

export function updateRunningStat(stat, newValue) {
  const prev = stat || { n: 0, mean: 0, m2: 0 };
  const n = prev.n + 1;
  const delta = newValue - prev.mean;
  const mean = prev.mean + delta / n;
  const delta2 = newValue - mean;
  const m2 = prev.m2 + delta * delta2;
  return { n, mean, m2 };
}

export function getStatStd(stat, floor = 0.08) {
  if (!stat || stat.n < 2) return floor;
  const variance = stat.m2 / (stat.n - 1);
  return Math.max(floor, Math.sqrt(Math.max(0, variance)));
}

export function normalizedCharEntropy(text) {
  if (!text || text.length < 2) return 0;
  const counts = new Map();
  for (const ch of text) {
    counts.set(ch, (counts.get(ch) || 0) + 1);
  }
  const n = text.length;
  let entropy = 0;
  for (const c of counts.values()) {
    const p = c / n;
    entropy -= p * Math.log2(p);
  }
  const maxEntropy = Math.log2(Math.min(n, 64));
  return maxEntropy > 0 ? clamp(entropy / maxEntropy) : 0;
}

export function extractTokens(text) {
  if (!text) return [];
  return String(text)
    .toLowerCase()
    .replace(/https?:\/\/\S+/g, ' ')
    .split(/[^a-z0-9_+-]+/)
    .filter((t) => t.length >= 3 && !STOPWORDS.has(t));
}

export function extractUrls(text) {
  if (!text) return [];
  const matches = String(text).match(/https?:\/\/[^\s<>()]+/gi);
  return matches || [];
}

function parseHostname(rawUrl) {
  const m = String(rawUrl || '').match(/^https?:\/\/([^/:?#]+)/i);
  return m ? m[1].toLowerCase() : '';
}

function analyzeUrlRisk(urls) {
  if (!urls || urls.length === 0) {
    return { count: 0, riskScore: 0, signals: [] };
  }
  let risk = 0;
  const signals = [];
  for (const raw of urls) {
    const host = parseHostname(raw);
    if (!host || !host.includes('.')) {
      signals.push('MALFORMED_URL');
      risk += 0.35;
      continue;
    }
    if (host.includes('xn--')) {
      signals.push('PUNYCODE_IDN_DOMAIN');
      risk += 0.55;
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) {
      signals.push('RAW_IP_URL');
      risk += 0.6;
    }
    if (SHORTENER_DOMAINS.has(host)) {
      signals.push('URL_SHORTENER');
      risk += 0.35;
    }
    const parts = host.split('.');
    if (parts.length >= 4) {
      signals.push('DEEP_SUBDOMAIN');
      risk += 0.25;
    }
  }
  return {
    count: urls.length,
    riskScore: clamp(risk),
    signals: [...new Set(signals)],
  };
}

export function extractEventFeatures({
  text = '',
  timestampSec = Math.floor(Date.now() / 1000),
  groupId = null,
  isReply = false,
  isForward = false,
}) {
  const s = String(text || '');
  const len = s.length;
  const words = s.trim() ? s.trim().split(/\s+/) : [];
  const wordCount = words.length;
  const uniqueWords = new Set(words.map((w) => w.toLowerCase()));
  const ttr = wordCount > 0 ? uniqueWords.size / wordCount : 0;

  let upperCount = 0;
  let digitCount = 0;
  let punctCount = 0;
  let emojiCount = 0;

  for (const ch of s) {
    const cp = ch.codePointAt(0) || 0;
    if (ch >= 'A' && ch <= 'Z') upperCount++;
    else if (ch >= '0' && ch <= '9') digitCount++;
    else if (/[.,!?;:'"\-()[\]]/.test(ch)) punctCount++;
    else if (cp > 0x1f000) emojiCount++;
  }

  const sentences = s.split(/[.!?]+/).filter((x) => x.trim().length > 0);
  const avgSentenceLen = sentences.length > 0 ? wordCount / sentences.length : wordCount;
  const avgWordLen =
    wordCount > 0 ? words.reduce((acc, w) => acc + w.length, 0) / wordCount : 0;

  const urls = extractUrls(s);
  const urlAnalysis = analyzeUrlRisk(urls);
  const tokens = extractTokens(s);
  let urgentHits = 0;
  for (const t of tokens) {
    if (URGENT_PHISHING_TOKENS.has(t)) urgentHits++;
  }

  const hourUtc = new Date(timestampSec * 1000).getUTCHours();

  const hasTerminators = /[.!?]$/.test(s.trim()) ? 0.25 : 0;
  const uppercasePenalty = len > 10 ? clamp((upperCount / len) * 1.5, 0, 0.4) : 0;
  const formality = clamp(
    0.35 +
      hasTerminators +
      clamp(avgWordLen / 10, 0, 0.3) -
      uppercasePenalty -
      clamp(emojiCount / Math.max(1, wordCount), 0, 0.25)
  );

  return {
    charLen: len,
    wordCount,
    charEntropy: normalizedCharEntropy(s),
    ttr,
    avgWordLen,
    avgSentenceLen,
    upperRatio: len > 0 ? upperCount / len : 0,
    digitRatio: len > 0 ? digitCount / len : 0,
    punctRatio: len > 0 ? punctCount / len : 0,
    emojiRate: wordCount > 0 ? emojiCount / wordCount : 0,
    formality,
    urlCount: urlAnalysis.count,
    urlRisk: urlAnalysis.riskScore,
    urlSignals: urlAnalysis.signals,
    urgentTokenRatio: wordCount > 0 ? urgentHits / wordCount : 0,
    hourUtc,
    timestampSec,
    groupId,
    isReply: Boolean(isReply),
    isForward: Boolean(isForward),
  };
}

export function jensenShannonDivergence(histA, histB) {
  const bins = histA.length;
  const alpha = 0.5;
  const sumA = histA.reduce((a, b) => a + b, 0) + bins * alpha;
  const sumB = histB.reduce((a, b) => a + b, 0) + bins * alpha;

  let jsd = 0;
  for (let i = 0; i < bins; i++) {
    const p = (histA[i] + alpha) / sumA;
    const q = (histB[i] + alpha) / sumB;
    const m = 0.5 * (p + q);
    jsd += 0.5 * (p * Math.log2(p / m) + q * Math.log2(q / m));
  }
  return clamp(jsd);
}

export function assessContinuityXai({
  features,
  profile,
  crossGroupSignalCount = 0,
  recentGroupSpread = 0,
}) {
  const sampleCount = profile?.sampleCount || 0;
  const ling = profile?.linguisticStats || {};
  const temp = profile?.temporalStats || {};
  const topo = profile?.topologyStats || {};

  const trackedDimensions = [
    { key: 'charEntropy', label: 'Character Entropy', weight: 0.16, val: features.charEntropy, floor: 0.1 },
    { key: 'ttr', label: 'Lexical Richness (TTR)', weight: 0.14, val: features.ttr, floor: 0.15 },
    { key: 'avgWordLen', label: 'Mean Word Length', weight: 0.12, val: features.avgWordLen, floor: 1.2 },
    { key: 'formality', label: 'Formality Register', weight: 0.16, val: features.formality, floor: 0.14 },
    { key: 'punctRatio', label: 'Punctuation Cadence', weight: 0.10, val: features.punctRatio, floor: 0.05 },
    { key: 'emojiRate', label: 'Emoji Density', weight: 0.10, val: features.emojiRate, floor: 0.12 },
  ];

  // Smooth maturity curve active from sample #1 upward
  const baselineMaturity = sampleCount > 0 ? 1 - Math.exp(-sampleCount / 3) : 0;

  const featureAttributions = [];
  let rawLingDivergence = 0;

  for (const dim of trackedDimensions) {
    const stat = ling[dim.key];
    let z = 0;
    let baselineMean = dim.val;
    let baselineStd = dim.floor;

    if (stat && stat.n >= 1) {
      baselineMean = stat.mean;
      baselineStd = getStatStd(stat, dim.floor);
      z = Math.abs(dim.val - baselineMean) / baselineStd;
    }

    const normalizedShift = sampleCount >= 1 ? 1 - Math.exp(-(z * z) / 8) : 0;
    const weightedContribution = dim.weight * normalizedShift * baselineMaturity;
    rawLingDivergence += weightedContribution;

    featureAttributions.push({
      feature: dim.key,
      label: dim.label,
      observed: Number(dim.val.toFixed(4)),
      baselineMean: Number(baselineMean.toFixed(4)),
      baselineStd: Number(baselineStd.toFixed(4)),
      zScore: Number(z.toFixed(3)),
      weightedDivergence: Number(weightedContribution.toFixed(4)),
    });
  }

  const hourHist = temp.hourHist || new Array(24).fill(0);
  const currentHourHist = new Array(24).fill(0);
  currentHourHist[features.hourUtc] = 1;
  const temporalJsd = sampleCount >= 3 ? jensenShannonDivergence(hourHist, currentHourHist) : 0;
  const temporalContribution = 0.22 * temporalJsd * baselineMaturity;

  featureAttributions.push({
    feature: 'hourUtcHistogram',
    label: 'Active Hour Distribution (JSD)',
    observed: features.hourUtc,
    baselineMean: temp.peakHour ?? features.hourUtc,
    baselineStd: 0,
    zScore: Number((temporalJsd * 4).toFixed(3)),
    weightedDivergence: Number(temporalContribution.toFixed(4)),
  });

  const totalSelfDivergence = clamp(rawLingDivergence + temporalContribution);

  let logOdds = -3.2;
  const logOddsTerms = [];
  const anomalyFlags = [];

  const addEvidence = (code, label, delta, detail) => {
    logOdds += delta;
    logOddsTerms.push({ code, label, logOddsDelta: Number(delta.toFixed(3)), detail });
    if (delta >= 0.9) anomalyFlags.push(code);
  };

  if (features.urlRisk > 0.2) {
    const delta = features.urlRisk * 3.4;
    addEvidence('SUSPICIOUS_URL_STRUCTURE', 'URL Structural Phishing Indicators', delta, {
      signals: features.urlSignals,
      urlRisk: features.urlRisk,
    });
  }

  if (features.urgentTokenRatio > 0.08) {
    const delta = clamp(features.urgentTokenRatio * 14, 0, 2.8);
    addEvidence('URGENT_INCENTIVE_LEXICON', 'High-Urgency / Phishing Keyword Density', delta, {
      urgentTokenRatio: Number(features.urgentTokenRatio.toFixed(3)),
    });
  }

  const historicalUrlRate =
    topo.sampleCount > 3 ? (topo.urlMessageCount || 0) / topo.sampleCount : 0;
  if (features.urlCount > 0 && topo.sampleCount >= 4 && historicalUrlRate < 0.05) {
    addEvidence('SUDDEN_LINK_INJECTION', 'First-Time Link Injection Against Low-Link Baseline', 1.65, {
      historicalUrlRate: Number(historicalUrlRate.toFixed(3)),
      urlCount: features.urlCount,
    });
  }

  if (recentGroupSpread >= 3 || crossGroupSignalCount >= 2) {
    const delta = clamp(1.4 + recentGroupSpread * 0.45 + crossGroupSignalCount * 0.5, 0, 4.2);
    addEvidence('CROSS_GROUP_SPREAD', 'Multi-Group Rapid Broadcast / External Drift Signal', delta, {
      recentGroupSpread,
      crossGroupSignalCount,
    });
  }

  if (totalSelfDivergence >= 0.32 && sampleCount >= 1) {
    const delta = totalSelfDivergence * 2.6;
    addEvidence('LINGUISTIC_TEXTURE_CLIFF', 'Abrupt Deviation from Historical Stylometric Fingerprint', delta, {
      selfDivergence: Number(totalSelfDivergence.toFixed(3)),
    });
  }

  const hijackProbability = 1 / (1 + Math.exp(-logOdds));
  const similarity = clamp(1 - Math.max(totalSelfDivergence * 0.85, hijackProbability * 0.95));

  let state = 'continuous';
  if (similarity < 0.45 || hijackProbability >= 0.72) {
    state = 'broken';
  } else if (similarity < 0.72 || hijackProbability >= 0.42 || totalSelfDivergence >= 0.35) {
    state = 'drifting';
  }

  const sortedAttributions = [...featureAttributions].sort(
    (a, b) => b.weightedDivergence - a.weightedDivergence
  );
  const totalAttr = sortedAttributions.reduce((s, x) => s + x.weightedDivergence, 0) || 1;
  const normalizedAttributions = sortedAttributions.map((a) => ({
    ...a,
    contributionPct: Number(((a.weightedDivergence / totalAttr) * 100).toFixed(1)),
  }));

  const counterfactual =
    state === 'continuous'
      ? 'Behavior aligns with historical fingerprint and ecosystem baseline.'
      : `To restore CONTINUOUS state: reduce dominant drivers (${
          logOddsTerms.map((t) => t.code).join(', ') || normalizedAttributions[0].feature
        }) so similarity >= 0.72 and hijackProbability < 0.42.`;

  return {
    state,
    similarity: Number(similarity.toFixed(4)),
    selfDivergence: Number(totalSelfDivergence.toFixed(4)),
    hijackProbability: Number(hijackProbability.toFixed(4)),
    baselineMaturity: Number(baselineMaturity.toFixed(4)),
    anomalyFlags: [...new Set(anomalyFlags)],
    explanation: {
      model: 'TrustKey-PureXAI-Additive-v1',
      formula: 'similarity = 1 - max(0.85 * selfDivergence, 0.95 * sigmoid(logOdds))',
      selfAttributions: normalizedAttributions.slice(0, 5),
      ecosystemPriorLogOdds: Number(logOdds.toFixed(3)),
      ecosystemEvidence: logOddsTerms,
      counterfactual,
    },
  };
}

export function evaluateCreationCoherenceXai(nodeA, nodeB) {
  const textA = `${nodeA.title || ''} ${nodeA.metadata?.abstract || ''} ${nodeA.metadata?.description || ''}`;
  const textB = `${nodeB.title || ''} ${nodeB.metadata?.abstract || ''} ${nodeB.metadata?.description || ''} ${
    Array.isArray(nodeB.metadata?.commitMessages) ? nodeB.metadata.commitMessages.join(' ') : ''
  }`;

  const tokensA = extractTokens(textA);
  const tokensB = extractTokens(textB);

  const freqA = new Map();
  const freqB = new Map();
  for (const t of tokensA) freqA.set(t, (freqA.get(t) || 0) + 1);
  for (const t of tokensB) freqB.set(t, (freqB.get(t) || 0) + 1);

  const vocab = new Set([...freqA.keys(), ...freqB.keys()]);
  let dot = 0;
  let normA = 0;
  let normB = 0;
  const matchedConcepts = [];

  for (const term of vocab) {
    const a = freqA.get(term) || 0;
    const b = freqB.get(term) || 0;
    dot += a * b;
    normA += a * a;
    normB += b * b;
    if (a > 0 && b > 0) {
      matchedConcepts.push({ term, countA: a, countB: b, contribution: a * b });
    }
  }

  const lexicalCosine = normA > 0 && normB > 0 ? dot / (Math.sqrt(normA) * Math.sqrt(normB)) : 0;

  const dumpA = JSON.stringify(nodeA.metadata || {}).toLowerCase();
  const dumpB = JSON.stringify(nodeB.metadata || {}).toLowerCase();
  const explicitLink =
    (nodeA.anchorValue && dumpB.includes(String(nodeA.anchorValue).toLowerCase())) ||
    (nodeB.anchorValue && dumpA.includes(String(nodeB.anchorValue).toLowerCase()));

  const coherenceScore = clamp(
    lexicalCosine * 0.72 + (explicitLink ? 0.35 : 0) + (matchedConcepts.length >= 3 ? 0.1 : 0)
  );

  matchedConcepts.sort((x, y) => y.contribution - x.contribution);

  return {
    coherenceScore: Number(coherenceScore.toFixed(4)),
    coherent: coherenceScore >= 0.25 || explicitLink,
    explanation: {
      model: 'TrustKey-PureXAI-ConceptCosine-v1',
      lexicalCosine: Number(lexicalCosine.toFixed(4)),
      explicitReferenceFound: explicitLink,
      topMatchedConcepts: matchedConcepts.slice(0, 8),
      flags: coherenceScore < 0.15 && !explicitLink ? ['LEXICAL_DOMAIN_MISMATCH'] : [],
    },
  };
}

export function detectManufactureRiskXai({
  contextRef = '',
  attesterVector,
  existingTargetAttestations = [],
  nowSec = Math.floor(Date.now() / 1000),
}) {
  let recentClusterCount = 0;
  for (const att of existingTargetAttestations) {
    const ts =
      att.createdAt instanceof Date
        ? Math.floor(att.createdAt.getTime() / 1000)
        : Number(att.createdAt || 0);
    if (Math.abs(nowSec - ts) <= 600) recentClusterCount++;
  }
  const timingClusterScore = clamp(recentClusterCount / 5);

  const newTokens = new Set(extractTokens(contextRef));
  let maxJaccard = 0;
  for (const att of existingTargetAttestations) {
    const oldTokens = new Set(extractTokens(att.contextRef || ''));
    if (newTokens.size === 0 || oldTokens.size === 0) continue;
    let inter = 0;
    for (const t of newTokens) if (oldTokens.has(t)) inter++;
    const union = newTokens.size + oldTokens.size - inter;
    const j = union > 0 ? inter / union : 0;
    if (j > maxJaccard) maxJaccard = j;
  }

  const attesterSybil = attesterVector?.sybilRisk ?? 0.5;
  const attesterIdentity = attesterVector?.identity?.value ?? 0.2;
  const attesterWeakness = clamp(attesterSybil * 0.7 + (1 - attesterIdentity) * 0.3);

  const wTiming = 0.35 * timingClusterScore;
  const wTemplate = 0.30 * maxJaccard;
  const wWeakness = 0.35 * attesterWeakness;
  const manufactureRisk = clamp(wTiming + wTemplate + wWeakness);

  return {
    manufactureRisk: Number(manufactureRisk.toFixed(4)),
    flaggedAsCoordinated: manufactureRisk >= 0.65,
    explanation: {
      model: 'TrustKey-PureXAI-ClusterAudit-v1',
      components: [
        { feature: 'timingCluster', value: Number(timingClusterScore.toFixed(3)), weighted: Number(wTiming.toFixed(3)), recentIn10m: recentClusterCount },
        { feature: 'templateJaccard', value: Number(maxJaccard.toFixed(3)), weighted: Number(wTemplate.toFixed(3)) },
        { feature: 'attesterWeakness', value: Number(attesterWeakness.toFixed(3)), weighted: Number(wWeakness.toFixed(3)) },
      ],
    },
  };
}
