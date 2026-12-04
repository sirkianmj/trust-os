// tgcloud/lib/provenance.js
// Creation Provenance Protocol with strict Anti-Spoofing Ownership Challenges

import { db, fetch } from 'sdk';
import { eq, and } from 'sdk/db';
import { creationEdges, creationNodes, entities } from '../schema.js';
import { canonicalJson, sha256Hex } from './ed25519.js';
import { evaluateCreationCoherenceXai } from './xai.js';
import { recomputeTrustVector } from './vector.js';

async function fetchJsonSafe(url, headers = {}) {
  const res = await fetch(url, {
    method: 'GET',
    headers: {
      'User-Agent': 'TrustKey-Protocol/1.0 (https://trustkey.tgcloud.ai)',
      ...headers,
    },
  });
  if (!res.ok) {
    throw new Error(`HTTP ${res.status} from ${url}`);
  }
  return res.json();
}

async function fetchTextSafe(url) {
  try {
    const res = await fetch(url, {
      method: 'GET',
      headers: { 'User-Agent': 'TrustKey-Protocol/1.0' },
    });
    if (!res.ok) return '';
    return res.text();
  } catch {
    return '';
  }
}

function hasOwnershipToken(text, { telegramId, username }) {
  const lower = String(text || '').toLowerCase();
  const idStr = String(telegramId);
  if (
    lower.includes(`trustkey=${idStr}`) ||
    lower.includes(`trustkey-verify=${idStr}`) ||
    lower.includes(`trustkey:${idStr}`) ||
    lower.includes(`trustky=${idStr}`)
  ) {
    return true;
  }
  if (username) {
    const u = username.toLowerCase();
    if (lower.includes(`t.me/${u}`) || lower.includes(`telegram.me/${u}`)) {
      return true;
    }
  }
  return false;
}

function parseGitHubTarget(raw) {
  let s = String(raw || '').trim();
  s = s
    .replace(/^https?:\/\/(www\.)?github\.com\//i, '')
    .replace(/^github\.com\//i, '')
    .replace(/\.git$/i, '')
    .replace(/^\/+|\/+$/g, '');

  let commitSha = null;
  if (s.includes('@')) {
    const [left, sha] = s.split('@');
    s = left;
    commitSha = sha || null;
  }

  const parts = s.split('/').filter(Boolean);
  if (parts.length === 0) {
    throw new Error('Provide a GitHub username, owner/repo, or full GitHub URL');
  }
  if (parts.length === 1) {
    return { kind: 'user', owner: parts[0] };
  }

  const owner = parts[0];
  const repo = parts[1];
  if (!commitSha && parts[2] === 'commit' && parts[3]) {
    commitSha = parts[3];
  }
  return { kind: 'repo', owner, repo, slug: `${owner}/${repo}`, commitSha };
}

export async function verifyExternalAnchor({ anchorType, anchorValue, telegramId, username }) {
  const cleanVal = String(anchorValue || '').trim();
  if (!cleanVal) throw new Error('Anchor value is required');

  switch (anchorType) {
    case 'orcid': {
      const orcid = cleanVal.replace(/^https?:\/\/orcid\.org\//i, '').trim();
      if (!/^\d{4}-\d{4}-\d{4}-\d{3}[\dX]$/.test(orcid)) {
        throw new Error('Invalid ORCID format (expected XXXX-XXXX-XXXX-XXXX)');
      }
      const data = await fetchJsonSafe(`https://pub.orcid.org/v3.0/${orcid}/record`, {
        Accept: 'application/json',
      });
      const person = data?.person?.name || {};
      const given = person['given-names']?.value || '';
      const family = person['family-name']?.value || '';
      const fullName = `${given} ${family}`.trim() || orcid;
      const worksCount = data?.['activities-summary']?.works?.group?.length || 0;
      const bio = data?.person?.biography?.content || '';
      const urls = JSON.stringify(data?.person?.['researcher-urls'] || {});

      if (!hasOwnershipToken(`${bio} ${urls}`, { telegramId, username })) {
        throw new Error(
          `Ownership proof required: Add "trustkey=${telegramId}" (or your t.me link) to your ORCID bio or Websites section, then verify again.`
        );
      }

      return {
        verified: true,
        title: `ORCID: ${fullName}`,
        metadata: { orcid, fullName, worksCount, abstract: bio, url: `https://orcid.org/${orcid}` },
      };
    }

    case 'git_commit': {
      const parsed = parseGitHubTarget(cleanVal);
      const ghHeaders = { Accept: 'application/vnd.github+json' };

      const ownerUser = await fetchJsonSafe(
        `https://api.github.com/users/${encodeURIComponent(parsed.owner)}`,
        ghHeaders
      );
      let socialAccounts = [];
      try {
        socialAccounts = await fetchJsonSafe(
          `https://api.github.com/users/${encodeURIComponent(parsed.owner)}/social_accounts`,
          ghHeaders
        );
      } catch {
        socialAccounts = [];
      }

      const ownerProofSurface = `${ownerUser.bio || ''} ${ownerUser.blog || ''} ${JSON.stringify(socialAccounts)}`;
      let ownerVerified = hasOwnershipToken(ownerProofSurface, { telegramId, username });

      if (parsed.kind === 'user') {
        // Also check profile README (<owner>/<owner>)
        if (!ownerVerified) {
          const profileReadme = await fetchTextSafe(
            `https://raw.githubusercontent.com/${parsed.owner}/${parsed.owner}/HEAD/README.md`
          );
          ownerVerified = hasOwnershipToken(profileReadme, { telegramId, username });
        }

        if (!ownerVerified) {
          throw new Error(
            `GitHub ownership proof required: Add "trustkey=${telegramId}" to your GitHub bio (or link t.me/${username || 'your_username'} in your GitHub social links) so nobody else can claim your GitHub.`
          );
        }

        let repos = [];
        try {
          repos = await fetchJsonSafe(
            `https://api.github.com/users/${encodeURIComponent(parsed.owner)}/repos?sort=updated&per_page=8`,
            ghHeaders
          );
        } catch {
          repos = [];
        }
        const descriptions = (Array.isArray(repos) ? repos : [])
          .map((r) => `${r.name}: ${r.description || ''}`)
          .join(' ');
        return {
          verified: true,
          title: `GitHub: @${ownerUser.login}`,
          metadata: {
            login: ownerUser.login,
            name: ownerUser.name || ownerUser.login,
            publicRepos: ownerUser.public_repos || 0,
            description: `${ownerUser.bio || ''} ${descriptions}`.trim(),
            url: ownerUser.html_url,
          },
        };
      }

      const repoData = await fetchJsonSafe(
        `https://api.github.com/repos/${parsed.slug}`,
        ghHeaders
      );

      let commits = [];
      try {
        const commitsData = await fetchJsonSafe(
          parsed.commitSha
            ? `https://api.github.com/repos/${parsed.slug}/commits/${parsed.commitSha}`
            : `https://api.github.com/repos/${parsed.slug}/commits?per_page=10`,
          ghHeaders
        );
        commits = Array.isArray(commitsData) ? commitsData : [commitsData];
      } catch {
        commits = [];
      }

      const commitMessages = commits.map((c) => c?.commit?.message || '').filter(Boolean);

      if (!ownerVerified) {
        const repoSurface = `${repoData.description || ''} ${commitMessages.join(' ')}`;
        ownerVerified = hasOwnershipToken(repoSurface, { telegramId, username });
      }
      if (!ownerVerified) {
        const readme = await fetchTextSafe(
          `https://raw.githubusercontent.com/${parsed.slug}/HEAD/README.md`
        );
        ownerVerified = hasOwnershipToken(readme, { telegramId, username });
      }

      if (!ownerVerified) {
        throw new Error(
          `GitHub ownership proof required: Add "trustkey=${telegramId}" to your GitHub bio, repo description, or README (or add t.me/${username || 'your_username'} to your GitHub social links).`
        );
      }

      const verifiedSigCount = commits.filter((c) => c?.commit?.verification?.verified).length;
      return {
        verified: true,
        title: `GitHub: ${repoData.full_name}`,
        metadata: {
          repo: repoData.full_name,
          description: repoData.description || '',
          language: repoData.language || null,
          stars: repoData.stargazers_count || 0,
          signedCommitsObserved: verifiedSigCount,
          checkedCommits: commits.length,
          commitMessages,
          url: repoData.html_url,
        },
      };
    }

    case 'doi':
    case 'techrxiv': {
      const doi = cleanVal.replace(/^https?:\/\/(dx\.)?doi\.org\//i, '');
      const data = await fetchJsonSafe(`https://api.crossref.org/works/${encodeURIComponent(doi)}`);
      const msg = data?.message || {};
      const title = Array.isArray(msg.title) ? msg.title[0] : msg.title || doi;
      const abstract = String(msg.abstract || '').replace(/<[^>]+>/g, ' ');
      const authors = (msg.author || []).map((a) => ({
        name: `${a.given || ''} ${a.family || ''}`.trim(),
        orcid: a.ORCID ? String(a.ORCID).replace(/^https?:\/\/orcid\.org\//i, '') : null,
      }));

      // Verify that this entity already owns one of the paper's verified ORCIDs!
      const entity = await db.select().from(entities).where(eq(entities.telegramId, telegramId)).get();
      const myOrcids = entity
        ? (await db.select().from(creationNodes).where(eq(creationNodes.entityId, entity.id)).all())
            .filter((n) => n.verified && n.anchorType === 'orcid')
            .map((n) => n.anchorValue)
        : [];
      const authorMatchesOrcid = authors.some((a) => a.orcid && myOrcids.includes(a.orcid));

      if (!authorMatchesOrcid) {
        throw new Error(
          `DOI authorship check: First verify your ORCID (${authors.map((a) => a.orcid).filter(Boolean).join(', ') || 'listed on paper'}) in TrustKey so we can prove you authored this paper.`
        );
      }

      return {
        verified: true,
        title,
        metadata: {
          doi: msg.DOI || doi,
          publisher: msg.publisher || null,
          abstract,
          authors,
          url: msg.URL || `https://doi.org/${doi}`,
        },
      };
    }

    case 'zenodo': {
      const recId = cleanVal.replace(/^.*zenodo\./i, '').replace(/\/+$/, '');
      const data = await fetchJsonSafe(`https://zenodo.org/api/records/${encodeURIComponent(recId)}`);
      const meta = data?.metadata || {};
      const desc = String(meta.description || '').replace(/<[^>]+>/g, ' ');
      if (!hasOwnershipToken(desc, { telegramId, username })) {
        throw new Error(`Zenodo ownership proof required: Include "trustkey=${telegramId}" in the Zenodo record description.`);
      }
      return {
        verified: true,
        title: meta.title || `Zenodo #${recId}`,
        metadata: {
          zenodoId: data?.id,
          doi: data?.doi || null,
          abstract: desc,
          creators: meta.creators || [],
          url: data?.links?.self_html || `https://zenodo.org/records/${recId}`,
        },
      };
    }

    case 'wikidata': {
      const qid = cleanVal.toUpperCase();
      if (!/^Q\d+$/.test(qid)) throw new Error('Invalid Wikidata QID (expected e.g. Q42)');
      const data = await fetchJsonSafe(
        `https://www.wikidata.org/wiki/Special:EntityData/${qid}.json`
      );
      const item = data?.entities?.[qid];
      if (!item) throw new Error(`Wikidata entity ${qid} not found`);
      const dump = JSON.stringify(item);
      if (!hasOwnershipToken(dump, { telegramId, username })) {
        throw new Error(`Wikidata ownership proof required: Item ${qid} must reference your verified Telegram handle or trustkey=${telegramId}.`);
      }
      const label = item.labels?.en?.value || qid;
      const desc = item.descriptions?.en?.value || '';
      return {
        verified: true,
        title: `Wikidata: ${label} (${qid})`,
        metadata: { qid, description: desc, url: `https://www.wikidata.org/wiki/${qid}` },
      };
    }

    case 'domain': {
      const domain = cleanVal.replace(/^https?:\/\//i, '').split('/')[0].toLowerCase();
      const dns = await fetchJsonSafe(
        `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(domain)}&type=TXT`,
        { Accept: 'application/dns-json' }
      );
      const answers = (dns?.Answer || []).map((a) => String(a.data || '').replace(/"/g, ''));
      const expectedToken = `trustkey-verify=${telegramId}`;
      const hasToken = answers.some((txt) => txt.includes(expectedToken) || txt.includes(`trustkey=${telegramId}`));
      if (!hasToken) {
        throw new Error(`DNS TXT record missing: Add "${expectedToken}" as a TXT record on ${domain}, then verify again.`);
      }
      return {
        verified: true,
        title: `Domain: ${domain}`,
        metadata: { domain, expectedTxt: expectedToken, status: 'DNS_TXT_VERIFIED' },
      };
    }

    default:
      throw new Error(
        `Unsupported anchorType "${anchorType}". Use: git_commit, domain, orcid, doi, zenodo, wikidata`
      );
  }
}

export async function addCreationArtifact({ entity, anchorType, anchorValue }) {
  const result = await verifyExternalAnchor({
    anchorType,
    anchorValue,
    telegramId: entity.telegramId,
    username: entity.username,
  });

  const proofHash = await sha256Hex(
    canonicalJson({
      telegramId: entity.telegramId,
      anchorType,
      anchorValue,
      verified: result.verified,
      metadata: result.metadata,
    })
  );

  const existing = await db
    .select()
    .from(creationNodes)
    .where(
      and(
        eq(creationNodes.entityId, entity.id),
        eq(creationNodes.anchorType, anchorType),
        eq(creationNodes.anchorValue, String(anchorValue).trim())
      )
    )
    .get();

  let node;
  if (!existing) {
    const [inserted] = await db
      .insert(creationNodes)
      .values({
        entityId: entity.id,
        anchorType,
        anchorValue: String(anchorValue).trim(),
        title: result.title,
        metadata: result.metadata,
        linguisticProfile: {
          title: result.title,
          hasAbstract: Boolean(result.metadata?.abstract || result.metadata?.description),
        },
        verified: result.verified,
        proofHash,
      })
      .returning()
      .run();
    node = inserted;
  } else {
    const [updated] = await db
      .update(creationNodes)
      .set({
        title: result.title,
        metadata: result.metadata,
        verified: result.verified,
        proofHash,
      })
      .where(eq(creationNodes.id, existing.id))
      .returning()
      .run();
    node = updated;
  }

  const allNodes = await db
    .select()
    .from(creationNodes)
    .where(eq(creationNodes.entityId, entity.id))
    .all();

  const newEdges = [];
  for (const other of allNodes) {
    if (other.id === node.id) continue;
    const xaiCoherence = evaluateCreationCoherenceXai(other, node);
    const relationType =
      xaiCoherence.explanation.explicitReferenceFound
        ? 'cites'
        : xaiCoherence.coherent
        ? 'implements'
        : 'domain_matches';

    const [edge] = await db
      .insert(creationEdges)
      .values({
        entityId: entity.id,
        fromNodeId: other.id,
        toNodeId: node.id,
        relationType,
        coherenceScore: xaiCoherence.coherenceScore,
        explanation: xaiCoherence.explanation,
      })
      .returning()
      .run();

    newEdges.push(edge);
  }

  if (result.verified && !entity.foundingBuilder) {
    await db
      .update(entities)
      .set({ foundingBuilder: true })
      .where(eq(entities.id, entity.id))
      .run();
  }

  const vector = await recomputeTrustVector(entity.id);

  return {
    node,
    edgesCreated: newEdges,
    vector,
    firstProofAwarded: result.verified && !entity.foundingBuilder,
  };
}
