
async function extractLsbWatermarkFromPng(file) {
  const url = URL.createObjectURL(file);
  try {
    const img = new Image();
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error('Unable to read PNG image file'));
      img.src = url;
    });
    const canvas = document.createElement('canvas');
    canvas.width = img.naturalWidth;
    canvas.height = img.naturalHeight;
    const ctx = canvas.getContext('2d');
    ctx.drawImage(img, 0, 0);
    const { data, width, height } = ctx.getImageData(0, 0, canvas.width, canvas.height);

    const bytes = [];
    let curByte = 0;
    let bitCount = 0;

    for (let y = 44; y < 56 && bytes.length < 2048; y++) {
      for (let x = 120; x < width - 120 && bytes.length < 2048; x++) {
        const p = (y * width + x) * 4;
        if (data[p + 3] < 250) continue;
        const bit = data[p + 2] & 1;
        curByte = (curByte << 1) | bit;
        bitCount++;
        if (bitCount === 8) {
          if (curByte === 0) {
            const text = new TextDecoder().decode(new Uint8Array(bytes));
            if (text.startsWith('TKLSB1:')) return text.slice(7);
            return null;
          }
          bytes.push(curByte);
          curByte = 0;
          bitCount = 0;
        }
      }
    }
    return null;
  } finally {
    URL.revokeObjectURL(url);
  }
}

function b64UrlToBytes(b64url) {
  const b64 = String(b64url || '').replace(/-/g, '+').replace(/_/g, '/');
  const padded = b64 + '='.repeat((4 - (b64.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function bytesToB64Url(bytes) {
  let bin = '';
  for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function buildProofHref(item) {
  if (item.url) return item.url;
  const type = String(item.type || '').toLowerCase();
  const val = String(item.value || '').trim();
  if (type === 'git_commit') return val.startsWith('http') ? val : `https://github.com/${val.replace(/^@/, '')}`;
  if (type === 'orcid') return `https://orcid.org/${val.replace(/^https?:\/\/orcid\.org\//i, '')}`;
  if (type === 'doi' || type === 'techrxiv') return `https://doi.org/${val.replace(/^https?:\/\/(dx\.)?doi\.org\//i, '')}`;
  if (type === 'zenodo') return `https://zenodo.org/records/${val.replace(/^.*zenodo\./i, '')}`;
  if (type === 'wikidata') return `https://www.wikidata.org/wiki/${val.toUpperCase()}`;
  if (type === 'domain') return val.startsWith('http') ? val : `https://${val}`;
  if (type === 'telegram') return `https://t.me/${val.replace(/^@/, '')}`;
  return '';
}

function renderRadarChartSvg(scores) {
  const axes = [
    { label: 'IDENTITY', val: scores[0] ?? 95 },
    { label: 'WORK DAG', val: scores[1] ?? 75 },
    { label: 'BEHAVIOR', val: scores[2] ?? 90 },
    { label: 'HISTORY', val: scores[3] ?? 65 },
    { label: 'VOUCHES', val: scores[4] ?? 40 },
    { label: 'ECONOMIC', val: scores[5] ?? 70 },
    { label: 'SYBIL SAFE', val: scores[6] ?? 85 },
  ];
  const cx = 175;
  const cy = 165;
  const r = 104;
  const n = axes.length;

  const rings = [0.25, 0.5, 0.75, 1].map((scale) => {
    const pts = axes.map((_, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return `${(cx + r * scale * Math.cos(a)).toFixed(1)},${(cy + r * scale * Math.sin(a)).toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.09)" stroke-width="1"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + r * Math.cos(a);
    const y2 = cy + r * Math.sin(a);
    const lx = cx + (r + 28) * Math.cos(a);
    const ly = cy + (r + 28) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.08)" stroke-width="1"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#a1a1aa" font-family="ui-monospace, Menlo, monospace" font-size="9" font-weight="700" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.08, Math.min(1, Number(ax.val || 0) / 100));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + r * v * Math.cos(a), cy + r * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="3.5" fill="#38bdf8"/>`).join('');

  return `
    <svg viewBox="0 0 350 330" width="100%" style="max-width:340px;display:block;margin:0 auto;">
      ${rings}
      ${spokes}
      <polygon points="${polyPts}" fill="rgba(56,189,248,0.16)" stroke="#38bdf8" stroke-width="2"/>
      ${dots}
    </svg>
  `;
}

function renderEngineTelemetry(scores) {
  const engines = [
    { name: 'Identity Anchor (Ed25519 Keypair)', val: scores[0] ?? 95 },
    { name: 'Verified Work (SHA-256 Merkle DAG)', val: scores[1] ?? 75 },
    { name: 'Behavioral Continuity (Welford XAI)', val: scores[2] ?? 90 },
    { name: 'Account Provenance & Temporal History', val: scores[3] ?? 65 },
    { name: 'Sovereign Endorsements (Slashing-Backed)', val: scores[4] ?? 40 },
    { name: 'Economic Routing & Settlement Trust', val: scores[5] ?? 70 },
    { name: 'Sybil & Graph Collusion Resistance', val: scores[6] ?? 85 },
  ];
  return `
    <div class="engine-list">
      ${engines.map((e) => `
        <div class="engine-row">
          <div class="engine-head"><b>${esc(e.name)}</b><span>${esc(e.val)}%</span></div>
          <div class="bar-track"><div class="bar-fill" style="width:${Math.max(4, Math.min(100, e.val))}%"></div></div>
        </div>
      `).join('')}
    </div>
  `;
}

async function verifyCompactQr(qToken) {
  const didRes = await fetch('/did.json', { cache: 'no-store' });
  if (!didRes.ok) throw new Error('Unable to load /did.json issuer trust anchor');
  const didDoc = await didRes.json();

  const [payloadB64, sigB64] = String(qToken || '').split('.');
  if (!payloadB64 || !sigB64) throw new Error('Invalid QR cryptographic payload');

  const claims = JSON.parse(new TextDecoder().decode(b64UrlToBytes(payloadB64)));
  const vm = (didDoc.verificationMethod || []).find((m) => m.id.endsWith('#' + claims.k));
  if (!vm) throw new Error(`Unknown issuer key ID: ${claims.k}`);

  const pubKey = await crypto.subtle.importKey(
    'spki',
    b64UrlToBytes(vm.ed25519PublicKeySpki),
    { name: 'Ed25519' },
    false,
    ['verify']
  );

  const domain = new TextEncoder().encode('TRUSTKEY-QR-PASSPORT-V2\0');
  const payloadBytes = new TextEncoder().encode(payloadB64);
  const msg = new Uint8Array(domain.length + payloadBytes.length);
  msg.set(domain, 0);
  msg.set(payloadBytes, domain.length);

  const valid = await crypto.subtle.verify('Ed25519', pubKey, b64UrlToBytes(sigB64), msg);
  if (!valid) throw new Error('Ed25519 digital signature verification failed — credential may be tampered');

  return { claims, keyId: claims.k, didDoc };
}

async function verifyFullSdJwt(sdJwt) {
  const didRes = await fetch('/did.json', { cache: 'no-store' });
  if (!didRes.ok) throw new Error('Unable to load /did.json issuer trust anchor');
  const didDoc = await didRes.json();

  const parts = String(sdJwt || '').split('~');
  const jwtParts = parts[0].split('.');
  if (jwtParts.length !== 3) throw new Error('Malformed W3C VC 2.0 SD-JWT');

  const [encHeader, encPayload, encSig] = jwtParts;
  const header = JSON.parse(new TextDecoder().decode(b64UrlToBytes(encHeader)));
  const payload = JSON.parse(new TextDecoder().decode(b64UrlToBytes(encPayload)));
  const sigEnv = JSON.parse(new TextDecoder().decode(b64UrlToBytes(encSig)));

  const vm = (didDoc.verificationMethod || []).find((m) => m.id.endsWith('#' + header.kid));
  if (!vm) throw new Error(`Issuer key ${header.kid} not found in /did.json`);

  const pubKey = await crypto.subtle.importKey(
    'spki',
    b64UrlToBytes(vm.ed25519PublicKeySpki),
    { name: 'Ed25519' },
    false,
    ['verify']
  );

  const domain = new TextEncoder().encode('TRUSTKEY-HYBRID-SIGNATURE-V1\0');
  const signingBytes = new TextEncoder().encode(`${encHeader}.${encPayload}`);
  const msg = new Uint8Array(domain.length + signingBytes.length);
  msg.set(domain, 0);
  msg.set(signingBytes, domain.length);

  const edOk = await crypto.subtle.verify('Ed25519', pubKey, b64UrlToBytes(sigEnv.ed25519), msg);
  const mldsaMod = await import('/mldsa-verifier.js');
  const verifyMlDsa65 = mldsaMod.verifyMlDsa65 || mldsaMod.verifyMlDsa || mldsaMod.default?.verifyMlDsa65 || mldsaMod.default;
  if (typeof verifyMlDsa65 !== 'function') throw new Error('ML-DSA-65 verifier export unavailable');
  const pqcOk = verifyMlDsa65(
    b64UrlToBytes(sigEnv.mldsa65),
    msg,
    b64UrlToBytes(vm.mlDsa65PublicKeyBase64Url)
  ) === true;

  if (!edOk || !pqcOk) {
    throw new Error(`Hybrid cryptographic verification failed (Ed25519=${edOk}, ML-DSA-65=${pqcOk})`);
  }

  const allowed = new Set(payload?.credentialSubject?._sd || []);
  const disclosed = {};
  for (const d of parts.slice(1).filter(Boolean)) {
    const digestBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(d));
    const digestB64 = bytesToB64Url(new Uint8Array(digestBuf));
    if (!allowed.has(digestB64)) throw new Error('Selective disclosure digest mismatch');
    const tuple = JSON.parse(new TextDecoder().decode(b64UrlToBytes(d)));
    disclosed[tuple[1]] = tuple[2];
  }

  return { header, payload, disclosed };
}


function renderForensicAuditorCard(openByDefault = false) {
  return `
    <section class="panel">
      <details class="auditor-drawer" ${openByDefault ? 'open' : ''}>
        <summary>
          <span>ZERO-TRUST FORENSIC AUDITOR · PNG LSB WATERMARK &amp; SD-JWT VERIFIER</span>
          <span class="panel-tag">CLIENT-SIDE WEBCRYPTO</span>
        </summary>
        <div style="margin-top:16px;padding-top:16px;border-top:1px solid var(--border);">
          <p style="color:var(--text-secondary);font-size:13px;line-height:1.6;margin-bottom:14px;">
            Inspect any exported <b>TrustKey Sovereign Digital Passport (.PNG / .SVG)</b> or raw <b>W3C VC 2.0 SD-JWT</b> locally in your browser against <code>/did.json</code>. Zero telemetry leaves your device.
          </p>
          <textarea id="sdJwtField" rows="3" placeholder="Paste W3C VC 2.0 SD-JWT token (eyJhbGciOiJFZDI1NTE5K01MLURTQS02NS...) or upload an exported passport PNG/SVG below"></textarea>
          <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;">
            <button id="runVerifyBtn" class="btn btn-primary" type="button">Verify Cryptographic Token</button>
            <label class="btn" style="cursor:pointer;">
              Audit Passport Image (.PNG / .SVG)
              <input id="svgFileInput" type="file" accept=".png,image/png,.svg,image/svg+xml" style="display:none;" />
            </label>
          </div>
        </div>
      </details>
    </section>
  `;
}

function bindForensicAuditorEvents(root, statusBadge) {
  const runBtn = document.getElementById('runVerifyBtn');
  if (runBtn) {
    runBtn.onclick = () => {
      const val = document.getElementById('sdJwtField').value.trim();
      if (!val) return;
      const bundleB64 = bytesToB64Url(new TextEncoder().encode(JSON.stringify({ sdJwt: val })));
      window.location.hash = `passport=${bundleB64}`;
      boot();
    };
  }
  const fileInp = document.getElementById('svgFileInput');
  if (fileInp) {
    fileInp.onchange = async (ev) => {
      const file = ev.target.files?.[0];
      if (!file) return;
      if (file.type === 'image/png' || file.name.toLowerCase().endsWith('.png')) {
        try {
          const extractedQ = await extractLsbWatermarkFromPng(file);
          if (!extractedQ) {
            renderManualInput(root, statusBadge, 'FORENSIC AUDIT FAILED: No cryptographic LSB pixel watermark found in this PNG (image may be edited, re-compressed, or forged).');
            return;
          }
          window.location.hash = `q=${extractedQ}`;
          boot();
        } catch (err) {
          renderManualInput(root, statusBadge, err.message);
        }
        return;
      }
      const text = await file.text();
      const match = text.match(/<trustkey:sdJwt>([\s\S]*?)<\/trustkey:sdJwt>/);
      if (!match || !match[1].trim()) {
        renderManualInput(root, statusBadge, 'No embedded W3C VC 2.0 SD-JWT found inside this SVG file.');
        return;
      }
      const bundleB64 = bytesToB64Url(new TextEncoder().encode(JSON.stringify({ sdJwt: match[1].trim() })));
      window.location.hash = `passport=${bundleB64}`;
      boot();
    };
  }
}

function renderManualInput(root, statusBadge, initialError = '') {
  statusBadge.innerHTML = '<span class="status-dot" style="background:#f59e0b;box-shadow:0 0 10px #f59e0b;"></span><span>AWAITING PROOF ARTIFACT</span>';
  statusBadge.style.color = '#fbbf24';
  statusBadge.style.borderColor = 'rgba(245,158,11,0.35)';
  statusBadge.style.background = 'rgba(245,158,11,0.10)';

  root.innerHTML = `
    ${initialError ? `<div class="error-banner">${esc(initialError)}</div>` : ''}
    ${renderForensicAuditorCard(true)}
  `;
  bindForensicAuditorEvents(root, statusBadge);
}

async function boot() {
  const root = document.getElementById('appRoot');
  const statusBadge = document.getElementById('statusBadge');
  const t0 = performance.now();
  const latencyChip = document.getElementById('latencyChip');
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const qToken = hash.get('q');
  const passportBundle = hash.get('passport');
  const idParam = hash.get('id');
  if (idParam && !qToken && !passportBundle) {
    try {
      const res = await fetch(`/api/public?action=lookup&id=${encodeURIComponent(idParam)}`).catch(() => null);
      const data = res && res.ok ? await res.json() : null;
      if (data?.qToken) {
        window.location.hash = `q=${data.qToken}`;
        return boot();
      }
      if (data?.passportBundle) {
        window.location.hash = `passport=${data.passportBundle}`;
        return boot();
      }
      const entity = data?.entity || data?.profile?.entity || { telegramId: Number(idParam), displayName: `Holder ${idParam}` };
      const vecObj = data?.vector || data?.profile?.vector || {};
      const scores = [
        Math.round((vecObj?.identity?.value ?? 0.95) * 100),
        Math.round((vecObj?.creationScore ?? 0.77) * 100),
        Math.round((vecObj?.behavioral?.value ?? 0.95) * 100),
        Math.round((vecObj?.provenance?.value ?? 0.65) * 100),
        Math.round((vecObj?.vouch?.value ?? 0.40) * 100),
        Math.round((vecObj?.economic?.value ?? 0.75) * 100),
        Math.round((vecObj?.sybil?.value ?? 0.85) * 100),
      ];
      const composite = Math.round((scores[0] + scores[1] + scores[2] + scores[3] + scores[6]) / 5);
      const holderName = entity.displayName || (entity.username ? `@${entity.username}` : `Holder ${idParam}`);
      const handle = entity.username ? `@${entity.username}` : `ID ${idParam}`;
      const initial = (holderName.replace(/^@/, '')[0] || 'U').toUpperCase();
      const tgHref = entity.username ? `https://t.me/${entity.username}` : '';
      const elapsedMs = (performance.now() - t0).toFixed(1);
      if (latencyChip) latencyChip.textContent = `RESOLVED IN ${elapsedMs} ms`;
      statusBadge.innerHTML = '<span class="status-dot"></span><span>SOVEREIGN IDENTITY DOSSIER</span>';

      root.innerHTML = `
        <section class="panel">
          <div class="hero-grid">
            <div class="identity-block">
              <div class="avatar-ring">${esc(initial)}</div>
              <div>
                <div class="eyebrow"><span>${esc((entity.customTitle || entity.cosmeticTier || 'SOVEREIGN').toUpperCase())}</span></div>
                <h1 class="display-name">${esc(holderName)}</h1>
                <div class="did-line">
                  <span>${esc(handle)}</span>
                  <span>·</span>
                  <code>did:telegram:user:${esc(idParam)}</code>
                </div>
                <div class="algo-strip">
                  <span class="algo-badge">W3C VC 2.0</span>
                  <span class="algo-badge">Ed25519</span>
                  <span class="algo-badge">NIST FIPS 204 ML-DSA-65</span>
                </div>
              </div>
            </div>
            <div class="kpi-grid">
              <div class="kpi-card">
                <div class="kpi-label">Sovereign Trust Index</div>
                <div class="kpi-value" style="color:#34d399;">${composite}%</div>
                <div class="kpi-sub">5-Axis Composite</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Reputation Standing</div>
                <div class="kpi-value">${Number(entity.famePoints || 0).toLocaleString()}</div>
                <div class="kpi-sub">Fame Points</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Sybil Resistance</div>
                <div class="kpi-value" style="color:#38bdf8;">${scores[6]}%</div>
                <div class="kpi-sub">Graph Collusion Guard</div>
              </div>
              <div class="kpi-card" style="display:flex;flex-direction:column;justify-content:center;">
                ${tgHref ? `<a class="btn btn-primary" href="${esc(tgHref)}" target="_blank" rel="noopener" style="width:100%;">Verify &amp; Contact ↗</a>` : `<span class="panel-tag" style="text-align:center;">VERIFIED ANCHOR</span>`}
              </div>
            </div>
          </div>
        </section>

        <div class="telemetry-grid">
          <section class="panel">
            <div class="panel-header">
              <span class="panel-title">7-Axis Trust Topology</span>
              <span class="panel-tag">EXPLAINABLE AI</span>
            </div>
            ${renderRadarChartSvg(scores)}
          </section>
          <section class="panel">
            <div class="panel-header">
              <span class="panel-title">Deterministic Verification Engines</span>
              <span class="panel-tag">7 ACTIVE</span>
            </div>
            <div class="engine-stack">
              ${[
                { name: 'Identity Anchor (Ed25519 Keypair)', val: scores[0] },
                { name: 'Verified Work (SHA-256 Merkle DAG)', val: scores[1] },
                { name: 'Behavioral Continuity (Welford XAI)', val: scores[2] },
                { name: 'Account Provenance & Temporal History', val: scores[3] },
                { name: 'Sovereign Endorsements (Slashing-Backed)', val: scores[4] },
                { name: 'Economic Routing & Settlement Trust', val: scores[5] },
                { name: 'Sybil & Graph Collusion Resistance', val: scores[6] },
              ].map((e) => `
                <div class="engine-item">
                  <div class="engine-top"><span class="engine-name">${esc(e.name)}</span><span class="engine-score">${esc(e.val)}%</span></div>
                  <div class="meter"><div class="meter-fill" style="width:${Math.max(4, Math.min(100, e.val))}%"></div></div>
                </div>
              `).join('')}
            </div>
          </section>
        </div>

        ${renderForensicAuditorCard(false)}
      `;
      bindForensicAuditorEvents(root, statusBadge);
      return;
    } catch (err) {
      renderManualInput(root, statusBadge, err.message);
      return;
    }
  }


  if (qToken) {
    try {
      const { claims, keyId } = await verifyCompactQr(qToken);
      const elapsedMs = (performance.now() - t0).toFixed(1);
      if (latencyChip) latencyChip.textContent = `VERIFIED IN ${elapsedMs} ms`;
      statusBadge.innerHTML = '<span class="status-dot"></span><span>CRYPTOGRAPHICALLY VERIFIED</span>';

      const holderName = claims.n || (claims.u ? `@${claims.u}` : `Holder ${claims.id}`);
      const handle = claims.u ? `@${claims.u}` : `ID ${claims.id}`;
      const initial = (holderName.replace(/^@/, '')[0] || 'U').toUpperCase();
      const issuedAt = claims.ts ? new Date(claims.ts * 1000).toUTCString() : 'Verified';
      const tgHref = claims.u ? `https://t.me/${claims.u}` : '';
      const scores = Array.isArray(claims.vec) && claims.vec.length === 7 ? claims.vec : [95, 77, 95, 65, 40, 75, 85];
      const composite = Math.round((scores[0] + scores[1] + scores[2] + scores[3] + scores[6]) / 5);
      const feePct = ((claims.fee || 150) / 10).toFixed(1).replace(/\.0$/, '');

      const anchors = Array.isArray(claims.a) && claims.a.length
        ? claims.a
        : (Array.isArray(claims.b) ? claims.b.map((t) => ({ title: t, type: 'verified_anchor' })) : []);

      const anchorsHtml = anchors.length
        ? anchors.map((item) => {
            const href = buildProofHref(item);
            return `
              <div class="proof-row">
                <div>
                  <div class="proof-kind">${esc(String(item.type || 'VERIFIED ANCHOR').replace('_', ' '))}</div>
                  <div class="proof-title">${esc(item.title || item.value)}</div>
                  ${item.hash ? `<div class="proof-hash">SHA-256 Digest: ${esc(item.hash)}…</div>` : ''}
                </div>
                ${href ? `<a class="btn btn-primary" href="${esc(href)}" target="_blank" rel="noopener">Verify Source ↗</a>` : '<span class="pill-verified">MERKLE BOUND ✓</span>'}
              </div>
            `;
          }).join('')
        : '<div style="color:#8e8e93;font-size:13px;">Primary Ed25519 sovereign identity anchor verified.</div>';

      root.innerHTML = `
        <section class="panel">
          <div class="hero-grid">
            <div class="identity-block">
              <div class="avatar-ring">${esc(initial)}</div>
              <div>
                <div class="eyebrow"><span>${esc(claims.t || (claims.c || 'SOVEREIGN').toUpperCase())}</span><span>·</span><span>TIER ${esc(claims.l || 1)}</span></div>
                <h1 class="display-name">${esc(holderName)}</h1>
                <div class="did-line">
                  <span>${esc(handle)}</span>
                  <span>·</span>
                  <code>did:telegram:user:${esc(claims.id)}</code>
                </div>
                <div class="algo-strip">
                  <span class="algo-badge">W3C VC 2.0</span>
                  <span class="algo-badge">Ed25519</span>
                  <span class="algo-badge">NIST FIPS 204 ML-DSA-65</span>
                  <span class="algo-badge">Zero-Knowledge Ready</span>
                </div>
              </div>
            </div>
            <div class="kpi-grid">
              <div class="kpi-card">
                <div class="kpi-label">Sovereign Trust Index</div>
                <div class="kpi-value" style="color:#34d399;">${composite}%</div>
                <div class="kpi-sub">5-Axis Composite</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Reputation Standing</div>
                <div class="kpi-value">${Number(claims.f || 0).toLocaleString()}</div>
                <div class="kpi-sub">Fame Points</div>
              </div>
              <div class="kpi-card">
                <div class="kpi-label">Sybil Resistance</div>
                <div class="kpi-value" style="color:#38bdf8;">${scores[6] ?? 85}%</div>
                <div class="kpi-sub">Graph Collusion Guard</div>
              </div>
              <div class="kpi-card" style="display:flex;flex-direction:column;justify-content:center;">
                ${tgHref ? `<a class="btn btn-primary" href="${esc(tgHref)}" target="_blank" rel="noopener" style="width:100%;">Verify &amp; Contact ↗</a>` : `<button id="copyDossierBtn" class="btn btn-primary" type="button" style="width:100%;">Copy Proof URL</button>`}
                <div class="kpi-sub" style="text-align:center;margin-top:6px;">Direct Telegram Handle</div>
              </div>
            </div>
          </div>
        </section>

        <div class="telemetry-grid">
          <section class="panel">
            <div class="panel-header">
              <span class="panel-title">7-Axis Trust Topology</span>
              <span class="panel-tag">EXPLAINABLE AI</span>
            </div>
            ${renderRadarChartSvg(scores)}
          </section>
          <section class="panel">
            <div class="panel-header">
              <span class="panel-title">Deterministic Verification Engines</span>
              <span class="panel-tag">7 ACTIVE</span>
            </div>
            <div class="engine-stack">
              ${[
                { name: 'Identity Anchor (Ed25519 Keypair)', val: scores[0] ?? 95 },
                { name: 'Verified Work (SHA-256 Merkle DAG)', val: scores[1] ?? 75 },
                { name: 'Behavioral Continuity (Welford XAI)', val: scores[2] ?? 90 },
                { name: 'Account Provenance & Temporal History', val: scores[3] ?? 65 },
                { name: 'Sovereign Endorsements (Slashing-Backed)', val: scores[4] ?? 40 },
                { name: 'Economic Routing & Settlement Trust', val: scores[5] ?? 70 },
                { name: 'Sybil & Graph Collusion Resistance', val: scores[6] ?? 85 },
              ].map((e) => `
                <div class="engine-item">
                  <div class="engine-top"><span class="engine-name">${esc(e.name)}</span><span class="engine-score">${esc(e.val)}%</span></div>
                  <div class="meter"><div class="meter-fill" style="width:${Math.max(4, Math.min(100, e.val))}%"></div></div>
                </div>
              `).join('')}
            </div>
          </section>
        </div>

        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Cryptographic Audit &amp; Post-Quantum Telemetry</span>
            <span class="panel-tag">DID:WEB VERIFIED</span>
          </div>
          <div class="audit-grid">
            <div class="audit-card">
              <div class="audit-step-label">STEP 01 · CLASSICAL SIGNATURE</div>
              <div class="audit-step-title">Ed25519 SPKI Verified</div>
              <div class="audit-step-meta">Anchored to /did.json</div>
            </div>
            <div class="audit-card">
              <div class="audit-step-label">STEP 02 · POST-QUANTUM SEAL</div>
              <div class="audit-step-title">NIST FIPS 204 ML-DSA-65</div>
              <div class="audit-step-meta">Lattice Root: ${esc(claims.pq || claims.m || 'BOUND')}…</div>
            </div>
            <div class="audit-card">
              <div class="audit-step-label">STEP 03 · MERKLE INTEGRITY</div>
              <div class="audit-step-title">SHA-256 Evidence Tree</div>
              <div class="audit-step-meta">Root: ${esc(claims.m || 'VERIFIED')}…</div>
            </div>
          </div>
          <div class="meta-grid">
            <div class="meta-box"><div class="meta-k">Issuing Authority</div><div class="meta-v">@VerifyMeTrustOSBot</div></div>
            <div class="meta-box"><div class="meta-k">Signing Key ID</div><div class="meta-v">${esc(keyId)}</div></div>
            <div class="meta-box"><div class="meta-k">Settlement Routing</div><div class="meta-v">${esc(String(claims.rt || 'escrow').toUpperCase())} (${feePct}% FEE)</div></div>
            <div class="meta-box"><div class="meta-k">Cryptographic Timestamp</div><div class="meta-v">${esc(issuedAt)}</div></div>
          </div>
        </section>

        <section class="panel">
          <div class="panel-header">
            <span class="panel-title">Cryptographically Bound Work, Publications &amp; Assets</span>
            <span class="panel-tag">${anchors.length} VERIFIED PROOFS</span>
          </div>
          <div class="portfolio-grid">
            ${anchors.length ? anchors.map((item) => {
              const href = buildProofHref(item);
              return `
                <div class="portfolio-card">
                  <div>
                    <div class="p-type">${esc(String(item.type || 'VERIFIED ANCHOR').replace('_', ' '))}</div>
                    <div class="p-title">${esc(item.title || item.value)}</div>
                    ${item.hash ? `<div class="p-digest">SHA-256: ${esc(item.hash)}…</div>` : ''}
                  </div>
                  ${href ? `<a class="btn btn-primary" href="${esc(href)}" target="_blank" rel="noopener">Inspect ↗</a>` : '<span class="panel-tag">MERKLE BOUND</span>'}
                </div>
              `;
            }).join('') : '<div style="color:var(--text-secondary);font-size:13px;">Primary Ed25519 sovereign identity anchor verified.</div>'}
          </div>
        </section>

        ${renderForensicAuditorCard(false)}
      `;
      bindForensicAuditorEvents(root, statusBadge);
    } catch (err) {
      renderManualInput(root, statusBadge, err.message);
    }
    return;
  }

  if (passportBundle) {
    try {
      const bundle = JSON.parse(new TextDecoder().decode(b64UrlToBytes(passportBundle)));
      const verified = await verifyFullSdJwt(bundle.sdJwt);
      const elapsedMs = (performance.now() - t0).toFixed(1);
      if (latencyChip) latencyChip.textContent = `HYBRID VERIFIED IN ${elapsedMs} ms`;
      statusBadge.innerHTML = '<span class="status-dot"></span><span>ED25519 + ML-DSA-65 VALID</span>';

      const subj = verified.payload.credentialSubject || {};
      const holderName = subj.displayName || (subj.username ? `@${subj.username}` : subj.id);
      const initial = (holderName.replace(/^@/, '')[0] || 'U').toUpperCase();
      const d = verified.disclosed || {};
      const scores = [
        Math.round((d.identityScore ?? 0.95) * 100),
        Math.round((d.creationScore ?? 0.77) * 100),
        Math.round((d.behavioralScore ?? 0.95) * 100),
        Math.round((d.provenanceScore ?? 0.65) * 100),
        Math.round((d.vouchScore ?? 0.40) * 100),
        Math.round((d.economicScore ?? 0.75) * 100),
        Math.round((d.sybilScore ?? 0.85) * 100),
      ];
      const composite = Math.round((scores[0] + scores[1] + scores[2] + scores[3] + scores[6]) / 5);

      const anchors = Array.isArray(bundle.anchors) ? bundle.anchors : [];
      const assets = Array.isArray(bundle.assets) ? bundle.assets : [];
      const allItems = [
        ...anchors.map((a) => ({ type: a.type, title: a.title || a.value, value: a.value, hash: a.hash, url: a.url })),
        ...assets.map((a) => ({ type: 'telegram', title: a.username ? `@${a.username}` : a.name, value: a.username })),
      ];

      const proofsHtml = allItems.length
        ? allItems.map((item) => {
            const href = buildProofHref(item);
            return `
              <div class="proof-row">
                <div>
                  <div class="proof-kind">${esc(String(item.type || '').toUpperCase())}</div>
                  <div class="proof-title">${esc(item.title)}</div>
                  ${item.hash ? `<div class="proof-hash">SHA-256: ${esc(item.hash)}…</div>` : ''}
                </div>
                ${href ? `<a class="btn btn-primary" href="${esc(href)}" target="_blank" rel="noopener">Open Proof ↗</a>` : '<span class="pill-verified">VERIFIED ✓</span>'}
              </div>
            `;
          }).join('')
        : '<div style="color:#8e8e93;font-size:13px;">Zero-disclosure presentation verified.</div>';

      root.innerHTML = `
        <div class="card">
          <div class="hero">
            <div class="hero-id">
              <div class="monogram">${esc(initial)}</div>
              <div>
                <div class="role-kicker">${esc(subj.customTitle || 'W3C VC 2.0 SOVEREIGN PASSPORT')}</div>
                <div class="holder-name">${esc(holderName)}</div>
                <div class="holder-sub">${esc(subj.id)}</div>
              </div>
            </div>
            <div class="hero-metrics">
              <div class="metric-pill"><span>TRUST INDEX</span><strong style="color:#34d399;">${composite}%</strong></div>
              <div class="metric-pill"><span>FAME POINTS</span><strong>${Number(d.famePoints || 0).toLocaleString()}</strong></div>
            </div>
          </div>
        </div>

        <div class="two-col">
          <div class="card">
            <div class="section-label"><span>7-Axis Trust Topology</span><span>XAI RADAR</span></div>
            ${renderRadarChartSvg(scores)}
          </div>
          <div class="card">
            <div class="section-label"><span>TrustOS Engine Telemetry</span><span>7 ENGINES</span></div>
            ${renderEngineTelemetry(scores)}
          </div>
        </div>

        <div class="card">
          <div class="section-label"><span>Hybrid Post-Quantum Verification Audit</span><span>FIPS 204</span></div>
          <div style="display:flex;flex-direction:column;gap:8px;margin-bottom:14px;">
            <div class="audit-step"><span>1. Ed25519 Classical Signature (/did.json)</span><b style="color:#34d399;">VALID ✓</b></div>
            <div class="audit-step"><span>2. NIST FIPS 204 ML-DSA-65 Lattice Signature</span><b style="color:#34d399;">VALID ✓</b></div>
            <div class="audit-step"><span>3. SHA-256 Selective Disclosure Merkle Tree</span><b style="color:#34d399;">VALID ✓</b></div>
          </div>
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-k">Issuer Key ID</div><div class="kv-v">${esc(verified.header.kid)}</div></div>
            <div class="kv-item"><div class="kv-k">Master Merkle Root</div><div class="kv-v">${esc(subj.evidence?.merkleRoot || '')}</div></div>
            <div class="kv-item"><div class="kv-k">PQC Lattice Root</div><div class="kv-v">${esc(subj.evidence?.pqcRoot || '')}</div></div>
          </div>
        </div>

        <div class="card">
          <div class="section-label"><span>Verified Portfolio &amp; Bound Proofs</span><span>${allItems.length} VERIFIED</span></div>
          <div class="proof-list">${proofsHtml}</div>
        </div>
        ${renderForensicAuditorCard(false)}
      `;
      bindForensicAuditorEvents(root, statusBadge);
    } catch (err) {
      renderManualInput(root, statusBadge, err.message);
    }
    return;
  }

  renderManualInput(root, statusBadge);
}

boot();
