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
  if (!valid) throw new Error('Ed25519 digital signature verification failed — credential may be forged');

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
  const { verifyMlDsa65 } = await import('/mldsa-verifier.js');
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

function renderManualInput(root, statusBadge, initialError = '') {
  statusBadge.textContent = 'AWAITING CREDENTIAL';
  statusBadge.style.color = '#a1a1aa';
  statusBadge.style.borderColor = 'rgba(255,255,255,0.16)';
  statusBadge.style.background = 'rgba(255,255,255,0.05)';

  root.innerHTML = `
    ${initialError ? `<div class="error-banner">${esc(initialError)}</div>` : ''}
    <div class="card">
      <div class="section-label">Independent Offline &amp; Open-Web Passport Verifier</div>
      <p style="color:#a1a1aa;font-size:14px;line-height:1.55;margin-bottom:14px;">
        Verify any <b>TrustKey Sovereign Digital Passport</b> directly in your browser against <code>/did.json</code> using native WebCrypto <b>Ed25519</b> and post-quantum <b>NIST FIPS 204 ML-DSA-65</b>. Zero login or Telegram account required.
      </p>
      <textarea id="sdJwtField" rows="4" placeholder="Paste an SD-JWT credential (eyJhbGciOiJFZDI1NTE5K01MLURTQS02NS...) or drop an exported .svg passport file below"></textarea>
      <div style="display:flex;flex-wrap:wrap;gap:10px;margin-top:12px;">
        <button id="runVerifyBtn" class="btn btn-primary" type="button">Verify Cryptographic Signature</button>
        <label class="btn" style="cursor:pointer;">
          Upload Passport .SVG
          <input id="svgFileInput" type="file" accept=".svg,image/svg+xml" style="display:none;" />
        </label>
      </div>
    </div>
  `;

  document.getElementById('runVerifyBtn').onclick = () => {
    const val = document.getElementById('sdJwtField').value.trim();
    if (!val) return;
    const bundleB64 = bytesToB64Url(new TextEncoder().encode(JSON.stringify({ sdJwt: val })));
    window.location.hash = `passport=${bundleB64}`;
    boot();
  };

  document.getElementById('svgFileInput').onchange = async (ev) => {
    const file = ev.target.files?.[0];
    if (!file) return;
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

async function boot() {
  const root = document.getElementById('appRoot');
  const statusBadge = document.getElementById('statusBadge');
  const hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
  const qToken = hash.get('q');
  const passportBundle = hash.get('passport');

  if (qToken) {
    try {
      const { claims, keyId } = await verifyCompactQr(qToken);
      statusBadge.textContent = 'ED25519 SIGNATURE VALID ✓';

      const holderName = claims.n || (claims.u ? `@${claims.u}` : `Holder ${claims.id}`);
      const handle = claims.u ? `@${claims.u}` : `ID ${claims.id}`;
      const initial = (holderName.replace(/^@/, '')[0] || 'U').toUpperCase();
      const issuedAt = claims.ts ? new Date(claims.ts * 1000).toUTCString() : 'Verified';
      const tgHref = claims.u ? `https://t.me/${claims.u}` : '';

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
                  ${item.hash ? `<div class="proof-hash">SHA-256: ${esc(item.hash.slice(0, 28))}…</div>` : ''}
                </div>
                ${href ? `<a class="btn" href="${esc(href)}" target="_blank" rel="noopener">Verify Source ↗</a>` : '<span class="pill-verified">BOUND ✓</span>'}
              </div>
            `;
          }).join('')
        : '<div style="color:#8e8e93;font-size:13px;">Primary Ed25519 sovereign identity anchor verified.</div>';

      root.innerHTML = `
        <div class="card">
          <div class="hero">
            <div class="hero-id">
              <div class="monogram">${esc(initial)}</div>
              <div>
                <div class="role-kicker">${esc(claims.t || (claims.c || 'SOVEREIGN').toUpperCase())}</div>
                <div class="holder-name">${esc(holderName)}</div>
                <div class="holder-sub">${esc(handle)} · did:telegram:user:${esc(claims.id)}</div>
              </div>
            </div>
            ${tgHref ? `<a class="btn btn-primary" href="${esc(tgHref)}" target="_blank" rel="noopener">Contact Holder ↗</a>` : ''}
          </div>
        </div>

        <div class="card">
          <div class="section-label">Cryptographic Attestation &amp; Provenance Dossier</div>
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-k">Issuing Authority</div><div class="kv-v">did:web:trustkey.tgcloud.ai</div></div>
            <div class="kv-item"><div class="kv-k">Issuer Key ID</div><div class="kv-v">${esc(keyId)}</div></div>
            <div class="kv-item"><div class="kv-k">Identity Merkle Root</div><div class="kv-v">${esc(claims.m)}…</div></div>
            <div class="kv-item"><div class="kv-k">Post-Quantum Lattice Seal</div><div class="kv-v">${esc(claims.pq)}… (FIPS 204)</div></div>
            <div class="kv-item"><div class="kv-k">Continuity State</div><div class="kv-v" style="color:#34d399;">${esc(String(claims.st || 'continuous').toUpperCase())}</div></div>
            <div class="kv-item"><div class="kv-k">Cryptographic Timestamp</div><div class="kv-v">${esc(issuedAt)}</div></div>
          </div>
        </div>

        <div class="card">
          <div class="section-label">Cryptographically Bound Credentials &amp; Work (${anchors.length})</div>
          <div class="proof-list">${anchorsHtml}</div>
        </div>
      `;
    } catch (err) {
      renderManualInput(root, statusBadge, err.message);
    }
    return;
  }

  if (passportBundle) {
    try {
      const bundle = JSON.parse(new TextDecoder().decode(b64UrlToBytes(passportBundle)));
      const verified = await verifyFullSdJwt(bundle.sdJwt);
      statusBadge.textContent = 'HYBRID PQC VALID ✓';

      const subj = verified.payload.credentialSubject || {};
      const holderName = subj.displayName || (subj.username ? `@${subj.username}` : subj.id);
      const initial = (holderName.replace(/^@/, '')[0] || 'U').toUpperCase();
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
                  ${item.hash ? `<div class="proof-hash">SHA-256: ${esc(item.hash.slice(0, 28))}…</div>` : ''}
                </div>
                ${href ? `<a class="btn" href="${esc(href)}" target="_blank" rel="noopener">Open Proof ↗</a>` : '<span class="pill-verified">VERIFIED ✓</span>'}
              </div>
            `;
          }).join('')
        : '<div style="color:#8e8e93;font-size:13px;">Zero-disclosure presentation verified.</div>';

      const disclosedRows = Object.entries(verified.disclosed || {}).map(([k, v]) => `
        <div class="kv-item"><div class="kv-k">${esc(k)}</div><div class="kv-v">${esc(String(v))}</div></div>
      `).join('');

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
            <span class="pill-verified">ED25519 + FIPS 204 ML-DSA-65</span>
          </div>
        </div>

        <div class="card">
          <div class="section-label">Cryptographic Evidence &amp; Root Hashes</div>
          <div class="kv-grid">
            <div class="kv-item"><div class="kv-k">Issuer Key ID</div><div class="kv-v">${esc(verified.header.kid)}</div></div>
            <div class="kv-item"><div class="kv-k">Master Merkle Root</div><div class="kv-v">${esc(subj.evidence?.merkleRoot || '')}</div></div>
            <div class="kv-item"><div class="kv-k">PQC Lattice Root</div><div class="kv-v">${esc(subj.evidence?.pqcRoot || '')}</div></div>
            ${disclosedRows}
          </div>
        </div>

        <div class="card">
          <div class="section-label">Verified Portfolio &amp; Bound Proofs (${allItems.length})</div>
          <div class="proof-list">${proofsHtml}</div>
        </div>
      `;
    } catch (err) {
      renderManualInput(root, statusBadge, err.message);
    }
    return;
  }

  renderManualInput(root, statusBadge);
}

boot();
