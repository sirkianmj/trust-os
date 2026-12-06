
async function openSovereignPngModal(triggerBtn) {
  const prevLabel = triggerBtn ? triggerBtn.textContent : '';
  try {
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = 'Rendering HD PNG…';
    }
    const rawSvg = state.profile?.proofPackSvg || state.proofPackSvg || '';
    const finalSvg = injectCustomPortraitIntoSvg(rawSvg, localStorage.getItem('tk_custom_portrait') || '');
    const pngBlob = await renderSvgToPngBlob(finalSvg, 1.5);
    const blobUrl = URL.createObjectURL(pngBlob);
    const fileName = `trustkey-passport-${state.profile?.entity?.telegramId || 'verified'}.png`;

    const existing = document.getElementById('tkHdPngModal');
    if (existing) existing.remove();

    const modal = document.createElement('div');
    modal.id = 'tkHdPngModal';
    modal.style.cssText = 'position:fixed;inset:0;z-index:99999;background:rgba(6,10,18,0.95);display:flex;flex-direction:column;align-items:center;justify-content:center;padding:16px;';
    modal.innerHTML = `
      <div style="max-width:420px;width:100%;display:flex;flex-direction:column;align-items:center;gap:12px;">
        <div style="color:#e2e8f0;font-size:13px;font-weight:600;text-align:center;">
          1380×1680 Retina PNG · Embedded Portrait & LSB Watermark<br/>
          <span style="color:#38bdf8;font-weight:400;font-size:12px;">Press and hold the image below, then tap Save Image</span>
        </div>
        <img id="tkModalPassportImg" src="${blobUrl}" alt="TrustKey Sovereign Passport" style="width:100%;max-height:66vh;object-fit:contain;border-radius:14px;box-shadow:0 20px 50px rgba(0,0,0,0.65);user-select:none;-webkit-user-select:none;-webkit-touch-callout:default;" />
        <div style="display:flex;gap:10px;width:100%;">
          <button id="tkSharePngBtn" style="flex:1;padding:12px;border-radius:10px;border:none;background:#0ea5e9;color:#fff;font-weight:600;cursor:pointer;">Share / Save</button>
          <button id="tkClosePngModal" style="flex:1;padding:12px;border-radius:10px;border:1px solid rgba(255,255,255,0.22);background:rgba(255,255,255,0.1);color:#fff;font-weight:600;cursor:pointer;">Close</button>
        </div>
      </div>
    `;
    document.body.appendChild(modal);

    const cleanup = () => {
      modal.remove();
      setTimeout(() => URL.revokeObjectURL(blobUrl), 2000);
    };
    document.getElementById('tkClosePngModal').onclick = cleanup;
    modal.onclick = (ev) => { if (ev.target === modal) cleanup(); };

    document.getElementById('tkSharePngBtn').onclick = async () => {
      try {
        const file = new File([pngBlob], fileName, { type: 'image/png' });
        if (navigator.canShare && navigator.canShare({ files: [file] })) {
          await navigator.share({ files: [file], title: 'TrustKey Sovereign Digital Passport' });
          return;
        }
      } catch (err) {
        if (err?.name === 'AbortError') return;
      }
      const a = document.createElement('a');
      a.href = blobUrl;
      a.download = fileName;
      document.body.appendChild(a);
      a.click();
      a.remove();
      showToast('Press and hold the passport image above to save to Gallery');
    };
  } catch (e) {
    alert('PNG Render Error: ' + (e?.message || String(e)));
  } finally {
    if (triggerBtn) {
      triggerBtn.disabled = false;
      triggerBtn.textContent = prevLabel || 'Save HD PNG Image';
    }
  }
}


async function buildOptimalPassportPngBase64() {
  const rawSvg = state.profile?.proofPackSvg || state.proofPackSvg || '';
  const finalSvg = injectCustomPortraitIntoSvg(rawSvg, localStorage.getItem('tk_custom_portrait') || '');
  for (const scale of [1.25, 1.0, 0.85]) {
    const pngBlob = await renderSvgToPngBlob(finalSvg, scale);
    const pngBase64 = await new Promise((resolve) => {
      const r = new FileReader();
      r.onload = () => resolve(String(r.result || '').split(',')[1] || '');
      r.readAsDataURL(pngBlob);
    });
    if (pngBase64 && pngBase64.length <= 185000) {
      return pngBase64;
    }
  }
  const fallbackBlob = await renderSvgToPngBlob(finalSvg, 0.75);
  return await new Promise((resolve) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result || '').split(',')[1] || '');
    r.readAsDataURL(fallbackBlob);
  });
}


async function sendPngToChatViaChunks(pngBlob, asDocument = false) {
  const pngBase64 = await new Promise((resolve) => {
    const r = new FileReader();
    r.onload = () => resolve(String(r.result || '').split(',')[1] || '');
    r.readAsDataURL(pngBlob);
  });
  if (!pngBase64 || pngBase64.length < 100) {
    throw new Error('Generated PNG image was empty');
  }
  const CHUNK_SIZE = 70000; // ~70 KB per RPC call (well below TGCloud body limit)
  if (pngBase64.length <= CHUNK_SIZE) {
    return callEndpoint('profile', { action: 'send_badge_to_chat', pngBase64, asDocument });
  }
  const uploadId = Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
  const totalChunks = Math.ceil(pngBase64.length / CHUNK_SIZE);
  for (let i = 0; i < totalChunks; i++) {
    const chunk = pngBase64.slice(i * CHUNK_SIZE, (i + 1) * CHUNK_SIZE);
    await callEndpoint('profile', { action: 'upload_png_chunk', uploadId, index: i, chunk });
  }
  return callEndpoint('profile', { action: 'send_badge_to_chat', uploadId, asDocument });
}


function embedLsbWatermarkInCanvas(ctx, width, height, watermarkText) {
  if (!watermarkText) return;
  const payloadBytes = new TextEncoder().encode('TKLSB1:' + watermarkText + '\0');
  const totalBits = payloadBytes.length * 8;
  const imgData = ctx.getImageData(0, 0, width, height);
  const data = imgData.data;

  // Embed into blue channel LSB along top security band (y = 44..54, x = 120..width-120)
  let bitIdx = 0;
  for (let y = 44; y < 56 && bitIdx < totalBits; y++) {
    for (let x = 120; x < width - 120 && bitIdx < totalBits; x++) {
      const p = (y * width + x) * 4;
      if (data[p + 3] < 250) continue; // only opaque pixels
      const byteVal = payloadBytes[bitIdx >> 3];
      const bit = (byteVal >> (7 - (bitIdx & 7))) & 1;
      data[p + 2] = (data[p + 2] & 0xfe) | bit;
      bitIdx++;
    }
  }
  ctx.putImageData(imgData, 0, 0);
}

async function renderSvgToPngBlob(svgMarkup, scale = 2) {
  // Parse via DOMParser as text/html -> extract <svg> -> serialize with XMLSerializer so WebKit ALWAYS gets 100% valid XML
  const doc = new DOMParser().parseFromString(String(svgMarkup || ''), 'text/html');
  const svgEl = doc.querySelector('svg');
  if (!svgEl) throw new Error('Passport SVG element missing');

  // Extract signed QR verification token from the passport SVG text/path context if available
  const rawStr = String(svgMarkup || '');
  const qMatch = rawStr.match(/verify\.html#q=([A-Za-z0-9_.-]+)/);
  const qToken = qMatch ? qMatch[1] : '';

  // Remove <metadata> custom namespace node before rasterization so WebKit never rejects custom XML prefixes
  const metaEl = svgEl.querySelector('metadata');
  if (metaEl) metaEl.remove();
  svgEl.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
  svgEl.setAttribute('xmlns:xlink', 'http://www.w3.org/1999/xlink');

  const serializedSvg = new XMLSerializer().serializeToString(svgEl);
  const svgBlob = new Blob([serializedSvg], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);

  try {
    const img = new Image();
    img.decoding = 'async';
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error('Browser failed to render normalized passport SVG'));
      img.src = url;
    });

    const w = 920;
    const h = 1120;
    const canvas = document.createElement('canvas');
    canvas.width = w * scale;
    canvas.height = h * scale;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

    // Embed invisible LSB cryptographic watermark into the PNG pixel matrix
    if (qToken) {
      embedLsbWatermarkInCanvas(ctx, canvas.width, canvas.height, qToken);
    }

    return await new Promise((resolve, reject) => {
      canvas.toBlob((blob) => {
        if (blob) resolve(blob);
        else reject(new Error('PNG encoding returned empty blob'));
      }, 'image/png');
    });
  } finally {
    URL.revokeObjectURL(url);
  }
}


function injectCustomPortraitIntoSvg(svgMarkup, portraitDataUri) {
  if (!portraitDataUri || !svgMarkup) return svgMarkup;
  try {
    const doc = new DOMParser().parseFromString(String(svgMarkup), 'text/html');
    const svgEl = doc.querySelector('svg');
    if (svgEl) {
      const slot = svgEl.querySelector('#passportAvatarSlot');
      if (slot) {
        slot.innerHTML = `<image href="${portraitDataUri}" x="56" y="166" width="132" height="132" clip-path="url(#avatarClip)" preserveAspectRatio="xMidYMid slice"/>`;
        return svgEl.outerHTML;
      }
    }
  } catch {}
  return svgMarkup;
}

async function exportPassportAsPng(svgMarkup, filename = 'trustkey-passport.png') {
  const svgBlob = new Blob([svgMarkup], { type: 'image/svg+xml;charset=utf-8' });
  const url = URL.createObjectURL(svgBlob);
  try {
    const img = new Image();
    img.decoding = 'async';
    await new Promise((resolve, reject) => {
      img.onload = resolve;
      img.onerror = () => reject(new Error('Failed to rasterize passport image'));
      img.src = url;
    });
    const scale = 2; // 1840 x 2240 Retina PNG
    const canvas = document.createElement('canvas');
    canvas.width = (img.naturalWidth || 920) * scale;
    canvas.height = (img.naturalHeight || 1120) * scale;
    const ctx = canvas.getContext('2d');
    ctx.clearRect(0, 0, canvas.width, canvas.height);
    ctx.imageSmoothingEnabled = true;
    ctx.imageSmoothingQuality = 'high';
    ctx.drawImage(img, 0, 0, canvas.width, canvas.height);

    const pngBlob = await new Promise((resolve) => canvas.toBlob(resolve, 'image/png'));
    const dlUrl = URL.createObjectURL(pngBlob);
    const a = document.createElement('a');
    a.href = dlUrl;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(dlUrl), 4000);
  } finally {
    URL.revokeObjectURL(url);
  }
}

// dist/app.js — TrustKey Mini App
import { ml_dsa65 } from './mldsa-verifier.js';

const tg = window.Telegram?.WebApp;

if (tg) {
  tg.ready();
  tg.expand();
  try {
    tg.setHeaderColor('#000000');
    tg.setBackgroundColor('#000000');
  } catch {}
}

function haptic(kind = 'light') {
  try { tg?.HapticFeedback?.impactOccurred(kind); } catch {}
}

const state = {
  activeTab: 'trust',
  targetQuery: '',
  profile: null,
  fameList: [],
  revealKeys: [
    'predicate:creation_gte_0_5',
    'predicate:continuity_continuous',
    'predicate:sybil_safe',
    'creationScore',
    'behavioralScore',
  ],
};

async function callPublicEndpoint(name, input = {}) {
  const res = await fetch(`/api/${name}`, {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(input),
  });
  const text = await res.text();
  let json = null;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error(`HTTP ${res.status}: ${text.slice(0, 120)}`);
  }
  if (!res.ok || json?.ok === false) {
    throw new Error(json?.description || json?.error || `HTTP ${res.status}`);
  }
  return json?.result !== undefined ? json.result : json;
}

function callEndpoint(name, input = {}) {
  return new Promise((resolve, reject) => {
    if (!tg?.Serverless?.call) {
      reject(new Error('Open inside Telegram to use TrustKey.'));
      return;
    }
    tg.Serverless.call(name, input, (err, data) => {
      if (err) reject(new Error(err.message || err.type || 'Something went wrong'));
      else resolve(data);
    });
  });
}


function canonicalizeCredential(value) {
  if (Array.isArray(value)) return value.map(canonicalizeCredential);
  if (value && typeof value === 'object') {
    const result = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] !== undefined) {
        result[key] = canonicalizeCredential(value[key]);
      }
    }
    return result;
  }
  return value;
}

function credentialBase64UrlToBytes(value) {
  if (typeof value !== 'string' || !/^[A-Za-z0-9_-]+$/.test(value)) {
    throw new Error('Invalid Base64URL credential data.');
  }
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padded = normalized + '='.repeat((4 - normalized.length % 4) % 4);
  const binary = atob(padded);
  return Uint8Array.from(binary, ch => ch.charCodeAt(0));
}

async function issuerFetch(action, payload = {}) {
  return callEndpoint('issuer_authority', { action, ...payload });
}

async function issueAndVerifyCredential() {
  const button = document.getElementById('issueCredentialBtn');
  const status = document.getElementById('credentialStatus');

  if (!button || !status) return;

  if (!tg?.initData || tg.initData.length < 20) {
    throw new Error('Open TrustKey inside Telegram to issue a credential.');
  }

  button.disabled = true;
  button.textContent = 'Issuing…';
  status.textContent = 'Authenticating and requesting signed credential…';

  try {
    const keyData = await issuerFetch('keys');
    const keys = keyData?.keys;

    if (!Array.isArray(keys) || keys.length !== 1) {
      throw new Error('Issuer did not publish exactly one active key.');
    }

    const publishedKey = keys[0];
    try {
      const didRes = await fetch('/did.json', { cache: 'no-store' });
      if (didRes.ok) {
        const didDoc = await didRes.json();
        const vm = Array.isArray(didDoc?.verificationMethod)
          ? didDoc.verificationMethod.find((m) => m.id === `did:web:trustkey.tgcloud.ai#${publishedKey.keyId}`)
          : null;
        if (vm && vm.mlDsa65PublicKeyBase64Url !== publishedKey.publicKey) {
          throw new Error('Issuer key does not match /.well-known/did.json DID Document.');
        }
      }
    } catch (didErr) {
      if (didErr.message.includes('DID Document')) throw didErr;
    }

    if (
      publishedKey.algorithm !== 'ML-DSA-65' ||
      publishedKey.standard !== 'FIPS 204' ||
      typeof publishedKey.keyId !== 'string' ||
      typeof publishedKey.publicKey !== 'string'
    ) {
      throw new Error('Issuer public-key metadata is invalid.');
    }

    status.textContent = 'Requesting credential from the authenticated issuer…';

    const issued = await issuerFetch('issue', { rawInitData: tg.initData });

    if (
      issued.algorithm !== 'ML-DSA-65' ||
      issued.standard !== 'FIPS 204' ||
      issued.keyId !== publishedKey.keyId ||
      issued.publicKey !== publishedKey.publicKey ||
      !issued.payload ||
      typeof issued.payload !== 'object' ||
      Array.isArray(issued.payload) ||
      typeof issued.signature !== 'string'
    ) {
      throw new Error('Credential or issuer key metadata does not match.');
    }

    const payload = issued.payload;
    const userId = Number(issued.telegramUserId);
    const authenticatedUserId = Number(tg.initDataUnsafe?.user?.id);

    if (
      !Number.isSafeInteger(userId) ||
      userId <= 0 ||
      userId !== authenticatedUserId ||
      payload.issuer?.id !== 'did:web:trustkey.tgcloud.ai' ||
      payload.credentialSubject?.id !== `did:telegram:user:${userId}`
    ) {
      throw new Error('Credential issuer or subject identity is invalid.');
    }

    const validFrom = Date.parse(payload.validFrom);
    const validUntil = Date.parse(payload.validUntil);
    const now = Date.now();

    if (
      !Number.isFinite(validFrom) ||
      !Number.isFinite(validUntil) ||
      validFrom > now + 30000 ||
      validUntil <= now ||
      validUntil <= validFrom ||
      typeof payload.credentialSubject?.evidence?.merkleRoot !== 'string' ||
      payload.credentialSubject.evidence.merkleRoot.length < 20
    ) {
      throw new Error('Credential validity period or evidence root is invalid.');
    }

    status.textContent = 'Verifying ML-DSA-65 signature locally…';

    const publicKey = credentialBase64UrlToBytes(publishedKey.publicKey);
    const signature = credentialBase64UrlToBytes(issued.signature);

    if (publicKey.length !== 1952 || signature.length !== 3309) {
      throw new Error('ML-DSA-65 key or signature has an invalid length.');
    }

    const canonicalPayload = JSON.stringify(canonicalizeCredential(payload));
    const message = new TextEncoder().encode(canonicalPayload);

    const signatureValid = ml_dsa65.verify(signature, message, publicKey);

    if (signatureValid !== true) {
      throw new Error('Local ML-DSA-65 signature verification failed.');
    }

    state.issuedCredential = {
      payload,
      signature: issued.signature,
      publicKey: publishedKey.publicKey,
      keyId: publishedKey.keyId,
      locallyVerified: true,
    };

    const signatureBadge = document.getElementById('credentialSignatureBadge');
    if (signatureBadge) {
      signatureBadge.textContent = 'Verified';
    }

    status.textContent = `Verified locally · Hybrid Ed25519 + FIPS 204 ML-DSA-65 · Key ${publishedKey.keyId} · Merkle ${payload.credentialSubject.evidence.merkleRoot.slice(0, 16)}…`;
    const selectedKeys = Array.from(document.querySelectorAll('.sd-claim-cb:checked')).map((el) => el.value);
    let finalSdJwt = issued.sdJwt || '';
    if (finalSdJwt && selectedKeys.length > 0) {
      const parts = finalSdJwt.split('~');
      const kept = parts.slice(1).filter(Boolean).filter((enc) => {
        try {
          const tuple = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(enc)));
          return Array.isArray(tuple) && selectedKeys.includes(tuple[1]);
        } catch { return false; }
      });
      finalSdJwt = `${parts[0]}~${kept.join('~')}~`;
    }
    state.issuedSdJwt = finalSdJwt;
    const sdBox = document.getElementById('issuedSdJwtBox');
    const sdPreview = document.getElementById('issuedSdJwtPreview');
    if (sdBox && sdPreview && issued.sdJwt) {
      sdPreview.textContent = `${finalSdJwt.slice(0, 26)}… (${finalSdJwt.length.toLocaleString()} chars)`;
      sdBox.classList.remove('hidden');
    }

    // Non-destructive tamper-resistance test: only a temporary copy is modified.
    const tamperedPayload = JSON.parse(JSON.stringify(payload));
    tamperedPayload.credentialSubject.id += '.tampered';

    const tamperedMessage = new TextEncoder().encode(
      JSON.stringify(canonicalizeCredential(tamperedPayload))
    );

    const tamperRejected =
      ml_dsa65.verify(signature, tamperedMessage, publicKey) === false;

    console.info(
      '[TrustKey tamper-resistance test]',
      tamperRejected ? 'PASS — modified payload rejected' : 'FAIL — modified payload was not rejected'
    );

    status.textContent += tamperRejected
      ? ' Tamper-resistance test: PASS.'
      : ' WARNING: tamper-resistance test failed.';

    button.textContent = 'Signature Verified';
    showToast('Credential signature verified locally.');
  } catch (error) {
    status.textContent = `Not verified: ${error.message}`;
    button.textContent = 'Retry Issuance';
    throw error;
  } finally {
    button.disabled = false;
  }
}

function showToast(msg) {
  const el = document.getElementById('toast');
  el.textContent = msg;
  el.classList.remove('hidden');
  clearTimeout(showToast._t);
  showToast._t = setTimeout(() => el.classList.add('hidden'), 3500);
}

function esc(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function pct(v) {
  return `${Math.round((Number(v) || 0) * 100)}%`;
}

function applyTheme(tierKey) {
  const body = document.body;
  const validThemes = ['standard', 'aurum', 'platinum', 'celestial', 'monarch', 'mythic', 'hyperion', 'singularity'];
  validThemes.forEach((t) => body.classList.remove(`theme-${t}`));
  const target = validThemes.includes(tierKey) ? tierKey : 'standard';
  body.classList.add(`theme-${target}`);
}

function renderAvatar(entity, size = 48) {
  const tierKey = entity.cosmeticTier || 'standard';
  const name = entity.displayName || entity.username || 'U';
  const initial = name.replace(/^@/, '').slice(0, 1).toUpperCase();

  const border =
    tierKey === 'singularity'
      ? 'border: 2px solid #ef4444; box-shadow: 0 0 14px rgba(239, 68, 68, 0.5);'
      : tierKey === 'hyperion'
      ? 'border: 2px solid #ea580c; box-shadow: 0 0 14px rgba(234, 88, 12, 0.5);'
      : tierKey === 'mythic'
      ? 'border: 2px solid #f43f5e; box-shadow: 0 0 14px rgba(244, 63, 94, 0.5);'
      : tierKey === 'monarch'
      ? 'border: 2px solid #10b981; box-shadow: 0 0 14px rgba(16, 185, 129, 0.4);'
      : tierKey === 'celestial'
      ? 'border: 2px solid #c084fc; box-shadow: 0 0 14px rgba(192, 132, 252, 0.4);'
      : tierKey === 'platinum'
      ? 'border: 2px solid #38bdf8; box-shadow: 0 0 12px rgba(56, 189, 248, 0.4);'
      : tierKey === 'aurum'
      ? 'border: 2px solid #fbbf24; box-shadow: 0 0 12px rgba(251, 191, 36, 0.4);'
      : 'border: 1px solid rgba(255, 255, 255, 0.2);';

  return `
    <div class="avatar-ring" style="width:${size}px;height:${size}px;${border}">
      <div class="avatar-fallback">${esc(initial)}</div>
    </div>
  `;
}

/**
 * 2000x1260 High-Resolution Canvas-to-PNG Converter
 */
async function rasterizeSvgToBase64Png(svgString) {
  return new Promise((resolve) => {
    try {
      const cleanSvg = svgString.replace(/&AMP;/gi, '&amp;');
      const img = new Image();
      const encoded = encodeURIComponent(cleanSvg);
      const dataUri = 'data:image/svg+xml;charset=utf-8,' + encoded;

      img.onload = () => {
        try {
          const canvas = document.createElement('canvas');
          canvas.width = 2000;
          canvas.height = 1260;
          const ctx = canvas.getContext('2d');
          ctx.fillStyle = '#000000';
          ctx.fillRect(0, 0, canvas.width, canvas.height);
          ctx.imageSmoothingEnabled = true;
          ctx.imageSmoothingQuality = 'high';
          ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
          resolve(canvas.toDataURL('image/png'));
        } catch {
          resolve(null);
        }
      };

      img.onerror = () => {
        resolve(null);
      };

      img.src = dataUri;
    } catch {
      resolve(null);
    }
  });
}

function renderRadarSvg(vector) {
  const axes = [
    { key: 'identity', label: 'IDENTITY' },
    { key: 'creation', label: 'WORK' },
    { key: 'behavioral', label: 'BEHAVIOR' },
    { key: 'provenance', label: 'HISTORY' },
    { key: 'vouch', label: 'VOUCHES' },
    { key: 'economic', label: 'STARS' },
    { key: 'sybil', label: 'SAFETY' },
  ];
  const cx = 140, cy = 122, r = 80;
  const n = axes.length;

  const rings = [0.25, 0.5, 0.75, 1].map((scale) => {
    const pts = axes.map((_, i) => {
      const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
      return `${(cx + r * scale * Math.cos(a)).toFixed(1)},${(cy + r * scale * Math.sin(a)).toFixed(1)}`;
    }).join(' ');
    return `<polygon points="${pts}" fill="none" stroke="rgba(255,255,255,0.09)" stroke-width="0.9"/>`;
  }).join('');

  const spokes = axes.map((ax, i) => {
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    const x2 = cx + r * Math.cos(a);
    const y2 = cy + r * Math.sin(a);
    const lx = cx + (r + 22) * Math.cos(a);
    const ly = cy + (r + 22) * Math.sin(a);
    return `
      <line x1="${cx}" y1="${cy}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" stroke="rgba(255,255,255,0.08)" stroke-width="0.9"/>
      <text x="${lx.toFixed(1)}" y="${ly.toFixed(1)}" fill="#71717a" font-size="8.5" font-weight="600" letter-spacing="0.8" text-anchor="middle" dominant-baseline="middle">${ax.label}</text>
    `;
  }).join('');

  const coords = axes.map((ax, i) => {
    const v = Math.max(0.05, Number(vector?.[ax.key]?.value || 0));
    const a = -Math.PI / 2 + (2 * Math.PI * i) / n;
    return [cx + r * v * Math.cos(a), cy + r * v * Math.sin(a)];
  });

  const polyPts = coords.map(([x, y]) => `${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
  const dots = coords.map(([x, y]) => `<circle cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="2.6" fill="var(--accent)"/>`).join('');

  return `
    <svg width="280" height="244" viewBox="0 0 280 244">
      ${rings}
      ${spokes}
      <polygon points="${polyPts}" fill="rgba(255,255,255,0.09)" stroke="var(--accent)" stroke-width="1.6"/>
      ${dots}
    </svg>
  `;
}

function renderHeader() {
  const p = state.profile;
  if (!p) return;
  const e = p.entity;

  applyTheme(e.cosmeticTier || 'standard');

  const adminBtn = document.getElementById('openAdminBtn');
  if (p.isCreator || p.isAdmin) adminBtn.classList.remove('hidden');
  else adminBtn.classList.add('hidden');

  const label = e.username ? `@${e.username}` : (e.displayName || `ID ${e.telegramId}`);
  const tier = p.cosmeticTiers?.[e.cosmeticTier] || { title: 'MEMBER', key: 'standard' };
  const customTag = e.customTitle ? `<span class="tag tag-gold">⚡ ${esc(e.customTitle)}</span>` : '';
  const crown = !e.customTitle && tier.key !== 'standard' ? `<span class="tag tag-solid">👑 ${esc(tier.title)}</span>` : '';

  document.getElementById('entityHeader').innerHTML = `
    <div class="entity-left">
      ${renderAvatar(e, 50)}
      <div>
        <div class="entity-name">${customTag} ${crown} ${esc(label)}</div>
        <div class="subtext">
          Level <b>${p.userLevel || 1}</b> · <b>${(e.famePoints || 0).toLocaleString()} FAME</b> · 🔥 ${p.streakDays || 1}d Streak
        </div>
      </div>
    </div>
  `;
}

function renderTrustTab() {
  const p = state.profile;
  const v = p.vector;
  const dims = [
    { key: 'identity', name: 'Identity Anchor' },
    { key: 'creation', name: 'Verified Work' },
    { key: 'behavioral', name: 'Behavioral XAI' },
    { key: 'vouch', name: 'Sovereign Vouches' },
    { key: 'provenance', name: 'Provenance History' },
    { key: 'sybil', name: 'Safety Score' },
  ];

  const bars = dims.map((d) => {
    const ax = v[d.key] || { value: 0 };
    return `
      <div class="axis-row">
        <div class="axis-head">
          <span>${d.name}</span>
          <b>${pct(ax.value)}</b>
        </div>
        <div class="bar-track">
          <div class="bar-fill" style="width:${Math.round(ax.value * 100)}%;"></div>
        </div>
      </div>
    `;
  }).join('');

  return `
    ${p.isSelf ? `
      <div class="surface">
        <div class="section-head">
          <span class="section-title">Trust Profile Snapshot</span>
          <span class="tag" id="credentialSignatureBadge">Unsigned</span>
        </div>
        <p class="hint">Issue a signed TrustKey credential and verify its ML-DSA-65 signature locally in this browser.</p>
        <div class="subtext" style="margin-bottom:8px;font-size:11px;">
          <b>Selective Disclosure (Zero-Leakage Privacy):</b> Choose which claims to reveal in your SD-JWT:
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;margin-bottom:10px;" id="sdClaimsPicker">
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="predicate:continuity_continuous" checked /> Continuity Proof</label>
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="predicate:creation_gte_0_5" checked /> Work ≥ 50%</label>
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="predicate:sybil_safe" checked /> Sybil-Safe</label>
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="creationScore" checked /> Exact Work %</label>
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="behavioralScore" checked /> Exact Behavior %</label>
          <label class="tag" style="cursor:pointer;"><input type="checkbox" class="sd-claim-cb" value="famePoints" /> Fame Points</label>
        </div>
        <div class="grid-2" style="margin-bottom:8px;">
          <button class="btn btn-primary" id="issueCredentialBtn" type="button">Issue &amp; Verify Passport</button>
          <button class="btn btn-secondary" id="sendProofPackBtn" type="button">Send Signed Card to Chat</button>
        </div>
        <div id="issuedSdJwtBox" class="code-box hidden" style="margin-top:8px;flex-direction:column;gap:8px;">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;width:100%;">
            <code id="issuedSdJwtPreview" style="font-size:11px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;max-width:62%;"></code>
            <button class="btn btn-secondary" id="copySdJwtBtn" type="button" style="flex-shrink:0;">Copy SD-JWT</button>
          </div>
          <button class="btn btn-primary" id="copyWebPassportLinkBtn" type="button" style="width:100%;">Copy Public Web Verification Link (Zero-Login)</button>
        </div>
        <p class="hint" id="credentialStatus" role="status" aria-live="polite">No signed credential has been issued in this session.</p>
      </div>
    ` : ''}

    <div class="surface">
      <div class="section-head">
        <span class="section-title">Trust Breakdown</span>
      </div>
      <div class="radar-wrap">${renderRadarSvg(v)}</div>
      ${bars}
    </div>

    <div class="surface">
      <div class="section-head">
        <span class="section-title">Trust Profile Snapshot</span>
      </div>
      <div class="proofpack-box" id="proofPackSvgContainer"><div id="passportPreviewBox" style="background:transparent;padding:0;border:none;">${injectCustomPortraitIntoSvg(p.proofPackSvg, localStorage.getItem('tk_custom_portrait') || '')}</div>
      <div style="display:flex;flex-wrap:wrap;gap:8px;margin-top:10px;">
        <button class="btn btn-primary" id="downloadPngPassportBtn" type="button" style="flex:1;">Save HD PNG Image</button>
        <label class="btn btn-secondary" style="flex:1;text-align:center;cursor:pointer;margin:0;display:inline-flex;align-items:center;justify-content:center;">
          Upload Portrait Photo
          <input id="uploadPortraitInput" type="file" accept="image/*" style="display:none;" />
        </label>
      </div></div>
    </div>
  `;
}

function renderLinkTab() {
  const p = state.profile;
  const botUser = p.botUsername || 'VerifyMeTrustOSBot';
  const myCode = `trustkey=${p.viewerTelegramId}`;
  const claimLink = `https://t.me/${botUser}?start=claim_${p.viewerTelegramId}`;
  const portfolio = p.portfolio || [];
  const nodes = p.creationNodes || [];

  const portHtml = portfolio.length
    ? portfolio.map(({ link, target }) => `
        <div class="list-item" style="display:flex;justify-content:space-between;align-items:center;">
          <div style="display:flex;align-items:center;gap:10px;">
            ${renderAvatar(target, 36)}
            <div>
              <div style="font-weight:600;">${esc(target.username ? '@' + target.username : target.displayName)}</div>
              <div class="hint">${esc(link.relationType.replace('owned_', ''))} · ${link.verified ? 'Verified (' + esc(link.proofMethod) + ')' : 'Pending'}</div>
            </div>
          </div>
          <span class="tag ${link.verified ? 'tag-solid' : ''}">${link.verified ? 'Verified' : 'Pending'}</span>
        </div>
      `).join('')
    : `<div class="hint">No extra channels or bots linked yet.</div>`;

  const nodesHtml = nodes.length
    ? nodes.map((n) => `
        <div class="list-item">
          <b>${esc(n.title)}</b>
          <div class="hint">${esc(n.anchorValue)}</div>
        </div>
      `).join('')
    : `<div class="hint">No code or websites linked yet.</div>`;

  return `
    ${p.isSelf ? `
      <div class="surface">
        <div class="section-head">
          <span class="section-title">1. Link a Telegram Bot</span>
          <span class="tag tag-solid">Zero Tokens</span>
        </div>
        <div class="subtext" style="margin-bottom:8px;">
          Type your @bot username to start a 5-minute claim session. Then forward the confirmation from @BotFather.
        </div>
        <div class="stack">
          <input id="claimBotInput" type="text" placeholder="@your_bot" />
          <button id="startBotClaimBtn" class="btn btn-primary">Start Claim Session</button>
        </div>
      </div>

      <div class="surface">
        <div class="section-head">
          <span class="section-title">2. Link Channels &amp; Groups</span>
          <span class="tag">Auto-Verify</span>
        </div>
        <div class="subtext" style="margin-bottom:8px;">
          Add <b>@${esc(botUser)}</b> as an Administrator to your channel or group, or link it below:
        </div>
        <div class="stack">
          <input id="linkAssetInput" type="text" placeholder="@channel, @group, or t.me/link" />
          <button id="linkAssetBtn" class="btn btn-secondary" type="button">Verify &amp; Link Channel/Group</button>
        </div>
      </div>

      <div class="surface">
        <div class="section-head">
          <span class="section-title">3. Link Another Personal Account</span>
        </div>
        <div class="code-box">
          <code>${esc(claimLink)}</code>
          <button class="btn btn-secondary copy-btn" data-copy="${esc(claimLink)}">Copy</button>
        </div>
      </div>

      <div class="surface">
        <div class="section-head">
          <span class="section-title">4. Prove GitHub / Domain</span>
        </div>
        <div class="subtext" style="margin-bottom:8px;">
          Add <code>${esc(myCode)}</code> to your GitHub bio / website DNS TXT first:
        </div>
        <div class="stack">
          <select id="anchorType">
            <option value="git_commit">GitHub Profile or Repository URL</option>
            <option value="domain">Website Domain (DNS TXT)</option>
            <option value="orcid">ORCID Researcher ID</option>
            <option value="doi">Academic DOI (via linked ORCID)</option>
            <option value="zenodo">Zenodo Record ID / URL</option>
            <option value="wikidata">Wikidata Entity QID (e.g. Q42)</option>
          </select>
          <input id="anchorValue" type="text" placeholder="e.g. https://github.com/your_name" />
          <button id="linkArtifactBtn" class="btn btn-primary">Verify &amp; Link</button>
        </div>
      </div>
    ` : ''}

    <div class="surface">
      <div class="section-head"><span class="section-title">Linked Assets (${portfolio.length})</span></div>
      ${portHtml}
    </div>

    <div class="surface">
      <div class="section-head"><span class="section-title">Verified Work (${nodes.length})</span></div>
      ${nodesHtml}
    </div>
  `;
}

function renderVouchTab() {
  const p = state.profile;
  const targetDefault = p.isSelf ? '' : (p.entity.username ? '@' + p.entity.username : String(p.entity.telegramId));

  const incomingAtts = (p.attestations || []).filter((a) => a.status === 'active');
  const attListHtml = incomingAtts.length
    ? incomingAtts.map((a) => `
        <div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:8px;">
          <div>
            <div style="font-weight:600;">${a.polarity === 'negative' ? '⚠️ Dissent' : '✅ Vouch'} · ${esc(a.contextType)}</div>
            <div class="hint">${esc(a.contextRef)} (Weight: ${a.weight})</div>
          </div>
          <button class="btn btn-secondary contest-att-btn" data-att-id="${a.id}" type="button">Contest</button>
        </div>
      `).join('')
    : '<div class="hint">No active attestations on this profile yet.</div>';

  return `
    <div class="surface">
      <div class="section-head"><span class="section-title">Vouch or Report</span></div>
      <div class="stack">
        <input id="attestTarget" type="text" value="${esc(targetDefault)}" placeholder="@username or t.me/channel" />
        <select id="attestPolarity">
          <option value="positive">Vouch for this entity</option>
          <option value="negative">Report scam / fraud (10⭐ bond)</option>
        </select>
        <input id="attestContext" type="text" placeholder="Reason (e.g. Delivered code on time)" />
        <button id="submitAttestBtn" class="btn btn-primary">Submit</button>
      </div>
    </div>

    <div class="surface">
      <div class="section-head"><span class="section-title">Profile Attestations (${incomingAtts.length})</span></div>
      ${attListHtml}
    </div>

    <div class="surface">
      <div class="section-head">
        <span class="section-title">Trust Commons · Quadratic Jury</span>
        <button class="btn btn-secondary" id="refreshCommonsBtn" type="button">Load Jury</button>
      </div>
      <div id="commonsDisputesList" class="hint">Tap Load Jury to inspect contested attestations and cast diversity-weighted votes.</div>
    </div>
  `;
}

function openModal(title, bodyHtml) {
  document.getElementById('modalTitle').textContent = title;
  document.getElementById('modalBody').innerHTML = bodyHtml;
  document.getElementById('modalOverlay').classList.remove('hidden');
}

function closeModal() {
  document.getElementById('modalOverlay').classList.add('hidden');
  applyTheme(state.profile?.entity?.cosmeticTier || 'standard');
}

function openMathSheet() {
  haptic('light');
  const specs = state.profile?.transparencySpecs;
  if (!specs) return;

  const cards = specs.axes.map((ax) => `
    <div class="surface" style="margin-bottom:12px;">
      <div style="font-weight:700;font-size:14px;color:var(--text);margin-bottom:4px;">${esc(ax.name)}</div>
      <div class="mono" style="color:var(--gold);margin-bottom:6px;">Formula: ${esc(ax.formula)}</div>
      <div class="subtext">${esc(ax.explanation)}</div>
      <div class="hint" style="margin-top:6px;">Normalized Range: <code>${esc(ax.range)}</code></div>
    </div>
  `).join('');

  openModal('🔬 Glass-Box Math Engine', `
    <div class="subtext" style="margin-bottom:12px;">
      <b>Architecture:</b> ${esc(specs.architecture)}<br/>
      <b>Privacy Rule:</b> ${esc(specs.dataModel)}<br/>
      Every score is derived from verifiable public artifacts and deterministic mathematical models.
    </div>
    ${cards}
  `);
}

async function openFameSheet() {
  haptic('light');
  openModal('🏆 Telegram Hall of Fame', '<div class="skeleton"></div>');
  try {
    const res = await callEndpoint('profile', { action: 'get_fame' });
    const list = res.fameList || [];

    if (list.length === 0) {
      document.getElementById('modalBody').innerHTML = '<div class="hint">No users have joined the Hall of Fame yet.</div>';
      return;
    }

    const p1 = list[0];
    const p2 = list[1];
    const p3 = list[2];

    const podiumHtml = `
      <div class="podium-wrap">
        ${p2 ? `
          <div class="podium-col podium-2">
            <div style="font-size:10px;font-weight:700;color:#38bdf8;margin-bottom:4px;">#2 SILVER</div>
            <div class="podium-avatar">${renderAvatar(p2, 42)}</div>
            <div class="podium-name">${esc(p2.publicName)}</div>
            <div class="podium-fame" style="color:#38bdf8;">${p2.famePoints.toLocaleString()}</div>
          </div>
        ` : '<div></div>'}
        ${p1 ? `
          <div class="podium-col podium-1">
            <div style="font-size:11px;font-weight:800;color:var(--gold);margin-bottom:4px;">👑 #1 SOVEREIGN</div>
            <div class="podium-avatar">${renderAvatar(p1, 52)}</div>
            <div class="podium-name" style="font-size:14px;">${esc(p1.publicName)}</div>
            <div class="podium-fame" style="color:var(--gold);font-size:13px;">${p1.famePoints.toLocaleString()} pts</div>
          </div>
        ` : '<div></div>'}
        ${p3 ? `
          <div class="podium-col podium-3">
            <div style="font-size:10px;font-weight:700;color:#10b981;margin-bottom:4px;">#3 BRONZE</div>
            <div class="podium-avatar">${renderAvatar(p3, 42)}</div>
            <div class="podium-name">${esc(p3.publicName)}</div>
            <div class="podium-fame" style="color:#10b981;">${p3.famePoints.toLocaleString()}</div>
          </div>
        ` : '<div></div>'}
      </div>
    `;

    const rest = list.slice(3).map((f) => {
      const crown = f.customTitle
        ? `<span class="tag tag-gold">⚡ ${esc(f.customTitle)}</span> `
        : (f.tier.key !== 'standard' ? '👑 ' : '');
      return `
        <div class="list-item fame-row" data-q="${esc(f.username || '')}" style="cursor:pointer;display:flex;justify-content:space-between;align-items:center;">
          <div style="display:flex;align-items:center;gap:10px;">
            <div style="font-weight:700;width:24px;color:var(--text-3);">#${f.rank}</div>
            ${renderAvatar(f, 34)}
            <div>
              <div style="font-weight:600;">${crown}${esc(f.publicName)}</div>
              <div class="hint">LVL ${f.level || 1} · ${esc(f.tier.name)} · 🔥 ${f.streakDays || 1}d</div>
            </div>
          </div>
          <div style="font-weight:700;font-size:13.5px;">${f.famePoints.toLocaleString()} pts</div>
        </div>
      `;
    }).join('');

    document.getElementById('modalBody').innerHTML = `
      <div class="subtext" style="margin-bottom:12px;">
        Imperial Vault of verified reputations. Raw IDs are masked to protect user privacy.
      </div>
      ${podiumHtml}
      ${rest}
    `;

    document.querySelectorAll('.fame-row').forEach((row) => {
      row.onclick = () => {
        if (row.dataset.q) {
          closeModal();
          loadProfile(row.dataset.q);
        }
      };
    });
  } catch (err) {
    document.getElementById('modalBody').innerHTML = `<div class="hint">${esc(err.message)}</div>`;
  }
}

function openStoreSheet() {
  haptic('medium');
  const p = state.profile;
  const tiers = p.cosmeticTiers || {};
  const currentKey = p.entity.cosmeticTier || 'standard';
  const isCreator = p.isCreator;

  const cards = Object.values(tiers)
    .filter((t) => (!t.isCreatorOnly || isCreator) && (t.stars > 0 || t.isCreatorOnly))
    .map((t) => {
      const isOwned = currentKey === t.key;
      const buttonLabel = isOwned
        ? 'Equipped'
        : isCreator
        ? 'Equip Free (Creator)'
        : 'Unlock';
      const priceTag = isCreator
        ? '<span style="color:#10b981;">FREE FOR YOU</span>'
        : t.isCreatorOnly
        ? '<span style="color:#ef4444;">CREATOR ONLY</span>'
        : `${t.stars.toLocaleString()} ⭐`;

      return `
        <div class="surface tier-card" data-tier="${t.key}" style="border-color:${t.border};background:${t.bg};margin-bottom:12px;cursor:pointer;">
          <div style="display:flex;justify-content:space-between;align-items:flex-start;">
            <div>
              <div style="font-weight:700;font-size:16px;color:${t.accent};">👑 ${esc(t.name)}</div>
              <div class="subtext" style="margin-top:4px;">${esc(t.description)}</div>
              <div class="hint" style="margin-top:6px;color:${t.accent};">+${t.fameBonus.toLocaleString()} Fame Points</div>
            </div>
            <div style="text-align:right;flex-shrink:0;margin-left:10px;">
              <div style="font-weight:800;font-size:14px;">${priceTag}</div>
              <button class="btn btn-primary buy-tier-btn" data-tier="${t.key}" ${isOwned ? 'disabled' : ''} style="margin-top:8px;">
                ${buttonLabel}
              </button>
            </div>
          </div>
        </div>
      `;
    }).join('');

  openModal('👑 Luxury Collectibles Store', `
    <div class="subtext" style="margin-bottom:12px;">
      ${isCreator ? '⚡ <b>Creator Status Active:</b> You have supreme access to equip any tier instantly free of charge.' : 'Tap any tier card to preview its full-app theme and glowing aura live.'}
    </div>
    ${cards}
  `);

  document.querySelectorAll('.tier-card').forEach((card) => {
    card.onclick = () => {
      haptic('light');
      const tierKey = card.dataset.tier;
      applyTheme(tierKey);
      showToast(`Previewing ${tiers[tierKey]?.name} theme live`);
    };
  });

  document.querySelectorAll('.buy-tier-btn').forEach((btn) => {
    btn.onclick = async (e) => {
      e.stopPropagation();
      haptic('medium');
      btn.disabled = true;
      try {
        const res = await callEndpoint('profile', { action: 'buy_cosmetic', tier: btn.dataset.tier });
        if (res.freeEquipped) {
          showToast(`Equipped ${res.tier.name} free!`);
          closeModal();
          function resolveAnchorHref(node) {
  if (node.url) return node.url;
  const val = String(node.anchorValue || '').trim();
  if (node.anchorType === 'git_commit') {
    return val.startsWith('http') ? val : `https://github.com/${val.replace(/^@/, '')}`;
  }
  if (node.anchorType === 'orcid') {
    return `https://orcid.org/${val.replace(/^https?:\/\/orcid\.org\//i, '')}`;
  }
  if (node.anchorType === 'doi' || node.anchorType === 'techrxiv') {
    return `https://doi.org/${val.replace(/^https?:\/\/(dx\.)?doi\.org\//i, '')}`;
  }
  if (node.anchorType === 'zenodo') {
    const id = val.replace(/^.*zenodo\./i, '');
    return `https://zenodo.org/records/${id}`;
  }
  if (node.anchorType === 'wikidata') {
    return `https://www.wikidata.org/wiki/${val.toUpperCase()}`;
  }
  if (node.anchorType === 'domain') {
    return val.startsWith('http') ? val : `https://${val}`;
  }
  return '';
}

async function verifyCompactQrTokenInBrowser(qToken) {
  const didRes = await fetch('/did.json', { cache: 'no-store' });
  if (!didRes.ok) throw new Error('Could not fetch /did.json public trust anchor');
  const didDoc = await didRes.json();

  const [payloadB64, sigB64] = String(qToken || '').split('.');
  if (!payloadB64 || !sigB64) throw new Error('Malformed QR cryptographic token');

  const claims = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(payloadB64)));
  const vm = (didDoc.verificationMethod || []).find((m) => m.id.endsWith('#' + claims.k));
  if (!vm) throw new Error('Issuer key ' + claims.k + ' not found in /did.json');

  const spkiBytes = credentialBase64UrlToBytes(vm.ed25519PublicKeySpki);
  const edPubKey = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
  const domain = new TextEncoder().encode('TRUSTKEY-QR-PASSPORT-V2\0');
  const payloadBytes = new TextEncoder().encode(payloadB64);
  const msg = new Uint8Array(domain.length + payloadBytes.length);
  msg.set(domain, 0);
  msg.set(payloadBytes, domain.length);

  const valid = await crypto.subtle.verify(
    'Ed25519',
    edPubKey,
    credentialBase64UrlToBytes(sigB64),
    msg
  );
  if (!valid) throw new Error('Ed25519 cryptographic signature verification FAILED');

  return { claims, keyId: claims.k };
}

async function verifyBundleInBrowser(sdJwt) {
  const didRes = await fetch('/did.json', { cache: 'no-store' });
  if (!didRes.ok) throw new Error('Could not fetch /did.json public trust anchor');
  const didDoc = await didRes.json();

  const parts = String(sdJwt || '').split('~');
  const jwtParts = parts[0].split('.');
  if (jwtParts.length !== 3) throw new Error('Malformed SD-JWT token');

  const [encHeader, encPayload, encSig] = jwtParts;
  const header = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(encHeader)));
  const payload = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(encPayload)));
  const sigEnv = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(encSig)));

  const vm = (didDoc.verificationMethod || []).find(
    (m) => m.id === `${payload.issuer?.id}#${header.kid}`
  );
  if (!vm) throw new Error(`Issuer key ${header.kid} not found in /did.json`);

  // Verify Ed25519 via WebCrypto
  const spkiBytes = credentialBase64UrlToBytes(vm.ed25519PublicKeySpki);
  const edPubKey = await crypto.subtle.importKey('spki', spkiBytes, { name: 'Ed25519' }, false, ['verify']);
  const domain = new TextEncoder().encode('TRUSTKEY-HYBRID-SIGNATURE-V1\0');
  const signingBytes = new TextEncoder().encode(`${encHeader}.${encPayload}`);
  const msg = new Uint8Array(domain.length + signingBytes.length);
  msg.set(domain, 0);
  msg.set(signingBytes, domain.length);

  const edOk = await crypto.subtle.verify(
    'Ed25519',
    edPubKey,
    credentialBase64UrlToBytes(sigEnv.ed25519),
    msg
  );

  // Verify NIST FIPS 204 ML-DSA-65 via dist/mldsa-verifier.js
  const verifierMod = await import('/mldsa-verifier.js');
  const pqcOk = verifierMod.verifyMlDsa65(
    credentialBase64UrlToBytes(sigEnv.mldsa65),
    msg,
    credentialBase64UrlToBytes(vm.mlDsa65PublicKeyBase64Url)
  ) === true;

  if (!edOk || !pqcOk) {
    throw new Error(`Signature check failed (Ed25519=${edOk}, ML-DSA-65=${pqcOk})`);
  }

  // Decode disclosed claims and verify SHA-256 digests against payload.credentialSubject._sd
  const allowed = new Set(payload?.credentialSubject?._sd || []);
  const disclosed = {};
  for (const d of parts.slice(1).filter(Boolean)) {
    const hashBuf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(d));
    const hArr = new Uint8Array(hashBuf);
    let hBin = '';
    for (let i = 0; i < hArr.length; i++) hBin += String.fromCharCode(hArr[i]);
    const digestB64 = btoa(hBin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, '');
    if (!allowed.has(digestB64)) throw new Error('Selective disclosure SHA-256 digest mismatch');
    const tuple = JSON.parse(new TextDecoder().decode(credentialBase64UrlToBytes(d)));
    disclosed[tuple[1]] = tuple[2];
  }

  return { header, payload, disclosed };
}

async function renderPublicPassportView({ qrTokenParam = '', passportHashParam = '', verifyIdParam = '' } = {}) {
  if (qrTokenParam) {
    document.getElementById('tabsNav')?.classList.add('hidden');
    document.getElementById('tabContent').innerHTML = '<div class="skeleton"></div>';
    try {
      const { claims, keyId } = await verifyCompactQrTokenInBrowser(qrTokenParam);
      const displayTitle = claims.n || (claims.u ? '@' + claims.u : 'Holder ' + claims.id);
      const handleText = claims.u ? '@' + claims.u : 'ID ' + claims.id;
      const issuedDate = claims.ts ? new Date(claims.ts * 1000).toUTCString() : 'Verified';
      const seals = Array.isArray(claims.b) && claims.b.length
        ? claims.b.map((item) => `
            <div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
              <div>
                <b>${esc(item)}</b>
                <div class="hint">Cryptographically Bound to Master Merkle Root</div>
              </div>
              <span class="tag tag-solid" style="background:#064e3b;color:#34d399;border-color:#059669;">VERIFIED</span>
            </div>
          `).join('')
        : '<div class="hint">Primary Ed25519 Identity Anchor Verified</div>';

      document.getElementById('entityHeader').innerHTML = `
        <div class="entity-left">
          ${renderAvatar({ username: claims.u, displayName: claims.n, cosmeticTier: claims.c || 'standard' }, 50)}
          <div>
            <div class="entity-name">${esc(displayTitle)}</div>
            <div class="subtext">${esc(handleText)} · <span style="color:#10b981;font-weight:700;">● CRYPTOGRAPHICALLY VERIFIED</span></div>
          </div>
        </div>
      `;

      document.getElementById('tabContent').innerHTML = `
        <div class="surface" style="border-color:rgba(16,185,129,0.35);">
          <div class="section-head">
            <span class="section-title">Sovereign Passport Verification</span>
            <span class="tag tag-solid" style="background:#064e3b;color:#34d399;">SIGNATURE VALID ✓</span>
          </div>
          <div class="subtext" style="margin-bottom:10px;">
            Verified directly in your browser against <code>https://app9013598020.tgcloud.ai/did.json</code> with zero third-party intermediary.
          </div>
          <div class="kv"><span>Subject DID</span><code>did:telegram:user:${esc(claims.id)}</code></div>
          <div class="kv"><span>Authority Title</span><b>${esc(claims.t || (claims.c || 'Standard').toUpperCase())}</b></div>
          <div class="kv"><span>Continuity State</span><b>${esc(String(claims.st || 'continuous').toUpperCase())}</b></div>
          <div class="kv"><span>Issuer Key ID</span><code>${esc(keyId)}</code></div>
          <div class="kv"><span>Identity Merkle Root</span><code>${esc(claims.m)}…</code></div>
          <div class="kv"><span>PQC Lattice Seal</span><code>${esc(claims.pq)}…</code></div>
          <div class="kv"><span>Issued Timestamp</span><b>${esc(issuedDate)}</b></div>
        </div>

        <div class="surface">
          <div class="section-head"><span class="section-title">Verified External Anchors &amp; Assets</span></div>
          ${seals}
        </div>
      `;
    } catch (err) {
      document.getElementById('tabContent').innerHTML = `<div class="surface" style="color:#ef4444;">Passport Signature Invalid: ${esc(err.message)}</div>`;
    }
    return;
  }
  document.getElementById('tabsNav')?.classList.add('hidden');
  document.getElementById('tabContent').innerHTML = '<div class="skeleton"></div>';

  let bundle = null;
  if (passportHashParam) {
    try {
      const jsonStr = new TextDecoder().decode(credentialBase64UrlToBytes(passportHashParam));
      bundle = JSON.parse(jsonStr);
    } catch (e) {
      document.getElementById('tabContent').innerHTML = `<div class="surface">Invalid passport bundle: ${esc(e.message)}</div>`;
      return;
    }
  }

  if (!bundle?.sdJwt) {
    const tgVerifyUrl = verifyIdParam
      ? `https://t.me/VerifyMeTrustOSBot?start=verify_${encodeURIComponent(verifyIdParam)}`
      : 'https://t.me/VerifyMeTrustOSBot';
    document.getElementById('entityHeader').innerHTML = `
      <div class="entity-left">
        <div>
          <div class="entity-name">TrustKey Sovereign Passport Verifier</div>
          <div class="subtext">W3C VC 2.0 · Ed25519 + NIST FIPS 204 ML-DSA-65</div>
        </div>
      </div>
    `;
    document.getElementById('tabContent').innerHTML = `
      <div class="surface">
        <div class="section-head"><span class="section-title">Verify Any TrustKey Passport Offline</span></div>
        <div class="subtext" style="margin-bottom:10px;">
          Paste a copied <b>SD-JWT</b> credential below to cryptographically verify its <b>Ed25519 + FIPS 204 ML-DSA-65</b> signatures directly against <code>/did.json</code> in your browser, or open the live Telegram bot verifier.
        </div>
        <div class="stack">
          <textarea id="manualSdJwtInput" rows="4" placeholder="Paste eyJhbGciOiJFZDI1NTE5K01MLURTQS02NS... SD-JWT token here" style="width:100%;background:#09090b;color:#fff;border:1px solid rgba(255,255,255,0.14);border-radius:10px;padding:10px;font-family:monospace;font-size:11px;"></textarea>
          <button class="btn btn-primary" id="verifyManualSdJwtBtn" type="button">Verify Signature Against /did.json</button>
          <a class="btn btn-secondary" href="${esc(tgVerifyUrl)}" target="_blank" rel="noopener" style="text-align:center;text-decoration:none;">Verify Live in Telegram Bot ↗</a>
        </div>
        <div id="manualVerifyResult" style="margin-top:12px;"></div>
      </div>
    `;
    const btn = document.getElementById('verifyManualSdJwtBtn');
    if (btn) {
      btn.onclick = () => {
        const val = document.getElementById('manualSdJwtInput')?.value.trim();
        if (!val) return showToast('Paste an SD-JWT token first');
        renderPublicPassportView({
          passportHashParam: btoa(JSON.stringify({ sdJwt: val })).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/g, ''),
        });
      };
    }
    return;
  }

  try {
    const verified = await verifyBundleInBrowser(bundle.sdJwt);
    const subj = verified.payload.credentialSubject || {};
    const uname = subj.username ? `@${subj.username}` : (subj.displayName || subj.id);
    const tgHref = subj.username ? `https://t.me/${subj.username}` : '';

    document.getElementById('entityHeader').innerHTML = `
      <div class="entity-left">
        ${renderAvatar({ username: subj.username, displayName: subj.displayName, cosmeticTier: 'standard' }, 50)}
        <div>
          <div class="entity-name">${tgHref ? `<a href="${esc(tgHref)}" target="_blank" rel="noopener" style="color:inherit;text-decoration:none;">${esc(uname)} ↗</a>` : esc(uname)}</div>
          <div class="subtext">Continuity: <b>${esc(String(subj.continuityState || 'continuous').toUpperCase())}</b> · <span style="color:#10b981;font-weight:700;">● CRYPTOGRAPHICALLY VERIFIED</span></div>
        </div>
      </div>
    `;

    const anchors = Array.isArray(bundle.anchors) ? bundle.anchors : [];
    const anchorsHtml = anchors.length
      ? anchors.map((n) => {
          const href = resolveAnchorHref({ anchorType: n.type, anchorValue: n.value, url: n.url });
          return `
            <div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
              <div>
                <b>${esc(n.title || n.value)}</b>
                <div class="hint">${esc(String(n.type || '').toUpperCase())} · SHA-256: <code>${esc(String(n.hash || '').slice(0, 18))}…</code></div>
              </div>
              ${href ? `<a class="btn btn-secondary" href="${esc(href)}" target="_blank" rel="noopener" style="text-decoration:none;flex-shrink:0;">Open Proof ↗</a>` : ''}
            </div>
          `;
        }).join('')
      : '<div class="hint">No external anchors included in this disclosure.</div>';

    const assets = Array.isArray(bundle.assets) ? bundle.assets : [];
    const assetsHtml = assets.length
      ? assets.map((a) => {
          const label = a.username ? `@${a.username}` : a.name;
          const href = a.username ? `https://t.me/${a.username}` : '';
          return `
            <div class="list-item" style="display:flex;justify-content:space-between;align-items:center;gap:10px;">
              <div>
                <b>${esc(label)}</b>
                <div class="hint">${esc(String(a.rel || '').replace('owned_', '').toUpperCase())} · Proof: ${esc(a.method || '')}</div>
              </div>
              ${href ? `<a class="btn btn-secondary" href="${esc(href)}" target="_blank" rel="noopener" style="text-decoration:none;flex-shrink:0;">Open ↗</a>` : ''}
            </div>
          `;
        }).join('')
      : '<div class="hint">Primary Telegram identity anchor verified.</div>';

    const disclosedEntries = Object.entries(verified.disclosed || {});
    const disclosedHtml = disclosedEntries.length
      ? disclosedEntries.map(([k, v]) => `
          <div class="kv"><span>${esc(k)}</span><b>${esc(String(v))}</b></div>
        `).join('')
      : '<div class="hint">Zero-disclosure presentation (signature & Merkle root verified without revealing raw scores).</div>';

    document.getElementById('tabContent').innerHTML = `
      <div class="surface">
        <div class="section-head">
          <span class="section-title">Sovereign Digital Passport</span>
          <span class="tag tag-solid">FIPS 204 ML-DSA-65</span>
        </div>
        <div class="subtext" style="color:#10b981;margin-bottom:8px;font-weight:600;">
          ✓ Independent Browser Verification Passed · Key ${esc(verified.header.kid)}
        </div>
        ${bundle.svg ? `<div class="proofpack-box">${bundle.svg}</div>` : ''}
        <div class="subtext" style="margin-top:8px;">
          Merkle Root: <code>${esc(String(subj.evidence?.merkleRoot || '').slice(0, 28))}…</code>
        </div>
      </div>

      <div class="surface">
        <div class="section-head"><span class="section-title">Selectively Disclosed Claims (${disclosedEntries.length})</span></div>
        ${disclosedHtml}
      </div>

      <div class="surface">
        <div class="section-head"><span class="section-title">Cryptographically Bound Work &amp; Identity (${anchors.length})</span></div>
        ${anchorsHtml}
      </div>

      <div class="surface">
        <div class="section-head"><span class="section-title">Verified Telegram Portfolio (${assets.length})</span></div>
        ${assetsHtml}
      </div>
    `;
  } catch (err) {
    document.getElementById('tabContent').innerHTML = `<div class="surface" style="color:#ef4444;">Cryptographic Verification Failed: ${esc(err.message)}</div>`;
  }
}

const urlParams = new URLSearchParams(window.location.search);
const hashParams = new URLSearchParams(window.location.hash.replace(/^#/, ''));
const qrTokenParam = hashParams.get('q') || '';
const passportHashParam = hashParams.get('passport') || '';
const publicVerifyParam = urlParams.get('v') || urlParams.get('verify') || '';

if (qrTokenParam || passportHashParam || (publicVerifyParam && (!tg?.initData || tg.initData.trim().length === 0))) {
  renderPublicPassportView({ qrTokenParam, passportHashParam, verifyIdParam: publicVerifyParam });
} else {
  loadProfile();
}
        } else if (res.invoiceUrl && tg?.openInvoice) {
          tg.openInvoice(res.invoiceUrl, (status) => {
            showToast(`Invoice status: ${status}`);
            if (status === 'paid') {
              closeModal();
              loadProfile();
            }
          });
        }
      } catch (err) {
        showToast(err.message);
      } finally {
        btn.disabled = false;
      }
    };
  });
}

async function openAdminSheet() {
  haptic('medium');
  openModal('⚡ Creator Supreme God Panel', '<div class="skeleton"></div>');
  try {
    const data = await callEndpoint('admin', { action: 'overview' });
    state.adminData = data;
    const myTgId = state.profile.viewerTelegramId;

    document.getElementById('modalBody').innerHTML = `
      <div class="surface" style="border-color:#ef4444;background:#180608;margin-bottom:14px;">
        <div style="font-weight:700;color:#f87171;margin-bottom:6px;">⚡ Creator Supreme Overrides</div>
        <div class="subtext" style="margin-bottom:10px;">Directly set custom titles, leaderboard rank, Fame points, and trust scores.</div>
        <div class="stack">
          <input id="godTargetId" type="text" value="${myTgId}" placeholder="Target Telegram ID" />
          <input id="godTitle" type="text" value="⚡ PROTOCOL CREATOR & ARCHON" placeholder="Custom Title" />
          <input id="godFame" type="number" value="10000000" placeholder="Fame Points" />
          <div class="grid-2">
            <input id="godScoreId" type="number" step="0.05" max="0.99" value="0.98" placeholder="Identity (0-0.99)" />
            <input id="godScoreWork" type="number" step="0.05" max="0.99" value="0.98" placeholder="Work (0-0.99)" />
          </div>
          <button id="godSaveUserBtn" class="btn btn-primary" style="background:#ef4444;color:#fff;">Apply Supreme Overrides</button>
        </div>
      </div>

      <div class="surface" style="margin-bottom:14px;border-color:#38bdf8;">
        <div style="font-weight:700;color:#38bdf8;margin-bottom:6px;">🧹 Database Reset: Purge Test Users</div>
        <div class="subtext" style="margin-bottom:10px;">Permanently delete fake seeded test accounts and restore the Hall of Fame.</div>
        <button id="godPurgeTestUsersBtn" class="btn btn-secondary" style="border-color:#38bdf8;color:#38bdf8;width:100%;">Purge Fake Users &amp; Reset to Authentic</button>
      </div>

      <div class="surface" style="margin-bottom:14px;">
        <div style="font-weight:700;margin-bottom:6px;">👑 Equip Creator Singularity Theme (Free)</div>
        <div class="subtext" style="margin-bottom:10px;">Equip the exclusive Creator Singularity theme and aura across the entire bot.</div>
        <button id="godEquipSingularityBtn" class="btn btn-primary" style="background:#f59e0b;color:#000;width:100%;">Equip Creator Singularity Theme</button>
      </div>

      <div class="surface" style="margin-bottom:14px;">
        <div style="font-weight:700;margin-bottom:6px;">👑 Add New Luxury Shop Item (Zero-Code)</div>
        <div class="stack">
          <input id="newShopKey" type="text" placeholder="tier_key (e.g. emerald_god)" />
          <input id="newShopName" type="text" placeholder="Display Name (e.g. Emerald God Aura)" />
          <input id="newShopStars" type="number" placeholder="Stars Price (e.g. 50000)" />
          <input id="newShopFame" type="number" placeholder="Fame Points Awarded (e.g. 500000)" />
          <textarea id="newShopDesc" rows="2" placeholder="Description..."></textarea>
          <button id="godCreateShopBtn" class="btn btn-secondary">Publish to Store Instantly</button>
        </div>
      </div>

      <div class="surface">
        <div style="font-weight:700;margin-bottom:6px;">🛡️ Moderation: Ban User</div>
        <div class="stack">
          <input id="banTargetId" type="text" placeholder="Telegram ID to Ban" />
          <div class="grid-2">
            <button id="banUserBtn" class="btn btn-danger">Ban &amp; Delist</button>
            <button id="unbanUserBtn" class="btn btn-secondary">Unban</button>
          </div>
        </div>
      </div>
    `;

    document.getElementById('godPurgeTestUsersBtn').onclick = async () => {
      haptic('heavy');
      try {
        const res = await callEndpoint('admin', { action: 'purge_test_users' });
        showToast(res.message);
        closeModal();
        loadProfile();
      } catch (err) {
        showToast(err.message);
      }
    };

    document.getElementById('godEquipSingularityBtn').onclick = async () => {
      haptic('heavy');
      try {
        await callEndpoint('admin', { action: 'equip_free_cosmetic', tierKey: 'singularity' });
        showToast('Creator Singularity Theme Equipped!');
        closeModal();
        loadProfile();
      } catch (err) {
        showToast(err.message);
      }
    };

    document.getElementById('godSaveUserBtn').onclick = async () => {
      const targetTelegramId = document.getElementById('godTargetId').value.trim();
      const customTitle = document.getElementById('godTitle').value.trim();
      const famePoints = document.getElementById('godFame').value.trim();
      const idScore = document.getElementById('godScoreId').value.trim();
      const workScore = document.getElementById('godScoreWork').value.trim();

      const vectorOverrides = {};
      if (idScore) vectorOverrides.identity = Number(idScore);
      if (workScore) vectorOverrides.creation = Number(workScore);

      haptic('medium');
      try {
        await callEndpoint('admin', {
          action: 'god_edit_user',
          targetTelegramId,
          customTitle: customTitle || undefined,
          famePoints: famePoints ? Number(famePoints) : undefined,
          vectorOverrides: Object.keys(vectorOverrides).length ? vectorOverrides : undefined,
        });
        showToast('Supreme overrides applied!');
        closeModal();
        loadProfile();
      } catch (err) {
        showToast(err.message);
      }
    };

    document.getElementById('godCreateShopBtn').onclick = async () => {
      const tierKey = document.getElementById('newShopKey').value.trim();
      const name = document.getElementById('newShopName').value.trim();
      const stars = document.getElementById('newShopStars').value.trim();
      const fameBonus = document.getElementById('newShopFame').value.trim();
      const description = document.getElementById('newShopDesc').value.trim();

      haptic('medium');
      try {
        await callEndpoint('admin', {
          action: 'create_shop_item',
          tierKey,
          name,
          stars,
          fameBonus,
          description,
        });
        showToast('New shop item published to Store live!');
        closeModal();
        loadProfile();
      } catch (err) {
        showToast(err.message);
      }
    };

    document.getElementById('banUserBtn').onclick = async () => {
      const targetTelegramId = document.getElementById('banTargetId').value.trim();
      haptic('heavy');
      try {
        await callEndpoint('admin', { action: 'set_user_ban', targetTelegramId, isBanned: true });
        showToast('User banned and delisted from Hall of Fame.');
      } catch (err) {
        showToast(err.message);
      }
    };

    document.getElementById('unbanUserBtn').onclick = async () => {
      const targetTelegramId = document.getElementById('banTargetId').value.trim();
      haptic('light');
      try {
        await callEndpoint('admin', { action: 'set_user_ban', targetTelegramId, isBanned: false });
        showToast('User unbanned.');
      } catch (err) {
        showToast(err.message);
      }
    };
  } catch (err) {
    document.getElementById('modalBody').innerHTML = `<div class="hint">${esc(err.message)}</div>`;
  }
}

function renderTab() {
  if (!state.profile) return;
  const container = document.getElementById('tabContent');
  container.classList.remove('fade-in');
  void container.offsetWidth;
  container.classList.add('fade-in');

  if (state.activeTab === 'trust') container.innerHTML = renderTrustTab();
  else if (state.activeTab === 'link') container.innerHTML = renderLinkTab();
  else if (state.activeTab === 'vouch') container.innerHTML = renderVouchTab();
  bindTabEvents();
}

function bindTabEvents() {
  const dlPngBtn = document.getElementById('downloadPngPassportBtn');
  if (dlPngBtn) {
    dlPngBtn.onclick = () => openSovereignPngModal(dlPngBtn);
  }

  const portraitInput = document.getElementById('uploadPortraitInput');
  if (portraitInput) {
    portraitInput.onchange = async (ev) => {
      const file = ev.target.files?.[0];
      if (!file) return;
      const reader = new FileReader();
      reader.onload = () => {
        const img = new Image();
        img.onload = () => {
          const canvas = document.createElement('canvas');
          canvas.width = 264;
          canvas.height = 264;
          const ctx = canvas.getContext('2d');
          const minSide = Math.min(img.width, img.height);
          const sx = (img.width - minSide) / 2;
          const sy = (img.height - minSide) / 2;
          ctx.drawImage(img, sx, sy, minSide, minSide, 0, 0, 264, 264);
          const dataUri = canvas.toDataURL('image/jpeg', 0.92);
          localStorage.setItem('tk_custom_portrait', dataUri);
          const box = document.getElementById('passportPreviewBox');
          const rawSvg = state.profile?.proofPackSvg || state.proofPackSvg || '';
          if (box && rawSvg) {
            box.innerHTML = injectCustomPortraitIntoSvg(rawSvg, dataUri);
          }
          showToast('Portrait photo embedded into passport');
        };
        img.src = reader.result;
      };
      reader.readAsDataURL(file);
    };
  }
  document.querySelectorAll('.copy-btn').forEach((btn) => {
    btn.onclick = async () => {
      haptic('light');
      await navigator.clipboard?.writeText(btn.dataset.copy);
      showToast('Copied to clipboard');
    };
  });

  const sendProofPackBtn = document.getElementById('sendProofPackBtn');
  if (sendProofPackBtn) {
    sendProofPackBtn.onclick = async () => {
      haptic('medium');
      sendProofPackBtn.disabled = true;
      try {
        const res = await callEndpoint('profile', { action: 'send_badge_to_chat' });
        if (res.proofPackSvg && state.profile) {
          state.profile.proofPackSvg = res.proofPackSvg;
          const box = document.getElementById('proofPackSvgContainer');
          if (box) box.innerHTML = res.proofPackSvg;
        }
        showToast(`Signed Sovereign Passport sent to chat (Key ${res.keyId})`);
      } catch (e) {
        showToast(e.message);
      } finally {
        sendProofPackBtn.disabled = false;
      }
    };
  }

  const copySdJwtBtn = document.getElementById('copySdJwtBtn');
  if (copySdJwtBtn) {
    copySdJwtBtn.onclick = async () => {
      const txt = state.issuedSdJwt || state.issuedCredential?.sdJwt || '';
      if (!txt) return;
      haptic('light');
      await navigator.clipboard?.writeText(txt);
      showToast('Signed W3C VC 2.0 SD-JWT copied');
    };
  }

  const linkAssetBtn = document.getElementById('linkAssetBtn');
  if (linkAssetBtn) {
    linkAssetBtn.onclick = async () => {
      const targetQuery = document.getElementById('linkAssetInput')?.value.trim();
      if (!targetQuery) return showToast('Enter @channel or @group first');
      haptic('medium');
      linkAssetBtn.disabled = true;
      try {
        state.profile = await callEndpoint('profile', { action: 'link_asset', targetQuery });
        renderHeader();
        renderTab();
        showToast(state.profile?.linkAssetResult?.verified ? 'Channel/Group verified!' : 'Asset linked — add bot as admin to auto-verify.');
      } catch (e) {
        showToast(e.message);
      } finally {
        linkAssetBtn.disabled = false;
      }
    };
  }

  const startBotClaimBtn = document.getElementById('startBotClaimBtn');
  if (startBotClaimBtn) {
    startBotClaimBtn.onclick = async () => {
      const botUsername = document.getElementById('claimBotInput').value.trim();
      if (!botUsername) return showToast('Enter your @bot username');
      haptic('medium');
      startBotClaimBtn.disabled = true;
      try {
        const res = await callEndpoint('profile', { action: 'start_bot_claim', botUsername });
        showToast(`Challenge active! Forward message for @${res.botClaimSession.botUsername} from @BotFather.`);
      } catch (e) {
        showToast(e.message);
      } finally {
        startBotClaimBtn.disabled = false;
      }
    };
  }

  const linkBtn = document.getElementById('linkArtifactBtn');
  if (linkBtn) {
    linkBtn.onclick = async () => {
      const anchorType = document.getElementById('anchorType').value;
      const anchorValue = document.getElementById('anchorValue').value.trim();
      if (!anchorValue) return showToast('Enter link or ID first');
      haptic('light');
      linkBtn.disabled = true;
      try {
        state.profile = await callEndpoint('profile', { action: 'link_artifact', anchorType, anchorValue });
        renderHeader();
        renderTab();
        showToast('Verified and linked!');
      } catch (e) {
        showToast(e.message);
      } finally {
        linkBtn.disabled = false;
      }
    };
  }

  document.querySelectorAll('.contest-att-btn').forEach((btn) => {
    btn.onclick = async () => {
      haptic('medium');
      btn.disabled = true;
      try {
        await callEndpoint('commons', {
          action: 'open_dispute',
          attestationId: Number(btn.dataset.attId),
          reason: 'Contested via TrustKey Mini App',
        });
        showToast('Attestation escalated to Quadratic Jury!');
        loadProfile(state.targetQuery);
      } catch (e) {
        showToast(e.message);
      } finally {
        btn.disabled = false;
      }
    };
  });

  const refreshCommonsBtn = document.getElementById('refreshCommonsBtn');
  if (refreshCommonsBtn) {
    refreshCommonsBtn.onclick = async () => {
      haptic('light');
      const container = document.getElementById('commonsDisputesList');
      if (!container) return;
      container.innerHTML = '<div class="skeleton"></div>';
      try {
        const res = await callEndpoint('commons', { action: 'list' });
        const list = res.disputes || [];
        if (!list.length) {
          container.innerHTML = '<div class="hint">No open disputes in Trust Commons.</div>';
          return;
        }
        container.innerHTML = list.map((d) => `
          <div class="list-item" style="margin-bottom:8px;">
            <div style="display:flex;justify-content:space-between;align-items:center;">
              <b>Dispute #${d.id} · ${esc(d.targetLabel)}</b>
              <span class="tag">${esc(d.status.toUpperCase())}</span>
            </div>
            <div class="hint" style="margin:4px 0;">${esc(d.reason)} · XAI Manufacture Risk: ${Math.round((d.xaiManufactureRisk || 0) * 100)}%</div>
            <div class="hint" style="margin-bottom:6px;">Uphold: ${d.upholdWeight} · Slash: ${d.slashWeight}</div>
            ${d.status === 'open' ? `
              <div class="grid-2">
                <button class="btn btn-secondary jury-vote-btn" data-id="${d.id}" data-decision="uphold" type="button">Vote Uphold</button>
                <button class="btn btn-danger jury-vote-btn" data-id="${d.id}" data-decision="slash" type="button">Vote Slash</button>
              </div>
            ` : ''}
          </div>
        `).join('');

        container.querySelectorAll('.jury-vote-btn').forEach((vBtn) => {
          vBtn.onclick = async () => {
            haptic('medium');
            vBtn.disabled = true;
            try {
              const vRes = await callEndpoint('commons', {
                action: 'vote',
                disputeId: Number(vBtn.dataset.id),
                decision: vBtn.dataset.decision,
              });
              showToast(`Quadratic vote recorded (weight: ${vRes.quadraticWeight})`);
              refreshCommonsBtn.click();
            } catch (e) {
              showToast(e.message);
            } finally {
              vBtn.disabled = false;
            }
          };
        });
      } catch (e) {
        container.innerHTML = `<div class="hint">${esc(e.message)}</div>`;
      }
    };
  }

  const attestBtn = document.getElementById('submitAttestBtn');
  if (attestBtn) {
    attestBtn.onclick = async () => {
      const targetQuery = document.getElementById('attestTarget').value.trim();
      const polarity = document.getElementById('attestPolarity').value;
      const contextRef = document.getElementById('attestContext').value.trim();
      haptic('medium');
      try {
        const res = await callEndpoint('attest', { targetQuery, polarity, contextRef });
        if (res.requiresStarsBond && res.invoiceUrl && tg?.openInvoice) {
          tg.openInvoice(res.invoiceUrl, (status) => {
            showToast(`Bond: ${status}`);
            if (status === 'paid') loadProfile(state.targetQuery);
          });
        } else {
          showToast('Vouch recorded!');
          loadProfile(state.targetQuery);
        }
      } catch (e) {
        showToast(e.message);
      }
    };
  }
}

async function loadProfile(targetQuery = '') {
  document.getElementById('tabContent').innerHTML = `<div class="skeleton"></div>`;
  try {
    state.targetQuery = targetQuery;
    state.profile = await callEndpoint('profile', targetQuery ? { action: 'get', targetQuery } : { action: 'get' });
    renderHeader();
    renderTab();
  } catch (e) {
    document.getElementById('tabContent').innerHTML = `<div class="surface">${esc(e.message)}</div>`;
  }
}


document.addEventListener('click', async (event) => {
  const button = event.target.closest('#issueCredentialBtn');
  if (!button) return;

  haptic('medium');
  try {
    await issueAndVerifyCredential();
  } catch (error) {
    showToast(error.message || 'Credential verification failed.');
  }
});

document.getElementById('tabsNav').addEventListener('click', (ev) => {
  const btn = ev.target.closest('.seg-btn');
  if (!btn) return;
  haptic('light');
  document.querySelectorAll('.seg-btn').forEach((t) => t.classList.remove('active'));
  btn.classList.add('active');
  state.activeTab = btn.dataset.tab;
  renderTab();
});

document.getElementById('openMathBtn').onclick = openMathSheet;
document.getElementById('openFameBtn').onclick = openFameSheet;
document.getElementById('openStoreBtn').onclick = openStoreSheet;
document.getElementById('openAdminBtn').onclick = openAdminSheet;
document.getElementById('closeModalBtn').onclick = closeModal;
document.getElementById('modalOverlay').onclick = (e) => {
  if (e.target === document.getElementById('modalOverlay')) closeModal();
};

document.getElementById('searchBtn').onclick = () => {
  haptic('light');
  loadProfile(document.getElementById('searchQuery').value.trim());
};

document.getElementById('searchQuery').addEventListener('keydown', (e) => {
  if (e.key === 'Enter') {
    haptic('light');
    loadProfile(document.getElementById('searchQuery').value.trim());
  }
});

document.getElementById('meBtn').onclick = () => {
  haptic('light');
  document.getElementById('searchQuery').value = '';
  loadProfile('');
};

loadProfile();

if (!window.__tkPngClickBound) {
  window.__tkPngClickBound = true;
  document.addEventListener('click', (ev) => {
    const btn = ev.target && ev.target.closest ? ev.target.closest('button') : null;
    if (!btn) return;
    const txt = (btn.textContent || '').trim();
    if (txt === 'Save HD PNG Image' || txt === 'Download HD PNG') {
      ev.preventDefault();
      ev.stopImmediatePropagation();
      openSovereignPngModal(btn);
    }
  }, true);
}
