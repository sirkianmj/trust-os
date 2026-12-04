// tgcloud/lib/qr.js
// ISO/IEC 18004 Compliant QR Code Generator (Version 4, Byte Mode, GF(256) ECC, Zero Dependencies)

const GF256_EXP = new Uint8Array(512);
const GF256_LOG = new Uint8Array(256);

(function initGalois() {
  let x = 1;
  for (let i = 0; i < 255; i++) {
    GF256_EXP[i] = x;
    GF256_LOG[x] = i;
    x <<= 1;
    if (x & 0x100) x ^= 0x11d;
  }
  for (let i = 255; i < 512; i++) {
    GF256_EXP[i] = GF256_EXP[i - 255];
  }
})();

function gfMultiply(x, y) {
  if (x === 0 || y === 0) return 0;
  return GF256_EXP[GF256_LOG[x] + GF256_LOG[y]];
}

function rsCompute(data, eccCount) {
  let gen = [1];
  for (let i = 0; i < eccCount; i++) {
    const next = new Array(gen.length + 1).fill(0);
    for (let j = 0; j < gen.length; j++) {
      next[j] ^= gfMultiply(gen[j], GF256_EXP[i]);
      next[j + 1] ^= gen[j];
    }
    gen = next;
  }

  const res = new Array(eccCount).fill(0);
  for (const byte of data) {
    const factor = byte ^ res.shift();
    res.push(0);
    for (let j = 0; j < eccCount; j++) {
      res[j] ^= gfMultiply(gen[j], factor);
    }
  }
  return res;
}

export function generateQrMatrix(text) {
  const enc = new TextEncoder();
  const rawData = enc.encode(String(text || ''));
  const dataLen = rawData.length;

  // Version 4 (33x33), ECC Level M (64 data capacity, 36 ECC bytes)
  const size = 33;
  const totalCodewords = 100;
  const eccCount = 36;
  const dataCapacity = totalCodewords - eccCount; // 64

  const bits = [];
  function pushBits(val, len) {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  }

  pushBits(0b0100, 4); // Byte mode
  pushBits(dataLen, 8); // Character count
  for (const b of rawData) pushBits(b, 8);
  pushBits(0b0000, 4); // Terminator

  while (bits.length % 8 !== 0) bits.push(0);

  const codewords = [];
  for (let i = 0; i < bits.length; i += 8) {
    let byte = 0;
    for (let j = 0; j < 8; j++) byte = (byte << 1) | bits[i + j];
    codewords.push(byte);
  }

  const padPatterns = [0xec, 0x11];
  let padIdx = 0;
  while (codewords.length < dataCapacity) {
    codewords.push(padPatterns[padIdx % 2]);
    padIdx++;
  }

  const eccCodewords = rsCompute(codewords, eccCount);
  const finalSequence = codewords.concat(eccCodewords);
  const totalDataBits = finalSequence.length * 8;

  // 2D number arrays (0 = light, 1 = dark)
  const modules = Array.from({ length: size }, () => new Array(size).fill(0));
  const isFunction = Array.from({ length: size }, () => new Array(size).fill(false));

  function setModule(r, c, isDark, isReserved = true) {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = isDark ? 1 : 0;
      if (isReserved) isFunction[r][c] = true;
    }
  }

  // 1. Finder Patterns (Top-Left, Top-Right, Bottom-Left)
  function placeFinder(top, left) {
    for (let r = -1; r <= 7; r++) {
      for (let c = -1; c <= 7; c++) {
        const nr = top + r;
        const nc = left + c;
        if (nr >= 0 && nr < size && nc >= 0 && nc < size) {
          if (r >= 0 && r <= 6 && c >= 0 && c <= 6) {
            const isBorder = r === 0 || r === 6 || c === 0 || c === 6;
            const isCenter = r >= 2 && r <= 4 && c >= 2 && c <= 4;
            setModule(nr, nc, isBorder || isCenter, true);
          } else {
            setModule(nr, nc, false, true); // White separator
          }
        }
      }
    }
  }

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // 2. Alignment Pattern (Row 24, Col 24)
  for (let r = -2; r <= 2; r++) {
    for (let c = -2; c <= 2; c++) {
      const isBorder = Math.max(Math.abs(r), Math.abs(c)) === 2;
      const isCenter = r === 0 && c === 0;
      setModule(24 + r, 24 + c, isBorder || isCenter, true);
    }
  }

  // 3. Timing Tracks
  for (let i = 8; i < size - 8; i++) {
    const bit = i % 2 === 0;
    if (!isFunction[6][i]) setModule(6, i, bit, true);
    if (!isFunction[i][6]) setModule(i, 6, bit, true);
  }

  // 4. Dark Module
  setModule(size - 8, 8, true, true);

  // 5. Reserve Format Areas
  for (let i = 0; i < 9; i++) {
    isFunction[8][i] = true;
    isFunction[i][8] = true;
  }
  for (let i = 0; i < 8; i++) {
    isFunction[8][size - 1 - i] = true;
    isFunction[size - 1 - i][8] = true;
  }

  // 6. Data Placement (Zig-Zag)
  let bitIndex = 0;
  let upwards = true;

  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right--; // Skip vertical timing column
    const colPair = [right, right - 1];
    const rowList = upwards
      ? Array.from({ length: size }, (_, i) => size - 1 - i)
      : Array.from({ length: size }, (_, i) => i);

    for (const r of rowList) {
      for (const col of colPair) {
        if (!isFunction[r][col]) {
          let bit = false;
          if (bitIndex < totalDataBits) {
            const bytePos = bitIndex >> 3;
            const bitPos = 7 - (bitIndex & 7);
            bit = ((finalSequence[bytePos] >> bitPos) & 1) === 1;
            bitIndex++;
          }
          // Mask 0: (r + col) % 2 === 0
          const mask = (r + col) % 2 === 0;
          modules[r][col] = (bit ^ mask) ? 1 : 0;
        }
      }
    }
    upwards = !upwards;
  }

  // 7. Format Information (Mask 0, ECC Level M: 101010000010010)
  const formatBits = [1, 0, 1, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0, 1, 0];
  for (let i = 0; i < 6; i++) setModule(8, i, formatBits[i] === 1, true);
  setModule(8, 7, formatBits[6] === 1, true);
  setModule(8, 8, formatBits[7] === 1, true);
  setModule(7, 8, formatBits[8] === 1, true);
  for (let i = 9; i < 15; i++) setModule(14 - i, 8, formatBits[i] === 1, true);

  for (let i = 0; i < 7; i++) setModule(size - 1 - i, 8, formatBits[i] === 1, true);
  for (let i = 7; i < 15; i++) setModule(8, size - 15 + i, formatBits[i] === 1, true);

  return { size, modules };
}

export function generateQrSvgPath(text, targetPixelSize = 126) {
  const { size, modules } = generateQrMatrix(text);
  const cellSize = targetPixelSize / size;
  let path = '';

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c] === 1) {
        const x = (c * cellSize).toFixed(2);
        const y = (r * cellSize).toFixed(2);
        const s = (cellSize + 0.05).toFixed(2);
        path += `M${x},${y}h${s}v${s}h-${s}z `;
      }
    }
  }

  return { size, svgPath: path.trim(), totalSize: targetPixelSize };
}
