// tgcloud/lib/qr.js
// True ISO/IEC 18004 Compliant QR Code Generator (Version 3-M & Version 4-M with Multi-Block RS Interleaving)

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

  // Select Version 3-M (29x29, 44 data bytes, 1 block of 44+26) for <= 42 bytes,
  // or Version 4-M (33x33, 64 data bytes, 2 interleaved blocks of 32+18) for <= 62 bytes.
  const useV3 = dataLen <= 42;
  const size = useV3 ? 29 : 33;
  const dataCapacity = useV3 ? 44 : 64;
  const alignCenter = useV3 ? 22 : 24;

  if (dataLen > 62) {
    throw new Error(`QR payload too long (${dataLen} bytes, max 62)`);
  }

  const bits = [];
  function pushBits(val, len) {
    for (let i = len - 1; i >= 0; i--) {
      bits.push((val >> i) & 1);
    }
  }

  pushBits(0b0100, 4); // Byte mode
  pushBits(dataLen, 8); // 8-bit character count (Versions 1..9)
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

  let finalSequence;
  if (useV3) {
    // Version 3-M: 1 block of 44 data codewords + 26 ECC codewords
    const ecc = rsCompute(codewords, 26);
    finalSequence = codewords.concat(ecc);
  } else {
    // Version 4-M: 2 blocks of 32 data codewords + 18 ECC codewords each, interleaved per ISO/IEC 18004
    const b1Data = codewords.slice(0, 32);
    const b2Data = codewords.slice(32, 64);
    const b1Ecc = rsCompute(b1Data, 18);
    const b2Ecc = rsCompute(b2Data, 18);

    finalSequence = [];
    for (let i = 0; i < 32; i++) {
      finalSequence.push(b1Data[i], b2Data[i]);
    }
    for (let i = 0; i < 18; i++) {
      finalSequence.push(b1Ecc[i], b2Ecc[i]);
    }
  }

  const totalDataBits = finalSequence.length * 8;
  const modules = Array.from({ length: size }, () => new Array(size).fill(0));
  const isFunction = Array.from({ length: size }, () => new Array(size).fill(false));

  function setModule(r, c, isDark, isReserved = true) {
    if (r >= 0 && r < size && c >= 0 && c < size) {
      modules[r][c] = isDark ? 1 : 0;
      if (isReserved) isFunction[r][c] = true;
    }
  }

  // 1. Finder Patterns + White Separators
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
            setModule(nr, nc, false, true);
          }
        }
      }
    }
  }

  placeFinder(0, 0);
  placeFinder(0, size - 7);
  placeFinder(size - 7, 0);

  // 2. Alignment Pattern
  for (let r = -2; r <= 2; r++) {
    for (let c = -2; c <= 2; c++) {
      const isBorder = Math.max(Math.abs(r), Math.abs(c)) === 2;
      const isCenter = r === 0 && c === 0;
      setModule(alignCenter + r, alignCenter + c, isBorder || isCenter, true);
    }
  }

  // 3. Timing Patterns
  for (let i = 8; i < size - 8; i++) {
    const bit = i % 2 === 0;
    if (!isFunction[6][i]) setModule(6, i, bit, true);
    if (!isFunction[i][6]) setModule(i, 6, bit, true);
  }

  // 4. Dark Module
  setModule(size - 8, 8, true, true);

  // 5. Reserve Format Info Areas
  for (let i = 0; i < 9; i++) {
    isFunction[8][i] = true;
    isFunction[i][8] = true;
  }
  for (let i = 0; i < 8; i++) {
    isFunction[8][size - 1 - i] = true;
    isFunction[size - 1 - i][8] = true;
  }

  // 6. Data Placement (Zig-Zag) + Mask 0: (r + col) % 2 === 0
  let bitIndex = 0;
  let upwards = true;

  for (let right = size - 1; right > 0; right -= 2) {
    if (right === 6) right--;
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
          const mask = (r + col) % 2 === 0;
          modules[r][col] = (bit ^ mask) ? 1 : 0;
        }
      }
    }
    upwards = !upwards;
  }

  // 7. Format Information (ECC M = 00, Mask 0 = 000 -> BCH(15,5) ^ 0x5412 = 0x5412 -> 101010000010010 MSB..LSB)
  const formatWord = 0x5412;
  const fBits = [];
  for (let i = 14; i >= 0; i--) {
    fBits.push((formatWord >> i) & 1);
  }

  // Top-left copy (MSB at (8,0) -> LSB at (0,8))
  const topLeftCoords = [
    [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
    [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8],
  ];
  for (let i = 0; i < 15; i++) {
    setModule(topLeftCoords[i][0], topLeftCoords[i][1], fBits[i] === 1, true);
  }

  // Split copy (MSB at (size-1, 8) -> bit 7 at (8, size-8) -> LSB at (8, size-1))
  const splitCoords = [
    [size - 1, 8], [size - 2, 8], [size - 3, 8], [size - 4, 8],
    [size - 5, 8], [size - 6, 8], [size - 7, 8],
    [8, size - 8], [8, size - 7], [8, size - 6], [8, size - 5],
    [8, size - 4], [8, size - 3], [8, size - 2], [8, size - 1],
  ];
  for (let i = 0; i < 15; i++) {
    setModule(splitCoords[i][0], splitCoords[i][1], fBits[i] === 1, true);
  }

  return { size, modules };
}

export function generateQrSvgPath(text, targetPixelSize = 112) {
  const { size, modules } = generateQrMatrix(text);
  const cellSize = targetPixelSize / size;
  let path = '';

  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (modules[r][c] === 1) {
        const x = (c * cellSize).toFixed(3);
        const y = (r * cellSize).toFixed(3);
        const s = cellSize.toFixed(3);
        path += `M${x},${y}h${s}v${s}h-${s}z`;
      }
    }
  }

  return { size, svgPath: path, totalSize: targetPixelSize };
}
