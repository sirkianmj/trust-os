// tgcloud/lib/qr.js
// Standard ISO/IEC 18004 QR Code Matrix & Crisp SVG Path Generator (Bundled for TGCloud V8 Isolates)
import { QRCode } from './qr_bundle.js';

export function generateQrMatrix(text) {
  const qr = QRCode.create(String(text || ''), {
    errorCorrectionLevel: 'L',
  });
  const size = qr.modules.size;
  const data = qr.modules.data;
  const modules = [];

  for (let r = 0; r < size; r++) {
    const row = new Array(size);
    for (let c = 0; c < size; c++) {
      row[c] = data[r * size + c] ? 1 : 0;
    }
    modules.push(row);
  }

  return { size, modules };
}

export function generateQrSvgPath(text, targetPixelSize = 120) {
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
