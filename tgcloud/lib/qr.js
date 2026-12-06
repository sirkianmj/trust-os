// tgcloud/lib/qr.js
// Standard ISO/IEC 18004 QR Code Matrix & Crisp Integer-Grid SVG Path Generator
import { QRCode } from './qr_bundle.js';

export function generateQrMatrix(text) {
  const qr = QRCode.create(String(text || ''), {
    errorCorrectionLevel: 'M',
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

export function generateQrSvgPath(text, targetPixelSize = 168) {
  const { size, modules } = generateQrMatrix(text);
  // Build path in exact integer module units (0..size) and scale cleanly via <svg viewBox>
  let path = '';
  for (let r = 0; r < size; r++) {
    let runStart = -1;
    for (let c = 0; c <= size; c++) {
      const bit = c < size ? modules[r][c] : 0;
      if (bit === 1 && runStart === -1) {
        runStart = c;
      } else if (bit === 0 && runStart !== -1) {
        const w = c - runStart;
        path += `M${runStart} ${r}h${w}v1h-${w}z`;
        runStart = -1;
      }
    }
  }

  return { size, svgPath: path, totalSize: targetPixelSize };
}
