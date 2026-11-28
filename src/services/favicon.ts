/**
 * Programmatic TxFirewall favicon assets (SVG + multi-size 16x16 & 32x32 32-bit BGRA ICO).
 * Zero runtime dependencies; bundled inside src/ so Docker/Railway builds always serve /favicon.ico.
 */

export const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" width="32" height="32">
  <rect x="0" y="0" width="32" height="32" rx="7" fill="#09090b"/>
  <path d="M16 4.5 L26 8 L26 15.5 C26 21.8 21.5 25.7 16 27.5 C10.5 25.7 6 21.8 6 15.5 L6 8 Z" fill="#10b981"/>
  <path d="M11 16 L14.6 19.6 L21.6 12.6" fill="none" stroke="#09090b" stroke-width="3.5" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
`;

const BG_RGB: readonly [number, number, number] = [9, 9, 11]; // #09090b (zinc-950)
const SHIELD_RGB: readonly [number, number, number] = [16, 185, 129]; // #10b981 (emerald-500)

function distToSegment(px: number, py: number, ax: number, ay: number, bx: number, by: number): number {
  const vx = bx - ax;
  const vy = by - ay;
  const wx = px - ax;
  const wy = py - ay;
  const lenSq = vx * vx + vy * vy;
  const t = lenSq > 0 ? Math.max(0, Math.min(1, (wx * vx + wy * vy) / lenSq)) : 0;
  const dx = px - (ax + t * vx);
  const dy = py - (ay + t * vy);
  return Math.hypot(dx, dy);
}

function insideRoundedSquare(x: number, y: number): boolean {
  const halfExtent = 16.0;
  const radius = 7.0;
  const inner = halfExtent - radius;
  const ax = Math.abs(x - 16);
  const ay = Math.abs(y - 16);
  if (ax > halfExtent || ay > halfExtent) return false;
  const dx = Math.max(ax - inner, 0);
  const dy = Math.max(ay - inner, 0);
  return dx * dx + dy * dy <= radius * radius;
}

function insideShield(x: number, y: number): boolean {
  if (y < 4.5 || y > 27.5) return false;
  const u = Math.abs(x - 16);
  if (u > 10.0) return false;
  if (y < 4.5 + 0.35 * u) return false;
  if (y <= 15.5) return true;
  const t = (y - 15.5) / 12.0;
  const maxU = 10.0 * (1 - Math.pow(t, 1.65));
  return u <= maxU;
}

function insideCheckmark(x: number, y: number): boolean {
  const capRadius = 1.75;
  return (
    distToSegment(x, y, 11.0, 16.0, 14.6, 19.6) <= capRadius ||
    distToSegment(x, y, 14.6, 19.6, 21.6, 12.6) <= capRadius
  );
}

/**
 * Supersampled (8x8) RGBA rasterizer in 32x32 design space.
 * Returns top-down RGBA bytes (size * size * 4).
 */
export function renderFaviconRgba(size: number): Uint8Array<ArrayBuffer> {
  const samples = 8;
  const totalSamples = samples * samples;
  const out = new Uint8Array(new ArrayBuffer(size * size * 4));
  const scale = 32 / size;

  for (let py = 0; py < size; py++) {
    for (let px = 0; px < size; px++) {
      let rAcc = 0;
      let gAcc = 0;
      let bAcc = 0;
      let aAcc = 0;

      for (let sy = 0; sy < samples; sy++) {
        const y = (py + (sy + 0.5) / samples) * scale;
        for (let sx = 0; sx < samples; sx++) {
          const x = (px + (sx + 0.5) / samples) * scale;
          if (!insideRoundedSquare(x, y)) continue;
          const color = insideShield(x, y) && !insideCheckmark(x, y) ? SHIELD_RGB : BG_RGB;
          rAcc += color[0];
          gAcc += color[1];
          bAcc += color[2];
          aAcc += 1;
        }
      }

      const idx = (py * size + px) * 4;
      if (aAcc > 0) {
        out[idx] = Math.round(rAcc / aAcc);
        out[idx + 1] = Math.round(gAcc / aAcc);
        out[idx + 2] = Math.round(bAcc / aAcc);
        out[idx + 3] = Math.round((aAcc / totalSamples) * 255);
      }
    }
  }
  return out;
}

function encodeBmpDibEntry(size: number, rgbaTopDown: Uint8Array): Uint8Array {
  const xorBytes = size * size * 4;
  const andRowStride = Math.ceil(size / 32) * 4;
  const andBytes = andRowStride * size;
  const total = 40 + xorBytes + andBytes;
  const buf = new Uint8Array(total);
  const view = new DataView(buf.buffer);

  // BITMAPINFOHEADER (40 bytes)
  view.setUint32(0, 40, true); // biSize
  view.setInt32(4, size, true); // biWidth
  view.setInt32(8, size * 2, true); // biHeight (XOR + AND)
  view.setUint16(12, 1, true); // biPlanes
  view.setUint16(14, 32, true); // biBitCount (32-bit BGRA)
  view.setUint32(16, 0, true); // biCompression = BI_RGB
  view.setUint32(20, xorBytes + andBytes, true); // biSizeImage

  // Bottom-up BGRA XOR bitmap + bottom-up 1bpp AND mask
  let xorOffset = 40;
  const andBase = 40 + xorBytes;
  for (let y = size - 1; y >= 0; y--) {
    const andRowStart = andBase + (size - 1 - y) * andRowStride;
    for (let x = 0; x < size; x++) {
      const src = (y * size + x) * 4;
      const r = rgbaTopDown[src]!;
      const g = rgbaTopDown[src + 1]!;
      const b = rgbaTopDown[src + 2]!;
      const a = rgbaTopDown[src + 3]!;
      buf[xorOffset++] = b;
      buf[xorOffset++] = g;
      buf[xorOffset++] = r;
      buf[xorOffset++] = a;
      if (a < 128) {
        buf[andRowStart + (x >> 3)]! |= 0x80 >> (x & 7);
      }
    }
  }

  return buf;
}

function buildMultiSizeIco(sizes: readonly number[]): Uint8Array<ArrayBuffer> {
  const entries = sizes.map((size) => ({
    size,
    data: encodeBmpDibEntry(size, renderFaviconRgba(size)),
  }));

  const headerSize = 6 + entries.length * 16;
  const totalSize = headerSize + entries.reduce((sum, e) => sum + e.data.byteLength, 0);
  const ico = new Uint8Array(new ArrayBuffer(totalSize));
  const view = new DataView(ico.buffer);

  // ICONDIR header
  view.setUint16(0, 0, true); // reserved
  view.setUint16(2, 1, true); // type = 1 (ICO)
  view.setUint16(4, entries.length, true); // count

  let dataOffset = headerSize;
  entries.forEach((entry, i) => {
    const dir = 6 + i * 16;
    ico[dir] = entry.size === 256 ? 0 : entry.size;
    ico[dir + 1] = entry.size === 256 ? 0 : entry.size;
    ico[dir + 2] = 0; // colorCount
    ico[dir + 3] = 0; // reserved
    view.setUint16(dir + 4, 1, true); // planes
    view.setUint16(dir + 6, 32, true); // bitCount
    view.setUint32(dir + 8, entry.data.byteLength, true); // bytesInRes
    view.setUint32(dir + 12, dataOffset, true); // imageOffset
    ico.set(entry.data, dataOffset);
    dataOffset += entry.data.byteLength;
  });

  return ico;
}

/** Multi-size (16x16 + 32x32) 32-bit BGRA ICO container generated once at startup. */
export const FAVICON_ICO: Uint8Array<ArrayBuffer> = buildMultiSizeIco([16, 32]);
