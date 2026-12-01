// Checks a sponsor logo before the directory hands it to players: a whole,
// well-formed PNG within the size limits, or nothing. The players' clients
// decode it again with their own limits; this only keeps a broken or hostile
// file from being served at all.
import { inflateSync, crc32 } from "node:zlib";

export const LOGO_MAX_BYTES = 256 * 1024;
export const LOGO_MAX_WIDTH = 1024;
export const LOGO_MAX_HEIGHT = 512;
const SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
// Allowed bit depths per colour type.
const DEPTHS = { 0: [1, 2, 4, 8, 16], 2: [8, 16], 3: [1, 2, 4, 8], 4: [8, 16], 6: [8, 16] };
const CHANNELS = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };
// Adam7 passes: start x, start y, step x, step y.
const ADAM7 = [[0, 0, 8, 8], [4, 0, 8, 8], [0, 4, 4, 8], [2, 0, 4, 4], [0, 2, 2, 4], [1, 0, 2, 2], [0, 1, 1, 2]];

const bad = (message) => Object.assign(new Error(message), { status: 400 });

// The image data's size once inflated: one filter byte and the packed pixels per row, per pass.
function inflatedSize(width, height, bitsPerPixel, interlaced) {
  const row = (w) => 1 + Math.ceil((w * bitsPerPixel) / 8);
  if (!interlaced) return height * row(width);
  let total = 0;
  for (const [x0, y0, dx, dy] of ADAM7) {
    const w = Math.ceil((width - x0) / dx), h = Math.ceil((height - y0) / dy);
    if (w > 0 && h > 0) total += h * row(w);
  }
  return total;
}

// Returns { width, height } of a valid logo, or throws a 400 error saying what is wrong.
export function checkLogo(buf) {
  if (!Buffer.isBuffer(buf) || buf.length > LOGO_MAX_BYTES) throw bad("logo larger than 256 KB");
  if (buf.length < 8 || !buf.subarray(0, 8).equals(SIGNATURE)) throw bad("logo is not a PNG");
  let at = 8, header = null, palette = false, idat = [], ended = false, chunks = 0, idatDone = false;
  while (at < buf.length) {
    if (ended) throw bad("logo has data after its end");
    if (buf.length - at < 12) throw bad("logo is cut short");
    const length = buf.readUInt32BE(at);
    const type = buf.toString("latin1", at + 4, at + 8);
    if (!/^[A-Za-z]{4}$/.test(type)) throw bad("logo is damaged");
    if (length > buf.length - at - 12) throw bad("logo is cut short");
    const data = buf.subarray(at + 8, at + 8 + length);
    if (crc32(buf.subarray(at + 4, at + 8 + length)) !== buf.readUInt32BE(at + 8 + length)) throw bad("logo is damaged");
    if (++chunks > 1024) throw bad("logo is damaged");
    if (!header && type !== "IHDR") throw bad("logo is damaged");
    if (type === "IHDR") {
      if (header || length !== 13) throw bad("logo is damaged");
      const [width, height] = [data.readUInt32BE(0), data.readUInt32BE(4)];
      const [depth, colour, compression, filter, interlace] = data.subarray(8, 13);
      if (!DEPTHS[colour]?.includes(depth) || compression !== 0 || filter !== 0 || interlace > 1) throw bad("logo is damaged");
      if (width < 1 || height < 1 || width > LOGO_MAX_WIDTH || height > LOGO_MAX_HEIGHT) throw bad("logo larger than 1024x512 pixels");
      header = { width, height, depth, colour, interlace };
    } else if (type === "PLTE") {
      if (length === 0 || length % 3 || length > 768 || idat.length) throw bad("logo is damaged");
      palette = true;
    } else if (type === "IDAT") {
      if (idatDone) throw bad("logo is damaged");
      idat.push(data);
    } else if (type === "IEND") {
      ended = true;
    } else {
      // Ancillary chunks (lower-case first letter) may be skipped; an unknown critical one may not.
      if (type.charCodeAt(0) < 0x61) throw bad("logo is damaged");
      if (idat.length) idatDone = true;
    }
    at += 12 + length;
  }
  if (!header || !ended || !idat.length) throw bad("logo is cut short");
  if (header.colour === 3 && !palette) throw bad("logo is damaged");
  const want = inflatedSize(header.width, header.height, header.depth * CHANNELS[header.colour], header.interlace === 1);
  let pixels;
  try {
    pixels = inflateSync(Buffer.concat(idat), { maxOutputLength: want + 1 });
  } catch {
    throw bad("logo is damaged");
  }
  if (pixels.length !== want) throw bad("logo is cut short");
  return { width: header.width, height: header.height };
}
