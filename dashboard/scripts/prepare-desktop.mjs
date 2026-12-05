// Deterministic temporary compile-probe icon resources (PNG and ICO).
// Neither is a distribution asset.
import { mkdirSync, writeFileSync } from "node:fs";
import { deflateSync } from "node:zlib";
function chunk(name, data) {
  const type = Buffer.from(name);
  let crc = 0xffffffff;
  for (const byte of Buffer.concat([type, data])) {
    crc ^= byte;
    for (let i = 0; i < 8; i++) crc = (crc >>> 1) ^ ((crc & 1) ? 0xedb88320 : 0);
  }
  const length = Buffer.alloc(4), checksum = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  checksum.writeUInt32BE((crc ^ 0xffffffff) >>> 0);
  return Buffer.concat([length, type, data, checksum]);
}
const size = 32, header = Buffer.alloc(13);
header.writeUInt32BE(size, 0);
header.writeUInt32BE(size, 4);
header[8] = 8; header[9] = 6;
const pixels = Buffer.alloc(size * (1 + size * 4));
for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) {
  const i = y * (1 + size * 4) + 1 + x * 4;
  const mark = (x >= 7 && x <= 24 && y >= 7 && y <= 24 &&
    (x <= 10 || y <= 10 || (y >= 15 && y <= 18 && x <= 20)));
  pixels.set(mark ? [225, 239, 255, 255] : [24, 54, 90, 255], i);
}
mkdirSync("src-tauri/icons", { recursive: true });
const png = Buffer.concat([
  Buffer.from([137,80,78,71,13,10,26,10]), chunk("IHDR", header),
  chunk("IDAT", deflateSync(pixels)), chunk("IEND", Buffer.alloc(0)),
]);
writeFileSync("src-tauri/icons/icon.png", png);
// ICO directory with one 32x32 RGBA PNG payload (Vista+ icon format).
const directory = Buffer.alloc(22);
directory.writeUInt16LE(1, 2);
directory.writeUInt16LE(1, 4);
directory[6] = size;
directory[7] = size;
directory.writeUInt16LE(1, 10);
directory.writeUInt16LE(32, 12);
directory.writeUInt32LE(png.length, 14);
directory.writeUInt32LE(directory.length, 18);
writeFileSync("src-tauri/icons/icon.ico", Buffer.concat([directory, png]));
