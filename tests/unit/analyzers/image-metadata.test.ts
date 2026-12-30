import assert from "node:assert/strict";
import { test } from "node:test";
import { deflateSync } from "node:zlib";
import { parsePng } from "../../../analyzers/png/index.js";
import { parseJpeg } from "../../../analyzers/jpeg/index.js";
import { renderPng } from "../../../renderers/png/index.js";
import { renderJpeg } from "../../../renderers/jpeg/index.js";

const png = (...chunks: [string, Buffer][]) => {
  const parts: Buffer[] = [Buffer.from("89504e470d0a1a0a", "hex")];
  for (const [type, data] of chunks) {
    const header = Buffer.alloc(8);
    header.writeUInt32BE(data.length);
    header.write(type, 4);
    parts.push(header, data, Buffer.alloc(4));
  }
  return new File([Buffer.concat(parts)], "test.png");
};

const jpeg = (...segments: [number, Buffer][]) => {
  const parts: Buffer[] = [Buffer.from([255, 216])];
  for (const [marker, data] of segments) {
    const header = Buffer.from([255, marker, 0, 0]);
    header.writeUInt16BE(data.length + 2, 2);
    parts.push(header, data);
  }
  return new File([Buffer.concat(parts)], "test.jpg");
};

// ICC.1 header, tag count and profile signature.
const profile = Buffer.alloc(132);
profile.writeUInt32BE(profile.length);
profile.write("RGB ", 16);
profile.write("acsp", 36);
const packet = "<x:xmpmeta>Камера</x:xmpmeta>";

void test("PNG reads TIFF, compressed XMP and ICC", async () => {
  const result = await parsePng(png(
    ["eXIf", Buffer.from("49492a0008000000000000000000", "hex")],
    ["iTXt", Buffer.concat([Buffer.from("XML:com.adobe.xmp\0\x01\0\0\0"), deflateSync(packet)])],
    ["iCCP", Buffer.concat([Buffer.from("color\0\0"), deflateSync(profile)])]
  ));

  assert.ok(result?.metadata?.exif);
  assert.deepEqual(result.metadata.issues, []);
  assert.match(renderPng(result), /EXIF/);
  assert.match(renderPng(result), /&lt;x:xmpmeta>Камера/);
  assert.match(renderPng(result), /RGB/);
});

void test("JPEG separates XMP from EXIF and assembles reordered ICC", async () => {
  const result = await parseJpeg(jpeg(
    [225, Buffer.from("http://ns.adobe.com/xap/1.0/\0" + packet)],
    [226, Buffer.concat([Buffer.from("ICC_PROFILE\0\x02\x02"), profile.subarray(32)])],
    [226, Buffer.concat([Buffer.from("ICC_PROFILE\0\x01\x02"), profile.subarray(0, 32)])]
  ));

  assert.equal(result?.hasExif, false);
  assert.equal(result?.hasIcc, true);
  assert.deepEqual(result?.metadata?.issues, []);
  assert.match(renderJpeg(result), /Камера/);
  assert.match(renderJpeg(result), /RGB/);
});

void test("damaged PNG records produce visible warnings", async () => {
  const html = renderPng(await parsePng(png(
    ["eXIf", Buffer.alloc(1)], ["iCCP", Buffer.from("bad\0\0x")],
    ["iTXt", Buffer.from("missing")], ["caBX", Buffer.alloc(1)]
  )));

  assert.match(html, /Invalid EXIF/);
  assert.match(html, /Invalid iCCP/);
  assert.match(html, /Invalid iTXt/);
  assert.match(html, /C2PA/);
});

void test("JPEG confines TIFF offsets to APP1 and rejects missing ICC parts", async () => {
  const result = await parseJpeg(jpeg(
    [225, Buffer.from("Exif\0\0II*\0\x08\0\0\0")],
    [226, Buffer.from("ICC_PROFILE\0\x01\x02")]
  ));

  assert.equal(result?.exif, null);
  assert.match(renderJpeg(result), /Incomplete ICC/);
});

void test("reconstructs extended XMP in offset order", async () => {
  const part = (offset: number, text: string) => {
    const header = Buffer.alloc(8);
    header.writeUInt32BE(6);
    header.writeUInt32BE(offset, 4);
    return Buffer.concat([
      Buffer.from("http://ns.adobe.com/xmp/extension/\0" + "A".repeat(32)), header, Buffer.from(text)
    ]);
  };

  assert.match(renderJpeg(await parseJpeg(jpeg([225, part(3, "bc>")], [225, part(0, "<ab")]))),
    /&lt;abbc>/);
  assert.match(renderJpeg(await parseJpeg(jpeg([225, part(0, "abc")], [225, part(2, "def")]))),
    /Invalid extended/);
  assert.match(renderJpeg(await parseJpeg(jpeg([225, part(0, "abc")]))), /Invalid extended/);
  assert.match(renderJpeg(await parseJpeg(jpeg([225, part(1, "abc")]))), /Invalid extended/);
});

void test("rejects inconsistent ICC and XMP data", async () => {
  const damaged = Buffer.from(profile);
  damaged.writeUInt32BE(1, 128);
  const html = renderJpeg(await parseJpeg(jpeg(
    [226, Buffer.concat([Buffer.from("ICC_PROFILE\0\x01\x01"), damaged])],
    [225, Buffer.from("http://ns.adobe.com/xap/1.0/\0")]
  )));

  assert.match(html, /Truncated ICC/);
  assert.match(html, /empty or oversized XMP/);
});

void test("distinguishes APP identifiers and preserves EXIF in the presence of unrelated segments", async () => {
  // ITU-T T.81 APP1, APP2 and APP11. JPEG XT uses JP as the APP11 common identifier.
  const result = await parseJpeg(jpeg(
    [225, Buffer.from("Exif\0\0II*\0\x08\0\0\0\0\0\0\0\0\0")],
    [226, Buffer.from("MPF\0")], [235, Buffer.from("JX")], [235, Buffer.from("J")]
  ));

  assert.ok(result?.exif);
  assert.equal(result.hasExif, true);
  assert.equal(result.hasIcc, false);
  assert.deepEqual(result.metadata?.issues, []);
  assert.deepEqual(result.segments.map(item => item.name), ["APP1", "APP2", "APP11", "APP11"]);
});

void test("warns about unreadable APP11 credentials and invalid ICC ordering", async () => {
  const result = await parseJpeg(jpeg(
    [235, Buffer.from("JP")], [226, Buffer.from("ICC_PROFILE\0\x02\x01")]
  ));

  assert.equal(result?.metadata?.issues[0], "Invalid ICC sequence numbers.");
  assert.match(result?.metadata?.issues[1] ?? "", /C2PA/);
});

void test("reads uncompressed Adobe XMP after the PNG text preview limit", async () => {
  const text: [string, Buffer] = ["iTXt", Buffer.from("Key\0\0\0\0\0value")];
  const result = await parsePng(png(
    ...Array.from({ length: 9 }, () => text),
    ["iTXt", Buffer.from("XML:com.adobe.xmp\0\0\0\0\0" + packet)]
  ));

  assert.equal(result?.texts.length, 8);
  assert.equal(result?.metadata?.xmp, packet);
  assert.deepEqual(result?.metadata?.issues, []);
});
