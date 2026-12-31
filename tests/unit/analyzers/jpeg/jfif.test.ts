import assert from "node:assert/strict";
import { test } from "node:test";
import { parseJpeg } from "../../../../analyzers/jpeg/index.js";
import { renderJpeg } from "../../../../renderers/jpeg/index.js";
import { createJpegFile } from "../../../fixtures/image-sample-files.js";

// JFIF 1.02, APP0 header and extension layouts, pp. 5-7.
const header = Buffer.from("JFIF\0\x01\x02\0\0\x04\0\x03\0\0", "binary");
const extension = (code: number, ...data: number[]) =>
  Buffer.concat([Buffer.from("JFXX\0"), Buffer.from([code, ...data])]);
const parse = (...records: Buffer[]) => {
  const segments = records.map(record => {
    const marker = Buffer.from([255, 224, 0, 0]);
    marker.writeUInt16BE(record.length + 2, 2);
    return Buffer.concat([marker, record]);
  });
  return parseJpeg(new File([Buffer.concat([
    Buffer.from([255, 216]), ...segments, Buffer.from([255, 217])
  ])], "jfif.jpg"));
};

void test("identifies APP0 by exact terminated signature only", async () => {
  const result = await parse(Buffer.from("JFIFXnot-a-header"), Buffer.from("JFXX!"), header);

  assert.deepEqual(result?.segments.map(item => item.name), ["APP0", "APP0", "APP0 (JFIF)", "EOI (End of Image)"]);
  assert.ok(result?.jfif);
  assert.match(renderJpeg(result), /immediately follow SOI/);
});

void test("reads RGB thumbnails in JFIF and JFXX and expands indexed color", async () => {
  const palette = Buffer.alloc(768);
  palette.set([1, 2, 3], 765);
  const inline = Buffer.concat([header.subarray(0, 12), Buffer.from([1, 1, 4, 5, 6])]);
  const result = await parse(inline, extension(0x13, 1, 1, 7, 8, 9),
    extension(0x11, 1, 1, ...palette, 255));

  assert.deepEqual(result?.thumbnails.map(item => Array.from(item.bytes)), [
    [4, 5, 6], [7, 8, 9], [1, 2, 3]
  ]);
  assert.deepEqual(result?.metadata?.issues, []);
  assert.equal(renderJpeg(result).match(/data:image\/bmp;base64/g)?.length, 3);
  assert.match(renderJpeg(result), /3:4/);
});

void test("extracts a JPEG thumbnail without recursively parsing its APP0", async () => {
  const bytes = new Uint8Array(await createJpegFile().arrayBuffer());
  const result = await parse(header, extension(0x10, ...bytes));

  assert.deepEqual(result?.thumbnails[0]?.bytes, bytes);
  assert.match(renderJpeg(result), /data:image\/jpeg;base64,/);
});

void test("reports malformed APP0 without using bytes from following segments", async () => {
  const result = await parse(Buffer.from("JFIF\0"), Buffer.from("JFXX\0"),
    extension(0x10, 255, 216, 255, 217), extension(0x11, 1, 1), extension(0x13, 1),
    extension(0x13, 0, 1), extension(0x13, 1, 1, 2, 3), extension(0x88));
  const html = renderJpeg(result);

  assert.deepEqual(result?.thumbnails, []);
  assert.match(html, /truncated JFIF/i);
  assert.match(html, /extension code/i);
  assert.match(html, /invalid JPEG/i);
  assert.match(html, /0x88/);
  assert.doesNotMatch(html, /<img /);
});

void test("reports invalid densities, old versions, duplicates and extra bytes", async () => {
  const bad = Buffer.from(header);
  bad[6] = 1;
  bad[7] = 3;
  bad[9] = 0;
  const html = renderJpeg(await parse(Buffer.concat([bad, Buffer.of(1)]),
    extension(0x13, 1, 1, 1, 2, 3), header));

  assert.match(html, /density.*zero/i);
  assert.match(html, /unknown.*3/i);
  assert.match(html, /1.02/);
  assert.match(html, /duplicate JFIF/i);
  assert.match(html, /extra byte/i);
});

void test("warns when APP0 itself is truncated", async () => {
  const result = await parseJpeg(new File([Buffer.from("ffd8ffe000104a46494600", "hex")], "short"));

  assert.match(renderJpeg(result), /truncated APP0/i);
});

void test("keeps the first 32 thumbnails and bounds total preview pixels", async () => {
  const tile = extension(0x13, 1, 1, 1, 2, 3);
  const many = await parse(header, ...Array.from({ length: 33 }, () => tile));
  // T.81 single-component SOF0 with 2000 x 2000 pixels, the local preview budget.
  const large = Buffer.from("ffd8ffc0000b0807d007d001011100ffda0008010100003f0001ffd9", "hex");
  const bounded = await parse(header, extension(0x10, ...large), tile);

  assert.equal(many?.thumbnails.length, 32);
  assert.deepEqual(many?.metadata?.issues, ["APP0 thumbnail preview limit exceeded."]);
  assert.equal(bounded?.thumbnails.length, 1);
  assert.deepEqual(bounded?.metadata?.issues, ["APP0 thumbnail preview limit exceeded."]);
});

void test("shows offsets and reports orphan, invalid unit and truncated extension", async () => {
  const orphan = await parse(extension(0x13, 1), Buffer.from("JFIF"));
  const units = Buffer.from(header);
  units[7] = 3;
  const result = await parse(units);

  assert.deepEqual(orphan?.metadata?.issues, [
    "JFXX should immediately follow JFIF or another JFXX segment.",
    "APP0 at 2: Truncated JFXX thumbnail dimensions."
  ]);
  assert.deepEqual(result?.metadata?.issues, ["Unknown JFIF density unit 3."]);
  assert.equal(orphan?.jfif, null);
});
