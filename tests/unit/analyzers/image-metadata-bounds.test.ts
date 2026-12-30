import { deflateSync } from "node:zlib";
import assert from "node:assert/strict";
import { test } from "node:test";
import { type ImageMetadata, readExif, readProfile, readXmp } from "../../../analyzers/image/metadata.js";
import { jpegMetadata } from "../../../analyzers/jpeg/metadata.js";
import { readPngMetadata } from "../../../analyzers/png/metadata.js";
import type { PngTextChunk } from "../../../analyzers/png/types.js";

void test("bounds JPEG metadata within the supplied view", () => {
  const view = new DataView(new ArrayBuffer(64), 8, 8);
  const segment = { marker: 0xffe1, name: "APP1", length: 8, offset: 0 };

  assert.deepEqual(jpegMetadata(view, [segment]).issues, []);
  assert.equal(jpegMetadata(view, [
    { ...segment, length: 3 }, { ...segment, offset: -1 }, { ...segment, offset: 1 },
    { ...segment, length: Infinity }, { ...segment, offset: NaN }
  ]).issues.length, 5);
});

void test("confines PNG metadata to valid chunk types and compression fields", async () => {
  const meta: ImageMetadata = { issues: [] };
  const texts: PngTextChunk[] = [];
  const text = Buffer.from("Title\0\0\0en\0title\0Hello");
  await readPngMetadata(meta, texts, "iTXt", text);
  await readPngMetadata(meta, texts, "iTXt", Buffer.from("Title\0\x02\0\0\0bad"));
  await readPngMetadata(meta, texts, "iTXt", Buffer.from("Title\0\0\x01\0\0bad"));
  await readPngMetadata(meta, texts, "iTXt", Buffer.from("\0\0\0\0\0"));
  await readPngMetadata(meta, texts, "iCCP", Buffer.from("profile\0\x01"));
  await readPngMetadata(meta, texts, "iTXt", Buffer.from("x".repeat(80) + "\0\0\0\0\0"));

  assert.deepEqual(texts, [{ key: "Title", value: "Hello", length: text.length }]);
  assert.equal(meta.issues.length, 5);
});

void test("warns about malformed UTF-8 and duplicate EXIF and XMP", () => {
  const meta: ImageMetadata = { issues: [] };
  const tiff = Buffer.from("49492a0008000000000000000000", "hex");
  readExif(meta, tiff);
  readExif(meta, tiff);
  readXmp(meta, Uint8Array.of(255));
  readXmp(meta, Buffer.from("<first/>"));
  readXmp(meta, Buffer.from("<last/>"));

  assert.equal(meta.xmp, "<first/>");
  assert.deepEqual(meta.issues, [
    "Duplicate or oversized EXIF.", "Invalid UTF-8 in XMP.",
    "Duplicate, empty or oversized XMP packet."
  ]);
});

void test("checks ICC.1 header fields and tag extents against profile bounds", () => {
  const meta: ImageMetadata = { issues: [] };
  const bytes = Buffer.alloc(152);
  readProfile(meta, bytes);
  bytes.writeUInt32BE(bytes.length);
  bytes.write("acsp", 36);
  bytes.write("mntrRGB XYZ ", 12);
  bytes.write("APPL", 40);
  bytes.write("ABCD1234", 48);
  bytes.write("TEST", 80);
  bytes.writeUInt32BE(3, 64);
  bytes.writeUInt16BE(0x0431, 8);
  bytes.writeUInt32BE(1, 128);
  bytes.writeUInt32BE(144, 136);
  bytes.writeUInt32BE(8, 140);
  readProfile(meta, bytes);

  assert.deepEqual(meta.profile, {
    "Profile size (bytes)": 152, Version: "4.3.1", Class: "mntr", "Color space": "RGB ",
    "Connection space": "XYZ ", Platform: "APPL", Manufacturer: "ABCD", Model: "1234",
    "Rendering intent": 3, Creator: "TEST", Tags: 1
  });
  assert.deepEqual(meta.issues, ["Invalid ICC header or size."]);

  bytes.writeUInt32BE(9, 140);
  readProfile(meta, bytes);
  assert.equal(meta.issues[1], "ICC tag outside profile.");
});

void test("rejects oversized metadata and invalid ICC sizes and signatures", () => {
  const meta: ImageMetadata = { issues: [] };
  // One byte over the local 8 MiB metadata limit.
  const large = new Uint8Array(8 * 1024 * 1024 + 1);
  readExif(meta, large);
  readXmp(meta, large);
  const bytes = Buffer.alloc(132);
  bytes.writeUInt32BE(bytes.length);
  readProfile(meta, bytes);
  bytes.write("acsp", 36);
  bytes.writeUInt32BE(bytes.length - 1);
  readProfile(meta, bytes);
  readProfile(meta, bytes.subarray(0, 3));

  assert.deepEqual(meta.issues, [
    "Duplicate or oversized EXIF.", "Duplicate, empty or oversized XMP packet.",
    "Invalid ICC header or size.", "Invalid ICC header or size.", "Invalid ICC header or size."
  ]);
});

void test("rejects compressed PNG text exceeding the decoded size limit", async () => {
  const meta: ImageMetadata = { issues: [] };
  const compressed = deflateSync(Buffer.alloc(8 * 1024 * 1024 + 1));
  const chunk = Buffer.concat([Buffer.from("Title\0\x01\0\0\0"), compressed]);
  await readPngMetadata(meta, [], "iTXt", chunk);

  assert.deepEqual(meta.issues, ["Invalid iTXt data or metadata limit exceeded."]);
});
