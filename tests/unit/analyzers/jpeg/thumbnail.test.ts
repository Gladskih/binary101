import assert from "node:assert/strict";
import { test } from "node:test";
import { compressedThumbnail, rawThumbnail } from "../../../../analyzers/jpeg/thumbnail.js";

// ITU-T T.81 Annex B. Single-component frame and scan, 2 by 3 pixels.
const frame = "ffc0000b080003000201011100";
const scan = "ffda0008010100003f0001";
const decode = (body: string) => compressedThumbnail(Buffer.from("ffd8" + body + "ffd9", "hex"));

void test("bounds JPEG markers and rejects missing frame or scan", () => {
  assert.equal(compressedThumbnail(Buffer.alloc(3)), null);
  assert.equal(compressedThumbnail(Buffer.from("00d8" + frame + scan + "ffd9", "hex")), null);
  assert.equal(compressedThumbnail(Buffer.from("ffd8" + frame + scan + "ff00", "hex")), null);
  assert.equal(decode(""), null);
  assert.equal(decode(scan), null);
  assert.equal(decode(frame), null);
  assert.equal(decode("ffffffffff"), null);
  assert.equal(decode("00fe0002" + frame + scan), null);
  assert.equal(decode("fffeffff" + frame + scan), null);
  assert.equal(decode("fffe0001" + frame + scan), null);
  assert.equal(decode(frame + frame + scan), null);
  assert.equal(decode(frame + scan.slice(0, -2)), null);
  assert.equal(decode(frame + "ffda0007000000000000"), null);
  assert.equal(decode(frame + "ffda0008020100003f0001"), null);
});

void test("checks frame size, component count and nonzero dimensions", () => {
  assert.equal(decode("ffc00002" + scan), null);
  assert.equal(decode("ffc00008080003000201" + scan), null);
  assert.equal(decode("ffc0000e080003000202011100021100" + scan), null);
  assert.equal(decode("ffc0000b080000000201011100" + scan), null);
  assert.equal(decode("ffc0000b080003000001011100" + scan), null);
  assert.equal(decode("ffc0000b080003000201041100" + scan), null);
  assert.equal(decode("ffc4000b080003000201011100" + scan), null);
});

void test("accepts fill bytes, empty comments and a structurally complete scan", () => {
  const result = decode("fffffe0002" + frame + scan);

  assert.equal(result?.width, 2);
  assert.equal(result?.height, 3);
  assert.equal(result?.format, "JFXX JPEG");
});

void test("requires exact lengths for packed and indexed pixels", () => {
  assert.equal(rawThumbnail(Buffer.alloc(0), "JFIF RGB", 0, 0), null);
  assert.match(String(rawThumbnail(Buffer.alloc(3), "JFXX RGB", 1, 0)), /zero/);
  assert.match(String(rawThumbnail(Buffer.alloc(4), "JFIF RGB", 1, 1)), /requires 3 bytes/);
  assert.match(String(rawThumbnail(Buffer.alloc(768), "JFXX indexed", 2, 3)), /requires 774 bytes/);
});
