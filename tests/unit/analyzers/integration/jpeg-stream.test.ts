import assert from "node:assert/strict";
import { test } from "node:test";
import { parseJpeg } from "../../../../analyzers/jpeg/index.js";
import { imageProbes } from "../../../../analyzers/probes/magic-images.js";
import { renderJpeg } from "../../../../renderers/jpeg/index.js";
import { createJpegFile } from "../../../fixtures/image-sample-files.js";

// T.81 Annex B: APPn length includes the length field and excludes the marker.
function application(marker: number, payload: Buffer) {
  const header = Buffer.from([255, marker, 0, 0]);
  header.writeUInt16BE(payload.length + 2, 2);
  return Buffer.concat([header, payload]);
}

function withRecords(...parts: Buffer[]) {
  const sample = Buffer.from(createJpegFile().data);
  return new File([Buffer.concat([
    sample.subarray(0, 2), ...parts, sample.subarray(4 + sample.readUInt16BE(4))
  ])], "example.jpg");
}

async function probe(file: File, length: number) {
  const view = new DataView(await file.slice(0, length).arrayBuffer());
  return imageProbes.map(check => check(view)).find(Boolean) ?? null;
}

void test("identifies headers in short windows without confusing JFXX and JFIF", async () => {
  const original = createJpegFile();
  const exif = withRecords(application(0xe1, Buffer.from("Exif\0\0II")));
  const orphan = withRecords(application(0xe0, Buffer.from("JFXX\0\x13\x01\x01RGB")));
  const other = withRecords(application(0xe0, Buffer.from("Other payload!")));

  assert.equal(await probe(original, 2), "JPEG image");
  assert.equal(await probe(original, 10), "JPEG image");
  assert.equal(await probe(original, 11), "JPEG image (JFIF)");
  assert.equal(await probe(exif, 11), "JPEG image");
  assert.equal(await probe(exif, 12), "JPEG image (EXIF)");
  assert.equal(await probe(orphan, 32), "JPEG image");
  assert.equal(await probe(other, 32), "JPEG image");
  assert.match(renderJpeg(await parseJpeg(orphan)), /JFXX should immediately follow/);
  assert.equal((await parseJpeg(other))?.jfif, null);
});

void test("preserves the outer image for every truncated JPEG thumbnail prefix", async () => {
  await checkPrefixes(Buffer.from(createJpegFile().data));
});

async function checkPrefixes(sample: Buffer) {
  // JFIF 1.02 p. 6, JFXX extension 0x10 contains a JPEG interchange stream.
  for (let end = 0; end < sample.length; end++) {
    const data = Buffer.concat([Buffer.from("JFXX\0\x10"), sample.subarray(0, end)]);
    const parsed = await parseJpeg(withRecords(application(0xe0, data)));

    assert.equal(parsed?.hasEoi, true);
    assert.equal(parsed.thumbnails.length, 0);
    assert.match(parsed.metadata?.issues.at(-1) ?? "", /Invalid JPEG thumbnail/);
  }
}

void test("renders indexed RGB data and bounds repeated previews even with obsolete JFIF", async () => {
  const palette = Buffer.alloc(768);
  palette.set([3, 5, 7], 3);
  const indexed = application(0xe0, Buffer.concat([
    Buffer.from("JFXX\0\x11\x02\x01"), palette, Buffer.of(1, 0)
  ]));
  const result = await parseJpeg(withRecords(
    application(0xe0, Buffer.from("JFIF\0\x01\x01\x07\0\0\0\0\0\0")),
    ...Array.from({ length: 33 }, () => indexed)
  ));

  assert.equal(result?.hasEoi, true);
  assert.deepEqual(result.thumbnails[0]?.bytes, Uint8Array.of(3, 5, 7, 0, 0, 0));
  assert.equal(result.thumbnails.length, 32);
  assert.match(renderJpeg(result), /unknown unit 7.*density cannot be zero.*1.02.*limit exceeded/);
});

function extended(guid: string, offset: number, data: string) {
  // Adobe XMP Part 3: 32-digit GUID, big-endian size and offset.
  const header = Buffer.alloc(8);
  header.writeUInt32BE(4);
  header.writeUInt32BE(offset, 4);
  return application(0xe1, Buffer.concat([
    Buffer.from("http://ns.adobe.com/xmp/extension/\0" + guid), header, Buffer.from(data)
  ]));
}

void test("rejects mixed extended XMP identities without losing the primary JPEG", async () => {
  const start = extended("F".repeat(32), 0, "<a");
  const mixed = await parseJpeg(withRecords(start, extended("0".repeat(32), 2, "/>")));
  const valid = await parseJpeg(withRecords(extended("F".repeat(32), 2, "/>"), start));

  assert.equal(mixed?.hasEoi, true);
  assert.deepEqual(mixed?.metadata?.issues, ["Invalid extended XMP fragments."]);
  assert.equal(valid?.metadata?.extendedXmp, "<a/>");
});

void test("keeps ICO detection separate from JPEG on short directory windows", async () => {
  // ICONDIR, one ICONDIRENTRY and a one-byte resource at offset 22.
  const icon = new File([Buffer.from("0000010001000101000001002000010000001600000000", "hex")], "a");

  assert.equal(await probe(icon, 21), null);
  assert.equal(await probe(icon, 22), "ICO/CUR icon image");
});

void test("resynchronizes at the next APP0 after malformed extensions", async () => {
  const app = (bytes: string) => application(0xe0, Buffer.from(bytes, "binary"));
  const file = withRecords(
    app("JFIF\0"), app("JFIF\0\x01\x02\0\0\x01\0\x01\0\0X"),
    app("JFIF\0"), app("JFXX\0"), app("JFXX\0\xff"), app("JFXX\0\x13"),
    app("JFXX\0\x11\x02"), app("JFXX\0\x13\x01\0"), app("JFXX\0\x13\x01\x01X"),
    app("JFXX\0\x13\x01\x01ABC"), app("other\0")
  );
  const result = await parseJpeg(file);

  assert.equal(result?.hasEoi, true);
  assert.deepEqual(result.thumbnails[0]?.bytes, Uint8Array.of(65, 66, 67));
  assert.equal(result.thumbnails.length, 1);
  assert.match(renderJpeg(result), /Truncated JFIF.*Extra bytes.*Duplicate JFIF.*requires 3 bytes/);
  assert.equal(await probe(withRecords(app("other\0long enough")), 11), "JPEG image");
});
