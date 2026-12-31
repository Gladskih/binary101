import { JpegMetadata } from "../../../../analyzers/jpeg/metadata.js";
import assert from "node:assert/strict";
import { test } from "node:test";
import { JpegStream } from "../../../../analyzers/jpeg/stream.js";
import { parseJpeg } from "../../../../analyzers/jpeg/index.js";
import { renderJpeg } from "../../../../renderers/jpeg/index.js";
import { createJpegFile } from "../../../fixtures/image-sample-files.js";

// Force every JPEG length, identifier and marker across chunk boundaries.
class FragmentedFile extends File {
  override async arrayBuffer(): Promise<ArrayBuffer> {
    throw Error("Unexpected whole-file read");
  }

  override stream() {
    const source = this.slice().stream();
    return source.pipeThrough(new TransformStream<Uint8Array, Uint8Array<ArrayBuffer>>({
      transform(bytes, controller) {
        for (const byte of bytes) controller.enqueue(Uint8Array.of(byte));
      }
    }));
  }
}

const fragmented = (hex: string) => parseJpeg(new FragmentedFile([Buffer.from(hex, "hex")], "a.jpg"));

// ITU-T T.81 Annex B: SOI, SOF0, SOS, stuffed byte, restart and EOI.
const frame = "ffc0000b080003000201011100";
const scan = "ffda0008010100003f0001";

void test("streams a complete JPEG, including the end marker after scan data", async () => {
  const result = await parseJpeg(new FragmentedFile([Buffer.from(createJpegFile().data)], "a.jpg"));

  assert.equal(result?.hasEoi, true);
  assert.equal(result.sof?.width, 1);
  assert.equal(result.jfif?.versionMinor, 1);
  assert.equal(result.hasRar, false);
  assert.deepEqual(result.metadata?.issues, []);
  assert.match(renderJpeg(result), /End marker.*Found/);
});

void test("distinguishes stuffed FF, restart and fill bytes across progressive scans", async () => {
  const result = await fragmented("ffd8ff" + frame + scan + "ff00d9ffd000" + scan + "ffffd9");

  assert.equal(result?.hasEoi, true);
  assert.equal(result.segments[0]?.offset, 3);
  assert.equal(result.segments.filter(segment => segment.marker === 0xffda).length, 2);
  assert.equal(result.sof?.height, 3);
  assert.equal(result.sof?.components, 1);
  assert.equal(result.sof?.precision, 8);
});

void test("ignores EOI inside length-delimited data and detects split RAR signatures after EOI", async () => {
  const result = await fragmented("ffd8fffe000641ffd942ffee0002ffd9526172211a070100");

  assert.equal(result?.hasRar, true);
  assert.equal(result.hasAdobe, true);
  assert.equal(result.hasEoi, true);
  assert.equal(result.comments[0]?.text.length, 4);
  assert.match(renderJpeg(result), /RAR signature/);
  assert.doesNotMatch(renderJpeg(result), /archive detected/i);
});

void test("rejects incomplete signatures and warns on broken segment lengths", async () => {
  assert.equal(await fragmented("ffd8ff"), null);
  assert.equal(await fragmented("ffd70000"), null);
  assert.match(renderJpeg(await fragmented("ffd8ffe0")), /Truncated APP0/);
  assert.match(renderJpeg(await fragmented("ffd8ffe00001")), /invalid segment length/i);
  assert.match(renderJpeg(await fragmented("ffd8fffe000441")), /truncated/i);
  assert.equal((await fragmented("ffd8" + scan + "ff00d9"))?.hasEoi, false);
});

void test("keeps thumbnails separate from the enclosing stream", async () => {
  // JFIF 1.02 and JFXX, pp. 5–7. Inline RGB, then an RGB extension.
  const result = await fragmented(
    "ffd8ffe000134a46494600010202004800480101ff0000ffe0000d4a4658580013010100ff00ffd9"
  );

  assert.deepEqual(result?.thumbnails.map(item => [...item.bytes]), [[255, 0, 0], [0, 255, 0]]);
  assert.equal(result?.segments[1]?.offset, 23);
  assert.match(renderJpeg(result), /pixels per centimeter/);
  assert.equal(renderJpeg(result).match(/data:image\/bmp/g)?.length, 2);
});

void test("bounds individual stream reads and handles EOF in marker fill bytes", async () => {
  const input = new JpegStream(new Blob([Uint8Array.of(255, 255)]).stream().getReader());

  assert.equal(await input.read(-1), null);
  assert.equal(await input.read(1.5), null);
  assert.equal(await input.read(65536), null);
  assert.equal(input.offset, 0);
  assert.equal(await input.marker(), null);
  assert.equal(await input.finishRarScan(), false);
});

void test("handles RAR 4 signatures and rejects incomplete or mismatched prefixes", async () => {
  // RAR 4 and 5 markers from RARLAB technote, archive file blocks.
  assert.equal((await fragmented("ffd8ffd952526172211a0700"))?.hasRar, true);
  assert.equal((await fragmented("ffd8ffd9526172211a0701"))?.hasRar, false);
  assert.equal((await fragmented("ffd8ffd9526100526172211a070101"))?.hasRar, false);
  assert.equal((await fragmented("ffd8ffd9526172211a0700"))?.hasRar, true);
});

void test("bounds the marker table and handles malformed frames and empty comments", async () => {
  // T.81 TEM markers have no length. The local table budget permits 4096 entries.
  const limited = await parseJpeg(new File([Buffer.from("ffd8" + "ff01".repeat(4097), "hex")], "a"));
  const broken = await fragmented("ffd8ffc00002fffe0002ffd9");

  assert.equal(limited?.segments.length, 4096);
  assert.deepEqual(limited?.metadata?.issues, ["JPEG segment limit reached."]);
  assert.equal(broken?.sof, null);
  assert.deepEqual(broken?.comments, []);
  assert.deepEqual(broken?.metadata?.issues, ["Invalid JPEG frame header length."]);
  assert.equal((await fragmented("ffd8ffff00"))?.hasEoi, false);
});

void test("keeps APP1 and APP2 bounded when their backing chunks change", async () => {
  // Exif TIFF header with an empty IFD, unrelated MPF APP2 and non-JP APP11.
  const result = await fragmented(
    "ffd8ffe1001645786966000049492a0008000000000000000000ffe200064d504600ffeb00044a58ffd9"
  );

  assert.ok(result?.exif);
  assert.match(renderJpeg(result), /EXIF/);
  assert.equal(result.hasExif, true);
  assert.equal(result.hasIcc, false);
  assert.deepEqual(result.metadata?.issues, []);
  assert.equal(result.hasEoi, true);
});

void test("does not mistake SOI or EOI in segment data for top-level markers", async () => {
  const jpeg = Buffer.from(createJpegFile().data).toString("hex");
  // APP0 length includes the two length bytes, the JFXX identifier and the JPEG extension code.
  const length = (jpeg.length / 2 + 8).toString(16).padStart(4, "0");
  const result = await fragmented("ffd8ffe0" + length + "4a4658580010" + jpeg + "fffe000341ffd9");

  assert.equal(result?.thumbnails[0]?.format, "JFXX JPEG");
  assert.equal(result?.comments[0]?.text, "A");
  assert.equal(result?.segments.length, 3);
  assert.match(renderJpeg(result), /data:image\/jpeg;base64/);
});

void test("handles marker boundaries before an empty or malformed application segment", async () => {
  const unrelated = await fragmented("ffd8ffeb00044a50ffd9");
  const invalid = await fragmented("ffd80000");
  const short = await fragmented("ffd8ffe10002ffd9");

  assert.match(unrelated?.metadata?.issues[0] ?? "", /C2PA/);
  assert.equal(invalid?.hasEoi, false);
  assert.equal(short?.hasExif, false);
  assert.equal(short?.hasEoi, true);
});

void test("preserves restart and unassigned marker positions without guessing names", async () => {
  // ITU-T T.81 B.1: RST0 is standalone and APP3 has a length field.
  const result = await fragmented("ffd8ffd0ffe30002ffd9");

  assert.deepEqual(result?.segments.map(({ offset, name }) => [offset, name]), [
    [2, "Restart marker"], [4, "Segment"], [8, "EOI (End of Image)"]
  ]);
});

void test("labels the frame coding process and reports APP14 without attributing authorship", async () => {
  const html = renderJpeg(await fragmented("ffd8" + frame + "ffee0002ffd9"));

  assert.match(html, /Frame coding.*SOF0/);
  assert.match(html, /APP14 segment.*Present/);
  assert.doesNotMatch(html, /Sampling|Adobe\/Photoshop tags/);
});

void test("bounds retained APP2 data even for repeated, otherwise valid ICC signatures", () => {
  // APP2 has a 16-bit segment length including the length field. ICC.1 Annex B
  // limits the part count to 255. Reuse one buffer when simulating excessive parts.
  const metadata = new JpegMetadata();
  const part = Buffer.alloc(65533);
  part.write("ICC_PROFILE");
  const view = new DataView(part.buffer, part.byteOffset, part.length);
  Array.from({ length: 385 }).forEach(() => metadata.add(0xffe2, view));

  assert.ok(metadata.finish().issues.includes("JPEG metadata storage limit exceeded."));
});
