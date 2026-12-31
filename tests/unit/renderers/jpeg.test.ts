import assert from "node:assert/strict";
import { test } from "node:test";
import { parseJpeg } from "../../../analyzers/jpeg/index.js";
import { renderJpeg } from "../../../renderers/jpeg/index.js";
import { createJpegFile } from "../../fixtures/image-sample-files.js";

void test("renders the frame, application metadata and marker table for a complete JPEG", async () => {
  const html = renderJpeg(await parseJpeg(createJpegFile()));

  assert.ok(html.startsWith("<h3>JPEG structure</h3><dl><dt>File size</dt>"));
  assert.match(html, /Dimensions<\/dt><dd>1 x 1 px<\/dd>/);
  assert.match(html, /Number of color channels.*Color components<\/dt><dd>3<\/dd>/);
  assert.match(html, /Start of Frame marker.*Frame coding<\/dt><dd>SOF0/);
  assert.match(html, /EXIF stores camera settings.*EXIF<\/dt><dd>Not detected/);
  assert.match(html, /ICC profile describes.*ICC profile<\/dt><dd>No readable profile/);
  assert.match(html, /APP14 can contain.*APP14 segment<\/dt><dd>Not detected/);
  assert.match(html, /Archive contents are not validated.*RAR signature<\/dt><dd>No RAR signature found/);
  assert.match(html, /End of image marker.*End marker \(EOI\)<\/dt><dd>Found/);
  assert.match(html, /Parsed marker segments.*Segment count<\/dt><dd>\d+<\/dd><\/dl><h4>JFIF header/);
  assert.doesNotMatch(html, /JFIF header<\/dt>/);
  assert.match(html, /<h4>Segments<\/h4><p>Each JPEG segment.*two-byte code.*SOF.*Offset counts/);
  assert.match(html, /<table class="byteView"><thead><tr><th>#.*Marker.*Name.*Offset.*Length/);
  assert.match(html, /<\/tr><\/thead><tbody><tr><td>0<\/td><td title="0xffe0">0xffe0<\/td>/);
  assert.match(html, /Application data identified.*APP0 \(JFIF\).*title="0x00000002">2<\/td>/);
  assert.match(html, /title="0x00000012">18 B<\/td><\/tr>/);
  assert.match(html, /DQT defines.*SOF0 describes.*DHT defines.*SOS begins/);
  assert.ok(html.endsWith("</tr></tbody></table>"));
});

void test("distinguishes empty, partial and populated JPEG summaries", async () => {
  const parsed = await parseJpeg(new File([Buffer.from("ffd80000", "hex")], "partial"));
  assert.ok(parsed);
  const html = renderJpeg(parsed);

  assert.equal(renderJpeg(null), "");
  assert.match(html, /Dimensions<\/dt><dd>Unknown/);
  assert.match(html, /JFIF header<\/dt><dd>Not detected/);
  assert.match(html, /End marker \(EOI\)<\/dt><dd>Not found/);
  assert.doesNotMatch(html, /<table|Frame coding/);

  const present = renderJpeg({
    ...parsed, hasExif: true, hasIcc: true, hasAdobe: true, hasRar: true,
    comments: [{ text: "<script>", truncated: true }, { text: "ok", truncated: false }]
  });
  assert.match(present, /EXIF<\/dt><dd>Present.*ICC profile<\/dt><dd>Present/);
  assert.match(present, /APP14 segment<\/dt><dd>Present.*RAR signature<\/dt><dd>Signature found/);
  assert.match(present, /Comment segments.*8-bit.*COM comment #1<\/dt><dd>&lt;script> \(truncated preview\)/);
  assert.match(present, /COM comment #2<\/dt><dd>ok<\/dd>/);
  assert.doesNotMatch(present, /<script>/);
});

void test("describes alternate frame types and keeps unrecognized segment names escaped", async () => {
  const parsed = await parseJpeg(createJpegFile());
  assert.ok(parsed?.sof);
  // T.81 Table B.1: APP1, SOF1, SOF2, DRI, COM and an application-specific APP3.
  const markers = [0xffe1, 0xffc1, 0xffc2, 0xffdd, 0xfffe, 0xffe3];
  const html = renderJpeg({
    ...parsed,
    sof: { ...parsed.sof, markerName: "", components: 0 },
    comments: [{ text: "only", truncated: false }],
    segments: markers.map(marker => ({
      marker, name: marker === 0xffe1 ? "" : "<name>", offset: 2, length: 4
    }))
  });

  assert.match(html, /Color components<\/dt><dd>\?<\/dd>/);
  assert.match(html, /COM comment<\/dt><dd>only/);
  assert.match(html, /EXIF or XMP.*SOF1 describes.*SOF2 describes.*restart interval.*COM stores/);
  assert.match(html, /<td>&lt;name><\/td>/);
  assert.doesNotMatch(html, /<name>/);
});
