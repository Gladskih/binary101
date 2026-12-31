import assert from "node:assert/strict";
import { test } from "node:test";
import { renderJfifSummary } from "../../../renderers/jpeg/jfif-summary.js";

const header = {
  versionMajor: 1, versionMinor: 2, units: 0, xDensity: 6, yDensity: 4, xThumbnail: 0, yThumbnail: 0
};

void test("keeps physical units distinct and explains unitless pixel aspect ratio", () => {
  const relative = renderJfifSummary(header, []);
  const inches = renderJfifSummary({ ...header, units: 1 }, []);
  const centimeters = renderJfifSummary({ ...header, units: 2 }, []);

  assert.match(relative, /1\.02/);
  assert.match(relative, /6 × 4.*2:3/);
  assert.match(inches, /6 × 4 pixels per inch/);
  assert.match(centimeters, /6 × 4 pixels per centimeter/);
  assert.doesNotMatch(relative + inches + centimeters, /typical|low resolution|A-/);
  assert.equal(renderJfifSummary(null, []), "");
});

void test("encodes top-down BMP with padded scanlines and reversed RGB channels", () => {
  const html = renderJfifSummary(null, [{
    format: "JFXX indexed", width: 1, height: 2, bytes: Uint8Array.of(1, 2, 3, 4, 5, 6)
  }]);
  const bmp = Buffer.from(html.match(/base64,([^"]+)/)?.[1] ?? "", "base64");

  assert.match(html, /JFXX indexed.*1 × 2/);
  assert.equal(bmp.toString("ascii", 0, 2), "BM");
  assert.equal(bmp.readUInt32LE(2), bmp.length);
  assert.equal(bmp.readUInt32LE(10), 54);
  assert.equal(bmp.readUInt32LE(14), 40);
  assert.equal(bmp.readInt32LE(18), 1);
  assert.equal(bmp.readInt32LE(22), -2);
  assert.equal(bmp.readUInt16LE(26), 1);
  assert.equal(bmp.readUInt16LE(28), 24);
  assert.deepEqual([...bmp.subarray(54)], [3, 2, 1, 0, 6, 5, 4, 0]);
});

void test("preserves row order and pixel positions for wider RGB thumbnails", () => {
  const html = renderJfifSummary({ ...header, xThumbnail: 2, yThumbnail: 2 }, [{
    format: "JFIF RGB", width: 2, height: 2,
    bytes: Uint8Array.of(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12)
  }]);
  const bmp = Buffer.from(html.match(/base64,([^"]+)/)?.[1] ?? "", "base64");

  assert.deepEqual([...bmp.subarray(54)], [3, 2, 1, 6, 5, 4, 0, 0, 9, 8, 7, 12, 11, 10, 0, 0]);
  assert.match(html, /JFIF thumbnail dimensions.*2 × 2 px.*<\/dl><h4>Embedded thumbnails/);
  assert.match(html, /<figure.*<figcaption>JFIF RGB.*<\/figcaption><img .*alt="Embedded JFIF RGB/);
  assert.ok(html.endsWith('"></figure>'));
});

void test("suppresses aspect ratio for invalid units and zero density", () => {
  assert.doesNotMatch(renderJfifSummary({ ...header, units: 7 }, []), /aspect ratio/);
  assert.doesNotMatch(renderJfifSummary({ ...header, xDensity: 0 }, []), /aspect ratio/);
  assert.doesNotMatch(renderJfifSummary({ ...header, yDensity: 0 }, []), /aspect ratio/);
  assert.match(renderJfifSummary(header, []), /JFIF header.*JFIF version.*Pixel density.*None/);
});
