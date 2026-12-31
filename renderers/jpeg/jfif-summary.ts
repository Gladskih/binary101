import type { JpegJfif, JpegThumbnail } from "../../analyzers/jpeg/types.js";
import { renderDefinitionRow } from "../../html-utils.js";

function gcd(left: number, right: number): number {
  return right ? gcd(right, left % right) : left;
}

function renderHeader(header: JpegJfif) {
  const { versionMajor, versionMinor, units, xDensity, yDensity, xThumbnail, yThumbnail } = header;
  const unit = ["relative units", "pixels per inch", "pixels per centimeter"][units];
  const rows = [
    "<h4>JFIF header</h4><dl>",
    renderDefinitionRow("JFIF version", versionMajor + "." + String(versionMinor).padStart(2, "0")),
    renderDefinitionRow("Pixel density (X × Y)",
      xDensity + " × " + yDensity + " " + (unit ?? "unknown unit " + units))
  ];
  if (xDensity && yDensity && unit) {
    // Pixel spacing is the reciprocal of density.
    const divisor = gcd(xDensity, yDensity);
    rows.push(renderDefinitionRow("Pixel aspect ratio (width : height)",
      yDensity / divisor + ":" + xDensity / divisor,
      "Pixel aspect ratio equals vertical density divided by horizontal density."));
  }
  rows.push(renderDefinitionRow("JFIF thumbnail dimensions",
    xThumbnail || yThumbnail ? xThumbnail + " × " + yThumbnail + " px" : "None"));
  return rows.join("") + "</dl>";
}

// Microsoft BITMAPFILEHEADER + BITMAPINFOHEADER. Negative height preserves top-down order.
// https://learn.microsoft.com/windows/win32/api/wingdi/ns-wingdi-bitmapinfoheader
function bitmap({ width, height, bytes }: JpegThumbnail) {
  const stride = Math.ceil(width * 3 / 4) * 4;
  const data = new Uint8Array(54 + stride * height);
  const view = new DataView(data.buffer);
  data.set([0x42, 0x4d]);
  view.setUint32(2, data.length, true);
  view.setUint32(10, 54, true);
  view.setUint32(14, 40, true);
  view.setInt32(18, width, true);
  view.setInt32(22, -height, true);
  view.setUint16(26, 1, true);
  view.setUint16(28, 24, true);
  for (let y = 0; y < height; y++) {
    for (let x = 0; x < width; x++) {
      const index = (y * width + x) * 3;
      const start = 54 + y * stride + x * 3;
      data[start] = bytes[index + 2] ?? 0;
      data[start + 1] = bytes[index + 1] ?? 0;
      data[start + 2] = bytes[index] ?? 0;
    }
  }
  return data;
}

function base64(bytes: Uint8Array) {
  let binary = "";
  // Avoid spreading a full APP0 segment onto the call stack.
  for (let index = 0; index < bytes.length; index += 4096) {
    binary += String.fromCharCode(...bytes.subarray(index, index + 4096));
  }
  return btoa(binary);
}

function imageSource(item: JpegThumbnail) {
  return item.format === "JFXX JPEG"
    ? "jpeg;base64," + base64(item.bytes)
    : "bmp;base64," + base64(bitmap(item));
}

function preview(item: JpegThumbnail) {
  const title = item.format + " · " + item.width + " × " + item.height + " px";
  return '<figure style="margin-inline:0"><figcaption>' + title + '</figcaption>' +
    '<img style="max-width:100%;height:auto" alt="Embedded ' + title +
    ' thumbnail" src="data:image/' + imageSource(item) + '"></figure>';
}

export function renderJfifSummary(header: JpegJfif | null, thumbnails: JpegThumbnail[]) {
  return (header ? renderHeader(header) : "") + (thumbnails.length
    ? "<h4>Embedded thumbnails</h4>" + thumbnails.map(preview).join("")
    : "");
}
