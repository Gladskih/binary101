import { app0Identifier } from "./identifiers.js";
import { compressedThumbnail, rawThumbnail } from "./thumbnail.js";
import type { JpegJfif, JpegSegment, JpegThumbnail } from "./types.js";

export interface JfifState {
  jfif: JpegJfif | null;
  thumbnails: JpegThumbnail[];
  issues: string[];
  previewPixels: number;
  lastApp0End: number;
}

function readHeader(data: Uint8Array, state: JfifState, offset: number) {
  if (state.jfif) return "Duplicate JFIF header.";
  if (offset !== 2) state.issues.push("JFIF should immediately follow SOI.");
  // JFIF 1.02 p. 5: 14 bytes before the optional RGB triples.
  if (data.length < 14) return "Truncated JFIF header.";
  const view = new DataView(data.buffer, data.byteOffset, data.length);
  const header = {
    versionMajor: view.getUint8(5), versionMinor: view.getUint8(6), units: view.getUint8(7),
    xDensity: view.getUint16(8), yDensity: view.getUint16(10),
    xThumbnail: view.getUint8(12), yThumbnail: view.getUint8(13)
  };
  state.jfif = header;
  if (!header.xDensity || !header.yDensity) state.issues.push("JFIF density cannot be zero.");
  if (header.units > 2) state.issues.push("Unknown JFIF density unit " + header.units + ".");
  return rawThumbnail(data.subarray(14), "JFIF RGB", header.xThumbnail, header.yThumbnail);
}

function checkOrder(state: JfifState, offset: number) {
  const header = state.jfif;
  if (!header || offset !== state.lastApp0End) {
    state.issues.push("JFXX should immediately follow JFIF or another JFXX segment.");
  }
  if (header && header.versionMajor * 100 + header.versionMinor < 102) {
    state.issues.push("JFXX requires JFIF 1.02 or later.");
  }
}

// JFIF 1.02 pp. 6-7: extension code immediately after the JFXX identifier.
function readExtension(data: Uint8Array) {
  const code = data[5];
  if (code == null) return "Missing JFXX extension code.";
  if (code === 0x10) return compressedThumbnail(data.subarray(6)) ?? "Invalid JPEG thumbnail.";
  if (code !== 0x11 && code !== 0x13) return "Unknown JFXX extension 0x" + code.toString(16) + ".";
  const width = data[6];
  const height = data[7];
  if (width == null || height == null) return "Truncated JFXX thumbnail dimensions.";
  return rawThumbnail(data.subarray(8), code === 0x11 ? "JFXX indexed" : "JFXX RGB", width, height);
}

export function readApp0(view: DataView, segment: JpegSegment, state: JfifState) {
  const id = app0Identifier(view);
  if (!id) return;
  segment.name = "APP0 (" + id + ")";
  if (id === "JFXX") checkOrder(state, segment.offset);
  state.lastApp0End = segment.offset + segment.length;
  const data = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
  const result = id === "JFIF" ? readHeader(data, state, segment.offset) : readExtension(data);
  if (!result) return;
  if (typeof result === "string") {
    state.issues.push("APP0 at " + segment.offset + ": " + result);
    return;
  }
  // Limit aggregate decoded preview memory and DOM nodes for repeated APP0 segments.
  const pixels = result.width * result.height;
  if (state.previewPixels + pixels > 4_000_000 || state.thumbnails.length >= 32) {
    state.issues.push("APP0 thumbnail preview limit exceeded.");
    return;
  }
  state.previewPixels += pixels;
  state.thumbnails.push(result);
}
