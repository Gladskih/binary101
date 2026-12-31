"use strict";
import { app0Identifier, hasExifIdentifier } from "../jpeg/identifiers.js";
import type { ProbeResult } from "./probe-types.js";
import {
  hasBmpSignature,
  hasGifSignature,
  hasJpegStartOfImage,
  hasPngSignature,
  hasRiffForm
} from "./file-signatures.js";

function detectPng(dv: DataView): ProbeResult {
  return hasPngSignature(dv) ? "PNG image" : null;
}

function detectJpeg(dv: DataView): ProbeResult {
  if (!hasJpegStartOfImage(dv)) return null;
  // SOI, APPn marker and segment length precede the application identifier.
  if (dv.byteLength < 6) return "JPEG image";
  const marker = dv.getUint16(2);
  const length = dv.getUint16(4);
  const payload = new DataView(dv.buffer, dv.byteOffset + 6, dv.byteLength - 6);
  if (marker === 0xffe0 && length >= 16 && app0Identifier(payload) === "JFIF") {
    return "JPEG image (JFIF)";
  }
  if (marker === 0xffe1 && length >= 8 && hasExifIdentifier(payload)) return "JPEG image (EXIF)";
  return "JPEG image";
}

function detectGif(dv: DataView): ProbeResult {
  return hasGifSignature(dv) ? "GIF image" : null;
}

function detectBmp(dv: DataView): ProbeResult {
  return hasBmpSignature(dv) ? "BMP bitmap image" : null;
}

function detectTiff(dv: DataView): ProbeResult {
  if (dv.byteLength < 4) return null;
  const sig = dv.getUint32(0, false);
  if (sig === 0x49492a00 || sig === 0x4d4d002a) return "TIFF image";
  return null;
}

function detectWebp(dv: DataView): ProbeResult {
  return hasRiffForm(dv, "WEBP") ? "WebP image" : null;
}

function detectIco(dv: DataView): ProbeResult {
  if (dv.byteLength < 6) return null;
  const type = dv.getUint16(2, true);
  const count = dv.getUint16(4, true);
  if (dv.getUint16(0, true) !== 0 || (type !== 1 && type !== 2) || count === 0) return null;
  return hasFirstIcon(dv, 6 + count * 16) ? "ICO/CUR icon image" : null;
}

// Microsoft ICONDIR (6 bytes) followed by 16-byte ICONDIRENTRY records.
function hasFirstIcon(dv: DataView, directoryBytes: number) {
  if (directoryBytes > dv.byteLength) return false;
  return dv.getUint8(9) === 0 && dv.getUint32(14, true) !== 0 &&
    dv.getUint32(18, true) >= directoryBytes;
}

function detectAni(dv: DataView): ProbeResult {
  return hasRiffForm(dv, "ACON") ? "Windows animated cursor (ANI)" : null;
}

export const imageProbes: Array<(dv: DataView) => ProbeResult> = [
  detectPng,
  detectJpeg,
  detectGif,
  detectBmp,
  detectTiff,
  detectWebp,
  detectIco,
  detectAni
];
