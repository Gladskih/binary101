import type { JpegThumbnail } from "./types.js";

// ITU-T T.81 Annex B: check segment boundaries through SOS without recursing into APPn.
function markerOffset(data: DataView, start: number) {
  if (data.getUint8(start) !== 0xff) return null;
  let offset = start + 1;
  while (offset < data.byteLength && data.getUint8(offset) === 0xff) offset++;
  if (offset + 3 > data.byteLength) return null;
  const length = data.getUint16(offset + 1);
  if (length < 2 || offset + 1 + length > data.byteLength) return null;
  return { marker: data.getUint8(offset), length, payload: offset + 1 };
}

function isFrame(marker: number) {
  return marker >= 0xc0 && marker <= 0xc3;
}

function jpegFrame(data: DataView) {
  let offset = 2;
  let frame: { width: number; height: number } | null = null;
  while (offset + 4 <= data.byteLength) {
    const segment = markerOffset(data, offset);
    if (!segment) return null;
    const { marker, length, payload } = segment;
    offset = payload;
    if (marker === 0xda) {
      return validScan(data, offset, length) ? frame : null;
    }
    if (isFrame(marker)) {
      if (frame) return null;
      frame = dimensions(data, offset, length);
      if (!frame) return null;
    }
    offset += length;
  }
  return null;
}

// T.81 B.2.3: Ls = 6 + 2*Ns. Leave room for entropy data before EOI.
function validScan(data: DataView, offset: number, length: number) {
  if (length < 8 || offset + length >= data.byteLength - 2) return false;
  const components = data.getUint8(offset + 2);
  return components <= 3 && length === 6 + 2 * components;
}

function dimensions(data: DataView, offset: number, length: number) {
  if (length < 8) return null;
  const components = data.getUint8(offset + 7);
  // JFIF 1.02 p. 6: one or three components. T.81 B.2.2 specifies Lf = 8 + 3*Nf.
  if ((components !== 1 && components !== 3) || length !== 8 + 3 * components) return null;
  for (let i = 0; i < components; i++) {
    if (data.getUint8(offset + 8 + 3 * i) !== i + 1) return null;
  }
  const width = data.getUint16(offset + 5);
  const height = data.getUint16(offset + 3);
  return width && height ? { width, height } : null;
}

export function compressedThumbnail(bytes: Uint8Array): JpegThumbnail | null {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  if (bytes.length < 4 || view.getUint16(0) !== 0xffd8 ||
      view.getUint16(bytes.length - 2) !== 0xffd9) return null;
  const frame = jpegFrame(view);
  return frame && { ...frame, format: "JFXX JPEG", bytes: bytes.slice() };
}

// JFIF 1.02 p. 7: 256 RGB triples, then one palette index per pixel.
function expandPalette(data: Uint8Array) {
  const pixels = new Uint8Array((data.length - 768) * 3);
  let offset = 0;
  for (const index of data.subarray(768)) {
    pixels.set(data.subarray(index * 3, index * 3 + 3), offset);
    offset += 3;
  }
  return pixels;
}

function pixelBytes(format: JpegThumbnail["format"], pixels: number) {
  return format === "JFXX indexed" ? 768 + pixels : 3 * pixels;
}

export function rawThumbnail(
  data: Uint8Array, format: Exclude<JpegThumbnail["format"], "JFXX JPEG">,
  width: number, height: number
): JpegThumbnail | string | null {
  if (format === "JFIF RGB" && width === 0 && height === 0) {
    return data.length ? "Extra bytes after JFIF header." : null;
  }
  if (Math.min(width, height) <= 0) return "Invalid zero thumbnail dimension.";
  const expected = pixelBytes(format, width * height);
  if (data.length !== expected) {
    return `${format} thumbnail requires ${expected} bytes, found ${data.length}.`;
  }
  return {
    format, width, height, bytes: format === "JFXX indexed" ? expandPalette(data) : data.slice()
  };
}
