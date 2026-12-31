"use strict";

import { readAsciiString } from "../../binary-utils.js";
import { readApp0, type JfifState } from "./jfif.js";
import { JpegStream } from "./stream.js";
import { JpegMetadata } from "./metadata.js";
import { readProvenance } from "../image/metadata.js";
import type {
  JpegComment,
  JpegParseResult,
  JpegSegment,
  JpegSof
} from "./types.js";

// ITU-T T.81 Table B.1, marker code assignments.
const MARKER_NAMES = new Map<number, string>([
  [0xff01, "TEM"],
  [0xffd8, "SOI (Start of Image)"],
  [0xffd9, "EOI (End of Image)"],
  [0xffc0, "SOF0 (Start of Frame, baseline)"],
  [0xffc1, "SOF1 (Start of Frame, extended)"],
  [0xffc2, "SOF2 (Start of Frame, progressive)"],
  [0xffc4, "DHT (Define Huffman Tables)"],
  [0xffdb, "DQT (Define Quantization Tables)"],
  [0xffdd, "DRI (Define Restart Interval)"],
  [0xffda, "SOS (Start of Scan)"],
  [0xffe0, "APP0"],
  [0xffe1, "APP1"],
  [0xffe2, "APP2"],
  [0xffeb, "APP11"],
  [0xffed, "APP13"],
  [0xffee, "APP14"],
  [0xfffe, "COM (Comment)"]
]);

function isStandaloneMarker(marker: number) {
  return marker === 0xffd9 || marker === 0xff01 || (marker >= 0xffd0 && marker <= 0xffd7);
}

interface JpegScanState extends JfifState {
  sof: JpegSof | null;
  hasAdobe: boolean;
  hasJumbf: boolean;
  comments: JpegComment[];
  segments: JpegSegment[];
  metadata: JpegMetadata;
}

function readFrame(data: DataView, segment: JpegSegment, state: JpegScanState) {
  // ITU-T T.81 B.2.2: Lf = 8 + 3*Nf, excluding the two length bytes here.
  if (data.byteLength < 6 || data.byteLength !== 6 + 3 * data.getUint8(5)) {
    state.issues.push("Invalid JPEG frame header length.");
    return;
  }
  state.sof = {
    marker: segment.marker,
    markerName: segment.name,
    precision: data.getUint8(0),
    width: data.getUint16(3),
    height: data.getUint16(1),
    components: data.getUint8(5)
  };
  segment.info = state.sof;
}

function readComment(data: DataView, segment: JpegSegment, state: JpegScanState) {
  // Limit each comment preview to 256 bytes.
  const text = readAsciiString(data, 0, Math.min(data.byteLength, 256));
  if (!text) return;
  const comment = { text, truncated: data.byteLength > 256 };
  segment.info = comment;
  state.comments.push(comment);
}

// T.81 Annex B, CIPA DC-008 APP1 and JPEG XT APP11 common identifier JP.
function isFrameMarker(marker: number) {
  return marker >= 0xffc0 && marker <= 0xffc3;
}

function inspectSegment(data: DataView, segment: JpegSegment, state: JpegScanState) {
  const marker = segment.marker;
  if (isFrameMarker(marker)) readFrame(data, segment, state);
  else if (marker === 0xffe0) readApp0(data, segment, state);
  else if (marker === 0xffe1 || marker === 0xffe2) readMetadata(data, segment, state);
  else if (marker === 0xffeb) state.hasJumbf = hasJumbfIdentifier(data) || state.hasJumbf;
  else if (marker === 0xffee) state.hasAdobe = true;
  else if (marker === 0xfffe) readComment(data, segment, state);
}

function readMetadata(data: DataView, segment: JpegSegment, state: JpegScanState) {
  const id = state.metadata.add(segment.marker, data);
  if (id && segment.marker === 0xffe1 && data.byteLength >= 6) {
    segment.info = { id };
  }
}

function hasJumbfIdentifier(data: DataView) {
  return data.byteLength >= 2 && data.getUint16(0) === 0x4a50;
}

async function readSegment(input: JpegStream, marker: number, state: JpegScanState) {
  const offset = input.offset - 2;
  // T.81 B.1.1.2: EOI, TEM and RSTn carry no length or payload.
  if (isStandaloneMarker(marker)) {
    return { marker, offset, length: 2, name: MARKER_NAMES.get(marker) ?? "Restart marker" };
  }
  const name = MARKER_NAMES.get(marker) ?? "Segment";
  const length = (await input.read(2))?.getUint16(0);
  const data = length != null && length >= 2 ? await input.read(length - 2) : null;
  if (!data) {
    state.issues.push("Truncated " + name + " or invalid segment length.");
    return null;
  }
  const segment = { marker, offset, name, length: data.byteLength + 4 };
  inspectSegment(data, segment, state);
  return segment;
}

async function readSegments(input: JpegStream, state: JpegScanState) {
  // Bound the segment table and per-segment diagnostics on pathological files.
  let marker = await input.marker();
  while (marker != null) {
    if (state.segments.length >= 4096) {
      state.issues.push("JPEG segment limit reached.");
      return;
    }
    const segment = await readSegment(input, marker, state);
    if (!segment) return;
    state.segments.push(segment);
    if (marker === 0xffd9) return;
    marker = marker === 0xffda ? await input.scanMarker() : await input.marker();
  }
}

async function inspectJpeg(input: JpegStream, file: File): Promise<JpegParseResult | null> {
  if ((await input.read(2))?.getUint16(0) !== 0xffd8) return null;
  const state: JpegScanState = {
    issues: [], thumbnails: [], previewPixels: 0, lastApp0End: 0,
    jfif: null, sof: null, hasJumbf: false, hasAdobe: false,
    comments: [], segments: [], metadata: new JpegMetadata()
  };
  await readSegments(input, state);
  const { exif, ...metadata } = state.metadata.finish();
  metadata.issues = metadata.issues.concat(state.issues);
  if (state.hasJumbf) await readProvenance(metadata, file, "image/jpeg");
  return {
    size: file.size, sof: state.sof, thumbnails: state.thumbnails,
    hasExif: exif !== undefined, hasIcc: !!metadata.profile, hasAdobe: state.hasAdobe,
    hasRar: await input.finishRarScan(), hasEoi: state.segments.at(-1)?.marker === 0xffd9,
    segmentCount: state.segments.length, segments: state.segments, comments: state.comments,
    jfif: state.jfif, metadata, exif: exif ?? null
  };
}

export async function parseJpeg(file: File): Promise<JpegParseResult | null> {
  if (file.size < 4) return null;
  const reader = file.stream().getReader();
  try {
    return await inspectJpeg(new JpegStream(reader), file);
  } finally {
    await reader.cancel();
    reader.releaseLock();
  }
}
