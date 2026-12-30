import { type ImageMetadata, metadataLimit, readExif, readProfile, readXmp } from "../image/metadata.js";
import type { JpegSegment } from "./types.js";

// ICC.1 Annex B: numbered APP2 chunks. Adobe XMP Part 3 §3: APP1 identifiers.
const standard = "http://ns.adobe.com/xap/1.0/\0";
const extended = "http://ns.adobe.com/xmp/extension/\0";

function assembleProfile(meta: ImageMetadata, parts: Uint8Array[]) {
  const count = parts[0]?.[13];
  if (!count || count !== parts.length || parts.some(part => part[13] !== count)) {
    meta.issues.push("Incomplete ICC profile.");
    return;
  }
  const ordered = parts.sort((left, right) => Number(left[12]) - Number(right[12]));
  if (ordered.some((part, index) => part[12] !== index + 1)) {
    meta.issues.push("Invalid ICC sequence numbers.");
    return;
  }
  const data = new Uint8Array(parts.reduce((size, part) => size + part.length - 14, 0));
  let offset = 0;
  for (const part of ordered) {
    data.set(part.subarray(14), offset);
    offset += part.length - 14;
  }
  readProfile(meta, data);
}

function fitsSegment(view: DataView, offset: number, length: number) {
  // ITU-T T.81 B.1.1.4: two-byte marker and two-byte segment length.
  return Number.isSafeInteger(offset) && Number.isSafeInteger(length) &&
    offset >= 0 && length >= 4 && offset + length <= view.byteLength;
}

export function jpegMetadata(view: DataView, segments: JpegSegment[]) {
  const meta: ImageMetadata = { issues: [] };
  const parts: Uint8Array[] = [];
  const extensions: Uint8Array[] = [];
  const decoder = new TextDecoder("latin1");
  for (const { marker, offset, length } of segments) {
    if (marker !== 0xffe1 && marker !== 0xffe2) continue;
    if (!fitsSegment(view, offset, length)) {
      meta.issues.push("JPEG metadata segment outside input.");
      continue;
    }
    const bytes = new Uint8Array(view.buffer, view.byteOffset + offset + 4, length - 4);
    const id = decoder.decode(bytes.subarray(0, extended.length));
    if (marker === 0xffe2) {
      if (id.startsWith("ICC_PROFILE\0")) parts.push(bytes);
    } else if (id.startsWith("Exif\0\0")) readExif(meta, bytes.subarray(6));
    else if (id.startsWith(standard)) readXmp(meta, bytes.subarray(standard.length));
    else if (id.startsWith(extended)) extensions.push(bytes.subarray(extended.length));
  }
  if (parts.length) assembleProfile(meta, parts);
  if (extensions.length) readExtended(meta, extensions);
  return meta;
}

// Adobe XMP Part 3: 32 ASCII hex digits, full length and fragment offset (big endian).
function readExtended(meta: ImageMetadata, parts: Uint8Array[]) {
  try {
    const fragments = parts.map(part => {
      const header = new DataView(part.buffer, part.byteOffset, part.length);
      return {
        guid: new TextDecoder().decode(part.subarray(0, 32)),
        size: header.getUint32(32), offset: header.getUint32(36), data: part.subarray(40)
      };
    }).sort((left, right) => left.offset - right.offset);
    const first = fragments[0];
    if (!first || first.size > metadataLimit || !/^[\da-f]{32}$/i.test(first.guid)) {
      throw new RangeError();
    }
    const bytes = new Uint8Array(first.size);
    let offset = 0;
    for (const fragment of fragments) {
      if (fragment.guid !== first.guid || fragment.size !== first.size ||
          fragment.offset !== offset || !fragment.data.length) throw new RangeError();
      bytes.set(fragment.data, offset);
      offset += fragment.data.length;
    }
    if (offset !== bytes.length) throw new RangeError();
    meta.extendedXmp = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    meta.issues.push("Invalid extended XMP fragments.");
  }
}
