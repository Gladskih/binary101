import { hasExifIdentifier } from "./identifiers.js";
import {
  type ImageMetadata, metadataLimit, readExif, readProfile, readXmp
} from "../image/metadata.js";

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

// Consume each APP segment as it arrives. Retain only fragmented ICC/XMP
// payloads, bounded separately from the stream and the rendered previews.
export class JpegMetadata {
  private readonly profile: Uint8Array[] = [];
  private readonly extensions: Uint8Array[] = [];
  private readonly decoder = new TextDecoder("latin1");
  private retained = 0;
  private readonly meta: ImageMetadata = { issues: [] };

  add(marker: number, view: DataView) {
    const bytes = new Uint8Array(view.buffer, view.byteOffset, view.byteLength);
    if (marker === 0xffe1 && hasExifIdentifier(view)) {
      readExif(this.meta, bytes.subarray(6));
      return "Exif";
    }
    const id = this.decoder.decode(bytes.subarray(0, extended.length));
    if (marker === 0xffe2) {
      if (id.startsWith("ICC_PROFILE\0")) this.keep(this.profile, bytes);
    } else if (id.startsWith(standard)) readXmp(this.meta, bytes.subarray(standard.length));
    else if (id.startsWith(extended)) this.keep(this.extensions, bytes.subarray(extended.length));
    return id.slice(0, 6).split("\0")[0];
  }

  private keep(parts: Uint8Array[], bytes: Uint8Array) {
    // At most 255 ICC segments of <64 KiB plus one extended XMP packet.
    this.retained += bytes.length;
    if (this.retained <= 255 * 65536 + metadataLimit) parts.push(bytes);
    else this.meta.issues.push("JPEG metadata storage limit exceeded.");
  }

  finish() {
    if (this.profile.length) assembleProfile(this.meta, this.profile);
    if (this.extensions.length) readExtended(this.meta, this.extensions);
    return this.meta;
  }
}

// Adobe XMP Part 3: 32 ASCII hex digits, full length and fragment offset (big endian).
function extendedPart(part: Uint8Array) {
  if (part.length <= 40) throw new RangeError();
  const header = new DataView(part.buffer, part.byteOffset, part.length);
  const guid = new TextDecoder().decode(part.subarray(0, 32));
  const size = header.getUint32(32);
  if (size > metadataLimit || !/^[\da-f]{32}$/i.test(guid)) throw new RangeError();
  return { guid, size, offset: header.getUint32(36), data: part.subarray(40) };
}

function readExtended(meta: ImageMetadata, parts: Uint8Array[]) {
  try {
    const fragments = parts.map(extendedPart).sort((left, right) => left.offset - right.offset);
    const first = fragments[0];
    if (!first) return;
    const bytes = new Uint8Array(first.size);
    let offset = 0;
    for (const fragment of fragments) {
      if (fragment.guid !== first.guid || fragment.size !== first.size ||
          fragment.offset !== offset) throw new RangeError();
      bytes.set(fragment.data, offset);
      offset += fragment.data.length;
    }
    if (offset !== bytes.length) throw new RangeError();
    meta.extendedXmp = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    meta.issues.push("Invalid extended XMP fragments.");
  }
}
