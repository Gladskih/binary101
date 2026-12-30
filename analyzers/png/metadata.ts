import {
  type ImageMetadata, metadataLimit, readExif, readProfile, readXmp
} from "../image/metadata.js";
import type { PngTextChunk } from "./types.js";

async function inflate(data: Uint8Array) {
  const stream = new Blob([data.slice()]).stream().pipeThrough(new DecompressionStream("deflate"));
  const parts: Uint8Array<ArrayBuffer>[] = [];
  let size = 0;
  for await (const part of stream) {
    size += part.length;
    if (size > metadataLimit) throw new RangeError();
    parts.push(part);
  }
  return new Uint8Array(await new Blob(parts).arrayBuffer());
}

function terminator(bytes: Uint8Array, start: number) {
  const end = bytes.indexOf(0, start);
  if (end < 0) throw new RangeError();
  return end;
}

// PNG Third Edition §§11.3.3 and 11.3.4, iCCP and international text.
async function readInternationalText(
  meta: ImageMetadata, texts: PngTextChunk[], bytes: Uint8Array, end: number
) {
  const key = new TextDecoder().decode(bytes.subarray(0, end));
  const flag = bytes[end + 1];
  if ((flag !== 0 && flag !== 1) || bytes[end + 2] !== 0) throw new RangeError();
  const languageEnd = terminator(bytes, end + 3);
  const data = bytes.subarray(terminator(bytes, languageEnd + 1) + 1);
  if (key !== "XML:com.adobe.xmp" && texts.length >= 8) return;
  const payload = flag ? await inflate(data) : data;
  if (key === "XML:com.adobe.xmp") readXmp(meta, payload);
  // Limit text previews to 4 KiB per chunk.
  else texts.push({ key, value: new TextDecoder().decode(payload.subarray(0, 4096)), length: bytes.length });
}

export async function readPngMetadata(
  meta: ImageMetadata, texts: PngTextChunk[], type: string, bytes: Uint8Array
) {
  if (type === "eXIf") return readExif(meta, bytes);
  try {
    if (bytes.length > metadataLimit) throw new RangeError();
    const end = terminator(bytes, 0);
    // PNG keywords and profile names contain 1–79 bytes.
    if (!end || end > 79) throw new RangeError();
    if (type === "iTXt") await readInternationalText(meta, texts, bytes, end);
    else {
      if (bytes[end + 1] !== 0 || meta.profile) throw new RangeError();
      readProfile(meta, await inflate(bytes.subarray(end + 2)));
    }
  } catch {
    meta.issues.push(`Invalid ${type} data or metadata limit exceeded.`);
  }
}
