import type { readCredentials } from "./credentials.js";
import { parseExif } from "./exif.js";

export interface ImageMetadata {
  issues: string[];
  xmp?: string;
  extendedXmp?: string;
  profile?: Record<string, string | number>;
  provenance?: Awaited<ReturnType<typeof readCredentials>>;
  exif?: ReturnType<typeof parseExif>;
}

// Resource limits for untrusted profile and XML payloads.
export const metadataLimit = 8 * 1024 * 1024;

export function readXmp(meta: ImageMetadata, bytes: Uint8Array): void {
  if (meta.xmp != null || !bytes.length || bytes.length > metadataLimit) {
    meta.issues.push("Duplicate, empty or oversized XMP packet.");
    return;
  }
  try {
    meta.xmp = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    meta.issues.push("Invalid UTF-8 in XMP.");
  }
}

export function readExif(meta: ImageMetadata, bytes: Uint8Array): void {
  if (meta.exif || bytes.length > metadataLimit) {
    meta.issues.push("Duplicate or oversized EXIF.");
    return;
  }
  meta.exif = parseExif(new DataView(bytes.buffer, bytes.byteOffset, bytes.length), 0);
  if (!meta.exif) meta.issues.push("Invalid EXIF header or directory offset.");
}

// ICC.1:2022 §§7.2–7.3, profile header and tag table.
export function readProfile(meta: ImageMetadata, bytes: Uint8Array): void {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  const code = (start: number) => new TextDecoder().decode(bytes.subarray(start, start + 4));
  if (bytes.length < 132 || code(36) !== "acsp" || view.getUint32(0) !== bytes.length) {
    meta.issues.push("Invalid ICC header or size.");
    return;
  }
  const count = view.getUint32(128);
  if (count > (bytes.length - 132) / 12) {
    meta.issues.push("Truncated ICC tag table.");
    return;
  }
  meta.profile = {
    "Profile size (bytes)": bytes.length,
    Version: [bytes[8], view.getUint8(9) >> 4, view.getUint8(9) & 15].join("."),
    Class: code(12), "Color space": code(16), "Connection space": code(20),
    Platform: code(40), Manufacturer: code(48), Model: code(52),
    "Rendering intent": view.getUint32(64), Creator: code(80), Tags: count
  };
  for (let i = 0; i < count; i++) {
    const start = 132 + i * 12;
    if (view.getUint32(start + 4) + view.getUint32(start + 8) > bytes.length) {
      meta.issues.push("ICC tag outside profile.");
      break;
    }
  }
}

export async function readProvenance(meta: ImageMetadata, file: File, format: string) {
  try {
    const { readCredentials: read } = await import("./credentials.js");
    meta.provenance = await read(file, format);
    if (!meta.provenance) meta.issues.push("No readable C2PA manifest in JUMBF.");
  } catch (error) {
    meta.issues.push("C2PA reader failed. " + String(error));
  }
}
