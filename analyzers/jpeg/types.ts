import type { ExifData } from "../image/exif-types.js";
import type { ImageMetadata } from "../image/metadata.js";

export interface JpegSof {
  marker: number;
  markerName: string;
  precision: number;
  width: number | null;
  height: number | null;
  components: number;
}

export interface JpegJfif {
  versionMajor: number;
  versionMinor: number;
  units: number;
  xDensity: number | null;
  yDensity: number | null;
  xThumbnail: number;
  yThumbnail: number;
}

export interface JpegComment {
  text: string;
  truncated: boolean;
}

export interface JpegSegment {
  marker: number;
  name: string;
  offset: number;
  length: number;
  info?: unknown;
}

export interface JpegParseResult {
  metadata?: ImageMetadata;
  size: number;
  sof: JpegSof | null;
  hasJfif: boolean;
  hasExif: boolean;
  hasIcc: boolean;
  hasAdobe: boolean;
  hasRar: boolean;
  hasEoi: boolean;
  segmentCount: number;
  segments: JpegSegment[];
  comments: JpegComment[];
  jfif: JpegJfif | null;
  exif: ExifData | null;
}
