export interface ExifRational {
  num: number;
  den: number;
}

export interface ExifGps {
  latRef: string | null;
  lat: ExifRational[] | null;
  lonRef: string | null;
  lon: ExifRational[] | null;
}

export interface ExifRawTag {
  ifd: string;
  tag: number;
  type: number | string;
  count: number;
  preview: string;
}

export interface ExifData {
  orientation: number | null;
  make: string | null;
  model: string | null;
  dateTimeOriginal: string | null;
  iso: number | null;
  exposureTime: ExifRational | null;
  fNumber: ExifRational | null;
  focalLength: ExifRational | null;
  flash: number | null;
  pixelXDimension?: number | null;
  pixelYDimension?: number | null;
  gps: ExifGps | null;
  rawTags: ExifRawTag[];
}
