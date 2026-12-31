// JFIF 1.02, pp. 5-6. Both APP0 identifiers include the terminating zero.
export function app0Identifier(payload: DataView) {
  if (payload.byteLength < 5 || payload.getUint8(4) !== 0) return null;
  switch (payload.getUint32(0)) {
    case 0x4a464946: return "JFIF";
    case 0x4a465858: return "JFXX";
    default: return null;
  }
}

// CIPA DC-008, APP1 Exif identifier includes two zero bytes.
export function hasExifIdentifier(payload: DataView) {
  return payload.byteLength >= 6 && payload.getUint32(0) === 0x45786966 &&
    payload.getUint16(4) === 0;
}
