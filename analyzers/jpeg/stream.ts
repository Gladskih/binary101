import { SIGNATURE_V4, SIGNATURE_V5 } from "../rar/constants.js";

// The RAR 4/5 signatures share a prefix and contain no other 'R'.
// Keep partial matches across chunks without copying or re-reading the file.
class RarMatcher {
  private matched = 0;
  found = false;

  scan(bytes: Uint8Array) {
    for (let index = 0; index < bytes.length && !this.found; index++) {
      if (!this.matched) {
        index = bytes.indexOf(0x52, index);
        if (index < 0) return;
      }
      this.consume(bytes[index]!);
    }
  }

  private consume(byte: number) {
    if (this.matched === SIGNATURE_V4.length - 1 && byte === SIGNATURE_V4[this.matched]) {
      this.found = true;
      return;
    }
    if (byte === SIGNATURE_V5[this.matched]) this.matched++;
    else this.matched = byte === SIGNATURE_V5[0] ? 1 : 0;
    this.found = this.matched === SIGNATURE_V5.length;
  }
}

// T.81 Annex B. A single forward cursor shares each chunk with the signature
// matcher. Only one length-delimited payload (at most 65533 bytes) is assembled.
export class JpegStream {
  private chunk: Uint8Array = new Uint8Array();
  private index = 0;
  private readonly rar = new RarMatcher();
  offset = 0;

  constructor(private readonly reader: ReadableStreamDefaultReader<Uint8Array>) {}

  private async refill() {
    const next = await this.reader.read();
    if (next.done) return false;
    this.chunk = next.value;
    this.index = 0;
    this.rar.scan(this.chunk);
    return true;
  }

  async read(size: number): Promise<DataView | null> {
    if (!Number.isInteger(size) || size < 0 || size > 0xffff) return null;
    const bytes = new Uint8Array(size);
    let used = 0;
    while (used < size) {
      if (this.index === this.chunk.length && !await this.refill()) return null;
      const end = Math.min(this.chunk.length, this.index + size - used);
      bytes.set(this.chunk.subarray(this.index, end), used);
      used += end - this.index;
      this.index = end;
    }
    this.offset += size;
    return new DataView(bytes.buffer);
  }

  // B.1.1.2 and B.1.1.5: skip fill bytes, stuffed FF00 and restart
  // markers inside entropy-coded data. No per-pixel asynchronous reads.
  async scanMarker() {
    let prefix = false;
    do {
      while (this.index < this.chunk.length) {
        if (!prefix) {
          this.skipToPrefix();
          prefix = this.index < this.chunk.length;
          if (!prefix) break;
        }
        const code = this.chunk[this.index++]!;
        this.offset++;
        prefix = code === 0xff;
        if (!prefix && code && (code < 0xd0 || code > 0xd7)) return 0xff00 | code;
      }
    } while (await this.refill());
    return null;
  }

  private skipToPrefix() {
    const match = this.chunk.indexOf(0xff, this.index);
    const end = match < 0 ? this.chunk.length : match;
    this.offset += end - this.index;
    this.index = end;
  }

  async marker() {
    const code = (await this.read(2))?.getUint16(0);
    if (code == null || code < 0xff01) return null;
    if (code === 0xffff) return this.afterFill();
    return code;
  }

  private async afterFill(): Promise<number | null> {
    do {
      while (this.index < this.chunk.length) {
        const suffix = this.chunk[this.index++]!;
        this.offset++;
        if (suffix === 0) return null;
        if (suffix !== 0xff) return 0xff00 | suffix;
      }
    } while (await this.refill());
    return null;
  }

  async finishRarScan() {
    while (!this.rar.found && await this.refill()) {
      // The matcher consumes chunks in refill, including bytes after EOI.
    }
    return this.rar.found;
  }
}
