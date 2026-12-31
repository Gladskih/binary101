"use strict";

import { MockFile } from "../helpers/mock-file.js";

const fromBase64 = (base64: string): Uint8Array => new Uint8Array(Buffer.from(base64, "base64"));

export const createPngFile = () =>
  new MockFile(
    fromBase64("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/5+hHgAFgwJ/l7nnMgAAAABJRU5ErkJggg=="),
    "sample.png",
    "image/png"
  );

export const createGifFile = () =>
  new MockFile(
    fromBase64("R0lGODlhAQABAIAAAAAAAP///ywAAAAAAQABAAACAUwAOw=="),
    "sample.gif",
    "image/gif"
  );

export const createJpegFile = () =>
  new MockFile(
    // One black pixel encoded with Canvas.toDataURL("image/jpeg").
    fromBase64(
      "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAMCAgICAgMCAgIDAwMDBAYEBAQEBAgGBgUGCQgKCgkICQkKDA8M" +
      "CgsOCwkJDRENDg8QEBEQCgwSExIQEw8QEBD/2wBDAQMDAwQDBAgEBAgQCwkLEBAQEBAQEBAQEBAQEBAQEBAQ" +
      "EBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBD/wAARCAABAAEDASIAAhEBAxEB/8QAFQABAQAAAAAA" +
      "AAAAAAAAAAAAAAn/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFAEBAAAAAAAAAAAAAAAAAAAAAP/EABQRAQAA" +
      "AAAAAAAAAAAAAAAAAAD/2gAMAwEAAhEDEQA/AJVAA//Z"
    ),
    "sample.jpg",
    "image/jpeg"
  );

export const createWebpFile = () =>
  new MockFile(
    fromBase64("UklGRiIAAABXRUJQVlA4ICAAAAAwAQCdASoBAAEAAQAcJaQAA3AA/vuUAAA="),
    "sample.webp",
    "image/webp"
  );

export const createBmpFile = () =>
  new MockFile(
    fromBase64("Qk06AAAAAAAAADYAAAAoAAAAAQAAAAEAAAABABgAAAAAAAQAAAATCwAAEwsAAAAAAAAAAAAAAAD/AA=="),
    "sample.bmp",
    "image/bmp"
  );

export const createTgaFile = () =>
  new MockFile(
    fromBase64("AAACAAAAAAAAAAAAAQABABgAAAD/"),
    "sample.tga",
    "image/x-tga"
  );

export const createPngWithIhdr = () =>
  new MockFile(
    fromBase64("iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAB7GkOtAAAADUlEQVR42mNk+M9QDwADaQH4UNIAMwAAAABJRU5ErkJggg=="),
    "two-by-two.png",
    "image/png"
  );

export const createVisiblePngFile = () =>
  new MockFile(
    fromBase64(
      "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAYAAABytg0kAAAAEklEQVR4AWLyd3v6H4SZGKAAAAAA" +
      "//9UqkCTAAAABklEQVQDAEBcBPcPZUY8AAAAAElFTkSuQmCC"
    ),
    "visible.png",
    "image/png"
  );
