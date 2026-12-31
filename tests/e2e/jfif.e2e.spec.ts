import { expect, test } from "@playwright/test";
import { createJpegFile } from "../fixtures/image-sample-files.js";
import { openInspectionContent } from "./inspection-navigation.js";

function app0(data: Buffer) {
  const marker = Buffer.from([255, 224, 0, 0]);
  marker.writeUInt16BE(data.length + 2, 2);
  return Buffer.concat([marker, data]);
}

// JFIF 1.02 pp. 5-7. Replace the sample's APP0 with one red pixel and three JFXX previews.
function thumbnails() {
  const sample = Buffer.from(createJpegFile().data);
  const palette = Buffer.alloc(768);
  palette.set([0, 255, 0], 3);
  return Buffer.concat([
    sample.subarray(0, 2),
    app0(Buffer.from("JFIF\0\x01\x02\0\0\x01\0\x01\x01\x01\xff\0\0", "binary")),
    app0(Buffer.concat([Buffer.from("JFXX\0\x11\x01\x01"), palette, Buffer.of(1)])),
    app0(Buffer.from("JFXX\0\x13\x01\x01\0\0\xff", "binary")),
    app0(Buffer.concat([Buffer.from("JFXX\0\x10"), sample])),
    sample.subarray(4 + sample.readUInt16BE(4))
  ]);
}

void test("displays JFIF and JFXX thumbnails with the recorded colors", async ({ page }) => {
  await page.goto("/");
  await page.setInputFiles("#fileInput", {
    name: "previews.jpg", mimeType: "image/jpeg", buffer: thumbnails()
  });
  await openInspectionContent(page, "Embedded thumbnails");
  const images = page.locator('figure img[alt^="Embedded JF"]');
  await expect(images).toHaveCount(4);
  const pixels = await images.evaluateAll(async elements => {
    const canvas = globalThis.document.createElement("canvas");
    const context = canvas.getContext("2d");
    if (!context) throw Error("Canvas unavailable");
    return Promise.all(elements.map(async image => {
      if (!(image instanceof HTMLImageElement)) throw Error("Expected an image");
      await image.decode();
      context.drawImage(image, 0, 0);
      return Array.from(context.getImageData(0, 0, 1, 1).data);
    }));
  });

  expect(pixels).toEqual([
    [255, 0, 0, 255], [0, 255, 0, 255], [0, 0, 255, 255], [0, 0, 0, 255]
  ]);
});
