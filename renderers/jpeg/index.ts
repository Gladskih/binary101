"use strict";

import { renderMetadata } from "../image/metadata.js";
import { escapeHtml, renderDefinitionRow } from "../../html-utils.js";
import { formatHumanSize, toHex32 } from "../../binary-utils.js";
import { renderExifSummary } from "../image/exif-summary.js";
import { renderJfifSummary } from "./jfif-summary.js";
import type { JpegComment, JpegParseResult, JpegSegment } from "../../analyzers/jpeg/types.js";

function renderJpegSofRows(jpeg: JpegParseResult, out: string[]): void {
  if (!jpeg.sof || !jpeg.sof.width || !jpeg.sof.height) {
    out.push(renderDefinitionRow("Dimensions", "Unknown"));
    return;
  }
  out.push(renderDefinitionRow("Dimensions", `${jpeg.sof.width} x ${jpeg.sof.height} px`));
  out.push(
    renderDefinitionRow(
      "Color components",
      `${jpeg.sof.components || "?"}`,
      "Number of color channels used by this JPEG (typically 3 for RGB or YCbCr)."
    )
  );
  out.push(
    renderDefinitionRow(
      "Frame coding",
      escapeHtml(jpeg.sof.markerName || ""),
      "The Start of Frame marker identifies the JPEG coding process."
    )
  );
}

function renderJpegContainerRows(jpeg: JpegParseResult, out: string[]): void {
  out.push(
    renderDefinitionRow(
      "EXIF",
      jpeg.hasExif ? "Present" : "Not detected",
      "EXIF stores camera settings (time, exposure, ISO, GPS, etc.)."
    )
  );
  if (!jpeg.jfif) out.push(renderDefinitionRow("JFIF header", "Not detected"));
  out.push(
    renderDefinitionRow(
      "ICC profile",
      jpeg.hasIcc ? "Present" : "No readable profile",
      "The ICC profile describes how to interpret the image color values."
    )
  );
}

function renderJpegDetectionRows(jpeg: JpegParseResult, out: string[]): void {
  out.push(
    renderDefinitionRow(
      "APP14 segment",
      jpeg.hasAdobe ? "Present" : "Not detected",
      "APP14 can contain Adobe color transform information."
    )
  );
  out.push(
    renderDefinitionRow(
      "RAR signature",
      jpeg.hasRar ? "Signature found" : "No RAR signature found",
      "A matching byte sequence can occur anywhere in the file. Archive contents are not validated."
    )
  );
  out.push(
    renderDefinitionRow(
      "End marker (EOI)",
      jpeg.hasEoi ? "Found" : "Not found",
      "End of image marker. A truncated file or an incomplete scan can leave it undetected."
    )
  );
  out.push(
    renderDefinitionRow(
      "Segment count",
      String(jpeg.segmentCount),
      "Parsed marker segments, excluding restart markers inside compressed scans."
    )
  );
}

function renderJpegCommentRows(comments: JpegComment[] | null | undefined, out: string[]): void {
  if (!comments?.length) return;
  comments.forEach((comment: JpegComment, index) => {
    out.push(
      renderDefinitionRow(
        comments.length === 1 ? "COM comment" : `COM comment #${index + 1}`,
        escapeHtml(comment.text + (comment.truncated ? " (truncated preview)" : "")),
        "Comment segments contain free-form text added by encoders or tools. " +
          "Bytes are interpreted as 8-bit characters; non-ASCII text may appear garbled."
      )
    );
  });
}

// ITU-T T.81 Annex B, marker segments.
function describeMarker(marker: number) {
  switch (marker) {
    case 0xffe0: return "Application data identified by the APP0 payload.";
    case 0xffe1: return "Application data such as EXIF or XMP.";
    case 0xffdb: return "DQT defines quantization tables for the image coefficients.";
    case 0xffc4: return "DHT defines Huffman tables for entropy coding.";
    case 0xffda: return "SOS begins a scan of compressed image data.";
    case 0xffdd: return "DRI specifies the restart interval.";
    case 0xfffe: return "COM stores a comment. A file can contain multiple comments.";
    default: return describeFrame(marker);
  }
}

function describeFrame(marker: number) {
  switch (marker) {
    case 0xffc0: return "SOF0 describes the baseline frame and its component sampling.";
    case 0xffc1: return "SOF1 describes an extended sequential frame.";
    case 0xffc2: return "SOF2 describes a progressive frame encoded in multiple scans.";
    default: return "";
  }
}

function renderJpegSegmentRow(seg: JpegSegment, idx: number): string {
  const markerHex = toHex32(seg.marker, 4);
  const nameHint = describeMarker(seg.marker);
  return (
    "<tr>" +
    `<td>${idx}</td>` +
    `<td title="${markerHex}">${markerHex}</td>` +
    `<td${nameHint ? ` title="${escapeHtml(nameHint)}"` : ""}>${escapeHtml(seg.name || "")}</td>` +
    `<td title="${toHex32(seg.offset, 8)}">${seg.offset}</td>` +
    `<td title="${toHex32(seg.length, 8)}">${seg.length} B</td>` +
    "</tr>"
  );
}

function renderJpegSegments(segments: JpegSegment[] | null | undefined): string {
  if (!segments?.length) return "";
  return [
    "<h4>Segments</h4>",
    "<p>Each JPEG segment begins with a 0xFFxx marker. " +
      "Marker shows the two-byte code in hexadecimal, Name is the known marker type " +
      "(APPn, SOF, DQT, DHT, SOS, etc.; \"Segment\" means a generic or less common marker), " +
      "Offset counts bytes from the start of the file. Length includes the marker.</p>",
    '<table class="byteView"><thead><tr>',
    "<th>#</th><th>Marker</th><th>Name</th><th>Offset</th><th>Length (bytes)</th>",
    "</tr></thead><tbody>",
    segments.map(renderJpegSegmentRow).join(""),
    "</tbody></table>"
  ].join("");
}

export function renderJpeg(jpeg: JpegParseResult | null): string {
  if (!jpeg) return "";
  const out: string[] = [];
  out.push("<h3>JPEG structure</h3>");
  out.push("<dl>");
  out.push(renderDefinitionRow("File size", escapeHtml(formatHumanSize(jpeg.size))));
  renderJpegSofRows(jpeg, out);
  renderJpegContainerRows(jpeg, out);
  renderJpegDetectionRows(jpeg, out);
  renderJpegCommentRows(jpeg.comments, out);
  out.push("</dl>");
  out.push(renderJfifSummary(jpeg.jfif, jpeg.thumbnails));
  if (jpeg.exif) out.push(renderExifSummary(jpeg.exif));
  out.push(renderMetadata(jpeg.metadata));
  out.push(renderJpegSegments(jpeg.segments));
  return out.join("");
}
