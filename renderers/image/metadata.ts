import { renderActions } from "./actions.js";
import type { ImageMetadata } from "../../analyzers/image/metadata.js";
import { escapeHtml, renderDefinitionRow } from "../../html-utils.js";
import { renderExifSummary } from "./exif-summary.js";

function packet(title: string, value: string) {
  return "<h4>" + title + "</h4><pre style='white-space:pre-wrap;overflow-wrap:anywhere'>" +
    escapeHtml(value) + "</pre>";
}

function renderCredentials(store: NonNullable<ImageMetadata["provenance"]>) {
  const output = [
    "<h4>Content Credentials (C2PA)</h4>",
    "<p>Local validation: " + escapeHtml(store.validation_state ?? "Unknown") +
      ". Signer trust and online revocation status were not checked.</p>"
  ];
  for (const [label, manifest] of Object.entries(store.manifests ?? {})) {
    const info = manifest.signature_info;
    const prefix = label === store.active_manifest ? "Active manifest - " : "";
    output.push("<h5>" + prefix + escapeHtml(manifest.title || label) + "</h5><dl>");
    if (info?.issuer) output.push(renderDefinitionRow("Issuer", escapeHtml(info.issuer)));
    if (info?.time) output.push(renderDefinitionRow("Signed", escapeHtml(info.time)));
    if (manifest.claim_generator) {
      output.push(renderDefinitionRow("Generator", escapeHtml(manifest.claim_generator)));
    }
    output.push("</dl>");
    for (const assertion of manifest.assertions ?? []) {
      if (!/^c2pa\.actions(?:\.v\d+)?(?:__\d+)?$/.test(assertion.label)) continue;
      output.push(renderActions(assertion.data));
    }
  }
  output.push("<details><summary>Manifest store and validation details</summary><pre style='white-space:pre-wrap;overflow-wrap:anywhere'>" +
    escapeHtml(JSON.stringify(store, null, 2)) + "</pre></details>");
  return output.join("");
}

export function renderMetadata(meta?: ImageMetadata): string {
  if (!meta) return "";
  const output = meta.issues.map(issue => "<p>" + escapeHtml(issue) + "</p>");
  if (meta.provenance) output.push(renderCredentials(meta.provenance));
  if (meta.exif) output.push(renderExifSummary(meta.exif));
  if (meta.profile) {
    output.push("<h4>ICC profile</h4><dl>");
    for (const [name, value] of Object.entries(meta.profile)) {
      output.push(renderDefinitionRow(name, escapeHtml(String(value).replaceAll("\0", ""))));
    }
    output.push("</dl>");
  }
  if (meta.xmp) output.push(packet("XMP packet", meta.xmp));
  if (meta.extendedXmp) output.push(packet("Extended XMP", meta.extendedXmp));
  return output.join("");
}
