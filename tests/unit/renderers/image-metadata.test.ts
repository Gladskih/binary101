import assert from "node:assert/strict";
import { test } from "node:test";
import { renderMetadata } from "../../../renderers/image/metadata.js";

void test("shows the active C2PA manifest, signing data and validation limits", () => {
  const data = { actions: [{ action: "c2pa.created" }] };
  const html = renderMetadata({ issues: ["<bad>"], provenance: {
    active_manifest: "current", validation_state: "Invalid",
    manifests: {
      current: {
        title: "<picture>", claim_generator: "<generator>",
        signature_info: { issuer: "<issuer>", time: "2026-01-01" },
        assertions: [{ label: "c2pa.actions.v2", data }, { label: "c2pa.actionsOther", data }]
      },
      previous: {}
    }
  } });

  assert.match(html, /&lt;bad>.*Content Credentials.*Local validation: Invalid/);
  assert.match(html, /Signer trust and online revocation status were not checked/);
  assert.match(html, /Active manifest - &lt;picture>/);
  assert.match(html, /Issuer.*&lt;issuer>.*Signed.*2026-01-01.*Generator.*&lt;generator>/);
  assert.equal(html.match(/Recorded actions/g)?.length, 1);
  assert.ok(html.endsWith("</pre></details>"));
  assert.match(html, /<h5>previous<\/h5>/);
  assert.match(html, /<details><summary>Manifest store and validation details/);
  assert.doesNotMatch(html, /<picture>|<generator>|<issuer>/);
});

void test("handles missing manifests and absent metadata", () => {
  assert.equal(renderMetadata(), "");
  assert.equal(renderMetadata({ issues: [] }), "");
  assert.match(renderMetadata({ issues: [], provenance: {} }), /Local validation: Unknown/);
});

void test("keeps XMP packets distinct and strips ICC padding", () => {
  const html = renderMetadata({
    issues: [], profile: { Model: "test\0" }, xmp: "<xml>", extendedXmp: "<more>"
  });

  assert.match(html, /^<h4>ICC profile<\/h4><dl>.*Model.*test.*<\/dl><h4>XMP packet<\/h4>/);
  assert.match(html, /<pre [^>]+>&lt;xml><\/pre><h4>Extended XMP<\/h4><pre [^>]+>&lt;more><\/pre>$/);
  assert.doesNotMatch(html, /\0/);
});
