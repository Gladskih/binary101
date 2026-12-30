import assert from "node:assert/strict";
import { test } from "node:test";
import { renderActions } from "../../../renderers/image/actions.js";

void test("renders action fields in order and escapes nested parameters", () => {
  const html = renderActions({ actions: [{
    action: "c2pa.created", when: "2026-01-02", softwareAgent: "<app>",
    digitalSourceType: "digitalCapture", parameters: { name: "<script>" }
  }, { action: "c2pa.edited" }] });

  assert.match(html, /tabindex="0"><table class="byteView">/);
  assert.match(html, /<th>Action<.*Time.*Software.*Source type.*Parameters/);
  assert.match(html, /<td>c2pa.created<.*2026-01-02.*&lt;app>.*digitalCapture.*&lt;script>/);
  assert.match(html, /<td>c2pa.edited<\/td>(<td><\/td>){4}/);
  assert.ok(html.endsWith("</tbody></table></div>"));
  assert.match(html, /<tr><td>c2pa.edited.*<\/tr>/);
  assert.doesNotMatch(html, /<script>|<app>/);
});

void test("reports malformed action data instead of creating blank rows", () => {
  assert.match(renderActions(null), /Invalid C2PA/);
  assert.match(renderActions("text"), /Invalid C2PA/);
  assert.match(renderActions({}), /Invalid C2PA/);
  assert.match(renderActions({ actions: "bad" }), /Invalid C2PA/);
  assert.match(renderActions({ actions: [null, 1, {}, { action: "" }] }), /No readable/);
});
