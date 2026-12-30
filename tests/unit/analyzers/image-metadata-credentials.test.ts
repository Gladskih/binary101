import assert from "node:assert/strict";
import { registerHooks } from "node:module";
import { test } from "node:test";
import { parseJpeg } from "../../../analyzers/jpeg/index.js";
import { parsePng } from "../../../analyzers/png/index.js";

// Node lacks Vite's URL loader and browser workers. Record SDK calls at that boundary.
const sdkUrl = "data:text/javascript," + encodeURIComponent(`
  export const events = [];
  export class Context {
    constructor(settings) { events.push(settings); }
  }
  export function createC2pa(options) {
    events.push(options);
    return { dispose() { events.push("disposed"); } };
  }
  export const Reader = {
    fromBlob(sdk, format, file) {
      events.push(format, file.name);
      if (file.name === "error") throw Error("broken");
      if (file.name === "empty") return null;
      return { manifestStore() { return { validation_state: "Invalid" }; } };
    }
  };
`);

void test("C2PA worker is local, receives the detected format and always gets disposed", async () => {
  const hooks = registerHooks({ resolve(specifier, context, nextResolve) {
    if (specifier === "@contentauth/c2pa-web") return { shortCircuit: true, url: sdkUrl };
    if (specifier.endsWith("/c2pa.wasm?url")) {
      return { shortCircuit: true, url: "data:text/javascript,export default 'local.wasm'" };
    }
    return nextResolve(specifier, context);
  } });
  try {
    const recorded: unknown = await import(sdkUrl);
    assert.ok(recorded && typeof recorded === "object" && "events" in recorded);
    // PNG caBX and JPEG XT APP11 JP, minimal wrappers for SDK dispatch.
    const png = Buffer.from("89504e470d0a1a0a000000006361425800000000", "hex");
    const jpeg = Buffer.from("ffd8ffeb00044a50", "hex");
    const image = await parsePng(new File([png], "picture"));
    const empty = await parseJpeg(new File([jpeg], "empty"));
    const error = await parseJpeg(new File([jpeg], "error"));
    const options = { wasmSrc: "local.wasm" };
    const settings = {
      verify: { remoteManifestFetch: false, ocspFetch: false, verifyTrust: false }
    };

    assert.deepEqual(recorded.events, [
      options, settings, "image/png", "picture", "disposed",
      options, settings, "image/jpeg", "empty", "disposed",
      options, settings, "image/jpeg", "error", "disposed"
    ]);
    assert.deepEqual(image?.metadata?.issues, []);
    assert.equal(image?.metadata?.provenance?.validation_state, "Invalid");
    assert.deepEqual(empty?.metadata?.issues, ["No readable C2PA manifest in JUMBF."]);
    assert.deepEqual(error?.metadata?.issues, ["C2PA reader failed. Error: broken"]);
  } finally {
    hooks.deregister();
  }
});
