/// <reference types="vite/client" />
import { Context, createC2pa, Reader } from "@contentauth/c2pa-web";
import wasmSrc from "@contentauth/c2pa-web/resources/c2pa.wasm?url";

export async function readCredentials(file: File, format: string) {
  const sdk = await createC2pa({ wasmSrc });
  try {
    const reader = await Reader.fromBlob(sdk, format, file, new Context({
      verify: { remoteManifestFetch: false, ocspFetch: false, verifyTrust: false }
    }));
    return await reader?.manifestStore();
  } finally {
    sdk.dispose();
  }
}
