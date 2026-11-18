import { assert, describe, it } from "@effect/vitest";

import { makeUsbPasskeyBackend, validRpId } from "./PasskeyBackendUsb.ts";
import { PASSKEY_NATIVE_FALLBACK } from "./PasskeyBridge.ts";

const context = { origin: "https://sso.example.com", nativeWindowHandle: Buffer.alloc(8) };

describe("validRpId", () => {
  it("accepts the caller's host or a registrable suffix, and nothing else", () => {
    assert.strictEqual(validRpId("https://sso.example.com", undefined), "sso.example.com");
    assert.strictEqual(validRpId("https://sso.example.com", "Example.com"), "example.com");
    assert.isUndefined(validRpId("https://sso.example.com", "other.com"));
    assert.isUndefined(validRpId("https://sso.example.com", "ple.com"));
    assert.isUndefined(validRpId("https://sso.example.com", "com"));
    assert.isUndefined(validRpId("https://alice.github.io", "github.io"));
  });
});

describe("makeUsbPasskeyBackend", () => {
  // These cases settle before libfido2 loads, so no security key is needed.
  const backend = makeUsbPasskeyBackend({
    libraryPath: "/nonexistent/libfido2.dylib",
    openPrompt: () => ({
      waitForKey: () => {},
      requestPin: async () => undefined,
      waitForTouchAgain: () => {},
      close: () => {},
    }),
    chooseAccount: async () => undefined,
  });

  it("refuses to sign for a relying party the page does not belong to", async () => {
    const result = await backend.get(
      { challenge: new Uint8Array([1]), rpId: "bank.example.net" },
      context,
    );
    assert.deepStrictEqual(result, { success: false, error: "SecurityError" });
  });

  it("leaves registration and platform-only sign-in to Chromium", async () => {
    assert.deepStrictEqual(
      await backend.create(
        {
          challenge: new Uint8Array([1]),
          rp: { name: "Example" },
          user: { id: new Uint8Array([2]), name: "alice", displayName: "Alice" },
          pubKeyCredParams: [],
        },
        context,
      ),
      { success: false, error: PASSKEY_NATIVE_FALLBACK },
    );
    assert.deepStrictEqual(
      await backend.get(
        {
          challenge: new Uint8Array([1]),
          allowCredentials: [
            { type: "public-key", id: new Uint8Array([3]), transports: ["internal", "hybrid"] },
          ],
        },
        context,
      ),
      { success: false, error: PASSKEY_NATIVE_FALLBACK },
    );
  });
});
