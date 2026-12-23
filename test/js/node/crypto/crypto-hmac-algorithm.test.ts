import { expect, test } from "bun:test";

import crypto from "node:crypto";

test("createHmac works with various algorithm names", () => {
  const key = "secret-key";
  const input = "hello world";

  const names = [
    "sha1",
    "sha-256",
    "sHA-256",
    "sHa-256",
    "mD5",
    "sha256",
    "sha512",
    "md5",
    ...Bun.CryptoHasher.algorithms,
  ];

  const unsupported = new Set([
    "blake2b256",
    "blake2b512",
    "blake2s256",
    "md4",
    "sha512-224",
    "sha512-256",
    "sha3-224",
    "sha3-256",
    "sha3-384",
    "sha3-512",
    "shake128",
    "shake256",
  ]);
  const algorithms = names.filter(name => !unsupported.has(name));

  expect(algorithms).toContain("sha384");
  for (const algo of algorithms) {
    // Both ways of creating HMAC should work
    const hmac1 = crypto.createHmac(algo, key);
    const hmac2 = new (crypto.Hmac as any)(algo, key);

    hmac1.update(input);
    hmac2.update(input);

    expect(hmac1.digest("hex")).toBe(hmac2.digest("hex"));
  }
});

test.if(process.versions.boringssl === "google")("SHA3-224 has a hash fallback but no HMAC", () => {
  const expected = "dfb7f18c77e928bb56faeb2da27291bd790bc1045cde45f3210bb6c5";
  expect(crypto.createHash("sha3-224").update("hello world").digest("hex")).toBe(expected);
  expect(Bun.CryptoHasher.hash("sha3-224", "hello world", "hex")).toBe(expected);
  expect(() => new Bun.CryptoHasher("sha3-224", "key")).toThrow();
  expect(() => crypto.createHmac("sha3-224", "key")).toThrow();
  expect(crypto.getHashes()).not.toContain("sha3-224");
});

test("createHmac throws on invalid algorithm", () => {
  expect(() => {
    crypto.createHmac("invalid-algo", "key");
  }).toThrow();
});

test("Hmac throws on invalid algorithm", () => {
  expect(() => {
    new (crypto.Hmac as any)("invalid-algo", "key");
  }).toThrow();
});

test("Hmac can be updated multiple times", () => {
  const hmac = crypto.createHmac("sha256", "key");
  hmac.update("hello");
  hmac.update(" ");
  hmac.update("world");

  const singleUpdateHmac = crypto.createHmac("sha256", "key");
  singleUpdateHmac.update("hello world");

  expect(hmac.digest("hex")).toBe(singleUpdateHmac.digest("hex"));
});

test("Hmac digest can be called with different encodings", () => {
  const hmac = crypto.createHmac("sha256", "key");
  hmac.update("test");

  const hex = hmac.digest("hex");
  const base64 = hmac.digest("base64");

  expect(hex).toBeString();
  expect(base64).toBeString();
  expect(hex).not.toBe(base64);
});
