import { expect, test } from "bun:test";
import crypto from "node:crypto";
import tls from "node:tls";

const fips = crypto.getFips();

test("the BoringSSL build determines crypto mode for the lifetime of the process", () => {
  expect([0, 1]).toContain(fips);
  expect((process as any).binding("config").fipsMode).toBe(Boolean(fips));
  expect(crypto.fips).toBe(fips);
  crypto.setFips(Boolean(fips));
  expect(() => crypto.setFips(!fips)).toThrow(/FIPS/);
  expect(crypto.getFips()).toBe(fips);
});

test.if(process.versions.boringssl === "external")("upstream BoringSSL exposes only available EVP digests", () => {
  expect(crypto.createHash("sha256").update("abc").digest("hex")).toBe(
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
  );
  expect(tls.rootCertificates.length).toBeGreaterThan(0);
  for (const name of ["ripemd160", "sha512-224", "blake2b512", "sha3-224"]) {
    expect(crypto.getHashes()).not.toContain(name);
    expect(() => crypto.createHmac(name, "key")).toThrow();
  }
  for (const name of crypto.getHashes()) {
    expect(crypto.createHash(name).update("abc").digest().length).toBeGreaterThan(0);
  }
});

test.if(fips === 1)("rejects legacy digests, alternate hash implementations and password KDFs", () => {
  for (const name of ["md4", "MD5", "RSA-MD5", "md5-sha1", "sha1", "blake2b256", "shake128"]) {
    expect(crypto.getHashes()).not.toContain(name.toLowerCase());
    expect(() => crypto.createHash(name)).toThrow();
    expect(() => crypto.hash(name, "message")).toThrow();
    expect(() => crypto.createHmac(name, "key")).toThrow();
  }
  expect(() => crypto.pbkdf2Sync("password", "salt", 1, 16, "md5")).toThrow();
  expect(() => crypto.scryptSync("password", "salt", 16)).toThrow(/FIPS/);
  expect(() => Bun.password.hashSync("password")).toThrow(/FIPS/);
  expect(() => Bun.password.verifySync("password", "invalid")).toThrow(/FIPS/);
});

test.if(fips === 1)("Bun hash APIs use the same digest restrictions", () => {
  for (const name of ["md5", "sha1", "blake2s256", "sha3-224", "shake128"]) {
    expect(Bun.CryptoHasher.algorithms).not.toContain(name);
    expect(() => new Bun.CryptoHasher(name as Bun.SupportedCryptoAlgorithms)).toThrow();
    expect(() => Bun.CryptoHasher.hash(name as Bun.SupportedCryptoAlgorithms, "abc")).toThrow();
  }
  expect(() => new Bun.MD5()).toThrow(/FIPS/);
  expect(() => Bun.MD5.hash("abc")).toThrow(/FIPS/);
  for (const name of Bun.CryptoHasher.algorithms) {
    expect(Bun.CryptoHasher.hash(name, "abc", "hex")).toBe(crypto.hash(name, "abc"));
  }
});
