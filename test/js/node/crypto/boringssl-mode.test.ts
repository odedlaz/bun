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
  expect(() => crypto.scrypt("password", "salt", 16, () => {})).toThrow(/FIPS/);
  const params = { message: "password", nonce: "12345678", parallelism: 1, tagLength: 16, memory: 8, passes: 1 };
  expect(() => (crypto as any).argon2Sync("argon2id", params)).toThrow(/FIPS/);
  expect(() => Bun.password.hashSync("password")).toThrow(/FIPS/);
  expect(() => Bun.password.verifySync("password", "invalid")).toThrow(/FIPS/);
});

test.if(fips === 1)("Bun hash APIs use the same digest restrictions", () => {
  for (const name of ["md5", "sha1", "blake2s256", "sha3-224", "shake128"] as const) {
    expect(Bun.CryptoHasher.algorithms).not.toContain(name);
    expect(() => new Bun.CryptoHasher(name)).toThrow();
    expect(() => Bun.CryptoHasher.hash(name, "abc")).toThrow();
  }
  expect(() => new Bun.MD5()).toThrow(/FIPS/);
  expect(() => Bun.MD5.hash("abc")).toThrow(/FIPS/);
  for (const name of Bun.CryptoHasher.algorithms) {
    expect(Bun.CryptoHasher.hash(name, "abc", "hex")).toBe(crypto.hash(name, "abc"));
  }
});

test.if(fips === 0)("ordinary builds retain MD5 and validate scrypt before scheduling work", () => {
  expect(crypto.hash("md5", "abc")).toBe("900150983cd24fb0d6963f7d28e17f72");
  expect(crypto.scryptSync("", "", 16, { N: 16, r: 1, p: 1 }).toString("hex")).toBe("77d6576238657b203b19ca42c18a0497");
  for (const options of [{ N: 3 }, { N: 65536, r: 1 }, { r: 1 << 29, p: 2 }, { N: 16, maxmem: 64 }]) {
    expect(() => crypto.scrypt("password", "salt", 16, options, () => {})).toThrow(/Invalid scrypt params/);
  }
});

test.if(fips === 1)("the cipher list, aliases and numeric IDs follow the same policy", () => {
  for (const name of crypto.getCiphers()) expect(name).toMatch(/^aes-(128|192|256)-(cbc|ctr|gcm)$/i);
  for (const name of ["RC4", "des-cbc", "des3", "rc2-cbc", "aes-128-ecb"]) {
    expect(crypto.getCipherInfo(name)).toBeUndefined();
  }
  // BoringSSL's NID_rc4, NID_des_cbc and NID_des_ede3_cbc.
  for (const nid of [5, 31, 44]) expect(crypto.getCipherInfo(nid)).toBeUndefined();
  expect(() => crypto.createCipheriv("rc4", Buffer.alloc(16), null)).toThrow();
  expect(() => crypto.createDecipheriv("des-cbc", Buffer.alloc(8), Buffer.alloc(8))).toThrow();
  expect(crypto.getCipherInfo("aes-128-gcm")?.keyLength).toBe(16);
});
