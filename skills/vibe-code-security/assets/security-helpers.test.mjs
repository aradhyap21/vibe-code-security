import test from "node:test";
import assert from "node:assert/strict";
import crypto from "node:crypto";
import dns from "node:dns";
import * as s from "./security-helpers.mjs";

test("tokens are long and unique", () => {
  const set = new Set(Array.from({ length: 1000 }, () => s.randomToken()));
  assert.equal(set.size, 1000);
  assert.equal([...set][0].length, 43);
});
test("safeEqual handles unequal lengths and non-strings", () => {
  assert.equal(s.safeEqual("abc", "abc"), true);
  assert.equal(s.safeEqual("abc", "abcd"), false);
  assert.equal(s.safeEqual(undefined, undefined), false);
});
test("keyedHash: no field-boundary collision, no 72-byte truncation", () => {
  assert.notEqual(s.keyedHash("k", "ab", "c"), s.keyedHash("k", "a", "bc"));
  const long = "u".repeat(200);
  assert.notEqual(s.keyedHash("k", long, "right"), s.keyedHash("k", long, "wrong"));
});
test("seal/open: round trip, and any change is refused", () => {
  const key = crypto.randomBytes(32);
  const v = s.seal("user=1", key, "session");
  assert.equal(s.open(v, key, "session"), "user=1");
  assert.equal(s.open(v, key, "remember-me"), null);
  const raw = Buffer.from(v, "base64url");
  for (let i = 0; i < raw.length; i++) {
    const t = Buffer.from(raw); t[i] ^= 1;
    assert.equal(s.open(t.toString("base64url"), key, "session"), null);
  }
  assert.equal(s.open("", key, "session"), null);
});
test("TOTP matches the RFC 6238 vectors and returns the step", () => {
  const secret = Buffer.from("12345678901234567890");
  for (const [t, code] of [[59, "94287082"], [1111111109, "07081804"], [20000000000, "65353130"]]) {
    assert.equal(s.matchTotp(secret, code, { now: t * 1000, digits: 8 }), Math.floor(t / 30));
  }
  assert.equal(s.matchTotp(secret, "94287082", { now: 59000 + 120000, digits: 8 }), null);
});
test("usernames: look-alikes and reserved names are refused", () => {
  assert.equal(s.canonicalUsername("Alice_1"), "alice_1");
  for (const bad of ["\u0430lice", "al\u0131ce", "\u212Aevin", "ali\u200bce", "Admin", "ab", "alice\n"]) assert.equal(s.canonicalUsername(bad), null, bad);
});
test("webhooks: valid passes; tampered, stale and unsigned fail", () => {
  const rawBody = Buffer.from('{"a":1}'), secret = "whsec", now = 1_700_000_000_000, timestamp = "1700000000";
  const signatureHex = crypto.createHmac("sha256", secret).update(`${timestamp}.`).update(rawBody).digest("hex");
  assert.equal(s.verifyWebhook({ rawBody, timestamp, signatureHex, secret, now }), true);
  assert.equal(s.verifyWebhook({ rawBody: Buffer.from('{"a":2}'), timestamp, signatureHex, secret, now }), false);
  assert.equal(s.verifyWebhook({ rawBody, timestamp, signatureHex, secret, now: now + 600_000 }), false);
  assert.equal(s.verifyWebhook({ rawBody, timestamp, signatureHex: undefined, secret, now }), false);
});
test("origin check is exact", () => {
  const ok = ["https://app.example.com"];
  assert.equal(s.originAllowed("https://app.example.com", ok), true);
  for (const o of ["https://app.example.com.other.test", "null", undefined, "http://app.example.com"]) assert.equal(s.originAllowed(o, ok), false);
});
test("SSRF: internal addresses are refused in every spelling", async () => {
  for (const h of ["127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.0.1", "100.100.100.200", "0.0.0.0", "[::1]", "[::ffff:127.0.0.1]", "[fd00::1]", "[fe80::1]", "[64:ff9b::7f00:1]", "2130706433", "0x7f.1", "127.1"]) {
    assert.throws(() => s.assertPublicUrl(`https://${h}/`), /blocked/, h);
  }
  assert.throws(() => s.assertPublicUrl("file:///etc/hosts"), /protocol/);
  assert.throws(() => s.assertPublicUrl("https://a.test/", { allowHosts: ["b.test"] }), /not allowed/);
  assert.equal(s.isPublicAddress("8.8.8.8"), true);
  assert.equal(s.isPublicAddress("2606:4700:4700::1111"), true);
  await assert.rejects(s.safeFetch("https://localhost/"), /blocked address/); // a NAME that resolves inside
});
test("SSRF: a name with one internal address is refused (rebinding)", async (t) => {
  t.mock.method(dns, "lookup", (_h, _o, cb) => cb(null, [{ address: "8.8.8.8", family: 4 }, { address: "10.0.0.5", family: 4 }]));
  await assert.rejects(s.safeFetch("https://rebind.test/"), /blocked address/);
});
