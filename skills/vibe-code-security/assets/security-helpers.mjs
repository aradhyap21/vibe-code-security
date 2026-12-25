// Dependency-free security helpers for Node 20+. Copy only what the app needs.
// Every function is covered by security-helpers.test.mjs (run: node --test).
import crypto from "node:crypto";
import dns from "node:dns";
import http from "node:http";
import https from "node:https";
import net from "node:net";

// ---- Tokens (A13) ----------------------------------------------------------
// Send the token to the user; store only hashToken(token), with an expiry.
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString("base64url");
export const hashToken = (token) => crypto.createHash("sha256").update(String(token)).digest("hex");

// ---- Constant-time comparison (A14) ----------------------------------------
// Hashing first gives equal lengths: timingSafeEqual throws when they differ.
export function safeEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const h = (v) => crypto.createHash("sha256").update(v).digest();
  return crypto.timingSafeEqual(h(a), h(b));
}

// ---- Unambiguous keyed hash (A2) -------------------------------------------
// Length-prefixes each field, so ("ab","c") and ("a","bc") differ, and nothing
// is truncated. For cache keys and lookups. NOT a password hash: use argon2id.
export function keyedHash(secret, ...fields) {
  const mac = crypto.createHmac("sha256", secret);
  for (const field of fields) {
    const buf = Buffer.from(String(field), "utf8");
    const len = Buffer.alloc(4);
    len.writeUInt32BE(buf.length);
    mac.update(len).update(buf);
  }
  return mac.digest("hex");
}

// ---- Authenticated encryption for cookies (A15) ----------------------------
// AES-256-GCM. key: 32 random bytes. purpose binds a value to one use, so a
// "remember-me" cookie cannot be replayed as a "session" cookie.
export function seal(plaintext, key, purpose) {
  const iv = crypto.randomBytes(12);
  const c = crypto.createCipheriv("aes-256-gcm", key, iv, { authTagLength: 16 });
  c.setAAD(Buffer.from(purpose));
  const ct = Buffer.concat([c.update(plaintext, "utf8"), c.final()]);
  return Buffer.concat([iv, c.getAuthTag(), ct]).toString("base64url");
}
// Returns null for every failure, so callers cannot leak which check failed.
export function open(sealed, key, purpose) {
  try {
    const raw = Buffer.from(String(sealed), "base64url");
    if (raw.length < 28) return null;
    const d = crypto.createDecipheriv("aes-256-gcm", key, raw.subarray(0, 12), { authTagLength: 16 });
    d.setAAD(Buffer.from(purpose));
    d.setAuthTag(raw.subarray(12, 28));
    return Buffer.concat([d.update(raw.subarray(28)), d.final()]).toString("utf8");
  } catch {
    return null;
  }
}

// ---- TOTP (A6) -------------------------------------------------------------
// Returns the matched time step, or null. The caller MUST then consume the step
// atomically, or the same code works twice:
//   UPDATE users SET totp_last_step = $step
//   WHERE id = $id AND (totp_last_step IS NULL OR totp_last_step < $step)
// and accept the login only when exactly one row changed.
export function matchTotp(secretBytes, code, { now = Date.now(), window = 1, digits = 6, period = 30, algorithm = "sha1" } = {}) {
  if (typeof code !== "string" || code.length !== digits || !/^[0-9]+$/.test(code)) return null;
  const current = Math.floor(now / 1000 / period);
  let matched = null;
  for (let step = Math.max(0, current - window); step <= current + window; step++) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const mac = crypto.createHmac(algorithm, secretBytes).update(counter).digest();
    const off = mac[mac.length - 1] & 0xf;
    const otp = String((mac.readUInt32BE(off) & 0x7fffffff) % 10 ** digits).padStart(digits, "0");
    if (safeEqual(otp, code)) matched = step;
  }
  return matched;
}

// ---- Usernames (A20) -------------------------------------------------------
// ASCII-only is the simplest rule that ends look-alike names. Store the result
// under a UNIQUE constraint; keep a free-form display name separately.
const RESERVED = new Set(["admin", "administrator", "root", "support", "security", "system", "staff", "help", "api", "www"]);
export function canonicalUsername(input) {
  if (typeof input !== "string" || input.length > 64) return null;
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{2,29}$/.test(input)) return null; // before any folding
  const name = input.toLowerCase();
  return RESERVED.has(name) ? null : name;
}

// ---- Generic HMAC webhook (C12) --------------------------------------------
// rawBody must be the exact bytes received, not re-serialized JSON. Prefer the
// provider's SDK when it has one. Also store the event id and skip repeats.
export function verifyWebhook({ rawBody, timestamp, signatureHex, secret, toleranceSec = 300, now = Date.now() }) {
  if (!/^[0-9]{1,12}$/.test(String(timestamp))) return false;
  if (Math.abs(now / 1000 - Number(timestamp)) > toleranceSec) return false;
  const expected = crypto.createHmac("sha256", secret).update(`${timestamp}.`).update(rawBody).digest("hex");
  return safeEqual(expected, String(signatureHex).toLowerCase());
}

// ---- Origin allowlist (A19, C3, C5) ----------------------------------------
// Exact match only. A missing or "null" Origin is refused: browsers always send
// Origin on WebSocket upgrades and on cross-origin POSTs.
export const originAllowed = (origin, allowed) => typeof origin === "string" && origin !== "null" && allowed.includes(origin);

// ---- SSRF-resistant fetch (C4) ---------------------------------------------
const blocked = new net.BlockList();
for (const [addr, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16],
  ["172.16.0.0", 12], ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16],
  ["198.18.0.0", 15], ["198.51.100.0", 24], ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
]) blocked.addSubnet(addr, bits, "ipv4");

// IPv6: only global unicast 2000::/3 is allowed, minus ranges that embed IPv4
// or are reserved. This refuses ::1, fc00::/7, fe80::/10, mapped IPv4, NAT64.
const v6Global = new net.BlockList();
v6Global.addSubnet("2000::", 3, "ipv6");
const v6Bad = new net.BlockList();
for (const [addr, bits] of [["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["3fff::", 20]]) v6Bad.addSubnet(addr, bits, "ipv6");

export function isPublicAddress(ip) {
  const family = net.isIP(ip);
  if (family === 4) return !blocked.check(ip, "ipv4");
  if (family === 6) return v6Global.check(ip, "ipv6") && !v6Bad.check(ip, "ipv6");
  return false;
}

// The check runs inside the socket's own DNS lookup, so the address checked is
// the address connected to (a separate pre-check can be beaten by DNS rebinding).
function publicOnlyLookup(hostname, options, callback) {
  dns.lookup(hostname, { ...options, all: true }, (err, list) => {
    if (err) return callback(err);
    if (!list.length || list.some((a) => !isPublicAddress(a.address))) {
      return callback(new Error("blocked address"));
    }
    if (options.all) return callback(null, list);
    callback(null, list[0].address, list[0].family);
  });
}

export function assertPublicUrl(input, { allowHosts = null, protocols = ["https:"] } = {}) {
  const url = new URL(input);
  if (!protocols.includes(url.protocol)) throw new Error("blocked protocol");
  if (url.username || url.password) throw new Error("credentials in URL");
  if (url.port && url.port !== "443" && url.port !== "80") throw new Error("blocked port");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host) && !isPublicAddress(host)) throw new Error("blocked address"); // lookup is skipped for IP literals
  if (allowHosts && !allowHosts.includes(host)) throw new Error("host not allowed");
  return url;
}

// GET a user-supplied URL. Pass allowHosts whenever the set of hosts is known.
export async function safeFetch(input, { allowHosts, protocols, maxBytes = 2_000_000, timeoutMs = 8000, maxRedirects = 3 } = {}) {
  const signal = AbortSignal.timeout(timeoutMs); // one budget for the whole chain
  let target = input;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    const url = assertPublicUrl(target, { allowHosts, protocols });
    const res = await new Promise((resolve, reject) => {
      const lib = url.protocol === "https:" ? https : http;
      const req = lib.get(url, { lookup: publicOnlyLookup, signal, agent: false }, (r) => {
        if ([301, 302, 303, 307, 308].includes(r.statusCode) && r.headers.location) {
          r.destroy();
          return resolve({ redirect: new URL(r.headers.location, url).href });
        }
        const chunks = [];
        let size = 0;
        r.on("data", (c) => {
          size += c.length;
          if (size > maxBytes) return r.destroy(new Error("response too large"));
          chunks.push(c);
        });
        r.on("end", () => resolve({ status: r.statusCode, headers: r.headers, body: Buffer.concat(chunks) }));
        r.on("error", reject);
      });
      req.on("error", reject);
    });
    if (!res.redirect) return res;
    target = res.redirect; // re-validated on the next pass
  }
  throw new Error("too many redirects");
}
