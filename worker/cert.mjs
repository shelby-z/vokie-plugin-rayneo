/**
 * Pure-Node ECDSA P-256 self-signed X.509 v3 certificate generator.
 * Zero external dependencies, zero OpenSSL CLI required.
 * Generates valid PEM key + PEM cert + exact lowercase 64-hex SHA-256 DER fingerprint
 * for RayNeo webSocketTrust.authorize({ url, certificateSha256 }).
 */
import crypto from "node:crypto";

function encodeLength(len) {
  if (len < 0x80) return Buffer.from([len]);
  const bytes = [];
  let n = len;
  while (n > 0) {
    bytes.unshift(n & 0xff);
    n >>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function derTag(tag, content) {
  const buf = Buffer.isBuffer(content) ? content : Buffer.concat(content);
  return Buffer.concat([Buffer.from([tag]), encodeLength(buf.length), buf]);
}

function derSequence(items) {
  return derTag(0x30, items);
}

function derSet(items) {
  return derTag(0x31, items);
}

function derInteger(bufOrNum) {
  let buf;
  if (typeof bufOrNum === "number") {
    if (bufOrNum === 0) buf = Buffer.from([0]);
    else {
      const arr = [];
      let n = bufOrNum;
      while (n > 0) {
        arr.unshift(n & 0xff);
        n = Math.floor(n / 256);
      }
      buf = Buffer.from(arr);
    }
  } else {
    buf = Buffer.from(bufOrNum);
  }
  while (buf.length > 1 && buf[0] === 0x00) buf = buf.subarray(1);
  if (buf[0] & 0x80) buf = Buffer.concat([Buffer.from([0x00]), buf]);
  return derTag(0x02, buf);
}

function derBitString(buf) {
  return derTag(0x03, Buffer.concat([Buffer.from([0x00]), buf]));
}

function derOctetString(buf) {
  return derTag(0x04, buf);
}

function derOid(oidStr) {
  const parts = oidStr.split(".").map(Number);
  const out = [parts[0] * 40 + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let v = parts[i];
    if (v === 0) {
      out.push(0);
      continue;
    }
    const stack = [];
    while (v > 0) {
      stack.unshift(v & 0x7f);
      v >>= 7;
    }
    for (let j = 0; j < stack.length - 1; j++) stack[j] |= 0x80;
    out.push(...stack);
  }
  return derTag(0x06, Buffer.from(out));
}

function derUtf8String(str) {
  return derTag(0x0c, Buffer.from(str, "utf8"));
}

function derUtcTime(date) {
  const pad = (n) => String(n).padStart(2, "0");
  const yy = pad(date.getUTCFullYear() % 100);
  const mm = pad(date.getUTCMonth() + 1);
  const dd = pad(date.getUTCDate());
  const hh = pad(date.getUTCHours());
  const mi = pad(date.getUTCMinutes());
  const ss = pad(date.getUTCSeconds());
  return derTag(0x17, Buffer.from(`${yy}${mm}${dd}${hh}${mi}${ss}Z`, "ascii"));
}

function parseIpv4Bytes(ip) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip.trim());
  if (!m) return null;
  const nums = m.slice(1).map(Number);
  if (nums.some((n) => n < 0 || n > 255)) return null;
  return Buffer.from(nums);
}

function buildSanExtension(hosts) {
  const entries = [];
  const seen = new Set();
  for (const raw of hosts) {
    const h = String(raw || "").trim();
    if (!h || seen.has(h)) continue;
    seen.add(h);
    const ipBytes = parseIpv4Bytes(h);
    if (ipBytes) {
      entries.push(derTag(0x87, ipBytes)); // iPAddress [7]
    } else {
      entries.push(derTag(0x82, Buffer.from(h, "ascii"))); // dNSName [2]
    }
  }
  if (entries.length === 0) {
    entries.push(derTag(0x87, Buffer.from([127, 0, 0, 1])));
  }
  const sanSeq = derSequence(entries);
  return derSequence([derOid("2.5.29.17"), derOctetString(sanSeq)]);
}

function buildBasicConstraintsExtension() {
  const bcSeq = derSequence([]);
  return derSequence([derOid("2.5.29.19"), derTag(0x01, Buffer.from([0xff])), derOctetString(bcSeq)]);
}

function derToPem(label, derBuf) {
  const b64 = derBuf.toString("base64");
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/**
 * Generate a self-signed ECDSA P-256 certificate valid for `validDays` (default 365).
 * @param {{ commonName?: string, sanHosts?: string[], validDays?: number }} [opts]
 */
export function generateSelfSignedCert(opts = {}) {
  const commonName = opts.commonName || "Vokie RayNeo Voice Link";
  const sanHosts = opts.sanHosts || ["127.0.0.1", "localhost"];
  const validDays = opts.validDays ?? 365;

  const { privateKey, publicKey } = crypto.generateKeyPairSync("ec", {
    namedCurve: "prime256v1",
  });

  const spkiDer = publicKey.export({ type: "spki", format: "der" });
  const keyPem = privateKey.export({ type: "pkcs8", format: "pem" }).toString();

  // Serial number: 16 random positive bytes
  const serialBytes = crypto.randomBytes(16);
  serialBytes[0] &= 0x7f;
  if (serialBytes[0] === 0) serialBytes[0] = 1;

  // ecdsa-with-SHA256 = 1.2.840.10045.4.3.2
  const sigAlg = derSequence([derOid("1.2.840.10045.4.3.2")]);

  // Subject / Issuer: CN=<commonName>
  const name = derSequence([
    derSet([derSequence([derOid("2.5.4.3"), derUtf8String(commonName)])]),
  ]);

  const now = new Date(Date.now() - 5 * 60 * 1000);
  const notAfter = new Date(Date.now() + validDays * 24 * 60 * 60 * 1000);
  const validity = derSequence([derUtcTime(now), derUtcTime(notAfter)]);

  const extensions = derTag(
    0xa3,
    derSequence([buildBasicConstraintsExtension(), buildSanExtension(sanHosts)]),
  );

  const tbsCertificate = derSequence([
    derTag(0xa0, derInteger(2)), // v3
    derInteger(serialBytes),
    sigAlg,
    name,
    validity,
    name,
    spkiDer,
    extensions,
  ]);

  const signature = crypto.sign("sha256", tbsCertificate, privateKey);
  const certDer = derSequence([tbsCertificate, sigAlg, derBitString(signature)]);
  const certPem = derToPem("CERTIFICATE", certDer);
  const certificateSha256 = crypto.createHash("sha256").update(certDer).digest("hex");

  return {
    keyPem,
    certPem,
    certDer,
    certificateSha256,
  };
}
