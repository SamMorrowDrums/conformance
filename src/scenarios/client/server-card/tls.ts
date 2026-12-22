/**
 * Throwaway TLS material for client scenarios that need HTTPS origins.
 *
 * Generates a P-256 CA and a leaf certificate for `localhost` / `127.0.0.1` at
 * runtime with nothing but `node:crypto`, so no private key is checked in and
 * no `openssl` binary is needed. The CA is handed to the client under test in
 * MCP_CONFORMANCE_CONTEXT; it is valid for one day and never leaves the run.
 *
 * The leaf carries the extensions strict verifiers (Python 3.13+
 * VERIFY_X509_STRICT, Go, rustls) require: SAN, EKU serverAuth, critical
 * keyUsage and basicConstraints, and SKI/AKI linking leaf to CA.
 */

import {
  createHash,
  generateKeyPairSync,
  randomBytes,
  sign,
  type KeyObject
} from 'crypto';

export interface TestTls {
  /** PEM of the CA certificate clients must trust. */
  caCert: string;
  /** PEM of the localhost leaf certificate, for the HTTPS servers. */
  cert: string;
  /** PEM (PKCS#8) of the leaf private key. */
  key: string;
}

function len(n: number): Buffer {
  if (n < 0x80) return Buffer.from([n]);
  const bytes: number[] = [];
  for (let v = n; v > 0; v >>= 8) bytes.unshift(v & 0xff);
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

const tlv = (tag: number, ...parts: Buffer[]): Buffer => {
  const body = Buffer.concat(parts);
  return Buffer.concat([Buffer.from([tag]), len(body.length), body]);
};

const seq = (...parts: Buffer[]) => tlv(0x30, ...parts);
const set = (...parts: Buffer[]) => tlv(0x31, ...parts);
const octets = (b: Buffer) => tlv(0x04, b);
const bits = (b: Buffer, unused = 0) => tlv(0x03, Buffer.from([unused]), b);
const bool = (v: boolean) => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const explicit = (n: number, inner: Buffer) => tlv(0xa0 + n, inner);

function oid(dotted: string): Buffer {
  const [a, b, ...rest] = dotted.split('.').map(Number);
  const out = [40 * a + b];
  for (const n of rest) {
    const chunk = [n & 0x7f];
    for (let v = n >> 7; v > 0; v >>= 7) chunk.unshift(0x80 | (v & 0x7f));
    out.push(...chunk);
  }
  return tlv(0x06, Buffer.from(out));
}

function integer(b: Buffer): Buffer {
  return tlv(0x02, b[0] & 0x80 ? Buffer.concat([Buffer.from([0]), b]) : b);
}

function utcTime(d: Date): Buffer {
  const s = d.toISOString().replace(/[-:T]/g, '').slice(2, 14) + 'Z';
  return tlv(0x17, Buffer.from(s, 'ascii'));
}

const name = (cn: string) =>
  seq(set(seq(oid('2.5.4.3'), tlv(0x0c, Buffer.from(cn, 'utf8')))));

const ext = (id: string, critical: boolean, value: Buffer) =>
  seq(oid(id), ...(critical ? [bool(true)] : []), octets(value));

function keyId(publicKey: KeyObject): Buffer {
  // RFC 5280 method 1: SHA-1 of the subjectPublicKey BIT STRING contents.
  // For an uncompressed P-256 point that is the last 65 bytes of the SPKI.
  const spki = publicKey.export({ type: 'spki', format: 'der' });
  return createHash('sha1')
    .update(spki.subarray(spki.length - 65))
    .digest();
}

const ECDSA_SHA256 = seq(oid('1.2.840.10045.4.3.2'));

function certificate(opts: {
  subject: string;
  issuer: string;
  publicKey: KeyObject;
  signingKey: KeyObject;
  extensions: Buffer[];
}): string {
  const now = Date.now();
  const serial = randomBytes(16);
  serial[0] &= 0x7f;
  const tbs = seq(
    explicit(0, integer(Buffer.from([2]))),
    integer(serial),
    ECDSA_SHA256,
    name(opts.issuer),
    seq(utcTime(new Date(now - 3600_000)), utcTime(new Date(now + 86400_000))),
    name(opts.subject),
    opts.publicKey.export({ type: 'spki', format: 'der' }),
    explicit(3, seq(...opts.extensions))
  );
  const signature = sign('sha256', tbs, {
    key: opts.signingKey,
    dsaEncoding: 'der'
  });
  const der = seq(tbs, ECDSA_SHA256, bits(signature));
  const b64 = der.toString('base64').replace(/.{64}/g, '$&\n');
  return `-----BEGIN CERTIFICATE-----\n${b64.trimEnd()}\n-----END CERTIFICATE-----\n`;
}

export function generateTestTls(): TestTls {
  const ca = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const leaf = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const caName = 'MCP Conformance Test CA';
  const caKeyId = keyId(ca.publicKey);

  const caCert = certificate({
    subject: caName,
    issuer: caName,
    publicKey: ca.publicKey,
    signingKey: ca.privateKey,
    extensions: [
      ext('2.5.29.19', true, seq(bool(true))),
      // keyCertSign (bit 5) + cRLSign (bit 6)
      ext('2.5.29.15', true, bits(Buffer.from([0x06]), 1)),
      ext('2.5.29.14', false, octets(caKeyId))
    ]
  });

  const cert = certificate({
    subject: 'localhost',
    issuer: caName,
    publicKey: leaf.publicKey,
    signingKey: ca.privateKey,
    extensions: [
      ext('2.5.29.19', true, seq()),
      // digitalSignature (bit 0)
      ext('2.5.29.15', true, bits(Buffer.from([0x80]), 7)),
      ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),
      ext(
        '2.5.29.17',
        false,
        seq(
          tlv(0x82, Buffer.from('localhost', 'ascii')),
          tlv(0x87, Buffer.from([127, 0, 0, 1]))
        )
      ),
      ext('2.5.29.14', false, octets(keyId(leaf.publicKey))),
      ext('2.5.29.35', false, seq(tlv(0x80, caKeyId)))
    ]
  });

  return {
    caCert,
    cert,
    key: leaf.privateKey.export({ type: 'pkcs8', format: 'pem' }) as string
  };
}
