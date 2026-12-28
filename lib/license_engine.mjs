/**
 * Deterministic Offline Ed25519 License Engine for RevClamp CertClave CI Gate.
 *
 * Security Invariants:
 * - Zero outbound network calls (100% offline verification via node:crypto; 375d validity + 14d soft-warning grace).
 * - Pinned 44-byte Ed25519 SPKI DER public key verified at module load time (zero env pubkey override).
 * - Enforces Ed25519-only key type, exact 64-byte signature length, and air-gapped plans only (fail-closed).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import { MS_PER_DAY } from './x509_der_parser.mjs';

export const LICENSE_SCHEMA_VERSION = 1;
export const DEFAULT_GRACE_DAYS = 14;
export const MAX_CLOCK_SKEW_MS = 300000;

export const VALID_PLANS = Object.freeze({
  team: { name: 'Team', priceLabel: 'Offline Team', maxFiles: 2500, airGapped: true },
  enterprise: { name: 'Enterprise', priceLabel: 'Offline Enterprise', maxFiles: 5000, airGapped: true },
});

// Pinned 44-byte Ed25519 SPKI DER public key for production license verification (zero secret material).
export const DEFAULT_PUBLIC_KEY_SPKI_B64 = 'MCowBQYDK2VwAyEAN1e/0C7/gn/OXYHkTQOnOQP8JpFJfOHSuD0RuMmFkC4=';
export const ED25519_SIG_BYTES = 64;

// Self-verify pinned Ed25519 public key at module load time (fail closed on corruption).
const PINNED_DEFAULT_PUBKEY = crypto.createPublicKey({
  key: Buffer.from(DEFAULT_PUBLIC_KEY_SPKI_B64, 'base64'),
  format: 'der',
  type: 'spki',
});
if (PINNED_DEFAULT_PUBKEY.asymmetricKeyType !== 'ed25519') {
  throw new Error('Pinned DEFAULT_PUBLIC_KEY_SPKI_B64 is not a valid Ed25519 public key');
}

export function toBase64Url(bytes) {
  return Buffer.from(bytes)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

export function fromBase64Url(str) {
  const clean = String(str ?? '').trim();
  if (!clean || !/^[A-Za-z0-9_-]+$/.test(clean)) {
    throw new Error('Malformed base64url signature');
  }
  const padded = clean.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (clean.length % 4)) % 4);
  return new Uint8Array(Buffer.from(padded, 'base64'));
}

/**
 * Produces deterministic UTF-8 canonical JSON bytes for Ed25519 signing/verification.
 * Shared identically between Node.js license_engine.mjs and Cloudflare Worker WebCrypto signer.
 */
export function canonicalLicensePayload(claims) {
  const normalized = {
    expiresAt: String(claims.expiresAt ?? ''),
    graceDays: Number(claims.graceDays ?? DEFAULT_GRACE_DAYS),
    issuedAt: String(claims.issuedAt ?? ''),
    keyId: String(claims.keyId ?? ''),
    licenseId: String(claims.licenseId ?? ''),
    org: String(claims.org ?? ''),
    plan: String(claims.plan ?? ''),
    seats: Number(claims.seats ?? 0),
    version: Number(claims.version ?? LICENSE_SCHEMA_VERSION),
  };
  return new TextEncoder().encode(JSON.stringify(normalized));
}

export function normalizePublicKeyObject(publicKeyInput) {
  if (!publicKeyInput) {
    throw new Error('Missing Ed25519 public verification key');
  }
  let keyObj;
  if (publicKeyInput instanceof crypto.KeyObject) {
    keyObj = publicKeyInput;
  } else if (typeof publicKeyInput === 'string') {
    const trimmed = publicKeyInput.trim();
    if (trimmed === DEFAULT_PUBLIC_KEY_SPKI_B64) {
      keyObj = PINNED_DEFAULT_PUBKEY;
    } else if (trimmed.startsWith('-----BEGIN PUBLIC KEY-----')) {
      keyObj = crypto.createPublicKey(trimmed);
    } else {
      const spkiDer = Buffer.from(trimmed, 'base64');
      keyObj = crypto.createPublicKey({ key: spkiDer, format: 'der', type: 'spki' });
    }
  } else if (Buffer.isBuffer(publicKeyInput) || publicKeyInput instanceof Uint8Array) {
    const buf = Buffer.from(publicKeyInput);
    const maybePem = buf.toString('utf8').trim();
    keyObj = maybePem.startsWith('-----BEGIN PUBLIC KEY-----')
      ? crypto.createPublicKey(buf)
      : crypto.createPublicKey({ key: buf, format: 'der', type: 'spki' });
  } else if (typeof publicKeyInput === 'object' && publicKeyInput.kty === 'OKP') {
    keyObj = crypto.createPublicKey({ key: publicKeyInput, format: 'jwk' });
  } else {
    throw new Error('Unsupported public key format');
  }
  if (!keyObj || keyObj.type !== 'public' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Public verification key must be an Ed25519 public key (got ${keyObj?.type || 'unknown'}/${keyObj?.asymmetricKeyType || 'unknown'})`
    );
  }
  return keyObj;
}

export function normalizePrivateKeyObject(privateKeyInput) {
  if (!privateKeyInput) {
    throw new Error('Missing Ed25519 private signing key');
  }
  let keyObj;
  if (privateKeyInput instanceof crypto.KeyObject) {
    keyObj = privateKeyInput;
  } else if (
    typeof privateKeyInput === 'object' &&
    !Buffer.isBuffer(privateKeyInput) &&
    !(privateKeyInput instanceof Uint8Array) &&
    privateKeyInput.kty === 'OKP'
  ) {
    keyObj = crypto.createPrivateKey({ key: privateKeyInput, format: 'jwk' });
  } else {
    keyObj = crypto.createPrivateKey(privateKeyInput);
  }
  if (!keyObj || keyObj.type !== 'private' || keyObj.asymmetricKeyType !== 'ed25519') {
    throw new Error(
      `Private signing key must be an Ed25519 private key (got ${keyObj?.type || 'unknown'}/${keyObj?.asymmetricKeyType || 'unknown'})`
    );
  }
  return keyObj;
}

/**
 * Helper to sign an offline .lic object with an Ed25519 private key (PEM string, Buffer, KeyObject, or JWK).
 */
export function signOfflineLicense(claims, privateKeyInput) {
  const keyObj = normalizePrivateKeyObject(privateKeyInput);
  const graceDays = claims.graceDays === undefined ? DEFAULT_GRACE_DAYS : claims.graceDays;
  if (!Number.isInteger(graceDays) || graceDays < 0 || graceDays > 30) {
    throw new Error('graceDays must be an integer between 0 and 30');
  }

  const normalized = {
    version: Number(claims.version ?? LICENSE_SCHEMA_VERSION),
    licenseId: String(claims.licenseId),
    plan: String(claims.plan),
    org: String(claims.org),
    seats: Number(claims.seats),
    issuedAt: String(claims.issuedAt),
    expiresAt: String(claims.expiresAt),
    graceDays,
    keyId: String(claims.keyId),
  };
  const payloadBytes = canonicalLicensePayload(normalized);
  const sig = crypto.sign(null, payloadBytes, keyObj);
  return {
    ...normalized,
    signature: toBase64Url(sig),
  };
}

/**
 * Verifies an offline Ed25519 .lic document (JSON string or parsed object) with zero network egress.
 * Enforces Ed25519-only keys, 64-byte signatures, fail-closed graceDays (0..30), and air-gapped plans only.
 */
export function verifyOfflineLicense(licenseInput, options = {}) {
  const nowDate = options.nowDate instanceof Date ? options.nowDate : new Date();
  const nowMs = nowDate.getTime();
  if (!Number.isFinite(nowMs)) {
    return { valid: false, status: 'INVALID_CLOCK', error: 'Invalid system clock timestamp.' };
  }
  const pubKeySource = options.publicKey || options.publicKeyPem || DEFAULT_PUBLIC_KEY_SPKI_B64;

  let doc;
  try {
    doc = typeof licenseInput === 'string' ? JSON.parse(licenseInput) : licenseInput;
  } catch {
    return { valid: false, status: 'MALFORMED_JSON', error: 'License file is not valid JSON.' };
  }
  if (!doc || typeof doc !== 'object') {
    return { valid: false, status: 'MALFORMED_LICENSE', error: 'License payload must be a JSON object.' };
  }

  if (doc.version !== LICENSE_SCHEMA_VERSION) {
    return { valid: false, status: 'UNSUPPORTED_VERSION', error: `Unsupported license schema version: ${String(doc.version).slice(0, 32)}` };
  }
  if (!Object.prototype.hasOwnProperty.call(VALID_PLANS, doc.plan)) {
    return { valid: false, status: 'INVALID_PLAN', error: `Unknown license plan: ${String(doc.plan).slice(0, 32)}` };
  }
  if (!VALID_PLANS[doc.plan].airGapped) {
    return {
      valid: false,
      status: 'OFFLINE_PLAN_NOT_ALLOWED',
      error: `Plan "${String(doc.plan).slice(0, 32)}" does not permit standalone offline .lic files; use an air-gapped Team or Enterprise license.`,
    };
  }
  if (!doc.licenseId || !doc.org || !doc.keyId || !Number.isInteger(doc.seats) || doc.seats < 1) {
    return { valid: false, status: 'MISSING_CLAIMS', error: 'License is missing required org/licenseId/keyId/seats claims.' };
  }
  if (!Number.isInteger(doc.graceDays) || doc.graceDays < 0 || doc.graceDays > 30) {
    return { valid: false, status: 'INVALID_GRACE_DAYS', error: 'License graceDays must be an integer between 0 and 30.' };
  }
  const graceDays = doc.graceDays;

  const issuedMs = Date.parse(doc.issuedAt);
  const expiresMs = Date.parse(doc.expiresAt);
  if (!Number.isFinite(issuedMs) || !Number.isFinite(expiresMs) || expiresMs <= issuedMs) {
    return { valid: false, status: 'INVALID_DATES', error: 'License issuedAt/expiresAt timestamps are invalid.' };
  }

  let sigBytes;
  let pubKeyObj;
  try {
    sigBytes = fromBase64Url(doc.signature);
    if (sigBytes.length !== ED25519_SIG_BYTES) {
      throw new Error(`Ed25519 signature must be exactly ${ED25519_SIG_BYTES} bytes (got ${sigBytes.length})`);
    }
    pubKeyObj = normalizePublicKeyObject(pubKeySource);
  } catch (err) {
    return { valid: false, status: 'INVALID_KEY_OR_SIG', error: err.message };
  }
  if (pubKeyObj.asymmetricKeyType !== 'ed25519' || sigBytes.length !== ED25519_SIG_BYTES) {
    return { valid: false, status: 'INVALID_KEY_OR_SIG', error: 'Ed25519 key type and 64-byte signature are required.' };
  }

  const payloadBytes = canonicalLicensePayload({ ...doc, graceDays });
  let verified = false;
  try {
    verified = crypto.verify(null, payloadBytes, pubKeyObj, sigBytes);
  } catch {
    verified = false;
  }
  if (!verified) {
    return { valid: false, status: 'INVALID_SIGNATURE', error: 'Ed25519 license signature verification failed.' };
  }

  if (nowMs + MAX_CLOCK_SKEW_MS < issuedMs) {
    return {
      valid: false,
      status: 'NOT_YET_VALID',
      error: `License is not valid until ${doc.issuedAt} (or system clock rolled back).`,
      claims: doc,
    };
  }

  const daysRemaining = Math.floor((expiresMs - nowMs) / MS_PER_DAY);
  if (nowMs > expiresMs) {
    const graceEndMs = expiresMs + graceDays * MS_PER_DAY;
    if (nowMs <= graceEndMs) {
      const graceLeft = Math.max(0, Math.ceil((graceEndMs - nowMs) / MS_PER_DAY));
      return {
        valid: true,
        status: 'GRACE_WARNING',
        warning: `License expired on ${doc.expiresAt}. Operating in ${graceDays}-day renewal grace window (${graceLeft}d left).`,
        daysRemaining,
        claims: {
          licenseId: doc.licenseId,
          plan: doc.plan,
          org: doc.org,
          seats: doc.seats,
          issuedAt: doc.issuedAt,
          expiresAt: doc.expiresAt,
          graceDays,
          keyId: doc.keyId,
        },
      };
    }
    return {
      valid: false,
      status: 'EXPIRED',
      error: `License expired on ${doc.expiresAt} (past ${graceDays}-day grace window). Renew at https://certclave.revclamp.com/.`,
      daysRemaining,
      claims: doc,
    };
  }

  return {
    valid: true,
    status: 'VALID',
    warning: daysRemaining <= 30 ? `License expires in ${daysRemaining} days (${doc.expiresAt}).` : null,
    daysRemaining,
    claims: {
      licenseId: doc.licenseId,
      plan: doc.plan,
      org: doc.org,
      seats: doc.seats,
      issuedAt: doc.issuedAt,
      expiresAt: doc.expiresAt,
      graceDays,
      keyId: doc.keyId,
    },
  };
}

export function loadAndVerifyLicenseFile(filePath, options = {}) {
  const maxBytes = 65536;
  let raw;
  let fd = -1;
  try {
    const lst = fs.lstatSync(filePath);
    if (lst.isSymbolicLink()) {
      return { valid: false, status: 'UNREADABLE_FILE', error: `License file "${filePath}" must not be a symbolic link.` };
    }
    const readFlags =
      fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    fd = fs.openSync(filePath, readFlags);
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.size === 0 || stat.size > maxBytes) {
      return { valid: false, status: 'UNREADABLE_FILE', error: `License file "${filePath}" must be a non-empty file <= 64 KiB.` };
    }
    const cap = Math.min(stat.size, maxBytes) + 1;
    const buf = Buffer.alloc(cap);
    let totalRead = 0;
    const maxReads = cap + 16;
    for (let r = 0; r < maxReads && totalRead < cap; r += 1) {
      const n = fs.readSync(fd, buf, totalRead, cap - totalRead, null);
      if (n === 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        return { valid: false, status: 'UNREADABLE_FILE', error: `License file "${filePath}" grew beyond 64 KiB limit.` };
      }
    }
    if (totalRead === cap) {
      return { valid: false, status: 'UNREADABLE_FILE', error: `License file "${filePath}" must be <= 64 KiB.` };
    }
    raw = buf.subarray(0, totalRead).toString('utf8');
  } catch (err) {
    return { valid: false, status: 'UNREADABLE_FILE', error: `Cannot read license file "${filePath}": ${err?.code || 'read error'}` };
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
  return verifyOfflineLicense(raw, options);
}
