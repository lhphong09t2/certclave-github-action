/**
 * Zero-dependency RFC 5280 ASN.1 BER/DER, X.509 Certificate Chain, and PKCS#10 CSR Parser.
 * Runs 100% locally in WebCrypto-enabled browsers and Node.js 20+ with zero network calls.
 * Pure 7-bit ASCII, bounded input & recursion ceilings, strict calendar & DER validation.
 */

export const MAX_INPUT_BYTES = 512 * 1024;
export const MAX_PEM_BLOCKS = 32;
export const MAX_ASN1_DEPTH = 32;
export const MAX_ASN1_NODES = 8192;
export const MS_PER_DAY = 86400000;

export const OID_MAP = Object.freeze({
  // Distinguished Name (X.520)
  '2.5.4.3': { short: 'CN', name: 'commonName' },
  '2.5.4.5': { short: 'serialNumber', name: 'serialNumber' },
  '2.5.4.6': { short: 'C', name: 'countryName' },
  '2.5.4.7': { short: 'L', name: 'localityName' },
  '2.5.4.8': { short: 'ST', name: 'stateOrProvinceName' },
  '2.5.4.10': { short: 'O', name: 'organizationName' },
  '2.5.4.11': { short: 'OU', name: 'organizationalUnitName' },
  '1.2.840.113549.1.9.1': { short: 'emailAddress', name: 'emailAddress' },

  // Public Key Algorithms & Curves
  '1.2.840.113549.1.1.1': { short: 'RSA', name: 'rsaEncryption' },
  '1.2.840.10045.2.1': { short: 'EC', name: 'ecPublicKey' },
  '1.2.840.10045.3.1.7': { short: 'P-256', name: 'secp256r1', bits: 256 },
  '1.3.132.0.34': { short: 'P-384', name: 'secp384r1', bits: 384 },
  '1.3.132.0.35': { short: 'P-521', name: 'secp521r1', bits: 521 },
  '1.3.101.112': { short: 'Ed25519', name: 'ed25519', bits: 256 },
  '1.3.101.113': { short: 'Ed448', name: 'ed448', bits: 448 },

  // Signature Algorithms
  '1.2.840.113549.1.1.4': { short: 'MD5-RSA', name: 'md5WithRSAEncryption', weak: true },
  '1.2.840.113549.1.1.5': { short: 'SHA1-RSA', name: 'sha1WithRSAEncryption', weak: true },
  '1.2.840.113549.1.1.10': { short: 'RSA-PSS', name: 'rsassaPss', weak: false },
  '1.2.840.113549.1.1.11': { short: 'SHA256-RSA', name: 'sha256WithRSAEncryption', weak: false },
  '1.2.840.113549.1.1.12': { short: 'SHA384-RSA', name: 'sha384WithRSAEncryption', weak: false },
  '1.2.840.113549.1.1.13': { short: 'SHA512-RSA', name: 'sha512WithRSAEncryption', weak: false },
  '1.2.840.10045.4.1': { short: 'ECDSA-SHA1', name: 'ecdsa-with-SHA1', weak: true },
  '1.2.840.10045.4.3.2': { short: 'ECDSA-SHA256', name: 'ecdsa-with-SHA256', weak: false },
  '1.2.840.10045.4.3.3': { short: 'ECDSA-SHA384', name: 'ecdsa-with-SHA384', weak: false },
  '1.2.840.10045.4.3.4': { short: 'ECDSA-SHA512', name: 'ecdsa-with-SHA512', weak: false },

  // X.509 v3 Extensions & PKCS#9 Attributes
  '2.5.29.14': { short: 'SKI', name: 'subjectKeyIdentifier' },
  '2.5.29.15': { short: 'KU', name: 'keyUsage' },
  '2.5.29.17': { short: 'SAN', name: 'subjectAltName' },
  '2.5.29.19': { short: 'BC', name: 'basicConstraints' },
  '2.5.29.31': { short: 'CRL', name: 'cRLDistributionPoints' },
  '2.5.29.35': { short: 'AKI', name: 'authorityKeyIdentifier' },
  '2.5.29.37': { short: 'EKU', name: 'extKeyUsage' },
  '1.3.6.1.5.5.7.1.1': { short: 'AIA', name: 'authorityInfoAccess' },
  '1.2.840.113549.1.9.14': { short: 'extReq', name: 'extensionRequest' },

  // Extended Key Usage values
  '1.3.6.1.5.5.7.3.1': { short: 'serverAuth', name: 'TLS Web Server Authentication' },
  '1.3.6.1.5.5.7.3.2': { short: 'clientAuth', name: 'TLS Web Client Authentication' },
  '1.3.6.1.5.5.7.3.3': { short: 'codeSigning', name: 'Code Signing' },
  '1.3.6.1.5.5.7.3.4': { short: 'emailProtection', name: 'E-mail Protection' },
  '1.3.6.1.5.5.7.3.8': { short: 'timeStamping', name: 'Time Stamping' },
  '1.3.6.1.5.5.7.3.9': { short: 'OCSPSigning', name: 'OCSP Signing' },
});

const KEY_USAGE_BITS = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
];

const SEVERITY_RANK = Object.freeze({
  critical: 0,
  warning: 1,
  info: 2,
  pass: 3,
});

const PKCS8_KEY_OIDS = new Set([
  '1.2.840.113549.1.1.1',  // rsaEncryption
  '1.2.840.113549.1.1.10', // rsassaPss
  '1.2.840.10045.2.1',     // ecPublicKey
  '1.3.101.110',           // X25519
  '1.3.101.111',           // X448
  '1.3.101.112',           // Ed25519
  '1.3.101.113',           // Ed448
  '1.2.840.10040.4.1',     // DSA
]);

// Dynamically assembled linear O(n) regexes so zero literal private-key headers exist in static source
const PEM_WORD = '[A-Z0-9_]{1,24}(?:-[A-Z0-9_]{1,12}){0,2}';
const PRIVATE_KEY_PEM_RE = new RegExp(
  '-----' +
    `(?:BEGIN|END)[\\t ]+(?:${PEM_WORD}[\\t ]+){0,2}(?:${PEM_WORD}(?:[\\t ]+|-))?` +
    'PRIVATE' +
    '[\\t _-]+' +
    'KEY' +
    `(?:[\\t ]+${PEM_WORD}){0,2}[\\t ]*-----`,
  'i'
);
const PRIVATE_KEY_UNCLOSED_RE = new RegExp(
  '-----' +
    `BEGIN[\\t ]+(?:${PEM_WORD}[\\t ]+){0,2}(?:${PEM_WORD}(?:[\\t ]+|-))?` +
    'PRIVATE' +
    '[\\t _-]+' +
    'KEY' +
    `(?:[\\t ]+${PEM_WORD}){0,2}(?:[\\t ]*-{0,4})(?:\\r?\\n|$)`,
  'i'
);

const PUTTY_PPK_RE = new RegExp('PuTTY-' + 'User-' + 'Key-' + 'File-[23]:', 'i');
const LEGACY_ENC_PEM_RE = new RegExp('Proc-' + 'Type:[\\t ]*4,[\\t ]*ENCRYPTED', 'i');

const PRIVATE_KEY_LABEL_RE = new RegExp('PRIVATE' + '[\\t _-]+' + 'KEY', 'i');

export const SUPPORTED_EXTENSION_OIDS = new Set([
  '2.5.29.14', // subjectKeyIdentifier
  '2.5.29.15', // keyUsage
  '2.5.29.17', // subjectAltName
  '2.5.29.19', // basicConstraints
  '2.5.29.35', // authorityKeyIdentifier
  '2.5.29.37', // extKeyUsage
]);

const PRIVATE_KEY_REFUSAL_ERROR_MSG =
  'Private key material detected and refused. Never supply private keys.';

function makePrivateKeyRefusalError() {
  const err = new Error(PRIVATE_KEY_REFUSAL_ERROR_MSG);
  err.code = 'PRIVATE_KEY_REFUSED';
  return err;
}

const IPV4_OCTET_RE = /^(?:0|[1-9]\d{0,2})$/;

function parseIpv4Bytes(raw) {
  const s = String(raw ?? '').trim();
  const parts = s.split('.');
  if (parts.length !== 4) return null;
  const out = new Uint8Array(4);
  for (let i = 0; i < 4; i += 1) {
    if (!IPV4_OCTET_RE.test(parts[i])) return null;
    const n = Number(parts[i]);
    if (n < 0 || n > 255) return null;
    out[i] = n;
  }
  return out;
}

function formatIpv6Groups(groups) {
  let bestStart = -1;
  let bestLen = 0;
  let curStart = -1;
  let curLen = 0;
  for (let i = 0; i < 8; i += 1) {
    if (groups[i] === 0) {
      if (curStart === -1) {
        curStart = i;
        curLen = 1;
      } else {
        curLen += 1;
      }
      if (curLen > bestLen) {
        bestStart = curStart;
        bestLen = curLen;
      }
    } else {
      curStart = -1;
      curLen = 0;
    }
  }
  if (bestLen < 2) {
    return groups.map((g) => g.toString(16)).join(':');
  }
  const head = groups.slice(0, bestStart).map((g) => g.toString(16)).join(':');
  const tail = groups.slice(bestStart + bestLen).map((g) => g.toString(16)).join(':');
  if (!head && !tail) return '::';
  if (!head) return `::${tail}`;
  if (!tail) return `${head}::`;
  return `${head}::${tail}`;
}

function parseIpv6Groups(raw) {
  let s = String(raw ?? '').trim();
  if (s.startsWith('[') && s.endsWith(']')) {
    s = s.slice(1, -1);
  }
  if (!s || !s.includes(':') || s.includes('%') || /[^0-9a-fA-F:.]/.test(s)) {
    return null;
  }
  const doubleSplit = s.split('::');
  if (doubleSplit.length > 2) return null;
  const parseSide = (side) => {
    if (!side) return [];
    const tokens = side.split(':');
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (tok.includes('.')) {
        if (i !== tokens.length - 1) return null;
        const v4 = parseIpv4Bytes(tok);
        if (!v4) return null;
        out.push((v4[0] << 8) | v4[1], (v4[2] << 8) | v4[3]);
      } else {
        if (!/^[0-9a-fA-F]{1,4}$/.test(tok)) return null;
        out.push(parseInt(tok, 16));
      }
    }
    return out;
  };
  if (doubleSplit.length === 1) {
    const groups = parseSide(doubleSplit[0]);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseSide(doubleSplit[0]);
  const right = parseSide(doubleSplit[1]);
  if (!left || !right) return null;
  const missing = 8 - left.length - right.length;
  if (missing < 1) return null;
  return [...left, ...new Array(missing).fill(0), ...right];
}

export function normalizeIpAddress(rawIp) {
  const s = String(rawIp ?? '').trim();
  if (!s) return null;
  const v4 = parseIpv4Bytes(s);
  if (v4) return `${v4[0]}.${v4[1]}.${v4[2]}.${v4[3]}`;
  const v6 = parseIpv6Groups(s);
  if (v6) return formatIpv6Groups(v6);
  return null;
}

export function isIpv6Literal(rawHost) {
  return parseIpv6Groups(rawHost) !== null;
}

export function hasSanExtensionPresent(item) {
  if (!item || typeof item !== 'object') return false;
  if (item.hasSanExtension === true) return true;
  if (Array.isArray(item.sans) && item.sans.length > 0) return true;
  if (Array.isArray(item.extensions) && item.extensions.some((ext) => ext?.oid === '2.5.29.17')) {
    return true;
  }
  return false;
}

function matchDnsPattern(patternRaw, targetHost) {
  const pattern = String(patternRaw ?? '').trim().toLowerCase().replace(/\.$/, '');
  if (!pattern || !targetHost) return false;
  if (!pattern.includes('*')) {
    return pattern === targetHost;
  }
  // RFC 6125 strict single leftmost-label wildcard only (e.g. *.example.com)
  const pLabels = pattern.split('.');
  const hLabels = targetHost.split('.');
  if (pLabels.length < 3 || pLabels[0] !== '*') return false;
  if (pLabels.slice(1).some((lbl) => !lbl || lbl.includes('*'))) return false;
  if (hLabels.length !== pLabels.length) return false;
  if (!hLabels[0]) return false;
  for (let i = 1; i < pLabels.length; i += 1) {
    if (hLabels[i] !== pLabels[i]) return false;
  }
  return true;
}

/**
 * RFC 2818 / RFC 6125 hostname and IP literal matcher.
 * Strictly forbids falling back to Subject CN whenever ANY SAN extension exists
 * (even IP-only, Email-only, URI-only, or empty SAN).
 */
export function matchesCertificateHostname(item, rawTarget) {
  if (!item || typeof item !== 'object') return false;
  const trimmed = String(rawTarget ?? '').trim();
  if (!trimmed) return false;
  const hasSan = hasSanExtensionPresent(item);
  const sans = Array.isArray(item.sans) ? item.sans : [];

  const targetIp = normalizeIpAddress(trimmed);
  if (targetIp) {
    if (!hasSan) return false;
    return sans.some((entry) => {
      if (typeof entry !== 'string' || !entry.startsWith('IP:')) return false;
      return normalizeIpAddress(entry.slice(3)) === targetIp;
    });
  }

  const targetHost = trimmed.toLowerCase().replace(/\.$/, '');
  if (!targetHost || !RFC1035_HOSTNAME_RE.test(targetHost)) return false;

  if (hasSan) {
    return sans.some((entry) => {
      if (typeof entry !== 'string' || !entry.startsWith('DNS:')) return false;
      return matchDnsPattern(entry.slice(4), targetHost);
    });
  }

  return matchDnsPattern(item.subject?.cn || '', targetHost);
}

function stripUnsafeControlChars(str) {
  const s = String(str ?? '');
  let out = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code >= 0xd800 && code <= 0xdbff) {
      const next = i + 1 < s.length ? s.charCodeAt(i + 1) : 0;
      if (next >= 0xdc00 && next <= 0xdfff) {
        out += s[i] + s[i + 1];
        i += 1;
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) continue;
    if (
      (code >= 0x00 && code <= 0x08) ||
      code === 0x0b ||
      code === 0x0c ||
      (code >= 0x0e && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      code === 0xfffe ||
      code === 0xffff
    ) {
      continue;
    }
    out += s[i];
  }
  return out;
}

export const RFC1035_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;

export function sanitizeHostname(rawHost) {
  const trimmed = String(rawHost ?? '').trim();
  const normalizedIp = normalizeIpAddress(trimmed);
  if (normalizedIp) {
    return normalizedIp;
  }
  const candidate = trimmed.replace(/^\*\./, 'api.');
  if (candidate.length > 0 && candidate.length <= 253 && RFC1035_HOSTNAME_RE.test(candidate)) {
    const labels = candidate.split('.');
    if (labels.every((l) => /^\d+$/.test(l))) {
      return 'example.com';
    }
    return candidate.toLowerCase();
  }
  return 'example.com';
}

export function escapeXml(str) {
  return stripUnsafeControlChars(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&apos;');
}

export function escapeXmlComment(str) {
  return escapeXml(stripUnsafeControlChars(str).replace(/[\r\n\u2028\u2029]+/g, ' '))
    .replace(/--/g, '- -')
    .replace(/-$/, '- ');
}

export function escapeJavaString(str) {
  return stripUnsafeControlChars(str)
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\r/g, '\\r')
    .replace(/\n/g, '\\n')
    .replace(/\t/g, '\\t');
}

export function escapeMarkdown(str) {
  return stripUnsafeControlChars(str)
    .replace(/\\/g, '\\\\')
    .replace(/\|/g, '\\|')
    .replace(/\[/g, '\\[')
    .replace(/\]/g, '\\]')
    .replace(/`/g, '\\`')
    .replace(/[\r\n\u2028\u2029]+/g, ' ');
}

export function escapeShellSingleQuoted(str) {
  return String(str ?? '').replace(/'/g, "'\\''");
}

export function containsPrivateKeyPem(text) {
  const s = String(text ?? '');
  return (
    PRIVATE_KEY_PEM_RE.test(s) ||
    PRIVATE_KEY_UNCLOSED_RE.test(s) ||
    PUTTY_PPK_RE.test(s) ||
    LEGACY_ENC_PEM_RE.test(s)
  );
}

export function bytesToHex(bytes, sep = ':') {
  const out = [];
  for (let i = 0; i < bytes.length; i += 1) {
    out.push(bytes[i].toString(16).toUpperCase().padStart(2, '0'));
  }
  return out.join(sep);
}

export function bytesToBase64(bytes) {
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let bin = '';
  for (let i = 0; i < bytes.length; i += 1) {
    bin += String.fromCharCode(bytes[i]);
  }
  return btoa(bin);
}

export function base64ToBytes(b64) {
  const clean = String(b64 ?? '').replace(/\s+/g, '');
  if (!clean || clean.length % 4 !== 0 || !/^[A-Za-z0-9+/]+={0,2}$/.test(clean)) {
    throw new Error('Malformed base64 payload inside PEM block');
  }
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i += 1) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export async function shaDigest(alg, bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (subtle) {
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    const buf = await subtle.digest(alg, copy);
    return new Uint8Array(buf);
  }
  try {
    const nodeCrypto = await import('node:crypto');
    const nodeSubtle = nodeCrypto.webcrypto?.subtle;
    if (nodeSubtle) {
      const copy = new Uint8Array(bytes.byteLength);
      copy.set(bytes);
      const buf = await nodeSubtle.digest(alg, copy);
      return new Uint8Array(buf);
    }
    if (typeof nodeCrypto.createHash === 'function') {
      const normAlg = String(alg || 'SHA-256').toLowerCase().replace(/[^a-z0-9]/g, '');
      const digest = nodeCrypto.createHash(normAlg).update(bytes).digest();
      return new Uint8Array(digest.buffer, digest.byteOffset, digest.byteLength);
    }
  } catch {
    // Fall through to explicit error when neither WebCrypto nor node:crypto is available
  }
  throw new Error('WebCrypto subtle.digest is unavailable in this runtime');
}

/**
 * Parses a BER/DER ASN.1 Tag-Length-Value tree with strict bounds and overlong-length guards.
 */
export function parseAsn1(
  bytes,
  start = 0,
  limit = bytes.length,
  depth = 0,
  counter = { count: 0 },
  options = {}
) {
  if (!(bytes instanceof Uint8Array)) {
    throw new TypeError('ASN.1 input must be a Uint8Array');
  }
  if (depth > MAX_ASN1_DEPTH) {
    throw new Error(`ASN.1 nesting exceeds max depth (${MAX_ASN1_DEPTH})`);
  }
  counter.count += 1;
  if (counter.count > MAX_ASN1_NODES) {
    throw new Error(`ASN.1 node count exceeds safety ceiling (${MAX_ASN1_NODES})`);
  }
  if (start < 0 || limit > bytes.length || start >= limit) {
    throw new Error(`Unexpected end of ASN.1 data at offset ${start}`);
  }

  let pos = start;
  const firstTagByte = bytes[pos];
  pos += 1;
  const tagClass = (firstTagByte >> 6) & 0x03;
  const constructed = (firstTagByte & 0x20) !== 0;
  let tagNumber = firstTagByte & 0x1f;

  if (tagNumber === 0x1f) {
    tagNumber = 0;
    let tagBytes = 0;
    let tagFinished = false;
    while (pos < limit) {
      const b = bytes[pos];
      pos += 1;
      tagBytes += 1;
      if (tagBytes === 1 && (b & 0x7f) === 0) {
        throw new Error('Non-minimal ASN.1 high-tag encoding');
      }
      if (tagBytes > 4) {
        throw new Error('ASN.1 multi-byte tag exceeds 4 bytes');
      }
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) {
        tagFinished = true;
        break;
      }
    }
    if (!tagFinished) {
      throw new Error('Truncated ASN.1 multi-byte tag');
    }
    if (tagNumber < 31) {
      throw new Error('Non-minimal ASN.1 high-tag number (< 31)');
    }
  }

  if (pos >= limit) {
    throw new Error(`Truncated ASN.1 length byte at offset ${pos}`);
  }

  const lenByte = bytes[pos];
  pos += 1;
  let indefinite = false;
  let length = 0;

  if (lenByte === 0xff) {
    throw new Error('Invalid ASN.1 reserved length byte 0xFF');
  } else if (lenByte === 0x80) {
    if (options.strictDer === true) {
      throw new Error('BER indefinite length is forbidden in strict DER encoding');
    }
    if (!constructed) {
      throw new Error('BER indefinite length is only permitted on constructed tags');
    }
    indefinite = true;
  } else if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 4) {
      throw new Error(`Unsupported ASN.1 length octet count: ${numOctets}`);
    }
    if (pos + numOctets > limit) {
      throw new Error(`Truncated ASN.1 multi-byte length at offset ${pos}`);
    }
    if (bytes[pos] === 0x00) {
      throw new Error(`Overlong DER length encoding (leading 0x00) at offset ${pos}`);
    }
    for (let i = 0; i < numOctets; i += 1) {
      length = length * 256 + bytes[pos + i];
    }
    if (length < 128) {
      throw new Error(`Overlong DER length encoding (${length} < 128) at offset ${pos}`);
    }
    pos += numOctets;
  }

  const valueStart = pos;
  let valueEnd = 0;
  let rawEnd = 0;
  const children = [];

  if (indefinite) {
    let cursor = valueStart;
    let foundEoc = false;
    while (cursor + 1 < limit) {
      if (bytes[cursor] === 0x00 && bytes[cursor + 1] === 0x00) {
        valueEnd = cursor;
        rawEnd = cursor + 2;
        foundEoc = true;
        break;
      }
      const child = parseAsn1(bytes, cursor, limit, depth + 1, counter, options);
      children.push(child);
      cursor = child.rawEnd;
    }
    if (!foundEoc) {
      throw new Error('Unterminated BER indefinite-length element (missing EOC)');
    }
  } else {
    valueEnd = valueStart + length;
    rawEnd = valueEnd;
    if (valueEnd > limit) {
      throw new Error(`ASN.1 length ${length} at offset ${start} exceeds bounds (${limit})`);
    }
    if (constructed) {
      let cursor = valueStart;
      while (cursor < valueEnd) {
        const child = parseAsn1(bytes, cursor, valueEnd, depth + 1, counter, options);
        children.push(child);
        cursor = child.rawEnd;
      }
    }
  }

  return {
    tagClass,
    constructed,
    tagNumber,
    indefinite,
    rawStart: start,
    rawEnd,
    valueStart,
    valueEnd,
    children,
  };
}

/**
 * Decodes ITU-T X.690 ASN.1 OBJECT IDENTIFIER including base-128 VLQ on the first combined arc.
 */
export function decodeOid(bytes, node) {
  if (node.tagClass !== 0 || node.tagNumber !== 6 || node.constructed) {
    throw new Error('Expected primitive ASN.1 OBJECT IDENTIFIER (tag 6)');
  }
  const slice = bytes.subarray(node.valueStart, node.valueEnd);
  if (slice.length === 0) {
    throw new Error('Empty OBJECT IDENTIFIER');
  }

  const subIds = [];
  let val = 0n;
  let arcBytes = 0;
  for (let i = 0; i < slice.length; i += 1) {
    const b = slice[i];
    if (arcBytes === 0 && b === 0x80) {
      throw new Error('Non-minimal OID VLQ subidentifier (leading 0x80)');
    }
    arcBytes += 1;
    if (arcBytes > 16) {
      throw new Error('OID VLQ subidentifier exceeds 16 bytes');
    }
    val = (val << 7n) | BigInt(b & 0x7f);
    if ((b & 0x80) === 0) {
      subIds.push(val);
      if (subIds.length > 64) {
        throw new Error('OID arc count exceeds safety ceiling (64)');
      }
      val = 0n;
      arcBytes = 0;
    }
  }
  if (arcBytes !== 0) {
    throw new Error('Truncated OID VLQ arc');
  }

  const first = subIds[0];
  let arc0;
  let arc1;
  if (first < 40n) {
    arc0 = '0';
    arc1 = first.toString();
  } else if (first < 80n) {
    arc0 = '1';
    arc1 = (first - 40n).toString();
  } else {
    arc0 = '2';
    arc1 = (first - 80n).toString();
  }

  const arcs = [arc0, arc1];
  for (let i = 1; i < subIds.length; i += 1) {
    arcs.push(subIds[i].toString());
  }
  return arcs.join('.');
}

function decodeSmallInt(bytes, node) {
  if (!node || node.tagClass !== 0 || node.tagNumber !== 2 || node.constructed) {
    throw new Error('Expected primitive ASN.1 INTEGER (tag 2)');
  }
  const slice = bytes.subarray(node.valueStart, node.valueEnd);
  if (slice.length === 0 || slice.length > 6) {
    throw new Error('ASN.1 small integer length out of safe bounds');
  }
  let val = 0;
  for (let i = 0; i < slice.length; i += 1) {
    val = val * 256 + slice[i];
  }
  return val;
}

function tryDecodeSmallInt(bytes, node) {
  if (!node || node.tagClass !== 0 || node.tagNumber !== 2 || node.constructed) {
    return null;
  }
  try {
    return decodeSmallInt(bytes, node);
  } catch {
    return null;
  }
}

/**
 * Detects binary DER private keys (PKCS#8 PrivateKeyInfo, EncryptedPrivateKeyInfo,
 * PKCS#1 RSAPrivateKey, SEC1 ECPrivateKey) so raw DER keys are strictly refused.
 */
export function isDerPrivateKey(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length < 16) return false;
  let root;
  try {
    root = parseAsn1(bytes);
  } catch {
    return false;
  }
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.children.length < 2) {
    return false;
  }
  const ch = root.children;

  // 1. PKCS#8 PrivateKeyInfo: SEQUENCE { version INTEGER (0|1), alg SEQUENCE { OID }, privateKey OCTET STRING, ... }
  if (
    ch.length >= 3 &&
    ch[0].tagClass === 0 &&
    ch[0].tagNumber === 2 &&
    ch[1].tagClass === 0 &&
    ch[1].tagNumber === 16 &&
    ch[1].children.length >= 1 &&
    ch[1].children[0].tagClass === 0 &&
    ch[1].children[0].tagNumber === 6 &&
    ch[2].tagClass === 0 &&
    ch[2].tagNumber === 4
  ) {
    const ver = tryDecodeSmallInt(bytes, ch[0]);
    if (ver === 0 || ver === 1) {
      try {
        const oid = decodeOid(bytes, ch[1].children[0]);
        if (PKCS8_KEY_OIDS.has(oid)) return true;
      } catch {
        // ignore
      }
    }
  }

  // 2. PKCS#8 EncryptedPrivateKeyInfo: SEQUENCE { encAlg SEQUENCE { PBE OID }, encryptedData OCTET STRING }
  if (
    ch.length === 2 &&
    ch[0].tagClass === 0 &&
    ch[0].tagNumber === 16 &&
    ch[0].children.length >= 1 &&
    ch[0].children[0].tagClass === 0 &&
    ch[0].children[0].tagNumber === 6 &&
    ch[1].tagClass === 0 &&
    ch[1].tagNumber === 4
  ) {
    try {
      const oid = decodeOid(bytes, ch[0].children[0]);
      if (oid.startsWith('1.2.840.113549.1.5.') || oid.startsWith('1.2.840.113549.1.12.1.')) {
        return true;
      }
    } catch {
      // ignore
    }
  }

  // 3. PKCS#1 RSAPrivateKey: SEQUENCE of >= 9 INTEGERs (version 0|1, n, e, d, p, q, dP, dQ, qInv)
  if (
    ch.length >= 9 &&
    ch.slice(0, 9).every((n) => n.tagClass === 0 && n.tagNumber === 2)
  ) {
    const ver = tryDecodeSmallInt(bytes, ch[0]);
    if (ver === 0 || ver === 1) return true;
  }

  // 4. SEC1 ECPrivateKey: SEQUENCE { version INTEGER (1), privateKey OCTET STRING, [0]/[1] optional }
  if (
    ch.length >= 2 &&
    ch.length <= 4 &&
    ch[0].tagClass === 0 &&
    ch[0].tagNumber === 2 &&
    tryDecodeSmallInt(bytes, ch[0]) === 1 &&
    ch[1].tagClass === 0 &&
    ch[1].tagNumber === 4
  ) {
    const restValid = ch
      .slice(2)
      .every((n) => n.tagClass === 2 && (n.tagNumber === 0 || n.tagNumber === 1));
    if (restValid) return true;
  }

  return false;
}

function decodeStringNode(bytes, node) {
  const slice = bytes.subarray(node.valueStart, node.valueEnd);
  if (node.tagClass === 0 && node.tagNumber === 30) {
    let out = '';
    for (let i = 0; i + 1 < slice.length; i += 2) {
      out += String.fromCharCode((slice[i] << 8) | slice[i + 1]);
    }
    return out;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(slice);
}

function decodeSerialNumber(bytes, node) {
  if (!node || node.tagClass !== 0 || node.tagNumber !== 2 || node.constructed) {
    throw new Error('Invalid X.509 certificate serialNumber INTEGER');
  }
  const rawSlice = bytes.subarray(node.valueStart, node.valueEnd);
  if (rawSlice.length === 0) {
    return {
      hex: '',
      byteLength: 0,
      rawByteLength: 0,
      isEmpty: true,
      isZero: false,
      isNegative: false,
      over20Octets: false,
      nonMinimal: false,
    };
  }
  const isNegative = (rawSlice[0] & 0x80) !== 0;
  const isZero = rawSlice.every((b) => b === 0);
  const nonMinimal =
    rawSlice.length > 1 &&
    ((rawSlice[0] === 0x00 && (rawSlice[1] & 0x80) === 0) ||
      (rawSlice[0] === 0xff && (rawSlice[1] & 0x80) !== 0));
  let mag = rawSlice;
  if (!isNegative) {
    while (mag.length > 1 && mag[0] === 0x00) {
      mag = mag.subarray(1);
    }
  }
  const displaySlice =
    !isNegative && rawSlice.length > 1 && rawSlice[0] === 0x00
      ? rawSlice.subarray(1)
      : rawSlice;
  return {
    hex: bytesToHex(displaySlice, ':'),
    byteLength: isZero ? 0 : mag.length,
    rawByteLength: rawSlice.length,
    isEmpty: false,
    isZero,
    isNegative,
    over20Octets: !isNegative && !isZero && mag.length > 20,
    nonMinimal,
  };
}

function pad2(n) {
  return String(n).padStart(2, '0');
}

export function decodeAsn1Time(bytes, node) {
  if (node.constructed) {
    throw new Error('ASN.1 time value must be primitive');
  }
  const raw = new TextDecoder('ascii').decode(bytes.subarray(node.valueStart, node.valueEnd));
  const safeRaw = raw.slice(0, 64);
  let year;
  let month;
  let day;
  let hour;
  let minute;
  let second;

  if (node.tagClass === 0 && node.tagNumber === 23) {
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(raw);
    if (!m) throw new Error(`Invalid UTCTime format: ${safeRaw}`);
    const yy = Number(m[1]);
    year = yy >= 50 ? 1900 + yy : 2000 + yy;
    month = Number(m[2]);
    day = Number(m[3]);
    hour = Number(m[4]);
    minute = Number(m[5]);
    second = Number(m[6] || '00');
  } else if (node.tagClass === 0 && node.tagNumber === 24) {
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:\.\d+)?Z$/.exec(raw);
    if (!m) throw new Error(`Invalid GeneralizedTime format: ${safeRaw}`);
    year = Number(m[1]);
    month = Number(m[2]);
    day = Number(m[3]);
    hour = Number(m[4]);
    minute = Number(m[5]);
    second = Number(m[6] || '00');
  } else {
    throw new Error(`Unexpected time ASN.1 tag: ${node.tagNumber}`);
  }

  if (
    month < 1 ||
    month > 12 ||
    day < 1 ||
    day > 31 ||
    hour < 0 ||
    hour > 23 ||
    minute < 0 ||
    minute > 59 ||
    second < 0 ||
    second > 59
  ) {
    throw new Error(`Out-of-range ASN.1 calendar timestamp: ${safeRaw}`);
  }

  const ms = Date.UTC(year, month - 1, day, hour, minute, second);
  const d = new Date(ms);
  if (
    Number.isNaN(ms) ||
    d.getUTCFullYear() !== year ||
    d.getUTCMonth() !== month - 1 ||
    d.getUTCDate() !== day ||
    d.getUTCHours() !== hour ||
    d.getUTCMinutes() !== minute ||
    d.getUTCSeconds() !== second
  ) {
    throw new Error(`Invalid ASN.1 calendar date (non-existent date or non-leap day): ${safeRaw}`);
  }

  const iso = `${String(year).padStart(4, '0')}-${pad2(month)}-${pad2(day)}T${pad2(hour)}:${pad2(minute)}:${pad2(second)}Z`;
  return { raw, iso, ms };
}

function decodeAlgorithmIdentifier(bytes, seqNode) {
  if (!seqNode || seqNode.tagClass !== 0 || seqNode.tagNumber !== 16 || seqNode.children.length < 1) {
    throw new Error('Invalid AlgorithmIdentifier SEQUENCE');
  }
  const oid = decodeOid(bytes, seqNode.children[0]);
  const info = OID_MAP[oid];
  let paramOid = null;
  let paramName = null;
  if (seqNode.children.length >= 2) {
    const p = seqNode.children[1];
    if (p.tagClass === 0 && p.tagNumber === 6) {
      paramOid = decodeOid(bytes, p);
      paramName = OID_MAP[paramOid]?.name || paramOid;
    }
  }
  return {
    oid,
    name: info?.name || oid,
    short: info?.short || oid,
    weak: Boolean(info?.weak),
    paramOid,
    paramName,
  };
}

function decodeName(bytes, nameNode) {
  if (!nameNode || nameNode.tagClass !== 0 || nameNode.tagNumber !== 16 || !nameNode.constructed) {
    throw new Error('Invalid X.509 Name SEQUENCE');
  }
  const attributes = [];
  for (const rdn of nameNode.children) {
    if (rdn.tagClass !== 0 || rdn.tagNumber !== 17 || !rdn.constructed) {
      throw new Error('Invalid X.509 Name RDN SET');
    }
    for (const atv of rdn.children) {
      if (atv.tagClass !== 0 || atv.tagNumber !== 16 || !atv.constructed || atv.children.length < 2) {
        throw new Error('Invalid X.509 Name AttributeTypeAndValue SEQUENCE');
      }
      const oid = decodeOid(bytes, atv.children[0]);
      const value = decodeStringNode(bytes, atv.children[1]);
      const label = OID_MAP[oid]?.short || oid;
      attributes.push({ oid, label, value });
    }
  }
  const dn = attributes.map((a) => `${a.label}=${a.value}`).join(', ');
  const cn = attributes.find((a) => a.oid === '2.5.4.3')?.value || '';
  const o = attributes.find((a) => a.oid === '2.5.4.10')?.value || '';
  return { attributes, dn, cn, o };
}

function decodePublicKeyInfo(bytes, spkiNode) {
  if (!spkiNode || spkiNode.tagClass !== 0 || spkiNode.tagNumber !== 16 || spkiNode.children.length < 2) {
    throw new Error('Invalid SubjectPublicKeyInfo SEQUENCE');
  }
  const alg = decodeAlgorithmIdentifier(bytes, spkiNode.children[0]);
  const bitStr = spkiNode.children[1];
  if (bitStr.tagClass !== 0 || bitStr.tagNumber !== 3 || bitStr.constructed || bitStr.valueEnd <= bitStr.valueStart) {
    throw new Error('Invalid SubjectPublicKeyInfo BIT STRING');
  }
  const unusedBits = bytes[bitStr.valueStart];
  if (unusedBits > 7) {
    throw new Error('Invalid SubjectPublicKeyInfo BIT STRING unused bits');
  }
  const keyBytes = bytes.subarray(bitStr.valueStart + 1, bitStr.valueEnd);
  let keyBits = null;
  let detail = alg.short;

  if (alg.oid === '1.2.840.113549.1.1.1') {
    if (keyBytes.length === 0) {
      throw new Error('Empty RSA SubjectPublicKeyInfo key bytes');
    }
    const rsaSeq = parseAsn1(keyBytes, 0, keyBytes.length, 0, undefined, { strictDer: true });
    if (rsaSeq.tagClass !== 0 || rsaSeq.tagNumber !== 16 || rsaSeq.rawEnd !== keyBytes.length) {
      throw new Error('Invalid RSA public key SEQUENCE');
    }
    if (rsaSeq.children.length >= 1 && rsaSeq.children[0].tagClass === 0 && rsaSeq.children[0].tagNumber === 2) {
      let mod = keyBytes.subarray(rsaSeq.children[0].valueStart, rsaSeq.children[0].valueEnd);
      while (mod.length > 0 && mod[0] === 0x00) {
        mod = mod.subarray(1);
      }
      if (mod.length > 0) {
        const leadingZeros = Math.clz32(mod[0]) - 24;
        keyBits = mod.length * 8 - leadingZeros;
      }
    }
    detail = keyBits ? `RSA ${keyBits}-bit` : 'RSA';
  } else if (alg.oid === '1.2.840.10045.2.1') {
    const curveInfo = alg.paramOid ? OID_MAP[alg.paramOid] : null;
    keyBits = curveInfo?.bits || Math.max(0, Math.floor(((keyBytes.length - 1) / 2) * 8));
    detail = curveInfo ? `ECDSA ${curveInfo.short} (${curveInfo.name})` : `ECDSA (${alg.paramOid || 'unknown'})`;
  } else if (alg.oid === '1.3.101.112') {
    keyBits = 256;
    detail = 'Ed25519 (256-bit)';
  } else if (alg.oid === '1.3.101.113') {
    keyBits = 448;
    detail = 'Ed448 (448-bit)';
  } else {
    keyBits = keyBytes.length * 8 - unusedBits;
    detail = `${alg.name} (${keyBits}-bit)`;
  }

  return {
    algorithm: alg.short,
    algorithmName: alg.name,
    algorithmOid: alg.oid,
    curveOid: alg.paramOid,
    curveName: alg.paramName,
    keyBits,
    detail,
    spkiDer: bytes.subarray(spkiNode.rawStart, spkiNode.rawEnd),
  };
}

function formatIpBytes(slice) {
  if (slice.length === 4) {
    return `${slice[0]}.${slice[1]}.${slice[2]}.${slice[3]}`;
  }
  if (slice.length === 16) {
    const groups = [];
    for (let i = 0; i < 16; i += 2) {
      groups.push((slice[i] << 8) | slice[i + 1]);
    }
    return formatIpv6Groups(groups);
  }
  throw new Error(`Invalid iPAddress SAN length (${slice.length}; expected 4 or 16 bytes)`);
}

function decodeExtensionsSequence(bytes, extSeqNode) {
  if (!extSeqNode || extSeqNode.tagClass !== 0 || extSeqNode.tagNumber !== 16 || !extSeqNode.constructed) {
    throw new Error('Invalid X.509 Extensions SEQUENCE');
  }
  const extensions = [];
  const seenOids = new Set();
  const duplicateSet = new Set();
  const criticalSet = new Set();
  const unrecognizedCriticalSet = new Set();
  const malformedCriticalSet = new Set();
  const parsed = {
    hasSanExtension: false,
    sans: [],
    basicConstraints: { present: false, isCa: false, pathLenConstraint: null },
    keyUsage: [],
    extKeyUsage: [],
    subjectKeyIdentifier: null,
    authorityKeyIdentifier: null,
  };

  for (const ext of extSeqNode.children) {
    if (ext.tagClass !== 0 || ext.tagNumber !== 16 || ext.children.length < 2 || ext.children.length > 3) {
      throw new Error('Invalid X.509 Extension SEQUENCE');
    }
    const oid = decodeOid(bytes, ext.children[0]);
    let critical = false;
    let octetNode = ext.children[1];
    if (ext.children.length === 3) {
      if (octetNode.tagClass !== 0 || octetNode.tagNumber !== 1 || octetNode.constructed || octetNode.valueEnd - octetNode.valueStart !== 1) {
        throw new Error(`Invalid critical BOOLEAN flag on extension ${oid}`);
      }
      const boolVal = bytes[octetNode.valueStart];
      if (boolVal !== 0x00 && boolVal !== 0xff) {
        throw new Error(`Non-DER critical BOOLEAN encoding on extension ${oid}`);
      }
      critical = boolVal === 0xff;
      octetNode = ext.children[2];
    }
    if (octetNode.tagClass !== 0 || octetNode.tagNumber !== 4 || octetNode.constructed) {
      throw new Error(`Extension ${oid} extnValue must be a primitive OCTET STRING`);
    }

    const isDuplicate = seenOids.has(oid);
    if (isDuplicate) {
      duplicateSet.add(oid);
    } else {
      seenOids.add(oid);
    }
    if (critical) {
      criticalSet.add(oid);
      if (!SUPPORTED_EXTENSION_OIDS.has(oid)) {
        unrecognizedCriticalSet.add(oid);
      }
    }

    const extValueBytes = bytes.subarray(octetNode.valueStart, octetNode.valueEnd);
    const meta = OID_MAP[oid];
    let summary = `${extValueBytes.length} bytes`;

    if (oid === '2.5.29.17' && !isDuplicate) {
      parsed.hasSanExtension = true;
    }

    try {
      if (oid === '2.5.29.17') {
        const sanSeq = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (sanSeq.tagClass !== 0 || sanSeq.tagNumber !== 16 || sanSeq.rawEnd !== extValueBytes.length) {
          throw new Error('Invalid subjectAltName GeneralNames SEQUENCE');
        }
        const list = [];
        for (const gn of sanSeq.children) {
          const valSlice = extValueBytes.subarray(gn.valueStart, gn.valueEnd);
          if (gn.tagClass === 2 && gn.tagNumber === 2) {
            list.push(`DNS:${new TextDecoder('ascii').decode(valSlice)}`);
          } else if (gn.tagClass === 2 && gn.tagNumber === 7) {
            list.push(`IP:${formatIpBytes(valSlice)}`);
          } else if (gn.tagClass === 2 && gn.tagNumber === 1) {
            list.push(`Email:${new TextDecoder('utf-8').decode(valSlice)}`);
          } else if (gn.tagClass === 2 && gn.tagNumber === 6) {
            list.push(`URI:${new TextDecoder('utf-8').decode(valSlice)}`);
          } else {
            list.push(`Other[${gn.tagNumber}]:${bytesToHex(valSlice, '')}`);
          }
        }
        if (!isDuplicate) {
          parsed.sans.push(...list);
        }
        summary = list.join(', ') || '(empty)';
      } else if (oid === '2.5.29.19') {
        const bcSeq = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (bcSeq.tagClass !== 0 || bcSeq.tagNumber !== 16 || bcSeq.rawEnd !== extValueBytes.length) {
          throw new Error('Invalid basicConstraints SEQUENCE');
        }
        let isCa = false;
        let pathLen = null;
        for (const ch of bcSeq.children) {
          if (ch.tagClass === 0 && ch.tagNumber === 1) {
            if (ch.constructed || ch.valueEnd - ch.valueStart !== 1) {
              throw new Error('Invalid basicConstraints cA BOOLEAN');
            }
            const boolVal = extValueBytes[ch.valueStart];
            if (boolVal !== 0x00 && boolVal !== 0xff) {
              throw new Error('Non-DER basicConstraints cA BOOLEAN encoding');
            }
            isCa = boolVal === 0xff;
          } else if (ch.tagClass === 0 && ch.tagNumber === 2) {
            if (ch.constructed || ch.valueEnd <= ch.valueStart || (extValueBytes[ch.valueStart] & 0x80) !== 0) {
              throw new Error('Invalid basicConstraints pathLenConstraint INTEGER');
            }
            pathLen = decodeSmallInt(extValueBytes, ch);
          }
        }
        if (!isDuplicate) {
          parsed.basicConstraints = { present: true, isCa, pathLenConstraint: pathLen };
        }
        summary = `CA:${isCa ? 'TRUE' : 'FALSE'}${pathLen !== null ? `, pathlen:${pathLen}` : ''}`;
      } else if (oid === '2.5.29.15') {
        const bs = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (
          bs.tagClass !== 0 ||
          bs.tagNumber !== 3 ||
          bs.constructed ||
          bs.rawEnd !== extValueBytes.length ||
          bs.valueEnd <= bs.valueStart ||
          extValueBytes[bs.valueStart] > 7
        ) {
          throw new Error('Invalid KeyUsage BIT STRING');
        }
        const unused = extValueBytes[bs.valueStart];
        const bitsBytes = extValueBytes.subarray(bs.valueStart + 1, bs.valueEnd);
        const totalBits = Math.max(0, bitsBytes.length * 8 - unused);
        const usages = [];
        for (let b = 0; b < Math.min(totalBits, KEY_USAGE_BITS.length); b += 1) {
          const byteVal = bitsBytes[Math.floor(b / 8)];
          const mask = 0x80 >> (b % 8);
          if ((byteVal & mask) !== 0) {
            usages.push(KEY_USAGE_BITS[b]);
          }
        }
        if (!isDuplicate) {
          parsed.keyUsage = usages;
        }
        summary = usages.join(', ') || '(none)';
      } else if (oid === '2.5.29.37') {
        const ekuSeq = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (ekuSeq.tagClass !== 0 || ekuSeq.tagNumber !== 16 || ekuSeq.rawEnd !== extValueBytes.length) {
          throw new Error('Invalid extKeyUsage SEQUENCE');
        }
        const ekus = [];
        for (const ch of ekuSeq.children) {
          if (ch.tagClass !== 0 || ch.tagNumber !== 6 || ch.constructed) {
            throw new Error('Invalid extKeyUsage OID element');
          }
          const eOid = decodeOid(extValueBytes, ch);
          ekus.push(OID_MAP[eOid]?.short || eOid);
        }
        if (!isDuplicate) {
          parsed.extKeyUsage = ekus;
        }
        summary = ekus.join(', ') || '(none)';
      } else if (oid === '2.5.29.14') {
        const skiNode = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (skiNode.tagClass !== 0 || skiNode.tagNumber !== 4 || skiNode.constructed || skiNode.rawEnd !== extValueBytes.length) {
          throw new Error('Invalid subjectKeyIdentifier OCTET STRING');
        }
        const skiHex = bytesToHex(extValueBytes.subarray(skiNode.valueStart, skiNode.valueEnd), ':');
        if (!isDuplicate) {
          parsed.subjectKeyIdentifier = skiHex;
        }
        summary = skiHex;
      } else if (oid === '2.5.29.35') {
        const akiSeq = parseAsn1(extValueBytes, 0, extValueBytes.length, 0, undefined, { strictDer: true });
        if (akiSeq.tagClass !== 0 || akiSeq.tagNumber !== 16 || akiSeq.rawEnd !== extValueBytes.length) {
          throw new Error('Invalid authorityKeyIdentifier SEQUENCE');
        }
        const keyId = akiSeq.children.find((ch) => ch.tagClass === 2 && ch.tagNumber === 0);
        if (keyId) {
          if (keyId.constructed) {
            throw new Error('Invalid authorityKeyIdentifier keyIdentifier');
          }
          const akiHex = bytesToHex(extValueBytes.subarray(keyId.valueStart, keyId.valueEnd), ':');
          if (!isDuplicate) {
            parsed.authorityKeyIdentifier = akiHex;
          }
          summary = `keyid:${akiHex}`;
        }
      }
    } catch {
      if (critical && SUPPORTED_EXTENSION_OIDS.has(oid)) {
        malformedCriticalSet.add(oid);
      }
      summary = `Raw (${extValueBytes.length} bytes)`;
    }

    extensions.push({
      oid,
      name: meta?.name || oid,
      short: meta?.short || oid,
      critical,
      ...(isDuplicate ? { duplicate: true } : {}),
      summary,
    });
  }

  return {
    extensions,
    criticalExtensionOIDs: Array.from(criticalSet),
    unrecognizedCriticalExtensionOIDs: Array.from(unrecognizedCriticalSet),
    malformedCriticalExtensionOIDs: Array.from(malformedCriticalSet),
    duplicateExtensionOIDs: Array.from(duplicateSet),
    ...parsed,
  };
}

export async function parseX509CertificateDer(derBytes, index = 0) {
  if (isDerPrivateKey(derBytes)) {
    throw makePrivateKeyRefusalError();
  }
  const root = parseAsn1(derBytes, 0, derBytes.length, 0, undefined, { strictDer: true });
  if (root.rawEnd !== derBytes.length) {
    throw new Error('Trailing bytes detected after ASN.1 X.509 Certificate root SEQUENCE');
  }
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.children.length < 3) {
    throw new Error('Invalid X.509 Certificate outer SEQUENCE');
  }
  const tbs = root.children[0];
  const outerSigAlg = decodeAlgorithmIdentifier(derBytes, root.children[1]);
  if (tbs.tagClass !== 0 || tbs.tagNumber !== 16 || tbs.children.length < 6) {
    throw new Error('Invalid X.509 TBSCertificate SEQUENCE');
  }

  let cursor = 0;
  let version = 1;
  if (tbs.children[0].tagClass === 2 && tbs.children[0].tagNumber === 0) {
    if (
      !tbs.children[0].constructed ||
      tbs.children[0].children.length !== 1 ||
      tbs.children[0].children[0].tagClass !== 0 ||
      tbs.children[0].children[0].tagNumber !== 2 ||
      tbs.children[0].children[0].constructed
    ) {
      throw new Error('Invalid X.509 TBSCertificate version tag');
    }
    version = decodeSmallInt(derBytes, tbs.children[0].children[0]) + 1;
    cursor = 1;
  }
  if (tbs.children.length < cursor + 6) {
    throw new Error('Truncated X.509 TBSCertificate fields');
  }

  const serialInfo = decodeSerialNumber(derBytes, tbs.children[cursor]);
  const serialNumber = serialInfo.hex;
  const tbsSigAlg = decodeAlgorithmIdentifier(derBytes, tbs.children[cursor + 1]);
  const issuer = decodeName(derBytes, tbs.children[cursor + 2]);
  const validityNode = tbs.children[cursor + 3];
  if (!validityNode || validityNode.tagClass !== 0 || validityNode.tagNumber !== 16 || validityNode.children.length !== 2) {
    throw new Error('Invalid X.509 Validity SEQUENCE');
  }
  const notBefore = decodeAsn1Time(derBytes, validityNode.children[0]);
  const notAfter = decodeAsn1Time(derBytes, validityNode.children[1]);
  const subject = decodeName(derBytes, tbs.children[cursor + 4]);
  const publicKey = decodePublicKeyInfo(derBytes, tbs.children[cursor + 5]);

  let extData = {
    extensions: [],
    criticalExtensionOIDs: [],
    unrecognizedCriticalExtensionOIDs: [],
    malformedCriticalExtensionOIDs: [],
    duplicateExtensionOIDs: [],
    hasSanExtension: false,
    sans: [],
    basicConstraints: { present: false, isCa: false, pathLenConstraint: null },
    keyUsage: [],
    extKeyUsage: [],
    subjectKeyIdentifier: null,
    authorityKeyIdentifier: null,
  };

  let seenExtensionsBlock = false;
  for (let i = cursor + 6; i < tbs.children.length; i += 1) {
    const ch = tbs.children[i];
    if (ch.tagClass === 2 && ch.tagNumber === 3) {
      if (!ch.constructed) {
        throw new Error('X.509 v3 extensions [3] tag must be constructed');
      }
      if (seenExtensionsBlock) {
        throw new Error('Duplicate X.509 v3 extensions [3] block');
      }
      if (ch.children.length !== 1 || ch.children[0].tagClass !== 0 || ch.children[0].tagNumber !== 16) {
        throw new Error('Invalid X.509 v3 extensions [3] SEQUENCE');
      }
      seenExtensionsBlock = true;
      extData = decodeExtensionsSequence(derBytes, ch.children[0]);
    }
  }

  const [sha256Raw, sha1Raw, spkiSha256Raw] = await Promise.all([
    shaDigest('SHA-256', derBytes),
    shaDigest('SHA-1', derBytes),
    shaDigest('SHA-256', publicKey.spkiDer),
  ]);

  const spkiPinBase64 = bytesToBase64(spkiSha256Raw);
  const spkiPin = `sha256//${spkiPinBase64}`;
  const rawDeltaMs = notAfter.ms - notBefore.ms;
  // CA/B Forum BR 1.6.4 / 6.3.2 define certificate validity inclusively (1-second ASN.1 resolution).
  const lifetimeMs = rawDeltaMs >= 0 ? rawDeltaMs + 1000 : rawDeltaMs;
  const lifetimeDays = Math.round((lifetimeMs / MS_PER_DAY) * 100) / 100;
  const selfSigned = subject.dn.length > 0 && subject.dn === issuer.dn;

  return {
    kind: 'CERTIFICATE',
    index,
    version,
    serialNumber,
    serialMeta: {
      byteLength: serialInfo.byteLength,
      rawByteLength: serialInfo.rawByteLength,
      isEmpty: serialInfo.isEmpty,
      isZero: serialInfo.isZero,
      isNegative: serialInfo.isNegative,
      over20Octets: serialInfo.over20Octets,
      nonMinimal: serialInfo.nonMinimal,
    },
    signatureAlgorithm: outerSigAlg.name,
    signatureAlgorithmShort: outerSigAlg.short,
    signatureAlgorithmOid: outerSigAlg.oid,
    signatureWeak: outerSigAlg.weak || tbsSigAlg.weak,
    issuer,
    subject,
    selfSigned,
    validity: {
      notBeforeIso: notBefore.iso,
      notAfterIso: notAfter.iso,
      notBeforeMs: notBefore.ms,
      notAfterMs: notAfter.ms,
      lifetimeMs,
      lifetimeDays,
    },
    publicKey: {
      algorithm: publicKey.algorithm,
      algorithmName: publicKey.algorithmName,
      algorithmOid: publicKey.algorithmOid,
      curveName: publicKey.curveName,
      keyBits: publicKey.keyBits,
      detail: publicKey.detail,
      spkiByteLength: publicKey.spkiDer.length,
    },
    hashes: {
      sha256Fingerprint: bytesToHex(sha256Raw, ':'),
      sha1Fingerprint: bytesToHex(sha1Raw, ':'),
      spkiPinBase64,
      spkiPin,
    },
    extensions: extData.extensions,
    criticalExtensionOIDs: extData.criticalExtensionOIDs,
    unrecognizedCriticalExtensionOIDs: extData.unrecognizedCriticalExtensionOIDs,
    malformedCriticalExtensionOIDs: extData.malformedCriticalExtensionOIDs,
    duplicateExtensionOIDs: extData.duplicateExtensionOIDs,
    hasSanExtension: extData.hasSanExtension,
    sans: extData.sans,
    basicConstraints: extData.basicConstraints,
    keyUsage: extData.keyUsage,
    extKeyUsage: extData.extKeyUsage,
    subjectKeyIdentifier: extData.subjectKeyIdentifier,
    authorityKeyIdentifier: extData.authorityKeyIdentifier,
    derByteLength: derBytes.length,
  };
}

export async function parsePkcs10CsrDer(derBytes, index = 0) {
  if (isDerPrivateKey(derBytes)) {
    throw makePrivateKeyRefusalError();
  }
  const root = parseAsn1(derBytes, 0, derBytes.length, 0, undefined, { strictDer: true });
  if (root.rawEnd !== derBytes.length) {
    throw new Error('Trailing bytes detected after ASN.1 PKCS#10 CSR root SEQUENCE');
  }
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.children.length < 3) {
    throw new Error('Invalid PKCS#10 CSR outer SEQUENCE');
  }
  const cri = root.children[0];
  const sigAlg = decodeAlgorithmIdentifier(derBytes, root.children[1]);
  if (cri.tagClass !== 0 || cri.tagNumber !== 16 || cri.children.length < 3) {
    throw new Error('Invalid PKCS#10 CertificationRequestInfo SEQUENCE');
  }

  const version = decodeSmallInt(derBytes, cri.children[0]);
  const subject = decodeName(derBytes, cri.children[1]);
  const publicKey = decodePublicKeyInfo(derBytes, cri.children[2]);

  let extData = {
    extensions: [],
    criticalExtensionOIDs: [],
    unrecognizedCriticalExtensionOIDs: [],
    malformedCriticalExtensionOIDs: [],
    duplicateExtensionOIDs: [],
    hasSanExtension: false,
    sans: [],
    basicConstraints: { present: false, isCa: false, pathLenConstraint: null },
    keyUsage: [],
    extKeyUsage: [],
    subjectKeyIdentifier: null,
    authorityKeyIdentifier: null,
  };

  if (cri.children.length >= 4 && cri.children[3].tagClass === 2 && cri.children[3].tagNumber === 0) {
    if (!cri.children[3].constructed) {
      throw new Error('Invalid PKCS#10 attributes [0] tag');
    }
    const attrs = cri.children[3].children;
    for (const attr of attrs) {
      if (attr.tagClass !== 0 || attr.tagNumber !== 16 || attr.children.length < 2) continue;
      const attrOid = decodeOid(derBytes, attr.children[0]);
      if (attrOid === '1.2.840.113549.1.9.14') {
        const setNode = attr.children[1];
        if (
          setNode.tagClass !== 0 ||
          setNode.tagNumber !== 17 ||
          !setNode.constructed ||
          setNode.children.length !== 1 ||
          setNode.children[0].tagClass !== 0 ||
          setNode.children[0].tagNumber !== 16 ||
          !setNode.children[0].constructed
        ) {
          throw new Error('Invalid PKCS#10 extensionRequest SET');
        }
        extData = decodeExtensionsSequence(derBytes, setNode.children[0]);
      }
    }
  }

  const [sha256Raw, sha1Raw, spkiSha256Raw] = await Promise.all([
    shaDigest('SHA-256', derBytes),
    shaDigest('SHA-1', derBytes),
    shaDigest('SHA-256', publicKey.spkiDer),
  ]);

  const spkiPinBase64 = bytesToBase64(spkiSha256Raw);
  const spkiPin = `sha256//${spkiPinBase64}`;

  return {
    kind: 'CSR',
    index,
    version,
    signatureAlgorithm: sigAlg.name,
    signatureAlgorithmShort: sigAlg.short,
    signatureAlgorithmOid: sigAlg.oid,
    signatureWeak: sigAlg.weak,
    subject,
    publicKey: {
      algorithm: publicKey.algorithm,
      algorithmName: publicKey.algorithmName,
      algorithmOid: publicKey.algorithmOid,
      curveName: publicKey.curveName,
      keyBits: publicKey.keyBits,
      detail: publicKey.detail,
      spkiByteLength: publicKey.spkiDer.length,
    },
    hashes: {
      sha256Fingerprint: bytesToHex(sha256Raw, ':'),
      sha1Fingerprint: bytesToHex(sha1Raw, ':'),
      spkiPinBase64,
      spkiPin,
    },
    extensions: extData.extensions,
    criticalExtensionOIDs: extData.criticalExtensionOIDs,
    unrecognizedCriticalExtensionOIDs: extData.unrecognizedCriticalExtensionOIDs,
    malformedCriticalExtensionOIDs: extData.malformedCriticalExtensionOIDs,
    duplicateExtensionOIDs: extData.duplicateExtensionOIDs,
    hasSanExtension: extData.hasSanExtension,
    sans: extData.sans,
    basicConstraints: extData.basicConstraints,
    keyUsage: extData.keyUsage,
    extKeyUsage: extData.extKeyUsage,
    derByteLength: derBytes.length,
  };
}

export function extractPemBlocks(text, maxBytes = MAX_INPUT_BYTES) {
  const str = String(text ?? '');
  if (str.length > maxBytes) {
    throw new Error(`Input exceeds maximum safe size (${maxBytes} bytes)`);
  }
  const blocks = [];
  const warnings = [];
  const seenWarnings = new Set();
  const pushWarning = (msg) => {
    if (seenWarnings.has(msg)) return;
    seenWarnings.add(msg);
    if (warnings.length < MAX_PEM_BLOCKS * 2) {
      warnings.push(msg);
    }
  };
  let warnedPrivateKey = false;
  const labelRe = /^[A-Z0-9 _-]{1,64}$/;
  const BEGIN_PREFIX = '-----BEGIN ';
  const END_PREFIX = '-----END ';
  const DASHES = '-----';

  let pos = 0;
  let nextEndHint = str.indexOf(END_PREFIX, 0);
  let noMoreEnds = nextEndHint === -1;
  while (pos < str.length) {
    const begIdx = str.indexOf(BEGIN_PREFIX, pos);
    if (begIdx === -1) break;
    const hdrStart = begIdx + BEGIN_PREFIX.length;
    const hdrEnd = str.indexOf(DASHES, hdrStart);
    if (hdrEnd === -1) {
      pushWarning('Malformed or truncated PEM BEGIN header.');
      break;
    }
    const rawLabel = str.slice(hdrStart, hdrEnd);
    const bodyStart = hdrEnd + DASHES.length;
    if (!labelRe.test(rawLabel)) {
      pushWarning('Skipped malformed PEM BEGIN header with invalid label characters.');
      pos = bodyStart;
      continue;
    }

    const label = rawLabel.trim();
    const nextBeg = str.indexOf(BEGIN_PREFIX, bodyStart);
    const searchLimit = nextBeg === -1 ? str.length : nextBeg;
    const endMarker = `${END_PREFIX}${rawLabel}${DASHES}`;

    let matchedEndIdx = -1;
    let endCursor = noMoreEnds
      ? -1
      : nextEndHint >= bodyStart
        ? nextEndHint
        : str.indexOf(END_PREFIX, bodyStart);
    while (endCursor !== -1 && endCursor < searchLimit) {
      if (str.startsWith(endMarker, endCursor)) {
        matchedEndIdx = endCursor;
        break;
      }
      endCursor = str.indexOf(END_PREFIX, endCursor + END_PREFIX.length);
    }
    if (endCursor === -1) {
      noMoreEnds = true;
      nextEndHint = -1;
    } else if (endCursor >= searchLimit) {
      nextEndHint = endCursor;
    }

    if (matchedEndIdx === -1) {
      if (PRIVATE_KEY_LABEL_RE.test(label)) {
        warnedPrivateKey = true;
        pushWarning(
          `Ignored "${label}" block for safety. Never paste private keys into any browser tool.`
        );
      } else {
        pushWarning(`Unclosed or mismatched PEM block "${label}".`);
      }
      if (nextBeg === -1) break;
      pos = nextBeg;
      continue;
    }

    const nextPos = matchedEndIdx + endMarker.length;
    nextEndHint = noMoreEnds ? -1 : str.indexOf(END_PREFIX, nextPos);
    if (nextEndHint === -1) {
      noMoreEnds = true;
    }
    pos = nextPos;

    if (blocks.length >= MAX_PEM_BLOCKS) {
      pushWarning(`Stopped after ${MAX_PEM_BLOCKS} PEM blocks (safety ceiling).`);
      break;
    }
    const body = str.slice(bodyStart, matchedEndIdx).trim();
    if (PRIVATE_KEY_LABEL_RE.test(label)) {
      warnedPrivateKey = true;
      pushWarning(
        `Ignored "${label}" block for safety. Never paste private keys into any browser tool.`
      );
      continue;
    }
    if (containsPrivateKeyPem(body)) {
      warnedPrivateKey = true;
      pushWarning(
        'Ignored block containing private key material for safety. Never paste private keys into any browser tool.'
      );
      continue;
    }
    if (
      label === 'CERTIFICATE' ||
      label === 'TRUSTED CERTIFICATE' ||
      label === 'X509 CERTIFICATE'
    ) {
      blocks.push({ kind: 'CERTIFICATE', label, der: base64ToBytes(body) });
    } else if (label === 'CERTIFICATE REQUEST' || label === 'NEW CERTIFICATE REQUEST') {
      blocks.push({ kind: 'CSR', label, der: base64ToBytes(body) });
    } else {
      pushWarning(`Skipped unsupported PEM block type: "${label}".`);
    }
  }
  if (!warnedPrivateKey && containsPrivateKeyPem(str)) {
    pushWarning(
      'Private key header detected and refused for safety. Never paste private keys into any browser tool.'
    );
  }
  return { blocks, warnings };
}

export function isNonLeafCa(item) {
  if (!item || item.kind !== 'CERTIFICATE') return false;
  if (!item.basicConstraints?.isCa) return false;
  return item.keyUsage.includes('keyCertSign') || Boolean(item.selfSigned);
}

export function buildPinSnippets(item) {
  const hasSan = hasSanExtensionPresent(item);
  const sanCandidate =
    (item.sans || []).find((s) => s.startsWith('DNS:'))?.slice(4) ||
    (item.sans || []).find((s) => s.startsWith('IP:'))?.slice(3) ||
    '';
  const rawCandidate = hasSan
    ? sanCandidate || 'example.com'
    : item.subject?.cn || 'example.com';
  const safeHost = sanitizeHostname(rawCandidate);
  const urlHost = isIpv6Literal(safeHost) ? `[${safeHost}]` : safeHost;
  const safePin = escapeShellSingleQuoted(item.hashes.spkiPin);
  const safeB64 = escapeXml(item.hashes.spkiPinBase64);
  const curl = isNonLeafCa(item)
    ? `# CA backup pin (test against leaf HTTPS endpoint):\ncurl -sS --pinnedpubkey '${safePin}' 'https://example.com'`
    : `curl -sS --pinnedpubkey '${safePin}' 'https://${urlHost}'`;
  const androidXml = `<pin-set>\n  <pin digest="SHA-256">${safeB64}</pin>\n</pin-set>`;
  return { host: safeHost, curl, androidXml };
}

export function diagnoseBundle(items, nowDate = new Date()) {
  const resolvedNow = nowDate === undefined ? new Date() : nowDate;
  const nowMs =
    resolvedNow instanceof Date
      ? resolvedNow.getTime()
      : typeof resolvedNow === 'number'
        ? resolvedNow
        : Number.NaN;
  if (!Number.isFinite(nowMs)) {
    throw new Error('Invalid evaluation clock timestamp.');
  }
  const findings = [];
  const certs = items.filter((it) => it.kind === 'CERTIFICATE');
  const chainLinks = [];

  for (const item of items) {
    const label =
      item.kind === 'CSR'
        ? `CSR #${item.index + 1} (${item.subject.cn || 'Unnamed'})`
        : `Cert #${item.index + 1} (${item.subject.cn || 'Unnamed'})`;

    if (item.signatureWeak) {
      findings.push({
        severity: 'critical',
        code: 'WEAK_SIGNATURE',
        target: label,
        message: `Uses deprecated weak signature algorithm (${item.signatureAlgorithm}). Re-issue with SHA-256 or SHA-384.`,
      });
    }

    if (item.publicKey.algorithm === 'RSA' && item.publicKey.keyBits && item.publicKey.keyBits < 2048) {
      findings.push({
        severity: 'critical',
        code: 'WEAK_RSA_KEY',
        target: label,
        message: `RSA key size is ${item.publicKey.keyBits} bits (< 2048-bit minimum required by modern TLS clients).`,
      });
    }

    if (Array.isArray(item.duplicateExtensionOIDs) && item.duplicateExtensionOIDs.length > 0) {
      findings.push({
        severity: 'critical',
        code: 'DUPLICATE_EXTENSION_OID',
        target: label,
        message: `Contains duplicate extension OID(s) violating RFC 5280 Section 4.2: ${item.duplicateExtensionOIDs.join(', ')}.`,
      });
    }

    if (Array.isArray(item.malformedCriticalExtensionOIDs) && item.malformedCriticalExtensionOIDs.length > 0) {
      findings.push({
        severity: 'critical',
        code: 'MALFORMED_CRITICAL_EXTENSION',
        target: label,
        message: `Failed to parse critical extension OID(s): ${item.malformedCriticalExtensionOIDs.join(', ')}.`,
      });
    }

    if (Array.isArray(item.unrecognizedCriticalExtensionOIDs) && item.unrecognizedCriticalExtensionOIDs.length > 0) {
      findings.push({
        severity: 'warning',
        code: 'UNRECOGNIZED_CRITICAL_EXTENSION',
        target: label,
        message: `Unrecognized critical extension OID(s) require manual review (RFC 5280 Section 4.2): ${item.unrecognizedCriticalExtensionOIDs.join(', ')}.`,
      });
    }

    if (item.kind === 'CERTIFICATE') {
      if (item.serialMeta) {
        if (item.serialMeta.isEmpty || item.serialMeta.isZero || item.serialMeta.isNegative) {
          const reason = item.serialMeta.isEmpty
            ? 'empty'
            : item.serialMeta.isZero
              ? 'zero'
              : 'negative';
          findings.push({
            severity: 'critical',
            code: 'INVALID_SERIAL_NUMBER',
            target: label,
            message: `Certificate serialNumber is ${reason} (RFC 5280 Section 4.1.2.2 requires a positive integer up to 20 octets).`,
          });
        } else if (item.serialMeta.over20Octets) {
          findings.push({
            severity: 'warning',
            code: 'INVALID_SERIAL_NUMBER',
            target: label,
            message: `Certificate serialNumber is ${item.serialMeta.byteLength} octets (exceeds RFC 5280 Section 4.1.2.2 20-octet limit).`,
          });
        } else if (item.serialMeta.nonMinimal) {
          findings.push({
            severity: 'warning',
            code: 'INVALID_SERIAL_NUMBER',
            target: label,
            message: 'Certificate serialNumber uses non-minimal DER INTEGER encoding.',
          });
        }
      }

      const daysLeft = Math.floor((item.validity.notAfterMs - nowMs) / MS_PER_DAY);
      item.validity.daysRemaining = daysLeft;

      if (item.validity.lifetimeMs < 0) {
        findings.push({
          severity: 'critical',
          code: 'INVALID_VALIDITY_RANGE',
          target: label,
          message: `notAfter (${item.validity.notAfterIso}) precedes notBefore (${item.validity.notBeforeIso}).`,
        });
      } else if (nowMs < item.validity.notBeforeMs) {
        findings.push({
          severity: 'critical',
          code: 'NOT_YET_VALID',
          target: label,
          message: `Certificate is not valid until ${item.validity.notBeforeIso}.`,
        });
      } else if (nowMs > item.validity.notAfterMs) {
        findings.push({
          severity: 'critical',
          code: 'EXPIRED',
          target: label,
          message: `Certificate expired ${Math.abs(daysLeft)} days ago (${item.validity.notAfterIso}).`,
        });
      } else if (daysLeft <= 30) {
        findings.push({
          severity: 'warning',
          code: 'EXPIRING_SOON',
          target: label,
          message: `Certificate expires in ${daysLeft} days (${item.validity.notAfterIso}). Schedule rotation.`,
        });
      }

      const isLeafPos = certs.length === 1 || item === certs[0];
      const isCa = item.basicConstraints.isCa;
      const lacksCertSign = item.keyUsage.length > 0 && !item.keyUsage.includes('keyCertSign');
      const isLeafCaMisuse =
        isLeafPos &&
        isCa &&
        (certs.length > 1 || lacksCertSign || item.extKeyUsage.includes('serverAuth'));
      const treatAsLeaf = !isCa || isLeafCaMisuse;

      // Exact millisecond comparison (eliminates rounding bypass at exact boundary + 1s/1h)
      if (
        treatAsLeaf &&
        Number.isFinite(item.validity.lifetimeMs) &&
        item.validity.lifetimeMs >= 0 &&
        item.validity.lifetimeMs > 398 * MS_PER_DAY
      ) {
        findings.push({
          severity: 'warning',
          code: 'LIFETIME_OVER_398D',
          target: label,
          message: `Validity window is ${item.validity.lifetimeDays} days (exceeds legacy 398-day ceiling and CA/B Forum SC-081v3 200d/100d/47d caps).`,
        });
      }

      if (treatAsLeaf && item.sans.length === 0) {
        findings.push({
          severity: 'warning',
          code: 'MISSING_SAN',
          target: label,
          message:
            'No subjectAltName (SAN) extension present. Modern browsers and Go/Java TLS clients ignore CN-only certificates.',
        });
      }

      if (isLeafCaMisuse) {
        findings.push({
          severity: 'critical',
          code: 'CA_LEAF_MISUSE',
          target: label,
          message:
            'Leaf-position certificate sets BasicConstraints CA:TRUE. End-entity TLS certificates must declare CA:FALSE.',
        });
      }
    } else if (item.kind === 'CSR') {
      if (item.sans.length === 0) {
        findings.push({
          severity: 'warning',
          code: 'CSR_MISSING_SAN',
          target: label,
          message: 'CSR does not include requested subjectAltName (SAN) entries.',
        });
      }
    }
  }

  if (certs.length >= 2) {
    let anyBroken = false;
    for (let i = 0; i < certs.length - 1; i += 1) {
      const child = certs[i];
      const parent = certs[i + 1];
      const dnMatch = child.issuer.dn === parent.subject.dn;
      const akiPresent = Boolean(child.authorityKeyIdentifier && parent.subjectKeyIdentifier);
      const keyIdMatch = akiPresent
        ? child.authorityKeyIdentifier === parent.subjectKeyIdentifier
        : null;
      const ok = dnMatch && (keyIdMatch === null || keyIdMatch === true);
      if (!ok) anyBroken = true;

      chainLinks.push({
        fromIndex: i,
        toIndex: i + 1,
        fromCn: child.subject.cn || `Cert #${i + 1}`,
        toCn: parent.subject.cn || `Cert #${i + 2}`,
        dnMatch,
        keyIdMatch,
        ok,
      });
    }

    if (anyBroken) {
      const reversedMatches = certs.some((a, ai) =>
        certs.some(
          (b, bi) =>
            ai > bi &&
            a.issuer.dn === b.subject.dn &&
            (!a.authorityKeyIdentifier ||
              !b.subjectKeyIdentifier ||
              a.authorityKeyIdentifier === b.subjectKeyIdentifier)
        )
      );
      if (reversedMatches) {
        findings.push({
          severity: 'critical',
          code: 'MISORDERED_CHAIN',
          target: 'Certificate Chain',
          message:
            'Certificates are out of RFC 5246/8446 order (issuer appears before its leaf/child). Place end-entity leaf first, followed by intermediates.',
        });
      } else {
        findings.push({
          severity: 'critical',
          code: 'BROKEN_CHAIN_LINK',
          target: 'Certificate Chain',
          message:
            'Issuer DN or AKI/SKI mismatch between adjacent certificates. An intermediate certificate may be missing or unrelated.',
        });
      }
    } else {
      const tail = certs[certs.length - 1];
      findings.push({
        severity: 'pass',
        code: tail.selfSigned ? 'CHAIN_COMPLETE_WITH_ROOT' : 'CHAIN_LINKED_TO_INTERMEDIATE',
        target: 'Certificate Chain',
        message: tail.selfSigned
          ? `All ${certs.length} chain links verified (Issuer DN + AKI/SKI match) terminating at self-signed Root CA "${tail.subject.cn}".`
          : `All ${certs.length} chain links verified (Issuer DN + AKI/SKI match) up to Intermediate "${tail.subject.cn}".`,
      });
    }
  } else if (certs.length === 1 && findings.filter((f) => f.severity === 'critical').length === 0) {
    findings.push({
      severity: 'info',
      code: 'SINGLE_CERT_ONLY',
      target: 'Certificate Chain',
      message:
        'Single certificate parsed. Paste fullchain.pem (leaf + intermediate) to verify chain ordering and AKI/SKI linkage.',
    });
  }

  if (findings.filter((f) => f.severity === 'critical' || f.severity === 'warning').length === 0) {
    findings.push({
      severity: 'pass',
      code: 'HYGIENE_CLEAN',
      target: 'Overall Hygiene',
      message:
        'Zero critical or warning issues found across key strength, signatures, validity, and SAN hygiene.',
    });
  }

  // Deterministic severity sort: CRITICAL -> WARNING -> INFO -> PASS
  findings.sort((a, b) => (SEVERITY_RANK[a.severity] ?? 9) - (SEVERITY_RANK[b.severity] ?? 9));

  return { findings, chainLinks };
}

export async function inspectPemBundle(inputText, options = {}) {
  const nowDate = options.nowDate === undefined ? new Date() : options.nowDate;
  const maxBytes = typeof options.maxBytes === 'number' && Number.isFinite(options.maxBytes) ? options.maxBytes : MAX_INPUT_BYTES;
  const { blocks, warnings } = extractPemBlocks(inputText, maxBytes);
  if (blocks.length === 0) {
    const errMsg =
      warnings.length > 0
        ? warnings.join(' ')
        : 'No valid PEM CERTIFICATE or CERTIFICATE REQUEST blocks found.';
    return { ok: false, error: errMsg, warnings, items: [], findings: [], chainLinks: [] };
  }

  const items = [];
  for (let i = 0; i < blocks.length; i += 1) {
    const blk = blocks[i];
    const parsed =
      blk.kind === 'CERTIFICATE'
        ? await parseX509CertificateDer(blk.der, i)
        : await parsePkcs10CsrDer(blk.der, i);
    parsed.snippets = buildPinSnippets(parsed);
    items.push(parsed);
  }

  const { findings, chainLinks } = diagnoseBundle(items, nowDate);
  return {
    ok: true,
    warnings,
    items,
    findings,
    chainLinks,
  };
}

export async function inspectDerBytes(derBytes, kindHint = 'AUTO', options = {}) {
  const maxBytes = typeof options.maxBytes === 'number' && Number.isFinite(options.maxBytes) ? options.maxBytes : MAX_INPUT_BYTES;
  if (!(derBytes instanceof Uint8Array) || derBytes.length === 0) {
    throw new Error('Empty DER binary input');
  }
  if (derBytes.length > maxBytes) {
    throw new Error(`DER input exceeds maximum safe size (${maxBytes} bytes)`);
  }
  if (isDerPrivateKey(derBytes)) {
    throw makePrivateKeyRefusalError();
  }
  const nowDate = options.nowDate === undefined ? new Date() : options.nowDate;
  let parsed;
  if (kindHint === 'CSR') {
    parsed = await parsePkcs10CsrDer(derBytes, 0);
  } else if (kindHint === 'CERTIFICATE') {
    parsed = await parseX509CertificateDer(derBytes, 0);
  } else {
    try {
      parsed = await parseX509CertificateDer(derBytes, 0);
    } catch (err) {
      if (err?.code === 'PRIVATE_KEY_REFUSED') throw err;
      parsed = await parsePkcs10CsrDer(derBytes, 0);
    }
  }
  parsed.snippets = buildPinSnippets(parsed);
  const { findings, chainLinks } = diagnoseBundle([parsed], nowDate);
  return { ok: true, warnings: [], items: [parsed], findings, chainLinks };
}

export function buildMarkdownReport(result) {
  const lines = ['# X.509 & CSR Offline Inspection Report', ''];
  if (!result || !result.ok) {
    lines.push(`Error: ${escapeMarkdown(result?.error || 'Unable to parse input')}`);
    return lines.join('\n');
  }
  lines.push(`- Objects parsed: ${result.items.length}`);
  lines.push(
    `- Diagnostics: ${result.findings.filter((f) => f.severity === 'critical').length} critical, ${result.findings.filter((f) => f.severity === 'warning').length} warning`
  );
  lines.push('');
  for (const it of result.items) {
    lines.push(`## ${it.kind} #${it.index + 1}: ${escapeMarkdown(it.subject.cn || it.subject.dn || 'Unnamed')}`);
    lines.push(`- Subject: \`${escapeMarkdown(it.subject.dn)}\``);
    if (it.issuer) lines.push(`- Issuer: \`${escapeMarkdown(it.issuer.dn)}\``);
    if (it.serialNumber) lines.push(`- Serial: \`${it.serialNumber}\``);
    if (it.validity) {
      lines.push(
        `- Validity: \`${it.validity.notBeforeIso}\` to \`${it.validity.notAfterIso}\` (${it.validity.lifetimeDays} days)`
      );
    }
    lines.push(`- Public Key: ${escapeMarkdown(it.publicKey.detail)}`);
    lines.push(`- Signature: ${escapeMarkdown(it.signatureAlgorithm)}`);
    lines.push(`- SANs: ${it.sans.length ? escapeMarkdown(it.sans.join(', ')) : '(none)'}`);
    lines.push(`- SHA-256 Fingerprint: \`${it.hashes.sha256Fingerprint}\``);
    lines.push(`- SPKI Pin: \`${it.hashes.spkiPin}\``);
    lines.push('');
  }
  lines.push('## Diagnostics');
  for (const f of result.findings) {
    lines.push(
      `- [${f.severity.toUpperCase()}] ${f.code} (${escapeMarkdown(f.target)}): ${escapeMarkdown(f.message)}`
    );
  }
  return lines.join('\n');
}
