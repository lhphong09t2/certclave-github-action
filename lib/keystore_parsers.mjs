/**
 * Pure zero-dependency public-certificate extractors for Java KeyStore (JKS v1/v2)
 * and PKCS#12 (.p12 / .pfx, RFC 7292) containers.
 *
 * Security Invariants:
 * - Read-only public X.509 certificate extraction ONLY.
 * - NEVER decrypts, parses, logs, or echoes private key blobs.
 * - JKS privateKeyEntry encrypted key bytes are strictly skipped; only public chain certs are read.
 * - PKCS#12 unencrypted keyBag (1.2.840.113549.1.12.10.1.1) triggers fail-closed refusal.
 * - PKCS#12 encrypted pkcs8ShroudedKeyBag (1.2.840.113549.1.12.10.1.2) is skipped safely.
 */
import { MAX_INPUT_BYTES, decodeOid, isDerPrivateKey, parseAsn1 } from './x509_der_parser.mjs';

const JKS_MAGIC = 0xfeedfeed;
const JCEKS_MAGIC = 0xcececece;
const MAX_JKS_ENTRIES = 2048;
const MAX_JKS_CHAIN_CERTS = 64;
const MAX_CERT_DER_BYTES = 128 * 1024;
const MAX_SAFE_EPOCH_MS = 8640000000000000n;
const MIN_SAFE_EPOCH_MS = -8640000000000000n;

function makePrivateKeyRefusalError(message) {
  const err = new Error(message);
  err.code = 'PRIVATE_KEY_REFUSED';
  return err;
}

function readSafeTimestampMs(view, offset, limit) {
  if (offset + 8 > limit) throw new Error('Truncated JKS entry timestamp');
  const ts = view.getBigInt64(offset, false);
  if (ts < MIN_SAFE_EPOCH_MS || ts > MAX_SAFE_EPOCH_MS) {
    throw new Error('JKS entry timestamp out of safe 64-bit date bounds');
  }
  const num = Number(ts);
  if (!Number.isSafeInteger(num)) {
    throw new Error('JKS entry timestamp exceeds IEEE 754 safe integer precision');
  }
  return num;
}

const OID_PKCS7_DATA = '1.2.840.113549.1.7.1';
const OID_PKCS7_ENCRYPTED_DATA = '1.2.840.113549.1.7.6';
const OID_PKCS12_KEY_BAG = '1.2.840.113549.1.12.10.1.1';
const OID_PKCS12_SHROUDED_KEY_BAG = '1.2.840.113549.1.12.10.1.2';
const OID_PKCS12_CERT_BAG = '1.2.840.113549.1.12.10.1.3';
const OID_PKCS12_SAFE_CONTENTS_BAG = '1.2.840.113549.1.12.10.1.6';
const OID_CERT_TYPE_X509 = '1.2.840.113549.1.9.22.1';
const OID_FRIENDLY_NAME = '1.2.840.113549.1.9.20';

function readU16BE(view, offset, limit) {
  if (offset + 2 > limit) throw new Error('Truncated JKS uint16 field');
  return view.getUint16(offset, false);
}

function readI32BE(view, offset, limit) {
  if (offset + 4 > limit) throw new Error('Truncated JKS int32 field');
  return view.getInt32(offset, false);
}

function readUtfString(bytes, view, offset, limit) {
  const len = readU16BE(view, offset, limit);
  const start = offset + 2;
  const end = start + len;
  if (end > limit) throw new Error('Truncated JKS UTF string');
  const text = new TextDecoder('utf-8', { fatal: false }).decode(bytes.subarray(start, end));
  return { text, next: end };
}

/**
 * Extracts public X.509 DER certificates from a standard Java KeyStore (JKS v1/v2).
 * Encrypted private key material in privateKeyEntry records is skipped without copying.
 */
export function parseJksPublicCerts(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 12) {
    throw new Error('Input is too small to be a valid JKS keystore');
  }
  if (bytes.byteLength > MAX_INPUT_BYTES) {
    throw new Error(`JKS keystore exceeds maximum safe size (${MAX_INPUT_BYTES} bytes)`);
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const limit = bytes.byteLength;
  const magic = view.getUint32(0, false);

  if (magic === JCEKS_MAGIC) {
    throw new Error('Unsupported JCEKS keystore format (standard JKS v1/v2, PEM, DER, and PKCS#12 only)');
  }
  if (magic !== JKS_MAGIC) {
    throw new Error('Invalid JKS magic header (expected 0xFEEDFEED)');
  }

  const version = readI32BE(view, 4, limit);
  if (version !== 1 && version !== 2) {
    throw new Error(`Unsupported JKS version: ${version}`);
  }

  const entryCount = readI32BE(view, 8, limit);
  if (entryCount < 0 || entryCount > MAX_JKS_ENTRIES) {
    throw new Error(`JKS entry count out of safe bounds: ${entryCount}`);
  }

  let pos = 12;
  const certs = [];
  let skippedEncryptedPrivateKeys = 0;

  for (let i = 0; i < entryCount; i += 1) {
    const tag = readI32BE(view, pos, limit);
    pos += 4;

    const aliasRes = readUtfString(bytes, view, pos, limit);
    const alias = aliasRes.text;
    pos = aliasRes.next;

    // 8-byte big-endian signed millisecond timestamp
    readSafeTimestampMs(view, pos, limit);
    pos += 8;

    if (tag === 1) {
      // privateKeyEntry: skip encrypted private key blob completely (zero decryption/echo)
      const encKeyLen = readI32BE(view, pos, limit);
      pos += 4;
      if (encKeyLen < 0 || encKeyLen > limit - pos) {
        throw new Error(`Invalid JKS privateKeyEntry blob length at entry #${i + 1}`);
      }
      pos += encKeyLen;
      skippedEncryptedPrivateKeys += 1;

      const chainLen = readI32BE(view, pos, limit);
      if (chainLen < 0 || chainLen > MAX_JKS_CHAIN_CERTS) {
        throw new Error(`JKS certificate chain length out of safe bounds: ${chainLen}`);
      }
      pos += 4;

      for (let c = 0; c < chainLen; c += 1) {
        let certType = 'X.509';
        if (version === 2) {
          const ct = readUtfString(bytes, view, pos, limit);
          certType = ct.text;
          pos = ct.next;
        }
        const certLen = readI32BE(view, pos, limit);
        pos += 4;
        if (certLen <= 0 || certLen > MAX_CERT_DER_BYTES || certLen > limit - pos) {
          throw new Error(`Invalid JKS certificate DER length at alias "${alias}" chain #${c + 1}`);
        }
        const certView = bytes.subarray(pos, pos + certLen);
        if (isDerPrivateKey(certView)) {
          throw makePrivateKeyRefusalError('Private key material detected inside JKS certificate entry and refused.');
        }
        const der = new Uint8Array(certView);
        pos += certLen;
        if (certType === 'X.509' || certType === 'X509') {
          certs.push({ alias, entryType: 'privateKeyChain', chainIndex: c, der });
        }
      }
    } else if (tag === 2) {
      // trustedCertEntry
      let certType = 'X.509';
      if (version === 2) {
        const ct = readUtfString(bytes, view, pos, limit);
        certType = ct.text;
        pos = ct.next;
      }
      const certLen = readI32BE(view, pos, limit);
      pos += 4;
      if (certLen <= 0 || certLen > MAX_CERT_DER_BYTES || certLen > limit - pos) {
        throw new Error(`Invalid JKS trustedCertEntry DER length at alias "${alias}"`);
      }
      const certView = bytes.subarray(pos, pos + certLen);
      if (isDerPrivateKey(certView)) {
        throw makePrivateKeyRefusalError('Private key material detected inside JKS trustedCertEntry and refused.');
      }
      const der = new Uint8Array(certView);
      pos += certLen;
      if (certType === 'X.509' || certType === 'X509') {
        certs.push({ alias, entryType: 'trustedCert', chainIndex: 0, der });
      }
    } else {
      throw new Error(`Unknown JKS entry tag: ${tag}`);
    }
  }

  return {
    format: 'JKS',
    version,
    entryCount,
    skippedEncryptedPrivateKeys,
    certs,
  };
}

function decodeBmpOrUtf8(bytes, node) {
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

function extractOctetContent(bytes, node, maxBytes = MAX_INPUT_BYTES) {
  // Supports primitive OCTET STRING and BER constructed OCTET STRING segments
  if (node.tagClass !== 0 || node.tagNumber !== 4) {
    throw new Error('Expected ASN.1 OCTET STRING in PKCS#12 structure');
  }
  if (!node.constructed) {
    const slice = bytes.subarray(node.valueStart, node.valueEnd);
    if (slice.byteLength > maxBytes) {
      throw new Error(`PKCS#12 OCTET STRING exceeds maximum safe size (${maxBytes} bytes)`);
    }
    return slice;
  }
  const parts = [];
  let total = 0;
  for (const ch of node.children) {
    const seg = extractOctetContent(bytes, ch, maxBytes - total);
    total += seg.length;
    if (total > maxBytes) {
      throw new Error(`PKCS#12 constructed OCTET STRING exceeds maximum safe size (${maxBytes} bytes)`);
    }
    parts.push(seg);
  }
  const merged = new Uint8Array(total);
  let off = 0;
  for (const p of parts) {
    merged.set(p, off);
    off += p.length;
  }
  return merged;
}

function extractFriendlyName(bytes, bagNode) {
  if (bagNode.children.length < 3) return '';
  const attrsSet = bagNode.children[2];
  if (attrsSet.tagClass !== 0 || attrsSet.tagNumber !== 17) return '';
  for (const attr of attrsSet.children) {
    if (attr.tagClass !== 0 || attr.tagNumber !== 16 || attr.children.length < 2) continue;
    try {
      const oid = decodeOid(bytes, attr.children[0]);
      if (oid === OID_FRIENDLY_NAME && attr.children[1].children.length >= 1) {
        return decodeBmpOrUtf8(bytes, attr.children[1].children[0]);
      }
    } catch {
      // ignore malformed optional attribute
    }
  }
  return '';
}

function walkSafeContents(bytes, seqNode, state, depth = 0) {
  if (depth > 8) throw new Error('PKCS#12 SafeContents nesting exceeds safe ceiling');
  if (!seqNode || seqNode.tagClass !== 0 || seqNode.tagNumber !== 16) return;

  for (const bag of seqNode.children) {
    if (bag.tagClass !== 0 || bag.tagNumber !== 16 || bag.children.length < 2) continue;
    const bagId = decodeOid(bytes, bag.children[0]);
    const bagValWrap = bag.children[1];

    if (bagId === OID_PKCS12_KEY_BAG) {
      // Unencrypted private key bag inside PKCS#12 -> strict fail-closed refusal!
      throw makePrivateKeyRefusalError(
        'Private key material detected in PKCS#12 keyBag and refused. Never supply unencrypted private keys.'
      );
    }

    if (bagId === OID_PKCS12_SHROUDED_KEY_BAG) {
      // Encrypted private key bag -> skip safely without decrypting or echoing bytes
      state.skippedEncryptedKeyBags += 1;
      continue;
    }

    if (bagId === OID_PKCS12_CERT_BAG) {
      if (bagValWrap.tagClass !== 2 || bagValWrap.tagNumber !== 0 || bagValWrap.children.length < 1) {
        continue;
      }
      const certBagSeq = bagValWrap.children[0];
      if (certBagSeq.tagClass !== 0 || certBagSeq.tagNumber !== 16 || certBagSeq.children.length < 2) {
        continue;
      }
      const certTypeOid = decodeOid(bytes, certBagSeq.children[0]);
      if (certTypeOid !== OID_CERT_TYPE_X509) continue;
      const certValWrap = certBagSeq.children[1];
      if (certValWrap.tagClass !== 2 || certValWrap.tagNumber !== 0 || certValWrap.children.length < 1) {
        continue;
      }
      const rawCert = extractOctetContent(bytes, certValWrap.children[0], MAX_CERT_DER_BYTES);
      if (rawCert.byteLength <= 0 || rawCert.byteLength > MAX_CERT_DER_BYTES) {
        throw new Error('Invalid PKCS#12 certificate DER length');
      }
      if (isDerPrivateKey(rawCert)) {
        throw makePrivateKeyRefusalError('Private key material detected inside PKCS#12 certBag and refused.');
      }
      const der = new Uint8Array(rawCert);
      const alias = extractFriendlyName(bytes, bag) || `p12-cert-${state.certs.length + 1}`;
      state.certs.push({ alias, entryType: 'certBag', chainIndex: state.certs.length, der });
    } else if (bagId === OID_PKCS12_SAFE_CONTENTS_BAG) {
      if (bagValWrap.tagClass === 2 && bagValWrap.tagNumber === 0 && bagValWrap.children.length >= 1) {
        walkSafeContents(bytes, bagValWrap.children[0], state, depth + 1);
      }
    }
  }
}

/**
 * Extracts public X.509 DER certificates from a PKCS#12 (.p12 / .pfx) container
 * without decrypting private keys. Refuses unencrypted keyBag entries fail-closed.
 */
export function parsePkcs12PublicCerts(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength < 16) {
    throw new Error('Input is too small to be a valid PKCS#12 container');
  }
  if (bytes.byteLength > MAX_INPUT_BYTES) {
    throw new Error(`PKCS#12 container exceeds maximum safe size (${MAX_INPUT_BYTES} bytes)`);
  }
  const root = parseAsn1(bytes);
  if (root.tagClass !== 0 || root.tagNumber !== 16 || root.children.length < 2) {
    throw new Error('Invalid PKCS#12 outer PFX SEQUENCE');
  }

  const verNode = root.children[0];
  if (verNode.tagClass !== 0 || verNode.tagNumber !== 2 || verNode.constructed) {
    throw new Error('Invalid PKCS#12 PFX version INTEGER');
  }
  const verByte = bytes[verNode.valueStart];
  if (verNode.valueEnd - verNode.valueStart !== 1 || verByte !== 3) {
    throw new Error(`Unsupported PKCS#12 PFX version: ${verByte}`);
  }

  const authSafe = root.children[1];
  if (authSafe.tagClass !== 0 || authSafe.tagNumber !== 16 || authSafe.children.length < 2) {
    throw new Error('Invalid PKCS#12 authSafe ContentInfo');
  }
  const authOid = decodeOid(bytes, authSafe.children[0]);
  if (authOid !== OID_PKCS7_DATA) {
    throw new Error(`Unsupported PKCS#12 authSafe contentType: ${authOid}`);
  }
  const authWrap = authSafe.children[1];
  if (authWrap.tagClass !== 2 || authWrap.tagNumber !== 0 || authWrap.children.length < 1) {
    throw new Error('Missing PKCS#12 authSafe OCTET STRING content');
  }

  const safeBytes = extractOctetContent(bytes, authWrap.children[0]);
  const safeSeq = parseAsn1(safeBytes);
  if (safeSeq.tagClass !== 0 || safeSeq.tagNumber !== 16) {
    throw new Error('Invalid PKCS#12 AuthenticatedSafe SEQUENCE');
  }

  const state = {
    certs: [],
    skippedEncryptedKeyBags: 0,
    skippedEncryptedSafeBags: 0,
  };

  for (const ci of safeSeq.children) {
    if (ci.tagClass !== 0 || ci.tagNumber !== 16 || ci.children.length < 1) continue;
    const ciOid = decodeOid(safeBytes, ci.children[0]);
    if (ciOid === OID_PKCS7_ENCRYPTED_DATA) {
      // Encrypted cert bags require a keystore password; fail-closed read-only policy never decrypts
      state.skippedEncryptedSafeBags += 1;
      continue;
    }
    if (ciOid === OID_PKCS7_DATA && ci.children.length >= 2) {
      const wrap = ci.children[1];
      if (wrap.tagClass === 2 && wrap.tagNumber === 0 && wrap.children.length >= 1) {
        const innerBytes = extractOctetContent(safeBytes, wrap.children[0]);
        const innerSeq = parseAsn1(innerBytes);
        walkSafeContents(innerBytes, innerSeq, state, 0);
      }
    }
  }

  return {
    format: 'PKCS12',
    version: 3,
    certs: state.certs,
    skippedEncryptedKeyBags: state.skippedEncryptedKeyBags,
    skippedEncryptedSafeBags: state.skippedEncryptedSafeBags,
  };
}
