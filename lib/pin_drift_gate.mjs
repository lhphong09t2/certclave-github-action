/**
 * Deterministic SPKI Pin-Drift & CA/Browser Forum SC-081v3 Fleet CI Gate.
 *
 * Exit Code Semantics:
 *   0 = PASS (zero policy violations or pin drift)
 *   1 = DRIFT / POLICY VIOLATION (SPKI mismatch, missing pin, SC-081v3 cap exceeded, expired, weak crypto, broken chain)
 *   2 = INPUT / SECURITY / LICENSE ERROR
 */
import { MS_PER_DAY } from './x509_der_parser.mjs';

export const SC081_TARGETS = Object.freeze({
  200: { targetDays: 200, effectiveDate: '2026-03-15', phase: 'Phase 1 (Active since 2026-03-15)' },
  100: { targetDays: 100, effectiveDate: '2027-03-15', phase: 'Phase 2 (Mandatory 2027-03-15)' },
  47: { targetDays: 47, effectiveDate: '2029-03-15', phase: 'Phase 3 (Mandatory 2029-03-15)' },
});

export const MANIFEST_SCHEMA_VERSION = 1;

function isLeafCaMisuseCert(art, certsInFile, isKeystore) {
  const cert = art.item;
  if (cert.kind !== 'CERTIFICATE' || !cert.basicConstraints.isCa) return false;
  if (art.entryType === 'trustedCert') return false;
  const lacksCertSign = cert.keyUsage.length > 0 && !cert.keyUsage.includes('keyCertSign');
  if (isKeystore) {
    return lacksCertSign || cert.extKeyUsage.includes('serverAuth');
  }
  const isLeafPos = certsInFile.length === 1 || cert === certsInFile[0];
  return isLeafPos && (certsInFile.length > 1 || lacksCertSign || cert.extKeyUsage.includes('serverAuth'));
}

function classifyRole(art, certsInFile, isKeystore) {
  const cert = art.item;
  if (cert.kind === 'CSR') return 'CSR';
  if (!cert.basicConstraints.isCa || isLeafCaMisuseCert(art, certsInFile, isKeystore)) return 'Leaf';
  return cert.selfSigned ? 'Root CA' : 'Intermediate CA';
}

function resolveValidNowDate(rawNow) {
  const d = rawNow === undefined ? new Date() : rawNow;
  if (!(d instanceof Date) || !Number.isFinite(d.getTime())) {
    throw new Error('Invalid evaluation clock timestamp.');
  }
  return d;
}

function formatExceededDays(rawLifetimeMs, targetDays) {
  const exactDaysNum = rawLifetimeMs / MS_PER_DAY;
  const rounded2 = exactDaysNum.toFixed(2);
  if (Number(rounded2) > targetDays) {
    return `${rounded2}d`;
  }
  const ceil2 = (Math.max(targetDays * 100 + 1, Math.ceil(exactDaysNum * 100)) / 100).toFixed(2);
  const extraSeconds = Math.ceil((rawLifetimeMs - targetDays * MS_PER_DAY) / 1000);
  return `${ceil2}d (${targetDays}d + ${extraSeconds}s inclusive)`;
}

/**
 * Generates a canonical deterministic SPKI pin baseline manifest (pins.json).
 */
export function buildBaselineManifest(scanResult, options = {}) {
  const nowDate = resolveValidNowDate(options.nowDate);
  const entries = [];

  for (const fileRes of scanResult.fileResults) {
    const isKeystore = fileRes.format === 'JKS' || fileRes.format === 'PKCS12';
    const certsInFile = fileRes.items.filter((x) => x.item.kind === 'CERTIFICATE').map((x) => x.item);
    for (const art of fileRes.items) {
      const it = art.item;
      entries.push({
        id: art.artifactId,
        file: art.relPath,
        format: art.format,
        alias: art.alias,
        kind: it.kind,
        role: classifyRole(art, certsInFile, isKeystore),
        subjectCn: it.subject.cn || '(unnamed)',
        spkiSha256Base64: it.hashes.spkiPinBase64,
        pin: `sha256/${it.hashes.spkiPinBase64}`,
        sha256Fingerprint: it.hashes.sha256Fingerprint,
        notAfterIso: it.validity ? it.validity.notAfterIso : null,
      });
    }
  }

  entries.sort((a, b) => a.id.localeCompare(b.id));

  return {
    schemaVersion: MANIFEST_SCHEMA_VERSION,
    generator: 'certclave-github-action',
    generatedAt: nowDate.toISOString(),
    entryCount: entries.length,
    pins: entries,
  };
}

/**
 * Evaluates scanned PKI fleet artifacts against CA/B Forum SC-081v3, expiry lead-time,
 * cryptographic hygiene, chain integrity, and optional SPKI pin manifest.
 */
export function evaluateFleetGate(scanResult, options = {}) {
  const targetDays = Number(options.targetDays ?? 100);
  const milestone = SC081_TARGETS[targetDays];
  if (!milestone) {
    throw new Error(`Invalid SC-081v3 targetDays: ${targetDays}`);
  }
  const minDays = Number(options.minDays ?? 14);
  const nowDate = resolveValidNowDate(options.nowDate);
  const nowMs = nowDate.getTime();
  const targetMs = targetDays * MS_PER_DAY;
  const manifest = options.manifest || null;
  const strictManifest = Boolean(options.strictManifest);

  const violations = [];
  const warnings = [];
  const inventory = [];

  const pushIssue = (severity, ruleId, file, artifactId, subjectCn, message) => {
    const entry = {
      severity,
      ruleId,
      file,
      artifactId,
      subjectCn: subjectCn || '(unnamed)',
      message,
    };
    if (severity === 'error') violations.push(entry);
    else warnings.push(entry);
  };

  for (const fileRes of scanResult.fileResults) {
    const isKeystore = fileRes.format === 'JKS' || fileRes.format === 'PKCS12';
    const certsInFile = fileRes.items.filter((x) => x.item.kind === 'CERTIFICATE').map((x) => x.item);

    // Chain-level failures for this file
    for (const f of fileRes.findings) {
      if (f.code === 'MISORDERED_CHAIN' || f.code === 'BROKEN_CHAIN_LINK') {
        pushIssue('error', f.code, fileRes.relPath, fileRes.relPath, f.target, f.message);
      }
    }

    for (const art of fileRes.items) {
      const it = art.item;
      const role = classifyRole(art, certsInFile, isKeystore);
      const isLeaf = role === 'Leaf';
      const cn = it.subject.cn || '(unnamed)';
      const itemErrors = [];
      const itemWarnings = [];

      if (it.signatureWeak) {
        const msg = `Deprecated weak signature algorithm (${it.signatureAlgorithm}).`;
        itemErrors.push(msg);
        pushIssue('error', 'WEAK_SIGNATURE', art.relPath, art.artifactId, cn, msg);
      }
      if (it.publicKey.algorithm === 'RSA' && it.publicKey.keyBits && it.publicKey.keyBits < 2048) {
        const msg = `RSA key size ${it.publicKey.keyBits}-bit is below 2048-bit minimum.`;
        itemErrors.push(msg);
        pushIssue('error', 'WEAK_RSA_KEY', art.relPath, art.artifactId, cn, msg);
      }

      if (Array.isArray(it.duplicateExtensionOIDs) && it.duplicateExtensionOIDs.length > 0) {
        const msg = `Contains duplicate extension OID(s) violating RFC 5280 Section 4.2: ${it.duplicateExtensionOIDs.join(', ')}.`;
        itemErrors.push(msg);
        pushIssue('error', 'DUPLICATE_EXTENSION_OID', art.relPath, art.artifactId, cn, msg);
      }
      if (Array.isArray(it.malformedCriticalExtensionOIDs) && it.malformedCriticalExtensionOIDs.length > 0) {
        const msg = `Failed to parse critical extension OID(s): ${it.malformedCriticalExtensionOIDs.join(', ')}.`;
        itemErrors.push(msg);
        pushIssue('error', 'MALFORMED_CRITICAL_EXTENSION', art.relPath, art.artifactId, cn, msg);
      }
      if (Array.isArray(it.unrecognizedCriticalExtensionOIDs) && it.unrecognizedCriticalExtensionOIDs.length > 0) {
        const msg = `Unrecognized critical extension OID(s) require manual review (RFC 5280 Section 4.2): ${it.unrecognizedCriticalExtensionOIDs.join(', ')}.`;
        itemWarnings.push(msg);
        pushIssue('warning', 'UNRECOGNIZED_CRITICAL_EXTENSION', art.relPath, art.artifactId, cn, msg);
      }

      if (it.kind === 'CERTIFICATE') {
        if (it.serialMeta) {
          if (it.serialMeta.isEmpty || it.serialMeta.isZero || it.serialMeta.isNegative) {
            const reason = it.serialMeta.isEmpty
              ? 'empty'
              : it.serialMeta.isZero
                ? 'zero'
                : 'negative';
            const msg = `Certificate serialNumber is ${reason} (RFC 5280 Section 4.1.2.2 requires a positive integer up to 20 octets).`;
            itemErrors.push(msg);
            pushIssue('error', 'INVALID_SERIAL_NUMBER', art.relPath, art.artifactId, cn, msg);
          } else if (it.serialMeta.over20Octets) {
            const msg = `Certificate serialNumber is ${it.serialMeta.byteLength} octets (exceeds RFC 5280 Section 4.1.2.2 20-octet limit).`;
            itemWarnings.push(msg);
            pushIssue('warning', 'INVALID_SERIAL_NUMBER', art.relPath, art.artifactId, cn, msg);
          } else if (it.serialMeta.nonMinimal) {
            const msg = 'Certificate serialNumber uses non-minimal DER INTEGER encoding.';
            itemWarnings.push(msg);
            pushIssue('warning', 'INVALID_SERIAL_NUMBER', art.relPath, art.artifactId, cn, msg);
          }
        }

        const deltaMs = it.validity.notAfterMs - it.validity.notBeforeMs;
        // CA/B Forum BR 1.6.4 / 6.3.2 define certificate validity inclusively (1-second ASN.1 resolution).
        const rawLifetimeMs = Number.isNaN(deltaMs) || deltaMs < 0 ? deltaMs : deltaMs + 1000;
        const daysLeft = Math.floor((it.validity.notAfterMs - nowMs) / MS_PER_DAY);

        if (Number.isNaN(deltaMs) || deltaMs < 0) {
          const msg = `Invalid validity range: notAfter (${it.validity.notAfterIso}) precedes notBefore (${it.validity.notBeforeIso}).`;
          itemErrors.push(msg);
          pushIssue('error', 'INVALID_VALIDITY_RANGE', art.relPath, art.artifactId, cn, msg);
        } else if (nowMs > it.validity.notAfterMs) {
          const msg = `Certificate expired ${Math.abs(daysLeft)}d ago (${it.validity.notAfterIso}).`;
          itemErrors.push(msg);
          pushIssue('error', 'CERT_EXPIRED', art.relPath, art.artifactId, cn, msg);
        } else if (nowMs < it.validity.notBeforeMs) {
          const msg = `Certificate is not valid until ${it.validity.notBeforeIso}.`;
          itemErrors.push(msg);
          pushIssue('error', 'CERT_NOT_YET_VALID', art.relPath, art.artifactId, cn, msg);
        } else if (daysLeft < minDays) {
          const msg = `Certificate expires in ${daysLeft}d (< min-days ${minDays} lead-time threshold; notAfter ${it.validity.notAfterIso}).`;
          itemErrors.push(msg);
          pushIssue('error', 'EXPIRY_LEAD_TIME_BREACH', art.relPath, art.artifactId, cn, msg);
        }

        // Exact inclusive millisecond SC-081v3 lifetime comparison (notAfter = notBefore + 100d fails target 100).
        if (isLeaf && Number.isFinite(rawLifetimeMs) && rawLifetimeMs >= 0 && rawLifetimeMs > targetMs) {
          const exactDays = formatExceededDays(rawLifetimeMs, targetDays);
          const msg = `Leaf certificate lifetime ${exactDays} exceeds SC-081v3 <=${targetDays}d mandate (${milestone.phase}).`;
          itemErrors.push(msg);
          pushIssue('error', 'SC081_LIFETIME_EXCEEDED', art.relPath, art.artifactId, cn, msg);
        }

        if (isLeafCaMisuseCert(art, certsInFile, isKeystore)) {
          const msg = 'Leaf-position certificate sets BasicConstraints CA:TRUE.';
          itemErrors.push(msg);
          pushIssue('error', 'CA_LEAF_MISUSE', art.relPath, art.artifactId, cn, msg);
        }

        if (isLeaf && it.sans.length === 0) {
          const msg = 'Leaf certificate is missing subjectAltName (SAN) extension.';
          itemWarnings.push(msg);
          pushIssue('warning', 'MISSING_SAN', art.relPath, art.artifactId, cn, msg);
        }
      }

      inventory.push({
        artifactId: art.artifactId,
        file: art.relPath,
        format: art.format,
        alias: art.alias,
        kind: it.kind,
        role,
        subjectCn: cn,
        publicKey: it.publicKey.detail,
        signature: it.signatureAlgorithmShort,
        lifetimeMs: it.validity
          ? (it.validity.notAfterMs >= it.validity.notBeforeMs
            ? it.validity.notAfterMs - it.validity.notBeforeMs + 1000
            : it.validity.notAfterMs - it.validity.notBeforeMs)
          : null,
        lifetimeDays: it.validity ? it.validity.lifetimeDays : null,
        daysRemaining: it.validity ? Math.floor((it.validity.notAfterMs - nowMs) / MS_PER_DAY) : null,
        notAfterIso: it.validity ? it.validity.notAfterIso : null,
        spkiSha256Base64: it.hashes.spkiPinBase64,
        pin: `sha256/${it.hashes.spkiPinBase64}`,
        status: itemErrors.length > 0 ? 'FAIL' : itemWarnings.length > 0 ? 'WARN' : 'PASS',
      });
    }
  }

  // Optional SPKI Pin-Drift Manifest Comparison
  let pinDriftSummary = null;
  if (manifest) {
    const manifestPins = Array.isArray(manifest.pins) ? manifest.pins : [];
    const scannedById = new Map(inventory.map((x) => [x.artifactId, x]));
    const seenPinIds = new Set();
    const matchedIds = new Set();
    const driftedIds = new Set();
    let drifted = 0;
    let missing = 0;
    let unexpected = 0;
    let invalidEntries = 0;

    for (const expected of manifestPins) {
      if (!expected || typeof expected !== 'object' || Array.isArray(expected)) {
        invalidEntries += 1;
        pushIssue(
          'error',
          'PIN_MANIFEST_INVALID',
          '(manifest)',
          '(manifest)',
          '',
          'Manifest contains a non-object pin entry.'
        );
        continue;
      }
      const expectedId = typeof expected.id === 'string' ? expected.id.trim() : '';
      const rawB64 = typeof expected.spkiSha256Base64 === 'string' ? expected.spkiSha256Base64.trim() : '';
      const rawPinField = typeof expected.pin === 'string' ? expected.pin.trim() : '';
      const normalizedFromPin = rawPinField.replace(/^sha256\/+/, '').trim();
      const rawPin = rawB64 || normalizedFromPin;
      if (!expectedId || !rawPin || (rawPinField && !normalizedFromPin)) {
        invalidEntries += 1;
        pushIssue(
          'error',
          'PIN_MANIFEST_INVALID',
          expected.file || expectedId || '(manifest)',
          expectedId || '(manifest)',
          expected.subjectCn || '',
          'Manifest pin entry must define non-empty string "id" and "spkiSha256Base64" (or "pin").'
        );
        continue;
      }
      if (rawB64 && normalizedFromPin && rawB64 !== normalizedFromPin) {
        invalidEntries += 1;
        pushIssue(
          'error',
          'PIN_MANIFEST_INVALID',
          expected.file || expectedId,
          expectedId,
          expected.subjectCn || '',
          `Manifest pin entry for "${expectedId}" has disagreeing "spkiSha256Base64" and "pin" digests.`
        );
        continue;
      }
      if (seenPinIds.has(expectedId)) {
        invalidEntries += 1;
        pushIssue(
          'error',
          'PIN_MANIFEST_INVALID',
          expected.file || expectedId,
          expectedId,
          expected.subjectCn || '',
          `Manifest contains duplicate pin entry for artifact "${expectedId}".`
        );
        continue;
      }
      seenPinIds.add(expectedId);

      const actual = scannedById.get(expectedId);
      if (!actual) {
        missing += 1;
        pushIssue(
          'error',
          'PIN_MISSING_ARTIFACT',
          expected.file || expectedId,
          expectedId,
          expected.subjectCn,
          `Required pinned artifact "${expectedId}" (expected pin sha256/${rawPin}) was not found in scanned fleet.`
        );
        continue;
      }
      matchedIds.add(expectedId);
      if (actual.spkiSha256Base64 !== rawPin) {
        drifted += 1;
        driftedIds.add(expectedId);
        actual.status = 'FAIL';
        pushIssue(
          'error',
          'PIN_DRIFT_DETECTED',
          actual.file,
          actual.artifactId,
          actual.subjectCn,
          `SPKI SHA-256 pin drift detected: expected sha256/${rawPin}, observed sha256/${actual.spkiSha256Base64}.`
        );
      }
    }

    for (const actual of inventory) {
      if (!matchedIds.has(actual.artifactId)) {
        unexpected += 1;
        const sev = strictManifest ? 'error' : 'warning';
        if (sev === 'error') actual.status = 'FAIL';
        pushIssue(
          sev,
          'PIN_UNEXPECTED_ARTIFACT',
          actual.file,
          actual.artifactId,
          actual.subjectCn,
          `Unpinned artifact "${actual.artifactId}" (sha256/${actual.spkiSha256Base64}) is not present in pin manifest.`
        );
      }
    }

    pinDriftSummary = {
      manifestEntries: manifestPins.length,
      matched: Math.max(0, matchedIds.size - driftedIds.size),
      drifted,
      missing,
      unexpected,
      invalidEntries,
      strictManifest,
    };
  }

  for (const iss of scanResult.incompleteIssues || []) {
    pushIssue(
      'error',
      'SCAN_INCOMPLETE',
      iss.file || scanResult.rootDir || '.',
      iss.file || 'fleet-scan',
      '(incomplete scan)',
      iss.message
    );
  }

  const passed = violations.length === 0;
  return {
    tool: 'certclave-github-action',
    standard: 'CA/B Forum Ballot SC-081v3',
    targetDays,
    phase: milestone.phase,
    minDays,
    evaluatedAt: nowDate.toISOString(),
    scannedFiles: scanResult.scannedFiles,
    artifactCount: inventory.length,
    passed,
    exitCode: passed ? 0 : 1,
    pinDrift: pinDriftSummary,
    notices: scanResult.notices || [],
    inventory,
    violations,
    warnings,
  };
}
