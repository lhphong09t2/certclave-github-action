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

/**
 * Generates a canonical deterministic SPKI pin baseline manifest (pins.json).
 */
export function buildBaselineManifest(scanResult, options = {}) {
  const nowDate = options.nowDate instanceof Date ? options.nowDate : new Date();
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
    generator: 'certclave-pro',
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
  const nowDate = options.nowDate instanceof Date ? options.nowDate : new Date();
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

      if (it.kind === 'CERTIFICATE') {
        const rawLifetimeMs = it.validity.notAfterMs - it.validity.notBeforeMs;
        const daysLeft = Math.floor((it.validity.notAfterMs - nowMs) / MS_PER_DAY);

        if (Number.isNaN(rawLifetimeMs) || rawLifetimeMs < 0) {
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
          const msg = `Certificate expires in ${daysLeft}d (< --min-days ${minDays} lead-time threshold; notAfter ${it.validity.notAfterIso}).`;
          itemErrors.push(msg);
          pushIssue('error', 'EXPIRY_LEAD_TIME_BREACH', art.relPath, art.artifactId, cn, msg);
        }

        // Exact raw millisecond SC-081v3 lifetime comparison (100d + 1s / 1h FAILS --target 100!)
        if (isLeaf && rawLifetimeMs > targetMs) {
          const exactDays = (rawLifetimeMs / MS_PER_DAY).toFixed(2);
          const msg = `Leaf certificate lifetime ${exactDays}d exceeds SC-081v3 <=${targetDays}d mandate (${milestone.phase}).`;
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
        lifetimeMs: it.validity ? it.validity.notAfterMs - it.validity.notBeforeMs : null,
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
    const matchedIds = new Set();
    let drifted = 0;
    let missing = 0;
    let unexpected = 0;

    for (const expected of manifestPins) {
      const actual = scannedById.get(expected.id);
      if (!actual) {
        missing += 1;
        pushIssue(
          'error',
          'PIN_MISSING_ARTIFACT',
          expected.file || expected.id,
          expected.id,
          expected.subjectCn,
          `Required pinned artifact "${expected.id}" (expected pin sha256/${expected.spkiSha256Base64}) was not found in scanned fleet.`
        );
        continue;
      }
      matchedIds.add(expected.id);
      const expectedB64 = String(expected.spkiSha256Base64 || String(expected.pin || '').replace(/^sha256\/+/, ''));
      if (actual.spkiSha256Base64 !== expectedB64) {
        drifted += 1;
        actual.status = 'FAIL';
        pushIssue(
          'error',
          'PIN_DRIFT_DETECTED',
          actual.file,
          actual.artifactId,
          actual.subjectCn,
          `SPKI SHA-256 pin drift detected: expected sha256/${expectedB64}, observed sha256/${actual.spkiSha256Base64}.`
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
      matched: matchedIds.size - drifted,
      drifted,
      missing,
      unexpected,
      strictManifest,
    };
  }

  const passed = violations.length === 0;
  return {
    tool: 'certclave-pro',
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
