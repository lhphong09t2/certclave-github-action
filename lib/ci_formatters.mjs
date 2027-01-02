/**
 * Enterprise CI Output Formatters for CertClave CI Gate:
 * - SARIF v2.1.0 (GitHub Code Scanning ready)
 * - JUnit XML (GitLab CI / Jenkins ready, strict XML escaping)
 * - Markdown (GitHub Step Summary / PR comment ready, strict MD escaping)
 * - JSON & Terminal
 */
import crypto from 'node:crypto';
import { escapeXml } from './x509_der_parser.mjs';

const SARIF_SCHEMA =
  'https://json.schemastore.org/sarif-2.1.0.json';

const RULE_CATALOG = Object.freeze({
  PIN_DRIFT_DETECTED: {
    name: 'SpkiPinDriftDetected',
    short: 'SPKI SHA-256 public key pin drifted from baseline manifest',
    help: 'Update mobile/client backup pins or revert unexpected certificate key rotation before release.',
  },
  PIN_MISSING_ARTIFACT: {
    name: 'SpkiPinMissingArtifact',
    short: 'Required pinned certificate artifact is missing from fleet',
    help: 'Restore the missing pinned certificate/keystore entry or refresh the signed pin baseline.',
  },
  PIN_UNEXPECTED_ARTIFACT: {
    name: 'SpkiPinUnexpectedArtifact',
    short: 'Unpinned certificate artifact discovered outside manifest',
    help: 'Review the newly introduced artifact and update the pin manifest if intentional.',
  },
  PIN_MANIFEST_INVALID: {
    name: 'PinManifestInvalid',
    short: 'SPKI pin manifest contains malformed or duplicate entries',
    help: 'Fix duplicate or malformed entries in the SPKI pin baseline manifest JSON.',
  },
  DUPLICATE_EXTENSION_OID: {
    name: 'DuplicateExtensionOid',
    short: 'Certificate contains duplicate X.509 v3 extension OIDs',
    help: 'Re-issue certificate with each extension OID appearing at most once (RFC 5280 Section 4.2).',
  },
  MALFORMED_CRITICAL_EXTENSION: {
    name: 'MalformedCriticalExtension',
    short: 'Critical X.509 v3 extension failed strict DER decoding',
    help: 'Re-issue certificate with valid DER-encoded critical extensions (RFC 5280 Section 4.2).',
  },
  UNRECOGNIZED_CRITICAL_EXTENSION: {
    name: 'UnrecognizedCriticalExtension',
    short: 'Certificate contains unrecognized critical X.509 extension OID',
    help: 'Verify client compatibility and policy approval for the critical extension OID.',
  },
  INVALID_SERIAL_NUMBER: {
    name: 'InvalidSerialNumber',
    short: 'Certificate serialNumber violates RFC 5280 Section 4.1.2.2',
    help: 'Re-issue certificate with a minimal positive DER INTEGER serial number up to 20 octets.',
  },
  SC081_LIFETIME_EXCEEDED: {
    name: 'Sc081v3LifetimeExceeded',
    short: 'Leaf certificate exceeds CA/B Forum Ballot SC-081v3 validity ceiling',
    help: 'Re-issue end-entity TLS certificates within the 200d (2026), 100d (2027), or 47d (2029) validity window.',
  },
  CERT_EXPIRED: {
    name: 'CertificateExpired',
    short: 'X.509 certificate has expired',
    help: 'Renew and deploy a valid certificate chain immediately.',
  },
  CERT_NOT_YET_VALID: {
    name: 'CertificateNotYetValid',
    short: 'X.509 certificate notBefore timestamp is in the future',
    help: 'Verify issuance clock skew and certificate activation timestamp.',
  },
  INVALID_VALIDITY_RANGE: {
    name: 'InvalidValidityRange',
    short: 'X.509 certificate notAfter precedes notBefore',
    help: 'Replace malformed certificate with a valid RFC 5280 validity interval.',
  },
  EXPIRY_LEAD_TIME_BREACH: {
    name: 'ExpiryLeadTimeBreach',
    short: 'Certificate expires inside configured min-days renewal window',
    help: 'Trigger automated rotation before production TLS handshakes fail.',
  },
  WEAK_SIGNATURE: {
    name: 'WeakSignatureAlgorithm',
    short: 'Certificate uses deprecated SHA-1 or MD5 signature algorithm',
    help: 'Re-issue certificate using SHA-256, SHA-384, or Ed25519.',
  },
  WEAK_RSA_KEY: {
    name: 'WeakRsaKeySize',
    short: 'RSA public key modulus is smaller than 2048 bits',
    help: 'Generate RSA >= 2048-bit, ECDSA P-256/P-384, or Ed25519 keys.',
  },
  CA_LEAF_MISUSE: {
    name: 'CaLeafMisuse',
    short: 'End-entity leaf certificate sets BasicConstraints CA:TRUE',
    help: 'Issue end-entity certificates with BasicConstraints critical, CA:FALSE.',
  },
  MISORDERED_CHAIN: {
    name: 'MisorderedCertificateChain',
    short: 'Certificate chain is out of RFC 8446 leaf-to-issuer order',
    help: 'Place end-entity leaf first, followed by issuing intermediate certificates.',
  },
  BROKEN_CHAIN_LINK: {
    name: 'BrokenCertificateChainLink',
    short: 'Adjacent certificates fail Issuer DN or AKI/SKI chain linkage',
    help: 'Include the matching issuing intermediate certificate in the bundle.',
  },
  MISSING_SAN: {
    name: 'MissingSubjectAltName',
    short: 'Leaf certificate is missing subjectAltName (SAN) extension',
    help: 'Include all DNS hostnames and IP addresses in the SAN extension.',
  },
  SCAN_INCOMPLETE: {
    name: 'IncompleteFleetScan',
    short: 'One or more directories, files, keystores, or PEM blocks could not be fully inspected',
    help: 'Fix unreadable paths, split PEM bundles exceeding 32 blocks, or re-export PKCS#12 public certificates with -certpbe NONE.',
  },
});

function stableFingerprint(finding) {
  return crypto
    .createHash('sha256')
    .update(`${finding.ruleId}|${finding.artifactId}|${finding.message}`)
    .digest('hex')
    .slice(0, 32);
}

const PEM_DASH = '-----';
const PEM_WORD = '[A-Z0-9_]{1,24}(?:-[A-Z0-9_]{1,12}){0,2}';
const PEM_BEGIN_RE = new RegExp(
  `${PEM_DASH}BEGIN[\\t ]+(?:${PEM_WORD}[\\t ]+){0,3}PRIVATE[\\t _-]+KEY(?:[\\t ]+${PEM_WORD}){0,2}[\\t ]*${PEM_DASH}`,
  'gi'
);
const PEM_END_RE = new RegExp(
  `${PEM_DASH}END[\\t ]+(?:${PEM_WORD}[\\t ]+){0,3}PRIVATE[\\t _-]+KEY(?:[\\t ]+${PEM_WORD}){0,2}[\\t ]*${PEM_DASH}`,
  'gi'
);
const PUTTY_KEY_RE = new RegExp(['PuTTY', '-User-Key-File-[23]:'].join(''), 'gi');
const PROC_ENCRYPTED_RE = /Proc-Type:[\t ]*4,[\t ]*ENCRYPTED/gi;
const TOKEN_SCRUB_PATTERNS = Object.freeze([
  new RegExp(
    `(?<![A-Za-z0-9_])(?:${['AT', 'ATT3x'].join('')})[A-Za-z0-9._:+/-]{16,}(?![A-Za-z0-9._:+/-])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Za-z0-9_])(?:(?:${['gh', 'p'].join('')}|${['gh', 'o'].join('')}|${['gh', 'u'].join('')}|${['gh', 's'].join('')}|${['gh', 'r'].join('')})_[A-Za-z0-9]{20,255}|${['github', '_pat_'].join('')}[A-Za-z0-9_]{20,255})(?![A-Za-z0-9_])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Z0-9])(?:${['AK', 'IA'].join('')}|${['AS', 'IA'].join('')})[0-9A-Z]{16}(?![A-Z0-9])`,
    'g'
  ),
  new RegExp(
    `(?<![A-Za-z0-9_])(?:${['sk_', 'live_'].join('')}|${['rk_', 'live_'].join('')})[A-Za-z0-9]{16,255}(?![A-Za-z0-9_])`,
    'g'
  ),
]);

export function scrubSarifText(rawValue) {
  let out = String(rawValue ?? '').replace(
    /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202A-\u202E\u2066-\u2069]/g,
    ''
  );
  if (!out) return '';
  if (out.includes(PEM_DASH)) {
    PEM_BEGIN_RE.lastIndex = 0;
    PEM_END_RE.lastIndex = 0;
    let nextEnd = PEM_END_RE.exec(out);
    let cursor = 0;
    let rebuilt = '';
    let m;
    while ((m = PEM_BEGIN_RE.exec(out)) !== null) {
      if (m.index < cursor) continue;
      rebuilt += out.slice(cursor, m.index);
      const beginEnd = m.index + m[0].length;
      while (nextEnd !== null && nextEnd.index < beginEnd) {
        nextEnd = PEM_END_RE.exec(out);
      }
      const blockEnd = nextEnd !== null ? nextEnd.index + nextEnd[0].length : out.length;
      rebuilt += '[REDACTED:PRIVATE_KEY]';
      cursor = blockEnd;
      if (nextEnd === null) break;
      PEM_BEGIN_RE.lastIndex = cursor;
    }
    if (cursor > 0) out = rebuilt + out.slice(cursor);
  }
  for (const auxRe of [PEM_END_RE, PUTTY_KEY_RE, PROC_ENCRYPTED_RE]) {
    auxRe.lastIndex = 0;
    out = out.replace(auxRe, '[REDACTED:PRIVATE_KEY]');
  }
  for (const tokRe of TOKEN_SCRUB_PATTERNS) {
    tokRe.lastIndex = 0;
    out = out.replace(tokRe, '[REDACTED:SECRET]');
  }
  out = out.replace(/\b(Bearer[\t ]+)[A-Za-z0-9._~+/=-]{16,}/gi, '$1[REDACTED:SECRET]');
  return out;
}

/**
 * Recursively transforms all string leaves in a plain report/manifest object (bounded depth <= 32).
 */
export function deepSanitizeStrings(value, transformFn = scrubSarifText, depth = 0) {
  if (depth > 32) return value;
  if (typeof value === 'string') return transformFn(value);
  if (Array.isArray(value)) {
    return value.map((item) => deepSanitizeStrings(item, transformFn, depth + 1));
  }
  if (value && typeof value === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      out[k] = deepSanitizeStrings(v, transformFn, depth + 1);
    }
    return out;
  }
  return value;
}

const CSV_DIRECT_CTRL_TRIGGER_RE = /^[\t\r\n]/;
const CSV_LEADING_SKIP_RE = /^(?:[\s\u00AD\u034F\u180E\uFEFF\u2028\u2029]|\p{Cf})+/u;
const CSV_FORMULA_TRIGGER_RE = /^[=+\-@\u2212\uFE62\uFE63\uFE66\uFE6B\uFF0B\uFF0D\uFF1D\uFF20]/;

/**
 * Neutralizes spreadsheet formula injection triggers (OWASP CSV Injection Defense),
 * including ASCII, Unicode minus/small/fullwidth operator variants, leading whitespace,
 * soft hyphen/CGJ/Mongolian vowel separator, and Unicode format characters (\p{Cf}).
 */
export function sanitizeCsvCell(rawValue) {
  const scrubbed = scrubSarifText(rawValue);
  if (!scrubbed) return '';
  if (CSV_DIRECT_CTRL_TRIGGER_RE.test(scrubbed)) {
    return `'${scrubbed}`;
  }
  const rest = scrubbed.replace(CSV_LEADING_SKIP_RE, '');
  if (CSV_FORMULA_TRIGGER_RE.test(rest)) {
    return `'${scrubbed}`;
  }
  return scrubbed;
}

function safeDecodeRepeated(value) {
  let cur = value;
  for (let i = 0; i < 2; i += 1) {
    try {
      const next = decodeURIComponent(cur);
      if (next === cur) break;
      cur = next;
    } catch {
      break;
    }
  }
  return cur;
}

function sanitizeSarifUri(rawPath, fallback = 'workspace') {
  const scrubbed = scrubSarifText(rawPath);
  const cleaned = scrubbed
    .replace(/[\x00-\x1f\x7f]/g, '')
    .replace(/^file:\/+/i, '')
    .replace(/\\/g, '/')
    .replace(/^[A-Za-z]:/, '')
    .replace(/^\/+/, '');
  const parts = [];
  for (const rawSeg of cleaned.split('/')) {
    if (!rawSeg) continue;
    const dec = safeDecodeRepeated(rawSeg).replace(/\\/g, '/');
    for (const sub of dec.split('/')) {
      if (!sub || sub === '.' || sub === '..' || /^[A-Za-z]:$/.test(sub)) continue;
      // Preserve non-traversal original segment when decoding was unnecessary
      if (sub === dec && sub === rawSeg) {
        parts.push(rawSeg);
      } else {
        parts.push(sub);
      }
    }
  }
  return parts.join('/') || fallback;
}

/**
 * Formats a fleet gate report as valid SARIF v2.1.0 JSON for GitHub Code Scanning.
 */
export function formatSarif(report, toolVersion = '1.0.4') {
  const allFindings = [...(report.violations || []), ...(report.warnings || [])];
  const usedRuleIds = [...new Set(allFindings.map((f) => f.ruleId))].sort();

  const rules = usedRuleIds.map((ruleId) => {
    const safeRuleId = scrubSarifText(ruleId);
    const meta = Object.hasOwn(RULE_CATALOG, ruleId)
      ? RULE_CATALOG[ruleId]
      : {
          name: safeRuleId,
          short: `CertClave policy rule ${safeRuleId}`,
          help: 'Inspect certificate chain and renew or update pin baseline.',
        };
    return {
      id: safeRuleId,
      name: meta.name,
      shortDescription: { text: meta.short },
      help: { text: meta.help },
      properties: {
        tags: ['security', 'tls', 'x509', 'sc-081v3'],
      },
    };
  });

  const results = allFindings.map((f) => ({
    ruleId: scrubSarifText(f.ruleId),
    level: f.severity === 'error' ? 'error' : 'warning',
    message: {
      text: `[${scrubSarifText(f.artifactId)}] (${scrubSarifText(f.subjectCn)}): ${scrubSarifText(f.message)}`,
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: {
            uri: sanitizeSarifUri(f.file || f.artifactId, 'workspace'),
          },
          region: {
            startLine: 1,
          },
        },
      },
    ],
    partialFingerprints: {
      certclaveV1: stableFingerprint(f),
    },
  }));

  const sarif = {
    $schema: SARIF_SCHEMA,
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'RevClamp CertClave CI Gate',
            informationUri: 'https://certclave-cli.revclamp.com/',
            version: toolVersion,
            rules,
          },
        },
        results,
      },
    ],
  };

  return JSON.stringify(sarif, null, 2) + '\n';
}

/**
 * Strips XML 1.0 disallowed control bytes (C0/DEL/C1 except TAB/LF/CR, plus U+FFFE/U+FFFF)
 * and unpaired UTF-16 surrogates before applying standard XML entity escaping.
 */
export function sanitizeXml10(input) {
  const s = String(input ?? '');
  let out = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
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
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          out += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    out += s[i];
  }
  return out;
}

function escapeXml10(input) {
  return escapeXml(sanitizeXml10(scrubSarifText(input)));
}

/**
 * Formats a fleet gate report as strict well-formed JUnit XML for GitLab CI & Jenkins.
 */
export function formatJunitXml(report) {
  const cases = [];
  const findingsByArtifact = new Map();
  let failedCases = 0;

  for (const v of report.violations) {
    const list = findingsByArtifact.get(v.artifactId) || [];
    list.push(v);
    findingsByArtifact.set(v.artifactId, list);
  }

  for (const item of report.inventory) {
    const errs = findingsByArtifact.get(item.artifactId) || [];
    const cls = escapeXml10(`certclave.${item.format.toLowerCase()}`);
    const name = escapeXml10(`${item.artifactId} (${item.subjectCn})`);
    if (errs.length === 0) {
      cases.push(`    <testcase classname="${cls}" name="${name}" time="0.001"/>`);
    } else {
      failedCases += 1;
      const first = errs[0];
      const body = escapeXml10(errs.map((e) => `[${e.ruleId}] ${e.message}`).join('\n'));
      cases.push(
        [
          `    <testcase classname="${cls}" name="${name}" time="0.001">`,
          `      <failure message="${escapeXml10(first.message)}" type="${escapeXml10(first.ruleId)}">${body}</failure>`,
          '    </testcase>',
        ].join('\n')
      );
    }
  }

  // Include file-level or missing-pin violations not mapped to an inventory artifact (grouped by artifactId)
  const inventoryIds = new Set(report.inventory.map((i) => i.artifactId));
  const nonInventoryGroups = new Map();
  for (const v of report.violations) {
    if (!inventoryIds.has(v.artifactId)) {
      const list = nonInventoryGroups.get(v.artifactId) || [];
      list.push(v);
      nonInventoryGroups.set(v.artifactId, list);
    }
  }
  for (const [artifactId, errs] of nonInventoryGroups.entries()) {
    failedCases += 1;
    const first = errs[0];
    const name = escapeXml10(`${artifactId} (${first.subjectCn})`);
    const body = escapeXml10(errs.map((e) => `[${e.ruleId}] ${e.message}`).join('\n'));
    cases.push(
      [
        `    <testcase classname="certclave.policy" name="${name}" time="0.001">`,
        `      <failure message="${escapeXml10(first.message)}" type="${escapeXml10(first.ruleId)}">${body}</failure>`,
        '    </testcase>',
      ].join('\n')
    );
  }

  const totalTests = Math.max(cases.length, 1);
  const failureCount = failedCases;
  if (cases.length === 0) {
    cases.push('    <testcase classname="certclave.fleet" name="fleet-empty-scan" time="0.001"/>');
  }

  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    `<testsuites name="CertClave CI Gate" tests="${totalTests}" failures="${failureCount}" errors="0">`,
    `  <testsuite name="SC-081v3 &amp; SPKI Pin-Drift Gate (target &lt;= ${report.targetDays}d)" tests="${totalTests}" failures="${failureCount}" errors="0" timestamp="${escapeXml10(report.evaluatedAt)}">`,
    ...cases,
    '  </testsuite>',
    '</testsuites>',
    '',
  ].join('\n');
}

function escapeMarkdownHtml(rawValue) {
  const cleaned = sanitizeXml10(scrubSarifText(rawValue)).replace(/[\t\r\n\u2028\u2029]+/g, ' ');
  return cleaned
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;')
    .replace(/\|/g, '&#124;')
    .replace(/`/g, '&#96;')
    .replace(/\[/g, '&#91;')
    .replace(/\]/g, '&#93;')
    .replace(/\(/g, '&#40;')
    .replace(/\)/g, '&#41;');
}

export function formatMarkdown(report) {
  const lines = [
    `## CertClave CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    '',
    `- **Standard:** ${escapeMarkdownHtml(report.standard)} (\`<=${report.targetDays}d\`, ${escapeMarkdownHtml(report.phase)})`,
    `- **Lead-Time Floor:** \`>=${report.minDays}d\` remaining`,
    `- **Scanned:** ${report.scannedFiles} file(s), ${report.artifactCount} public certificate/CSR object(s)`,
    `- **Violations:** ${report.violations.length} | **Warnings:** ${report.warnings.length}`,
  ];
  if (report.pinDrift) {
    lines.push(
      `- **SPKI Pin Manifest:** ${report.pinDrift.matched}/${report.pinDrift.manifestEntries} matched, ${report.pinDrift.drifted} drifted, ${report.pinDrift.missing} missing, ${report.pinDrift.unexpected} unexpected`
    );
  }
  lines.push('');
  lines.push('| Artifact | Format | Role | Subject CN | Lifetime | Remaining | SPKI Pin | Status |');
  lines.push('|---|---|---|---|---:|---:|---|---|');
  for (const it of report.inventory) {
    const life = it.lifetimeDays !== null ? `${it.lifetimeDays}d` : 'n/a';
    const rem = it.daysRemaining !== null ? `${it.daysRemaining}d` : 'n/a';
    lines.push(
      `| <code>${escapeMarkdownHtml(it.artifactId)}</code> | ${escapeMarkdownHtml(it.format)} | ${escapeMarkdownHtml(it.role)} | <code>${escapeMarkdownHtml(it.subjectCn)}</code> | ${life} | ${rem} | <code>${escapeMarkdownHtml(it.pin)}</code> | **${escapeMarkdownHtml(it.status)}** |`
    );
  }
  if (report.violations.length > 0) {
    lines.push('');
    lines.push('### Policy Violations');
    for (const v of report.violations) {
      lines.push(
        `- **[${escapeMarkdownHtml(v.ruleId)}]** <code>${escapeMarkdownHtml(v.artifactId)}</code> (${escapeMarkdownHtml(v.subjectCn)}): ${escapeMarkdownHtml(v.message)}`
      );
    }
  }
  if (report.warnings.length > 0) {
    lines.push('');
    lines.push('### Warnings');
    for (const w of report.warnings) {
      lines.push(
        `- **[${escapeMarkdownHtml(w.ruleId)}]** <code>${escapeMarkdownHtml(w.artifactId)}</code> (${escapeMarkdownHtml(w.subjectCn)}): ${escapeMarkdownHtml(w.message)}`
      );
    }
  }
  if (Array.isArray(report.notices) && report.notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of report.notices) {
      lines.push(`- ${escapeMarkdownHtml(n)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function formatTerminal(report) {
  const cleanLine = (val) => scrubSarifText(val).replace(/[\r\n\u2028\u2029]+/g, ' ');
  const lines = [
    `CertClave CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`,
    `Policy:   SC-081v3 <= ${report.targetDays}d (${cleanLine(report.phase)}) | min-days >= ${report.minDays}d`,
    `Fleet:    ${report.scannedFiles} file(s), ${report.artifactCount} object(s) | ${report.violations.length} violation(s), ${report.warnings.length} warning(s)`,
  ];
  if (report.pinDrift) {
    lines.push(
      `Pin-Gate: ${report.pinDrift.matched}/${report.pinDrift.manifestEntries} matched | ${report.pinDrift.drifted} drifted | ${report.pinDrift.missing} missing | ${report.pinDrift.unexpected} unexpected`
    );
  }
  if (report.licenseBanner) {
    lines.push(`License:  ${cleanLine(report.licenseBanner)}`);
  }
  lines.push('');
  for (const it of report.inventory) {
    const life = it.lifetimeDays !== null ? `${it.lifetimeDays}d` : 'n/a';
    const rem = it.daysRemaining !== null ? `${it.daysRemaining}d` : 'n/a';
    lines.push(
      `  [${cleanLine(it.status)}] ${cleanLine(it.artifactId)} (${cleanLine(it.format)}/${cleanLine(it.role)}) | CN=${cleanLine(it.subjectCn)} | life=${life} | rem=${rem} | ${cleanLine(it.pin)}`
    );
  }
  if (report.violations.length > 0) {
    lines.push('');
    lines.push('Violations:');
    for (const v of report.violations) {
      lines.push(`  - [${cleanLine(v.ruleId)}] ${cleanLine(v.artifactId)}: ${cleanLine(v.message)}`);
    }
  }
  if (report.warnings.length > 0) {
    lines.push('');
    lines.push('Warnings:');
    for (const w of report.warnings) {
      lines.push(`  - [${cleanLine(w.ruleId)}] ${cleanLine(w.artifactId)}: ${cleanLine(w.message)}`);
    }
  }
  if (Array.isArray(report.notices) && report.notices.length > 0) {
    lines.push('');
    lines.push('Notices:');
    for (const n of report.notices) {
      lines.push(`  - ${cleanLine(n)}`);
    }
  }
  lines.push('');
  return lines.join('\n');
}

export function formatJson(report) {
  return JSON.stringify(deepSanitizeStrings(report, scrubSarifText), null, 2) + '\n';
}
