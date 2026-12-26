/**
 * Zero-dependency recursive X.509 / CSR / JKS / PKCS#12 fleet scanner.
 *
 * Security & Boundedness Invariants:
 * - Bounded recursion depth <= 32, max files <= 5000, max file size <= 512 KiB.
 * - Strict symlink loop guard using canonical realpath tracking.
 * - Fail-closed refusal (errorCode: PRIVATE_KEY_REFUSED) on ANY PEM/DER/PuTTY private key
 *   or unencrypted PKCS#12 keyBag, emitting ZERO bytes of private key material.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  MAX_INPUT_BYTES,
  buildPinSnippets,
  containsPrivateKeyPem,
  diagnoseBundle,
  inspectDerBytes,
  inspectPemBundle,
  isDerPrivateKey,
  parseX509CertificateDer,
} from './x509_der_parser.mjs';
import { parseJksPublicCerts, parsePkcs12PublicCerts } from './keystore_parsers.mjs';

export const DEFAULT_MAX_FILES = 1000;
export const HARD_MAX_FILES = 5000;
export const MAX_DIR_DEPTH = 32;

const SUPPORTED_EXTS = new Set(['.pem', '.crt', '.cer', '.der', '.csr', '.jks', '.p12', '.pfx']);
const IGNORED_DIRS = new Set(['.git', 'node_modules', '.hg', '.svn']);

function normalizePosix(relPath) {
  return relPath.split(path.sep).join('/');
}

/**
 * Linear-time glob matcher supporting *, **, and ? without exponential backtracking.
 */
export function matchSimpleGlob(pattern, candidate) {
  const pat = String(pattern || '').trim();
  if (!pat || pat === '*' || pat === '**/*') return true;
  const parts = pat.split(',').map((s) => s.trim()).filter(Boolean);
  for (const p of parts) {
    if (matchOneGlob(p, candidate)) return true;
  }
  return false;
}

function matchOneGlob(pattern, text) {
  // Match against either full relative path or basename when pattern has no '/'
  const target = pattern.includes('/') ? text : path.posix.basename(text);
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const p = pattern.replace(/\*+/g, '*');

  while (ti < target.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === target[ti])) {
      pi += 1;
      ti += 1;
    } else if (pi < p.length && p[pi] === '*') {
      starIdx = pi;
      matchIdx = ti;
      pi += 1;
    } else if (starIdx !== -1) {
      pi = starIdx + 1;
      matchIdx += 1;
      ti = matchIdx;
    } else {
      return false;
    }
  }
  while (pi < p.length && p[pi] === '*') pi += 1;
  return pi === p.length;
}

function makeSecurityRefusal(relPath, reason) {
  return {
    ok: false,
    exitCode: 2,
    errorCode: 'PRIVATE_KEY_REFUSED',
    error: `Private key material detected in "${relPath}" (${reason}) and refused. Never scan private keys.`,
  };
}

function isWithinRealRoot(realRoot, realCandidate) {
  if (realCandidate === realRoot) return true;
  const prefix = realRoot.endsWith(path.sep) ? realRoot : realRoot + path.sep;
  return realCandidate.startsWith(prefix);
}

function collectCandidateFiles(rootDir, options) {
  const maxFiles = Math.min(Math.max(Number(options.maxFiles ?? DEFAULT_MAX_FILES), 1), HARD_MAX_FILES);
  const glob = options.glob || '';
  const files = [];
  const notices = [];
  const visitedDirs = new Set();
  const realRoot = fs.realpathSync(rootDir);
  let truncated = false;

  function walk(absDir, depth) {
    if (depth > MAX_DIR_DEPTH || truncated) return;
    let real;
    try {
      real = fs.realpathSync(absDir);
    } catch {
      return;
    }
    if (!isWithinRealRoot(realRoot, real)) {
      const relEscape = normalizePosix(path.relative(rootDir, absDir));
      notices.push(`Skipped directory symlink escaping --dir root: "${relEscape}".`);
      return;
    }
    if (visitedDirs.has(real)) return;
    visitedDirs.add(real);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      if (truncated) return;
      const full = path.join(absDir, ent.name);
      let realFull;
      try {
        realFull = fs.realpathSync(full);
      } catch {
        continue;
      }
      if (!isWithinRealRoot(realRoot, realFull)) {
        const relEscape = normalizePosix(path.relative(rootDir, full));
        notices.push(`Skipped symlink escaping --dir root: "${relEscape}".`);
        continue;
      }

      if (ent.isDirectory()) {
        if (IGNORED_DIRS.has(ent.name)) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink()) {
        let st;
        try {
          st = fs.statSync(realFull);
        } catch {
          continue;
        }
        if (st.isDirectory()) {
          if (!IGNORED_DIRS.has(ent.name)) walk(full, depth + 1);
          continue;
        }
        if (!st.isFile()) continue;
        const ext = path.extname(ent.name).toLowerCase();
        if (!SUPPORTED_EXTS.has(ext)) continue;
        const rel = normalizePosix(path.relative(rootDir, full));
        if (glob && !matchSimpleGlob(glob, rel)) continue;
        if (files.length >= maxFiles) {
          truncated = true;
          return;
        }
        files.push({ absPath: realFull, relPath: rel, ext, size: st.size });
      }
    }
  }

  walk(rootDir, 0);
  return { files, truncated, maxFiles, realRoot, notices };
}

/**
 * Scans a single file (PEM, DER, CSR, JKS, or PKCS#12) into normalized public certificate items.
 */
export async function scanSingleArtifactFile(absPath, relPath, ext, size, options = {}) {
  const maxBytes = Math.min(Math.max(Number(options.maxBytes ?? MAX_INPUT_BYTES), 1024), MAX_INPUT_BYTES);
  const nowDate = options.nowDate instanceof Date ? options.nowDate : new Date();

  if (size === 0) {
    return { ok: true, skipped: true, reason: 'Empty file', artifacts: [], notices: [`Skipped empty file "${relPath}".`] };
  }
  if (size > maxBytes) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'FILE_TOO_LARGE',
      error: `File "${relPath}" (${size} bytes) exceeds maximum safe size (${maxBytes} bytes).`,
    };
  }

  const rawBuf = fs.readFileSync(absPath);
  const bytes = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);

  // JKS container (pure JS binary parser - public certs only, encrypted keys skipped)
  if (ext === '.jks') {
    let parsedJks;
    try {
      parsedJks = parseJksPublicCerts(bytes);
    } catch (err) {
      return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `JKS parse error in "${relPath}": ${err.message}` };
    }
    const items = [];
    const notices = [];
    if (parsedJks.skippedEncryptedPrivateKeys > 0) {
      notices.push(
        `Skipped ${parsedJks.skippedEncryptedPrivateKeys} encrypted privateKeyEntry blob(s) in "${relPath}" (read-only public cert inspection).`
      );
    }
    const chainsByAlias = new Map();
    for (let i = 0; i < parsedJks.certs.length; i += 1) {
      const entry = parsedJks.certs[i];
      const cert = await parseX509CertificateDer(entry.der, i);
      cert.snippets = buildPinSnippets(cert);
      items.push({ cert, alias: entry.alias, entryType: entry.entryType });
      if (entry.entryType === 'privateKeyChain') {
        const list = chainsByAlias.get(entry.alias) || [];
        list.push(cert);
        chainsByAlias.set(entry.alias, list);
      }
    }
    // Validate chain order strictly per privateKeyEntry alias (never across unrelated truststore aliases)
    const findings = [];
    const chainLinks = [];
    for (const chainCerts of chainsByAlias.values()) {
      const diag = diagnoseBundle(chainCerts, nowDate);
      findings.push(...diag.findings);
      chainLinks.push(...diag.chainLinks);
    }
    for (const x of items) {
      if (x.entryType !== 'privateKeyChain') {
        const diag = diagnoseBundle([x.cert], nowDate);
        findings.push(...diag.findings);
      }
    }
    return {
      ok: true,
      format: 'JKS',
      relPath,
      items: items.map((x) => ({
        artifactId: `${relPath}#${x.alias}[${x.cert.index}]`,
        relPath,
        format: 'JKS',
        alias: x.alias,
        entryType: x.entryType,
        item: x.cert,
      })),
      findings,
      chainLinks,
      notices,
    };
  }

  // PKCS#12 (.p12 / .pfx) container (ASN.1 SafeContents public certs only)
  if (ext === '.p12' || ext === '.pfx') {
    let parsedP12;
    try {
      parsedP12 = parsePkcs12PublicCerts(bytes);
    } catch (err) {
      if (err?.code === 'PRIVATE_KEY_REFUSED') {
        return makeSecurityRefusal(relPath, 'unencrypted PKCS#12 keyBag');
      }
      return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `PKCS#12 parse error in "${relPath}": ${err.message}` };
    }
    const notices = [];
    if (parsedP12.skippedEncryptedKeyBags > 0) {
      notices.push(
        `Skipped ${parsedP12.skippedEncryptedKeyBags} encrypted PKCS#12 key bag(s) in "${relPath}" (zero decryption/echo).`
      );
    }
    if (parsedP12.skippedEncryptedSafeBags > 0) {
      notices.push(
        `Skipped ${parsedP12.skippedEncryptedSafeBags} password-encrypted SafeContents bag(s) in "${relPath}" (read-only mode never decrypts keystores).`
      );
    }
    const items = [];
    for (let i = 0; i < parsedP12.certs.length; i += 1) {
      const entry = parsedP12.certs[i];
      const cert = await parseX509CertificateDer(entry.der, i);
      cert.snippets = buildPinSnippets(cert);
      items.push({ cert, alias: entry.alias, entryType: entry.entryType });
    }
    // PKCS#12 SafeContents bags are unordered; inspect each certificate independently
    const findings = [];
    for (const x of items) {
      const diag = diagnoseBundle([x.cert], nowDate);
      findings.push(...diag.findings);
    }
    return {
      ok: true,
      format: 'PKCS12',
      relPath,
      items: items.map((x) => ({
        artifactId: `${relPath}#${x.alias}[${x.cert.index}]`,
        relPath,
        format: 'PKCS12',
        alias: x.alias,
        entryType: x.entryType,
        item: x.cert,
      })),
      findings,
      chainLinks: [],
      notices,
    };
  }

  // Text PEM vs raw Binary DER (.pem, .crt, .cer, .der, .csr)
  const textPreview = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (containsPrivateKeyPem(textPreview)) {
    return makeSecurityRefusal(relPath, 'PEM/PuTTY private key header');
  }
  const hasPemMarker = textPreview.includes('-----BEGIN ');
  if (!hasPemMarker && isDerPrivateKey(bytes)) {
    return makeSecurityRefusal(relPath, 'binary DER private key');
  }

  try {
    const res = hasPemMarker
      ? await inspectPemBundle(textPreview, { nowDate })
      : await inspectDerBytes(bytes, ext === '.csr' ? 'CSR' : 'AUTO', { nowDate });
    if (!res.ok) {
      return { ok: false, exitCode: 2, errorCode: 'PARSE_ERROR', error: `Failed to parse "${relPath}": ${res.error}` };
    }
    const fmt = hasPemMarker ? 'PEM' : 'DER';
    return {
      ok: true,
      format: fmt,
      relPath,
      items: res.items.map((it) => ({
        artifactId: `${relPath}[${it.index}]`,
        relPath,
        format: fmt,
        alias: null,
        item: it,
      })),
      findings: res.findings,
      chainLinks: res.chainLinks,
      notices: res.warnings || [],
    };
  } catch (err) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'PARSE_ERROR',
      error: `ASN.1 parse error in "${relPath}": ${err?.message || String(err)}`,
    };
  }
}

/**
 * Recursively scans a directory of PKI artifacts with strict private-key refusal & bounded ceilings.
 */
export async function scanFleetDirectory(rootDir, options = {}) {
  if (!rootDir) {
    return { ok: false, exitCode: 2, errorCode: 'MISSING_DIR', error: 'Missing required --dir <path>.' };
  }
  let stat;
  try {
    stat = fs.statSync(rootDir);
  } catch (err) {
    return { ok: false, exitCode: 2, errorCode: 'UNREADABLE_DIR', error: `Cannot access "${rootDir}": ${err?.code || err?.message}` };
  }
  if (!stat.isDirectory()) {
    return { ok: false, exitCode: 2, errorCode: 'NOT_A_DIRECTORY', error: `Path "${rootDir}" is not a directory.` };
  }

  const { files, truncated, maxFiles, realRoot, notices: discoveryNotices } = collectCandidateFiles(rootDir, options);
  const fileResults = [];
  const artifacts = [];
  const notices = [...discoveryNotices];

  if (truncated) {
    notices.push(`Stopped discovery after --max-files ceiling (${maxFiles} files).`);
  }

  for (const f of files) {
    let realTarget;
    try {
      realTarget = fs.realpathSync(f.absPath);
    } catch {
      notices.push(`Skipped unreadable candidate "${f.relPath}".`);
      continue;
    }
    if (!isWithinRealRoot(realRoot, realTarget)) {
      notices.push(`Skipped symlink escaping --dir root: "${f.relPath}".`);
      continue;
    }
    const res = await scanSingleArtifactFile(realTarget, f.relPath, f.ext, f.size, options);
    if (!res.ok) {
      return res;
    }
    if (res.notices && res.notices.length > 0) {
      notices.push(...res.notices);
    }
    if (!res.skipped) {
      fileResults.push(res);
      artifacts.push(...res.items);
    }
  }

  return {
    ok: true,
    rootDir: path.resolve(rootDir),
    scannedFiles: files.length,
    truncated,
    fileResults,
    artifacts,
    notices,
  };
}
