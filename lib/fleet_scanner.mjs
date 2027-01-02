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
  MAX_PEM_BLOCKS,
  buildPinSnippets,
  containsPrivateKeyPem,
  diagnoseBundle,
  inspectDerBytes,
  inspectPemBundle,
  isDerPrivateKey,
  parseX509CertificateDer,
} from './x509_der_parser.mjs';
import { parseJksPublicCerts, parsePkcs12PublicCerts } from './keystore_parsers.mjs';
import { scrubSarifText } from './ci_formatters.mjs';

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

function matchSegmentGlob(segPat, segText) {
  let pi = 0;
  let ti = 0;
  let starIdx = -1;
  let matchIdx = 0;
  const p = segPat.replace(/\*+/g, '*');

  while (ti < segText.length) {
    if (pi < p.length && (p[pi] === '?' || p[pi] === segText[ti])) {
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

function matchOneGlob(pattern, text) {
  // Match basename when pattern has no '/', else match path segments so '**/' covers 0+ directories.
  const normPat = String(pattern || '').replace(/\\/g, '/').replace(/^\.\//, '');
  if (!normPat.includes('/')) {
    return matchSegmentGlob(normPat, path.posix.basename(text));
  }
  const rawPatSegs = normPat.split('/').filter((s) => s.length > 0);
  const pSegs = [];
  for (const s of rawPatSegs) {
    const collapsed = /^\*+$/.test(s) && s.length >= 2 ? '**' : s;
    if (collapsed === '**' && pSegs[pSegs.length - 1] === '**') continue;
    pSegs.push(collapsed);
  }
  const tSegs = String(text || '').replace(/\\/g, '/').replace(/^\.\//, '').split('/').filter((s) => s.length > 0);
  const maxSegs = 256;
  if (pSegs.length > maxSegs || tSegs.length > maxSegs) return false;

  // Bounded O(P * T) segment DP avoids exponential backtracking on repeated '**'.
  const dp = new Uint8Array(tSegs.length + 1);
  dp[0] = 1;
  for (let pi = 0; pi < pSegs.length; pi += 1) {
    const segPat = pSegs[pi];
    if (segPat === '**') {
      for (let ti = 1; ti <= tSegs.length; ti += 1) {
        if (dp[ti - 1]) dp[ti] = 1;
      }
      continue;
    }
    for (let ti = tSegs.length; ti >= 1; ti -= 1) {
      dp[ti] = dp[ti - 1] && matchSegmentGlob(segPat, tSegs[ti - 1]) ? 1 : 0;
    }
    dp[0] = 0;
  }
  return dp[tSegs.length] === 1;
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
  const incompleteIssues = [];
  const visitedDirs = new Set();
  const realRoot = fs.realpathSync(rootDir);
  let truncated = false;
  let truncatedByFiles = false;
  let truncatedByDepth = false;

  function walk(absDir, depth) {
    if (truncatedByFiles) return;
    if (depth > MAX_DIR_DEPTH) {
      truncated = true;
      const relDeep = normalizePosix(path.relative(rootDir, absDir)) || '.';
      if (!truncatedByDepth) {
        truncatedByDepth = true;
        const msg = `Stopped discovery after maximum directory depth (${MAX_DIR_DEPTH}).`;
        notices.push(msg);
        incompleteIssues.push({ file: relDeep, reason: 'DIR_DEPTH_EXCEEDED', message: msg });
      }
      return;
    }
    let real;
    try {
      real = fs.realpathSync(absDir);
    } catch {
      const relErr = normalizePosix(path.relative(rootDir, absDir)) || '.';
      const msg = `Skipped unreadable directory: "${relErr}".`;
      notices.push(msg);
      incompleteIssues.push({ file: relErr, reason: 'UNREADABLE_DIR', message: msg });
      return;
    }
    if (!isWithinRealRoot(realRoot, real)) {
      const relEscape = normalizePosix(path.relative(rootDir, absDir));
      notices.push(`Skipped directory symlink escaping dir root: "${relEscape}".`);
      return;
    }
    if (visitedDirs.has(real)) return;
    visitedDirs.add(real);

    let entries;
    try {
      entries = fs.readdirSync(absDir, { withFileTypes: true });
    } catch (err) {
      const relErr = normalizePosix(path.relative(rootDir, absDir)) || '.';
      const msg = `Skipped unreadable directory "${relErr}": ${err?.code || 'read error'}.`;
      notices.push(msg);
      incompleteIssues.push({ file: relErr, reason: 'UNREADABLE_DIR', message: msg });
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const ent of entries) {
      if (truncatedByFiles) return;
      const full = path.join(absDir, ent.name);
      let lst;
      try {
        lst = fs.lstatSync(full);
      } catch {
        continue;
      }
      let realFull;
      try {
        realFull = fs.realpathSync(full);
      } catch {
        if (lst.isSymbolicLink()) {
          const relDangling = normalizePosix(path.relative(rootDir, full));
          notices.push(`Skipped dangling symlink: "${relDangling}".`);
        }
        continue;
      }
      if (!isWithinRealRoot(realRoot, realFull)) {
        const relEscape = normalizePosix(path.relative(rootDir, full));
        notices.push(`Skipped symlink escaping dir root: "${relEscape}".`);
        continue;
      }

      if (ent.isDirectory() && !lst.isSymbolicLink()) {
        if (IGNORED_DIRS.has(ent.name)) continue;
        walk(full, depth + 1);
      } else if (ent.isFile() || ent.isSymbolicLink() || lst.isSymbolicLink()) {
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
          truncatedByFiles = true;
          return;
        }
        files.push({ absPath: realFull, relPath: rel, ext, size: st.size });
      }
    }
  }

  walk(rootDir, 0);
  return { files, truncated, truncatedByFiles, truncatedByDepth, maxFiles, realRoot, notices, incompleteIssues };
}

/**
 * Scans a single file (PEM, DER, CSR, JKS, or PKCS#12) into normalized public certificate items.
 */
export async function scanSingleArtifactFile(absPath, relPath, ext, size, options = {}) {
  const maxBytes = Math.min(Math.max(Number(options.maxBytes ?? MAX_INPUT_BYTES), 1024), MAX_INPUT_BYTES);
  const nowDate = options.nowDate === undefined ? new Date() : options.nowDate;
  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'INVALID_CLOCK',
      error: 'Invalid evaluation clock timestamp.',
    };
  }

  if (size === 0) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'EMPTY_CERTIFICATE_FILE',
      error: `Certificate or keystore file "${relPath}" is empty (0 bytes).`,
    };
  }
  if (size > maxBytes) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'FILE_TOO_LARGE',
      error: `File "${relPath}" (${size} bytes) exceeds maximum safe size (${maxBytes} bytes).`,
    };
  }

  let rawBuf;
  let fd = -1;
  try {
    const preLst = fs.lstatSync(absPath);
    if (preLst.isSymbolicLink()) {
      return { ok: false, exitCode: 2, errorCode: 'SYMLINK_REFUSED', error: `Refusing symbolic link "${relPath}".` };
    }
    const readFlags =
      fs.constants.O_RDONLY |
      (fs.constants.O_NOFOLLOW || 0) |
      (typeof fs.constants?.O_NONBLOCK === 'number' ? fs.constants.O_NONBLOCK : 0);
    fd = fs.openSync(absPath, readFlags);
    const fdStat = fs.fstatSync(fd);
    if (!fdStat.isFile()) {
      return { ok: false, exitCode: 2, errorCode: 'NOT_A_FILE', error: `Refusing non-regular file "${relPath}".` };
    }
    if (fdStat.size > maxBytes) {
      return {
        ok: false,
        exitCode: 2,
        errorCode: 'FILE_TOO_LARGE',
        error: `File "${relPath}" (${fdStat.size} bytes) exceeds maximum safe size (${maxBytes} bytes).`,
      };
    }
    if (fdStat.size === 0) {
      return {
        ok: false,
        exitCode: 2,
        errorCode: 'EMPTY_CERTIFICATE_FILE',
        error: `Certificate or keystore file "${relPath}" is empty (0 bytes).`,
      };
    }
    // Bounded readSync loop prevents TOCTOU growth past maxBytes after fstatSync
    const cap = Math.min(fdStat.size, maxBytes) + 1;
    const buf = Buffer.alloc(cap);
    let totalRead = 0;
    const maxReads = cap + 16;
    for (let r = 0; r < maxReads && totalRead < cap; r += 1) {
      const n = fs.readSync(fd, buf, totalRead, cap - totalRead, null);
      if (n === 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        return {
          ok: false,
          exitCode: 2,
          errorCode: 'FILE_TOO_LARGE',
          error: `File "${relPath}" grew beyond maximum safe size (${maxBytes} bytes) during read.`,
        };
      }
    }
    if (totalRead === cap) {
      return {
        ok: false,
        exitCode: 2,
        errorCode: 'FILE_TOO_LARGE',
        error: `File "${relPath}" exceeds maximum safe size (${maxBytes} bytes).`,
      };
    }
    rawBuf = buf.subarray(0, totalRead);
  } catch (err) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'UNREADABLE_FILE',
      error: `Cannot safely read "${relPath}": ${scrubSarifText(err?.code || 'read error')}`,
    };
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
  const bytes = new Uint8Array(rawBuf.buffer, rawBuf.byteOffset, rawBuf.byteLength);

  // JKS container (pure JS binary parser - public certs only, encrypted keys skipped)
  if (ext === '.jks') {
    let parsedJks;
    try {
      parsedJks = parseJksPublicCerts(bytes);
    } catch (err) {
      if (err?.code === 'PRIVATE_KEY_REFUSED') {
        return makeSecurityRefusal(relPath, 'DER private key inside JKS entry');
      }
      return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `JKS parse error in "${relPath}": ${scrubSarifText(err?.message || err)}` };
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
      let cert;
      try {
        cert = await parseX509CertificateDer(entry.der, i);
      } catch (err) {
        if (err?.code === 'PRIVATE_KEY_REFUSED') {
          return makeSecurityRefusal(relPath, 'DER private key inside JKS entry');
        }
        return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `JKS certificate parse error in "${relPath}": ${scrubSarifText(err?.message || err)}` };
      }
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
      incompleteIssues: [],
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
      return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `PKCS#12 parse error in "${relPath}": ${scrubSarifText(err?.message || err)}` };
    }
    const notices = [];
    const incompleteIssues = [];
    if (parsedP12.skippedEncryptedKeyBags > 0) {
      notices.push(
        `Skipped ${parsedP12.skippedEncryptedKeyBags} encrypted PKCS#12 key bag(s) in "${relPath}" (zero decryption/echo).`
      );
    }
    if (parsedP12.skippedEncryptedSafeBags > 0) {
      const msg = `Skipped ${parsedP12.skippedEncryptedSafeBags} password-encrypted SafeContents bag(s) in "${relPath}" (read-only mode never decrypts keystores; re-export public certificates with "openssl pkcs12 -export -certpbe NONE ..." or PEM to inspect).`;
      notices.push(msg);
      incompleteIssues.push({
        file: relPath,
        reason: 'ENCRYPTED_PKCS12_CERT_BAG',
        message: msg,
      });
    }
    const items = [];
    for (let i = 0; i < parsedP12.certs.length; i += 1) {
      const entry = parsedP12.certs[i];
      let cert;
      try {
        cert = await parseX509CertificateDer(entry.der, i);
      } catch (err) {
        if (err?.code === 'PRIVATE_KEY_REFUSED') {
          return makeSecurityRefusal(relPath, 'DER private key inside PKCS#12 certBag');
        }
        return { ok: false, exitCode: 2, errorCode: 'KEYSTORE_PARSE_ERROR', error: `PKCS#12 certificate parse error in "${relPath}": ${scrubSarifText(err?.message || err)}` };
      }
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
      incompleteIssues,
    };
  }

  // Text PEM vs raw Binary DER (.pem, .crt, .cer, .der, .csr)
  if (isDerPrivateKey(bytes)) {
    return makeSecurityRefusal(relPath, 'binary DER private key');
  }
  const textPreview = new TextDecoder('utf-8', { fatal: false }).decode(bytes);
  if (containsPrivateKeyPem(textPreview)) {
    return makeSecurityRefusal(relPath, 'PEM/PuTTY private key header');
  }
  const hasPemMarker = textPreview.includes('-----BEGIN ');

  try {
    const res = hasPemMarker
      ? await inspectPemBundle(textPreview, { nowDate })
      : await inspectDerBytes(bytes, ext === '.csr' ? 'CSR' : 'AUTO', { nowDate });
    if (!res.ok) {
      if (/private key/i.test(res.error || '')) {
        return makeSecurityRefusal(relPath, 'private key material');
      }
      return { ok: false, exitCode: 2, errorCode: 'PARSE_ERROR', error: `Failed to parse "${relPath}": ${scrubSarifText(res.error)}` };
    }
    const fmt = hasPemMarker ? 'PEM' : 'DER';
    const notices = res.warnings || [];
    const incompleteIssues = [];
    const pemTruncatedMsg = hasPemMarker
      ? notices.find((n) => n === `Stopped after ${MAX_PEM_BLOCKS} PEM blocks (safety ceiling).`)
      : null;
    if (pemTruncatedMsg) {
      incompleteIssues.push({
        file: relPath,
        reason: 'PEM_BUNDLE_TRUNCATED',
        message: `PEM bundle "${relPath}" exceeded ${MAX_PEM_BLOCKS}-block safety ceiling; remaining certificates were not inspected.`,
      });
    }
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
      notices,
      incompleteIssues,
    };
  } catch (err) {
    if (err?.code === 'PRIVATE_KEY_REFUSED') {
      return makeSecurityRefusal(relPath, hasPemMarker ? 'binary DER private key inside PEM block' : 'binary DER private key');
    }
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'PARSE_ERROR',
      error: `ASN.1 parse error in "${relPath}": ${scrubSarifText(err?.message || String(err))}`,
    };
  }
}

/**
 * Recursively scans a directory of PKI artifacts with strict private-key refusal & bounded ceilings.
 */
export async function scanFleetDirectory(rootDir, options = {}) {
  const nowDate = options.nowDate === undefined ? new Date() : options.nowDate;
  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    return {
      ok: false,
      exitCode: 2,
      errorCode: 'INVALID_CLOCK',
      error: 'Invalid evaluation clock timestamp.',
    };
  }
  if (!rootDir) {
    return { ok: false, exitCode: 2, errorCode: 'MISSING_DIR', error: 'Missing required dir path.' };
  }
  let stat;
  try {
    stat = fs.statSync(rootDir);
  } catch (err) {
    return { ok: false, exitCode: 2, errorCode: 'UNREADABLE_DIR', error: `Cannot access "${path.basename(rootDir)}": ${err?.code || 'stat error'}` };
  }
  if (!stat.isDirectory()) {
    return { ok: false, exitCode: 2, errorCode: 'NOT_A_DIRECTORY', error: `Path "${rootDir}" is not a directory.` };
  }

  const {
    files,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    maxFiles,
    realRoot,
    notices: discoveryNotices,
    incompleteIssues: discoveryIncomplete,
  } = collectCandidateFiles(rootDir, options);
  const fileResults = [];
  const artifacts = [];
  const notices = [...discoveryNotices];
  const incompleteIssues = [...(discoveryIncomplete || [])];

  if (truncatedByFiles) {
    notices.push(`Stopped discovery after max-files ceiling (${maxFiles} files).`);
  }

  for (const f of files) {
    let realTarget;
    try {
      realTarget = fs.realpathSync(f.absPath);
    } catch {
      const msg = `Skipped unreadable candidate "${f.relPath}".`;
      notices.push(msg);
      incompleteIssues.push({ file: f.relPath, reason: 'UNREADABLE_FILE', message: msg });
      continue;
    }
    if (!isWithinRealRoot(realRoot, realTarget)) {
      notices.push(`Skipped symlink escaping dir root: "${f.relPath}".`);
      continue;
    }
    const res = await scanSingleArtifactFile(realTarget, f.relPath, f.ext, f.size, { ...options, nowDate });
    if (!res.ok) {
      return res;
    }
    if (res.notices && res.notices.length > 0) {
      notices.push(...res.notices);
    }
    if (res.incompleteIssues && res.incompleteIssues.length > 0) {
      incompleteIssues.push(...res.incompleteIssues);
    }
    if (!res.skipped) {
      fileResults.push(res);
      artifacts.push(...res.items);
    }
  }

  return {
    ok: true,
    rootDir: path.resolve(rootDir),
    scannedFiles: fileResults.length,
    truncated,
    truncatedByFiles,
    truncatedByDepth,
    fileResults,
    artifacts,
    notices,
    incompleteIssues,
  };
}
