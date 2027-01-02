/**
 * Pure zero-dependency GitHub Action engine for RevClamp CertClave CI Gate.
 *
 * Security & Zero-Egress Invariants:
 * - Zero shell/bash invocation (100% pure Node.js 20 ESM).
 * - Immediately emits ::add-mask:: for INPUT_LICENSE-KEY, INPUT_LICENSE_KEY, REVCLAVE_LICENSE_KEY,
 *   CERTCLAVE_LICENSE_JSON, INPUT_GITHUB-TOKEN, INPUT_GITHUB_TOKEN, GITHUB_TOKEN, and contained license-file
 *   secrets BEFORE processing (JSON-aware masking avoids corrupting generic JSON fields).
 * - Actively scrubs secret values BEFORE HTML/Markdown escaping and BEFORE final UTF-8 truncation,
 *   guaranteeing GITHUB_STEP_SUMMARY <= 1,048,576 bytes (1 MiB) and PR comments <= 65,536 bytes (64 KiB).
 * - Zero outbound network calls by default (post-pr-comment defaults to false).
 * - Strict GITHUB_API_URL SSRF/private-IP/query/redirect blocking + bounded 1..10 page Link pagination.
 * - Strict lstatSync per-segment symlink & dangling-symlink containment + O_NOFOLLOW output writes.
 * - Fail-closed private-key refusal and pinned Ed25519 public key (zero env pubkey override).
 */
import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import {
  DEFAULT_MAX_FILES,
  HARD_MAX_FILES,
  scanFleetDirectory,
  scanSingleArtifactFile,
} from './fleet_scanner.mjs';
import {
  SC081_TARGETS,
  buildBaselineManifest,
  evaluateFleetGate,
} from './pin_drift_gate.mjs';
import {
  deepSanitizeStrings,
  formatJson,
  formatJunitXml,
  formatSarif,
  formatTerminal,
  scrubSarifText,
} from './ci_formatters.mjs';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  verifyOfflineLicense,
} from './license_engine.mjs';

export const ACTION_VERSION = '1.0.4';
export const FREE_EVAL_MAX_FILES = 10;
export const MAX_STEP_SUMMARY_BYTES = 1024 * 1024;
export const MAX_PR_COMMENT_BYTES = 65536;
export const PR_COMMENT_MARKER = '<!-- revclamp-certclave-ci-gate -->';
export const MAX_ANNOTATIONS = 10;
export const GITHUB_API_TIMEOUT_MS = 10000;
export const GITHUB_API_MAX_RETRIES = 3;
export const GITHUB_COMMENTS_MAX_PAGES = 10;
export const MAX_GITHUB_API_RESPONSE_BYTES = 2 * 1024 * 1024;

const ALLOWED_MODES = new Set(['auto', 'single', 'fleet-scan', 'pin-check', 'baseline']);
const SINGLE_FILE_FREE_EXTS = new Set(['.pem', '.crt', '.cer', '.der', '.csr']);
const KEYSTORE_EXTS = new Set(['.jks', '.p12', '.pfx']);
const SAFE_REPO_RE = /^(?!\.{1,2}\/)[A-Za-z0-9._-]+\/(?!\.{1,2}$)[A-Za-z0-9._-]+$/;
const SAFE_OUTPUT_KEY_RE = /^[a-z0-9_-]+$/;
const SIMPLE_OUTPUT_VAL_RE = /^[A-Za-z0-9_./:+=-]*$/;
const SENSITIVE_JSON_KEY_RE = /(?:token|secret|password|apikey|privatekey)/i;
const ACTIONABLE_NOTICE_RE =
  /password-encrypted SafeContents|unreadable|symlink|PEM blocks|max-files|maximum directory depth/i;

export function escapeWorkflowData(input) {
  return String(input ?? '')
    .replace(/[\u202A-\u202E\u2066-\u2069]/g, '')
    .replace(/%/g, '%25')
    .replace(/\r/g, '%0D')
    .replace(/\n/g, '%0A');
}

export function escapeWorkflowProperty(input) {
  return escapeWorkflowData(input)
    .replace(/:/g, '%3A')
    .replace(/,/g, '%2C');
}

/**
 * Escapes HTML special characters AND Markdown table/link/code delimiters so untrusted
 * certificate CNs, SANs, or filenames cannot trigger XSS or Markdown injection.
 */
export function escapeHtmlMarkdown(input) {
  const s = String(input ?? '');
  let cleaned = '';
  for (let i = 0; i < s.length; i += 1) {
    const code = s.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d || code === 0x2028 || code === 0x2029) {
      cleaned += ' ';
      continue;
    }
    if (
      (code >= 0x00 && code <= 0x1f) ||
      (code >= 0x7f && code <= 0x9f) ||
      (code >= 0x202a && code <= 0x202e) ||
      (code >= 0x2066 && code <= 0x2069)
    ) {
      continue;
    }
    if (code >= 0xd800 && code <= 0xdbff) {
      if (i + 1 < s.length) {
        const low = s.charCodeAt(i + 1);
        if (low >= 0xdc00 && low <= 0xdfff) {
          cleaned += s[i] + s[i + 1];
          i += 1;
          continue;
        }
      }
      continue;
    }
    if (code >= 0xdc00 && code <= 0xdfff) {
      continue;
    }
    cleaned += s[i];
  }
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

/**
 * Truncates text cleanly on a valid UTF-8 / UTF-16 codepoint boundary to fit <= maxBytes.
 */
export function truncateUtf8Bytes(text, maxBytes, noticeSuffix) {
  const raw = String(text ?? '');
  if (Buffer.byteLength(raw, 'utf8') <= maxBytes && raw.length <= maxBytes) {
    return raw;
  }
  const suffix = String(noticeSuffix || '\n\n_[Truncated to size limit]_\n');
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  const budget = Math.max(0, maxBytes - suffixBytes);
  if (budget === 0) {
    return suffix.slice(0, maxBytes);
  }
  let usedBytes = 0;
  let endIdx = 0;
  for (let i = 0; i < raw.length; ) {
    const cp = raw.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    const chBytes = cp <= 0x7f ? 1 : cp <= 0x7ff ? 2 : cp <= 0xffff ? 3 : 4;
    if (usedBytes + chBytes > budget || endIdx + step + suffix.length > maxBytes) {
      break;
    }
    usedBytes += chBytes;
    endIdx += step;
    i += step;
  }
  return raw.slice(0, endIdx) + suffix;
}

function getActionInput(env, name, defaultValue = '') {
  // Real GitHub Actions runner preserves hyphens in INPUT_* names (replacing only spaces with '_').
  const ghKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  const altKey = `INPUT_${name.replace(/[ -]/g, '_').toUpperCase()}`;
  const val = env[ghKey] !== undefined ? env[ghKey] : env[altKey];
  if (val === undefined || val === null) return defaultValue;
  const trimmed = String(val).trim();
  return trimmed === '' ? defaultValue : trimmed;
}

function parseBoolInput(val, defaultVal = false) {
  if (val === undefined || val === null || val === '') return defaultVal;
  const low = String(val).trim().toLowerCase();
  if (low === 'true' || low === '1' || low === 'yes') return true;
  if (low === 'false' || low === '0' || low === 'no') return false;
  return null;
}

function isWithinRealDir(realBase, realCandidate) {
  if (realCandidate === realBase) return true;
  const prefix = realBase.endsWith(path.sep) ? realBase : realBase + path.sep;
  return realCandidate.startsWith(prefix);
}

function tryRealPath(p) {
  if (!p) return null;
  try {
    return fs.realpathSync(p);
  } catch {
    return null;
  }
}

function collectAllowedRoots(cwd, env, includeTempRoots = true) {
  const roots = [];
  const addRoot = (candidate) => {
    const real = tryRealPath(candidate);
    if (real && !roots.includes(real)) {
      roots.push(real);
    }
  };
  if (env.GITHUB_WORKSPACE) {
    addRoot(env.GITHUB_WORKSPACE);
  } else {
    addRoot(cwd);
  }
  if (includeTempRoots) {
    if (env.RUNNER_TEMP) {
      addRoot(env.RUNNER_TEMP);
    } else if (!env.GITHUB_WORKSPACE) {
      addRoot(os.tmpdir());
    }
  }
  return roots;
}

function deriveSafeRelativeArtifactPath(targetReal, cwd, env) {
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  if (isWithinRealDir(realCwd, targetReal)) {
    const rel = path.relative(realCwd, targetReal).split(path.sep).join('/');
    if (rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel)) {
      return rel;
    }
  }
  const allowedRoots = collectAllowedRoots(cwd, env, true);
  for (const root of allowedRoots) {
    if (isWithinRealDir(root, targetReal)) {
      const rel = path.relative(root, targetReal).split(path.sep).join('/');
      if (rel && rel !== '..' && !rel.startsWith('../') && !path.isAbsolute(rel)) {
        return rel;
      }
    }
  }
  return path.basename(targetReal);
}

function walkSegmentsContainment(realBase, canonicalTarget, rawPath, { forbidSymlinks }) {
  const relFromBase = path.relative(realBase, canonicalTarget);
  if (relFromBase === '..' || relFromBase.startsWith('..' + path.sep) || path.isAbsolute(relFromBase)) {
    return { ok: false, error: `Path "${rawPath}" escapes allowed root directory.` };
  }
  const segments = relFromBase ? relFromBase.split(path.sep).filter(Boolean) : [];
  let cur = realBase;
  for (const seg of segments) {
    cur = path.join(cur, seg);
    let lst;
    try {
      lst = fs.lstatSync(cur);
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        break;
      }
      return { ok: false, error: `Cannot inspect path "${rawPath}": ${err?.code || err?.message}` };
    }
    if (lst.isSymbolicLink()) {
      if (forbidSymlinks) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      let realLinkTarget;
      try {
        realLinkTarget = fs.realpathSync(cur);
      } catch {
        return { ok: false, error: `Refusing dangling symbolic link "${rawPath}".` };
      }
      if (!isWithinRealDir(realBase, realLinkTarget)) {
        return { ok: false, error: `Symbolic link "${rawPath}" resolves outside allowed root directory.` };
      }
    }
  }
  return { ok: true, resolved: canonicalTarget };
}

/**
 * Resolves a read path strictly inside GITHUB_WORKSPACE (for relative paths) or
 * [GITHUB_WORKSPACE, RUNNER_TEMP, os.tmpdir()] (for absolute paths when allowTempRoots is true).
 * Uses lstatSync per-segment inspection so symlinked workspaces work cleanly while escaping symlinks fail closed.
 */
export function resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots = true } = {}) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    const segCheck = walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: false });
    if (!segCheck.ok) return segCheck;
    let realTarget;
    try {
      realTarget = fs.realpathSync(canonicalTarget);
    } catch (err) {
      return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
    }
    if (!isWithinRealDir(baseRoot, realTarget)) {
      return { ok: false, error: `Path "${rawPath}" resolves outside allowed root directory.` };
    }
    return { ok: true, resolved: realTarget };
  }

  const allowedRoots = collectAllowedRoots(cwd, env, allowTempRoots);
  let realTarget;
  try {
    realTarget = fs.realpathSync(rawPath);
  } catch (err) {
    return { ok: false, error: `Cannot access path "${rawPath}": ${err?.code || err?.message}` };
  }
  if (!allowedRoots.some((root) => isWithinRealDir(root, realTarget))) {
    return { ok: false, error: `Absolute path "${rawPath}" is outside allowed workspace/temp roots.` };
  }
  return { ok: true, resolved: realTarget };
}

/**
 * Resolves a write path strictly inside allowed roots and refuses ANY symlink segment (including dangling leaf symlinks).
 * Handles symlinked workspaces (such as macOS /var -> /private/var) cleanly via realpathSync on workspace & cwd.
 */
export function resolveSafeWritePath(rawPath, cwd, env) {
  if (!rawPath || rawPath.includes('\0')) {
    return { ok: false, error: 'Output path is empty or contains null bytes.' };
  }
  const realCwd = tryRealPath(cwd) || path.resolve(cwd);
  const realWorkspace = tryRealPath(env.GITHUB_WORKSPACE);

  if (!path.isAbsolute(rawPath)) {
    const baseRoot = realWorkspace || realCwd;
    const canonicalTarget = path.resolve(realCwd, rawPath);
    if (canonicalTarget === baseRoot) {
      return { ok: false, error: `Output path "${rawPath}" cannot overwrite workspace root.` };
    }
    return walkSegmentsContainment(baseRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
  }

  const allowedRoots = collectAllowedRoots(cwd, env, true);
  const absTarget = path.resolve(rawPath);
  // Find deepest existing ancestor to handle symlinked OS temp roots (/var -> /private/var)
  let anc = absTarget;
  let realAnc = null;
  for (let depth = 0; depth < 64; depth += 1) {
    try {
      const lst = fs.lstatSync(anc);
      if (anc === absTarget && lst.isSymbolicLink()) {
        return { ok: false, error: `Refusing to write through symbolic link "${rawPath}".` };
      }
      realAnc = fs.realpathSync(anc);
      break;
    } catch (err) {
      if (err && err.code === 'ENOENT') {
        const parent = path.dirname(anc);
        if (parent === anc) break;
        anc = parent;
        continue;
      }
      return { ok: false, error: `Cannot inspect output path "${rawPath}": ${err?.code || err?.message}` };
    }
  }
  if (!realAnc) {
    return { ok: false, error: `Cannot resolve ancestor for output path "${rawPath}".` };
  }
  const suffix = path.relative(anc, absTarget);
  const canonicalTarget = suffix ? path.join(realAnc, suffix) : realAnc;
  const matchingRoot = allowedRoots.find((root) => isWithinRealDir(root, realAnc));
  if (!matchingRoot) {
    return { ok: false, error: `Absolute output path "${rawPath}" is outside GITHUB_WORKSPACE and RUNNER_TEMP.` };
  }
  if (canonicalTarget === matchingRoot) {
    return { ok: false, error: `Output path "${rawPath}" cannot overwrite root directory.` };
  }
  return walkSegmentsContainment(matchingRoot, canonicalTarget, rawPath, { forbidSymlinks: true });
}

function readBoundedUtf8File(filePath, maxBytes, { refuseSymlink = false } = {}) {
  let fd = -1;
  try {
    if (refuseSymlink) {
      const lst = fs.lstatSync(filePath);
      if (lst.isSymbolicLink()) {
        throw new Error('Symbolic links are refused');
      }
    }
    const readFlags =
      fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0) | (fs.constants.O_NONBLOCK || 0);
    fd = fs.openSync(filePath, readFlags);
    const st = fs.fstatSync(fd);
    if (!st.isFile() || st.size === 0 || st.size > maxBytes) {
      throw new Error(`File must be a non-empty regular file <= ${maxBytes} bytes`);
    }
    const cap = Math.min(st.size, maxBytes) + 1;
    const buf = Buffer.alloc(cap);
    let totalRead = 0;
    const maxReads = cap + 16;
    for (let r = 0; r < maxReads && totalRead < cap; r += 1) {
      const n = fs.readSync(fd, buf, totalRead, cap - totalRead, null);
      if (n === 0) break;
      totalRead += n;
      if (totalRead > maxBytes) {
        throw new Error(`File grew beyond ${maxBytes} bytes during read`);
      }
    }
    if (totalRead === cap) {
      throw new Error(`File exceeds ${maxBytes} bytes limit`);
    }
    return buf.subarray(0, totalRead).toString('utf8');
  } finally {
    if (fd !== -1) {
      try {
        fs.closeSync(fd);
      } catch (closeErr) {
        void closeErr;
      }
    }
  }
}

function writeSafeOutputFile(filePath, content, scrub) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const flags =
    fs.constants.O_WRONLY |
    fs.constants.O_CREAT |
    fs.constants.O_TRUNC |
    (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags, 0o600);
  try {
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error('Target must be a regular file');
    }
    fs.writeFileSync(fd, scrub(content), 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Collects all raw secret strings for immediate ::add-mask:: emission and active scrubbing.
 * JSON-aware for `.lic` objects so generic lines like `"version": 1,` never corrupt SARIF/JSON logs.
 */
function buildSecretGuards(env, cwd) {
  const maskLines = [];
  const maskSeen = new Set();
  const scrubTokens = new Set();

  const emitMask = (token) => {
    if (typeof token !== 'string' || token.length < 4 || /[\x00-\x1f\x7f-\x9f\u2028\u2029]/.test(token)) return;
    if (!maskSeen.has(token)) {
      maskSeen.add(token);
      maskLines.push(`::add-mask::${token}`);
    }
  };

  const registerSecret = (raw) => {
    if (typeof raw !== 'string') return;
    const trimmed = raw.trim();
    if (!trimmed) return;
    scrubTokens.add(raw);
    scrubTokens.add(trimmed);

    // Structured JSON secret (e.g., pretty-printed or compact Ed25519 .lic JSON):
    // Mask full raw/compact JSON + signature + licenseId + sensitive fields ONLY (never generic JSON lines).
    let parsedObj = null;
    if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
      try {
        const candidate = JSON.parse(trimmed);
        if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
          parsedObj = candidate;
        }
      } catch {
        parsedObj = null;
      }
    }

    if (parsedObj) {
      const compact = JSON.stringify(parsedObj);
      scrubTokens.add(compact);
      emitMask(compact);
      if (!raw.includes('\n') && !raw.includes('\r')) {
        emitMask(trimmed);
      }
      if (typeof parsedObj.signature === 'string' && parsedObj.signature.length >= 4) {
        scrubTokens.add(parsedObj.signature);
        emitMask(parsedObj.signature);
      }
      if (typeof parsedObj.licenseId === 'string' && parsedObj.licenseId.length >= 4) {
        scrubTokens.add(parsedObj.licenseId);
        emitMask(parsedObj.licenseId);
      }
      for (const [k, v] of Object.entries(parsedObj)) {
        if (SENSITIVE_JSON_KEY_RE.test(k) && typeof v === 'string' && v.length >= 4) {
          scrubTokens.add(v);
          emitMask(v);
        }
      }
      return;
    }

    const lines = raw.split(/\r?\n/);
    for (const line of lines) {
      const t = line.trim();
      if (!t) continue;
      emitMask(t);
      if (t.length >= 8) {
        scrubTokens.add(t);
      }
    }
    if (!raw.includes('\n') && !raw.includes('\r')) {
      emitMask(trimmed);
    }
  };

  registerSecret(env['INPUT_LICENSE-KEY']);
  registerSecret(env.INPUT_LICENSE_KEY);
  registerSecret(env.REVCLAVE_LICENSE_KEY);
  registerSecret(env.CERTCLAVE_LICENSE_JSON);
  registerSecret(env['INPUT_GITHUB-TOKEN']);
  registerSecret(env.INPUT_GITHUB_TOKEN);
  registerSecret(env.GITHUB_TOKEN);

  // Enforce strict containment BEFORE reading license-file into secret guards!
  const licFileRaw = getActionInput(env, 'license-file', '') || String(env.CERTCLAVE_LICENSE_PATH || '').trim();
  if (licFileRaw) {
    const safeLic = resolveContainedReadPath(licFileRaw, cwd, env, { allowTempRoots: true });
    if (safeLic.ok) {
      try {
        const content = readBoundedUtf8File(safeLic.resolved, 65536, { refuseSymlink: true });
        registerSecret(content);
      } catch {
        // handled cleanly later during license resolution
      }
    }
  }

  const orderedScrub = [...scrubTokens].filter((t) => t.length >= 4).sort((a, b) => b.length - a.length);

  const scrub = (text) => {
    let out = String(text ?? '');
    for (const token of orderedScrub) {
      if (out.includes(token)) {
        out = out.split(token).join('[REDACTED]');
      }
    }
    return out;
  };

  return { maskLines, scrub };
}

/**
 * Formats GITHUB_OUTPUT lines with cryptographic random heredoc delimiters preventing newline injection.
 */
export function formatGithubOutputs(outputMap, scrub = (s) => String(s)) {
  const lines = [];
  for (const [key, rawVal] of Object.entries(outputMap)) {
    if (!SAFE_OUTPUT_KEY_RE.test(key)) {
      throw new Error(`Invalid GITHUB_OUTPUT key: ${key}`);
    }
    const val = scrub(String(rawVal ?? ''));
    if (SIMPLE_OUTPUT_VAL_RE.test(val) && !val.includes('\n') && !val.includes('\r')) {
      lines.push(`${key}=${val}`);
    } else {
      let delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      while (val.includes(delim)) {
        delim = `REVCLAVE_EOF_${crypto.randomBytes(16).toString('hex')}`;
      }
      lines.push(`${key}<<${delim}`);
      lines.push(val);
      lines.push(delim);
    }
  }
  return lines.join('\n') + '\n';
}

/**
 * Renders an HTML-escaped, Markdown-injection-safe report bounded by maxBytes.
 * Order of operations: scrub(raw) -> escapeHtmlMarkdown() -> scrub(full) -> truncateUtf8Bytes(maxBytes).
 */
export function buildSafeMarkdownReport(report, options = {}) {
  const maxBytes = options.maxBytes ?? MAX_STEP_SUMMARY_BYTES;
  const includeMarker = Boolean(options.includeMarker);
  const scrub = typeof options.scrub === 'function' ? options.scrub : (s) => String(s ?? '');
  const safeCell = (val) => escapeHtmlMarkdown(scrub(val));
  const tierLabel = safeCell(options.tier || 'free');
  const lines = [];

  if (includeMarker) {
    lines.push(PR_COMMENT_MARKER);
  }
  lines.push(`## RevClamp CertClave CI Gate: ${report.passed ? 'PASS' : 'FAIL'}`);
  lines.push('');
  lines.push(`- **Standard:** ${safeCell(report.standard)} (\`<= ${report.targetDays}d\`, ${safeCell(report.phase)})`);
  lines.push(`- **Lead-Time Floor:** \`>= ${report.minDays}d\` remaining`);
  lines.push(`- **Tier:** \`${tierLabel}\` | **Scanned:** ${report.scannedFiles} file(s), ${report.artifactCount} public cert/CSR object(s)`);
  lines.push(`- **Violations:** ${report.violations.length} | **Warnings:** ${report.warnings.length}`);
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
      `| <code>${safeCell(it.artifactId)}</code> | ${safeCell(it.format)} | ${safeCell(it.role)} | <code>${safeCell(it.subjectCn)}</code> | ${life} | ${rem} | <code>${safeCell(it.pin)}</code> | **${safeCell(it.status)}** |`
    );
  }

  if (report.violations.length > 0) {
    lines.push('');
    lines.push('### Policy & Pin-Drift Violations');
    for (const v of report.violations) {
      lines.push(
        `- **[${safeCell(v.ruleId)}]** <code>${safeCell(v.artifactId)}</code> (${safeCell(v.subjectCn)}): ${safeCell(v.message)}`
      );
    }
  }

  if (report.warnings.length > 0) {
    lines.push('');
    lines.push('### Warnings');
    for (const w of report.warnings) {
      lines.push(
        `- **[${safeCell(w.ruleId)}]** <code>${safeCell(w.artifactId)}</code> (${safeCell(w.subjectCn)}): ${safeCell(w.message)}`
      );
    }
  }

  if (report.notices && report.notices.length > 0) {
    lines.push('');
    lines.push('### Notices');
    for (const n of report.notices) {
      lines.push(`- ${safeCell(n)}`);
    }
  }

  lines.push('');
  const scrubbedMd = scrub(lines.join('\n'));
  return truncateUtf8Bytes(
    scrubbedMd,
    maxBytes,
    `\n\n_[CertClave report truncated to ${maxBytes} bytes limit]_\n`
  );
}

function parseIpv6ToHextets(rawIp) {
  let addr = String(rawIp || '').trim().toLowerCase();
  if (!addr || addr.includes('%')) return null;

  const lastColon = addr.lastIndexOf(':');
  if (addr.includes('.') && lastColon !== -1) {
    const ipv4Tail = addr.slice(lastColon + 1);
    if (net.isIP(ipv4Tail) !== 4) return null;
    const octets = ipv4Tail.split('.').map(Number);
    if (octets.length !== 4 || octets.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return null;
    const hi = (octets[0] << 8) | octets[1];
    const lo = (octets[2] << 8) | octets[3];
    addr = `${addr.slice(0, lastColon + 1)}${hi.toString(16)}:${lo.toString(16)}`;
  }

  const dblIdx = addr.indexOf('::');
  if (dblIdx !== -1 && addr.indexOf('::', dblIdx + 2) !== -1) return null;

  let groups;
  if (dblIdx !== -1) {
    const leftRaw = addr.slice(0, dblIdx);
    const rightRaw = addr.slice(dblIdx + 2);
    const left = leftRaw ? leftRaw.split(':') : [];
    const right = rightRaw ? rightRaw.split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill('0'), ...right];
  } else {
    groups = addr.split(':');
    if (groups.length !== 8) return null;
  }

  const out = new Uint16Array(8);
  for (let i = 0; i < 8; i += 1) {
    if (!/^[0-9a-f]{1,4}$/.test(groups[i])) return null;
    out[i] = parseInt(groups[i], 16);
  }
  return out;
}

function isForbiddenApiHost(hostname) {
  const h = String(hostname || '').replace(/^\[|\]$/g, '').toLowerCase().replace(/\.$/, '');
  if (!h) return true;
  if (h === 'localhost' || h.endsWith('.localhost') || h.endsWith('.local') || h.endsWith('.internal')) {
    return true;
  }
  const ipVer = net.isIP(h);
  if (ipVer === 4) {
    const parts = h.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    return false;
  }
  if (ipVer === 6 || h.includes(':')) {
    const hextets = parseIpv6ToHextets(h);
    if (!hextets) return true;
    if ((hextets[0] & 0xe000) !== 0x2000) return true;
    if (hextets[0] === 0x2002) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0db8) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0000) return true;
    if (hextets[0] === 0x2001 && hextets[1] === 0x0002 && hextets[2] === 0x0000) return true;
    if (hextets[0] === 0x3fff && (hextets[1] & 0xf000) === 0x0000) return true;
    return false;
  }
  return false;
}

export function validateGithubApiUrl(rawUrl) {
  const rawStr = String(rawUrl || 'https://api.github.com').trim();
  if (/(?:^|[\\/])(?:\.\.|%2e%2e|%2e\.|\.%2e)(?:$|[\\/?#])/i.test(rawStr) || /%2e%2e/i.test(rawStr)) {
    return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
  }
  let u;
  try {
    u = new URL(rawStr);
  } catch {
    return { ok: false, reason: 'Invalid GITHUB_API_URL format' };
  }
  if (u.protocol !== 'https:') {
    return { ok: false, reason: 'GITHUB_API_URL must use https://' };
  }
  if (u.username || u.password) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain credentials' };
  }
  if (u.search || u.hash) {
    return { ok: false, reason: 'GITHUB_API_URL must not contain query parameters or fragments' };
  }
  const rawSegs = u.pathname.split('/');
  for (const seg of rawSegs) {
    let dec = seg;
    try {
      dec = decodeURIComponent(seg);
    } catch {
      return { ok: false, reason: 'GITHUB_API_URL contains invalid percent-encoding' };
    }
    if (seg === '..' || dec === '..' || dec.includes('/')) {
      return { ok: false, reason: 'GITHUB_API_URL contains disallowed path traversal segments' };
    }
  }
  if (isForbiddenApiHost(u.hostname)) {
    return { ok: false, reason: 'GITHUB_API_URL targets a forbidden loopback, private, or link-local host' };
  }
  const basePath = u.pathname.replace(/\/+$/, '');
  return {
    ok: true,
    origin: u.origin,
    basePath,
    base: `${u.origin}${basePath}`,
  };
}

function parseNextLinkUrl(linkHeader, expectedOrigin, expectedPathname) {
  if (!linkHeader || typeof linkHeader !== 'string') return null;
  const parts = linkHeader.split(',');
  for (const part of parts) {
    const m = part.match(/<([^>]+)>\s*;\s*rel=["']?next["']?/i);
    if (!m) continue;
    let nextUrl;
    try {
      nextUrl = new URL(m[1].trim());
    } catch {
      return null;
    }
    if (
      nextUrl.protocol === 'https:' &&
      nextUrl.origin === expectedOrigin &&
      nextUrl.pathname === expectedPathname &&
      !nextUrl.username &&
      !nextUrl.password
    ) {
      return nextUrl.toString();
    }
    return null;
  }
  return null;
}

function resolvePullRequestNumber(env) {
  if (env.GITHUB_EVENT_PATH) {
    try {
      const ev = JSON.parse(readBoundedUtf8File(env.GITHUB_EVENT_PATH, 5 * 1024 * 1024, { refuseSymlink: true }));
      const num = Number(ev?.pull_request?.number ?? ev?.issue?.number ?? ev?.number);
      if (Number.isInteger(num) && num > 0) return num;
    } catch {
      // fallback to GITHUB_REF
    }
  }
  const refMatch = String(env.GITHUB_REF || '').match(/^refs\/pull\/(\d+)\//);
  if (refMatch) {
    return Number(refMatch[1]);
  }
  return null;
}

async function cancelResponseBody(resp) {
  if (typeof resp?.body?.cancel === 'function') {
    try {
      await resp.body.cancel();
    } catch (cancelErr) {
      void cancelErr;
    }
  }
}

async function readBoundedResponseJson(resp, maxBytes = MAX_GITHUB_API_RESPONSE_BYTES) {
  const contentLengthRaw = resp?.headers?.get?.('content-length');
  if (contentLengthRaw !== undefined && contentLengthRaw !== null && contentLengthRaw !== '') {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      await cancelResponseBody(resp);
      throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
        code: 'RESPONSE_TOO_LARGE',
      });
    }
  }

  if (typeof resp?.body?.getReader === 'function') {
    const reader = resp.body.getReader();
    const chunks = [];
    let totalBytes = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        const chunk = value instanceof Uint8Array ? value : Buffer.from(value);
        totalBytes += chunk.byteLength;
        if (totalBytes > maxBytes) {
          await reader.cancel().catch(() => {});
          throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
            code: 'RESPONSE_TOO_LARGE',
          });
        }
        chunks.push(chunk);
      }
      const raw = Buffer.concat(chunks, totalBytes).toString('utf8');
      return JSON.parse(raw);
    } finally {
      reader.releaseLock?.();
    }
  }

  if (typeof resp?.text === 'function') {
    const raw = await resp.text();
    if (Buffer.byteLength(raw, 'utf8') > maxBytes) {
      throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
        code: 'RESPONSE_TOO_LARGE',
      });
    }
    return JSON.parse(raw);
  }

  const parsed = await resp.json();
  if (Buffer.byteLength(JSON.stringify(parsed ?? null), 'utf8') > maxBytes) {
    throw Object.assign(new Error(`GitHub API response exceeded ${maxBytes} bytes limit`), {
      code: 'RESPONSE_TOO_LARGE',
    });
  }
  return parsed;
}

async function boundedGithubFetch(fetchImpl, url, init) {
  let lastErr = 'GitHub API request failed';
  for (let attempt = 1; attempt <= GITHUB_API_MAX_RETRIES; attempt += 1) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), GITHUB_API_TIMEOUT_MS);
    timer.unref?.();
    try {
      const resp = await fetchImpl(url, { ...init, redirect: 'error', signal: controller.signal });
      if (resp?.type === 'opaqueredirect') {
        await cancelResponseBody(resp);
        return { ok: false, status: 0, error: 'GitHub API redirect blocked' };
      }
      if (resp.status >= 200 && resp.status < 300) {
        return { ok: true, response: resp };
      }
      if (resp.status >= 400 && resp.status < 500 && resp.status !== 429) {
        await cancelResponseBody(resp);
        return { ok: false, status: resp.status, error: `GitHub API returned HTTP ${resp.status}` };
      }
      await cancelResponseBody(resp);
      lastErr = `GitHub API transient HTTP ${resp.status}`;
    } catch (err) {
      lastErr = err?.name === 'AbortError' ? `GitHub API timed out (${GITHUB_API_TIMEOUT_MS}ms)` : String(err?.message || err);
    } finally {
      clearTimeout(timer);
    }
  }
  return { ok: false, status: 0, error: lastErr };
}

async function upsertPrComment({ env, token, body, fetchImpl }) {
  const repo = String(env.GITHUB_REPOSITORY || '').trim();
  const [ownerSeg, repoSeg] = repo.split('/');
  if (
    !SAFE_REPO_RE.test(repo) ||
    ownerSeg === '.' ||
    ownerSeg === '..' ||
    repoSeg === '.' ||
    repoSeg === '..'
  ) {
    return { ok: false, skipped: true, reason: 'Invalid or missing GITHUB_REPOSITORY' };
  }
  const prNumber = resolvePullRequestNumber(env);
  if (!prNumber) {
    return { ok: false, skipped: true, reason: 'No pull request number found in GITHUB_EVENT_PATH or GITHUB_REF' };
  }
  const apiCheck = validateGithubApiUrl(env.GITHUB_API_URL || 'https://api.github.com');
  if (!apiCheck.ok) {
    return { ok: false, skipped: false, reason: apiCheck.reason };
  }

  const headers = {
    Authorization: `Bearer ${token}`,
    Accept: 'application/vnd.github+json',
    'Content-Type': 'application/json',
    'X-GitHub-Api-Version': '2022-11-28',
    'User-Agent': `revclamp-certclave-github-action/${ACTION_VERSION}`,
  };

  const commentsPath = `${apiCheck.basePath}/repos/${repo}/issues/${prNumber}/comments`;
  let nextUrl = `${apiCheck.origin}${commentsPath}?per_page=100`;
  let existing = null;

  for (let page = 1; page <= GITHUB_COMMENTS_MAX_PAGES && nextUrl; page += 1) {
    const listRes = await boundedGithubFetch(fetchImpl, nextUrl, { method: 'GET', headers });
    if (!listRes.ok) {
      return { ok: false, skipped: false, reason: listRes.error };
    }
    let comments;
    try {
      comments = await readBoundedResponseJson(listRes.response, MAX_GITHUB_API_RESPONSE_BYTES);
    } catch (err) {
      if (err?.code === 'RESPONSE_TOO_LARGE') {
        return { ok: false, skipped: false, reason: err.message };
      }
      return { ok: false, skipped: false, reason: 'GitHub API returned non-JSON comment list response' };
    }
    if (Array.isArray(comments)) {
      const found = comments.find(
        (c) =>
          typeof c?.body === 'string' &&
          c.body.includes(PR_COMMENT_MARKER) &&
          Number.isInteger(c?.id) &&
          c.id > 0
      );
      if (found) {
        existing = found;
        break;
      }
    }
    const linkHeader = listRes.response.headers?.get?.('link') || '';
    nextUrl = parseNextLinkUrl(linkHeader, apiCheck.origin, commentsPath);
  }

  const upsertUrl = existing
    ? `${apiCheck.base}/repos/${repo}/issues/comments/${existing.id}`
    : `${apiCheck.origin}${commentsPath}`;
  const upsertMethod = existing ? 'PATCH' : 'POST';

  const writeRes = await boundedGithubFetch(fetchImpl, upsertUrl, {
    method: upsertMethod,
    headers,
    body: JSON.stringify({ body }),
  });
  if (!writeRes.ok) {
    return { ok: false, skipped: false, reason: writeRes.error };
  }
  await cancelResponseBody(writeRes.response);
  return { ok: true, updated: Boolean(existing), prNumber };
}

/**
 * Executes the GitHub Action end-to-end with pure injected I/O for deterministic testing.
 */
export async function runGitHubAction(io = {}) {
  const env = io.env || process.env;
  const cwd = io.cwd || process.cwd();
  const nowDate = io.nowDate === undefined ? new Date() : io.nowDate;
  const fetchImpl = io.fetchImpl || globalThis.fetch;

  // Step 0: Mask secrets BEFORE any processing or logging
  const { maskLines, scrub } = buildSecretGuards(env, cwd);
  const logOut = [];
  const logErr = [];
  const pushOut = (line) => logOut.push(scrub(scrubSarifText(line)));
  const pushErr = (line) => logErr.push(scrub(scrubSarifText(line)));

  const finalize = (exitCode, outputs = {}, extra = {}) => {
    const cleanOutputs = {};
    for (const [k, v] of Object.entries(outputs)) {
      cleanOutputs[k] = scrub(scrubSarifText(String(v ?? '')));
    }
    if (env.GITHUB_OUTPUT) {
      let outFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_OUTPUT), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0);
        outFd = fs.openSync(env.GITHUB_OUTPUT, appendFlags, 0o600);
        if (!fs.fstatSync(outFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(outFd, formatGithubOutputs(cleanOutputs, scrub), 'utf8');
      } catch (err) {
        pushErr(`::error::${escapeWorkflowData(`Failed to write GITHUB_OUTPUT: ${err?.message || err}`)}`);
        exitCode = 2;
      } finally {
        if (outFd !== -1) {
          try {
            fs.closeSync(outFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
    const allStdout = [...maskLines, ...logOut];
    return {
      exitCode,
      stdout: allStdout.length > 0 ? allStdout.join('\n') + '\n' : '',
      stderr: logErr.length > 0 ? logErr.join('\n') + '\n' : '',
      outputs: cleanOutputs,
      ...extra,
    };
  };

  if (!(nowDate instanceof Date) || !Number.isFinite(nowDate.getTime())) {
    pushErr('::error::Invalid evaluation clock timestamp.');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Parse and validate action inputs
  const rawPath = getActionInput(env, 'path', '');
  const rawMode = getActionInput(env, 'mode', 'auto').toLowerCase();
  const glob = getActionInput(env, 'glob', '');
  const manifestInput = getActionInput(env, 'manifest', '');
  const strictManifest = parseBoolInput(getActionInput(env, 'strict-manifest', 'false'), false);
  const targetStr = getActionInput(env, 'target', '100');
  const minDaysStr = getActionInput(env, 'min-days', '14');
  const maxFilesRaw = getActionInput(env, 'max-files', '');
  const maxFilesExplicit = maxFilesRaw !== '';
  const sarifOutRaw = getActionInput(env, 'sarif-file', '');
  const junitOutRaw = getActionInput(env, 'junit-file', '');
  const jsonOutRaw = getActionInput(env, 'json-file', '');
  const baselineOutRaw = getActionInput(env, 'baseline-out', '');
  const writeSummary = parseBoolInput(getActionInput(env, 'write-summary', 'true'), true);
  const failOnViolation = parseBoolInput(getActionInput(env, 'fail-on-violation', 'true'), true);
  const postPrComment = parseBoolInput(getActionInput(env, 'post-pr-comment', 'false'), false);
  const githubToken = getActionInput(env, 'github-token', '');

  if (!rawPath) {
    pushErr('::error::Missing required input "path".');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!ALLOWED_MODES.has(rawMode)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid input mode "${rawMode}". Expected auto, single, fleet-scan, pin-check, or baseline.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (strictManifest === null || writeSummary === null || failOnViolation === null || postPrComment === null) {
    pushErr('::error::Invalid boolean input value (expected true or false).');
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  if (!/^(?:200|100|47)$/.test(targetStr)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid target "${targetStr}". Expected 200, 100, or 47.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const targetDays = Number(targetStr);
  if (!Object.prototype.hasOwnProperty.call(SC081_TARGETS, targetDays)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid target "${targetStr}". Expected 200, 100, or 47.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  if (!/^\d+$/.test(minDaysStr)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid min-days "${minDaysStr}". Expected integer 0..365.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const minDays = Number(minDaysStr);
  if (!Number.isInteger(minDays) || minDays < 0 || minDays > 365) {
    pushErr(`::error::${escapeWorkflowData(`Invalid min-days "${minDaysStr}". Expected integer 0..365.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Resolve optional offline Ed25519 license (Team or Enterprise; NEVER accepts env pubkey override)
  const licenseInline =
    getActionInput(env, 'license-key', '') ||
    String(env.REVCLAVE_LICENSE_KEY || '').trim() ||
    String(env.CERTCLAVE_LICENSE_JSON || '').trim();
  const licenseFile = getActionInput(env, 'license-file', '') || String(env.CERTCLAVE_LICENSE_PATH || '').trim();
  const pubKey = io.publicKey || undefined;

  let proLicense = null;
  if (licenseFile || licenseInline) {
    let check;
    if (licenseFile) {
      const safeLic = resolveContainedReadPath(licenseFile, cwd, env, { allowTempRoots: true });
      if (!safeLic.ok) {
        pushErr(`::error::${escapeWorkflowData(`License file path rejected: ${safeLic.error}`)}`);
        return finalize(2, { passed: 'false', 'exit-code': '2' });
      }
      check = loadAndVerifyLicenseFile(safeLic.resolved, { nowDate, publicKey: pubKey });
    } else {
      check = verifyOfflineLicense(licenseInline, { nowDate, publicKey: pubKey });
    }
    if (!check.valid) {
      pushErr(`::error::${escapeWorkflowData(`Pro license verification failed (${check.status}): ${check.error}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2' });
    }
    proLicense = check;
    if (check.warning) {
      pushOut(`::warning::${escapeWorkflowData(check.warning)}`);
    }
  }

  // Resolve max-files default cleanly AFTER license resolution (10 in Free eval, 1000 in Pro)
  if (maxFilesExplicit && !/^\d+$/.test(maxFilesRaw)) {
    pushErr(`::error::${escapeWorkflowData(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const maxFiles = maxFilesExplicit ? Number(maxFilesRaw) : proLicense ? DEFAULT_MAX_FILES : FREE_EVAL_MAX_FILES;
  if (!Number.isInteger(maxFiles) || maxFiles < 1 || maxFiles > HARD_MAX_FILES) {
    pushErr(`::error::${escapeWorkflowData(`Invalid max-files "${maxFilesRaw}". Expected integer 1..${HARD_MAX_FILES}.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  // Inspect target path with strict containment
  const safeTarget = resolveContainedReadPath(rawPath, cwd, env, { allowTempRoots: true });
  if (!safeTarget.ok) {
    pushErr(`::error::${escapeWorkflowData(safeTarget.error)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }
  const targetReal = safeTarget.resolved;
  let targetStat;
  try {
    targetStat = fs.statSync(targetReal);
  } catch (err) {
    pushErr(`::error::${escapeWorkflowData(`Cannot access path "${rawPath}": ${err?.code || err?.message}`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2' });
  }

  let resolvedMode = rawMode;
  if (resolvedMode === 'auto') {
    if (manifestInput) resolvedMode = 'pin-check';
    else if (targetStat.isFile()) resolvedMode = 'single';
    else resolvedMode = 'fleet-scan';
  }

  const isSingleFile = targetStat.isFile();
  const singleExt = isSingleFile ? path.extname(targetReal).toLowerCase() : '';
  const activeTier = proLicense
    ? proLicense.claims.plan
    : isSingleFile && SINGLE_FILE_FREE_EXTS.has(singleExt) && resolvedMode === 'single'
      ? 'free'
      : 'demo-eval';

  if (resolvedMode === 'single' && targetStat.isDirectory()) {
    pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is a directory, not a single file. Use mode "fleet-scan", "pin-check", or "auto".`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  if (!proLicense) {
    if (resolvedMode === 'baseline' && baselineOutRaw) {
      pushErr('::error::Writing baseline manifests (baseline-out) requires a Pro Team/Enterprise offline license.');
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (!isSingleFile && maxFilesExplicit && maxFiles > FREE_EVAL_MAX_FILES) {
      pushErr(
        `::error::${escapeWorkflowData(`Free evaluation fleet mode is capped at <= ${FREE_EVAL_MAX_FILES} files (max-files ${maxFiles} rejected). Supply REVCLAVE_LICENSE_KEY or license-file for Pro fleets.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }

  // Scan single file or directory
  let scan;
  if (isSingleFile) {
    if (resolvedMode === 'fleet-scan') {
      pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is a file, not a directory. Use mode "single" or "auto".`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (!SINGLE_FILE_FREE_EXTS.has(singleExt) && !KEYSTORE_EXTS.has(singleExt)) {
      pushErr(`::error::${escapeWorkflowData(`Unsupported file extension "${singleExt || '(none)'}" for "${rawPath}".`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    const relPath = deriveSafeRelativeArtifactPath(targetReal, cwd, env);
    const singleRes = await scanSingleArtifactFile(targetReal, relPath, singleExt, targetStat.size, { nowDate });
    if (!singleRes.ok) {
      pushErr(`::error::${escapeWorkflowData(singleRes.error)}`);
      return finalize(singleRes.exitCode || 2, { passed: 'false', 'exit-code': String(singleRes.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    scan = {
      ok: true,
      rootDir: path.dirname(targetReal),
      scannedFiles: singleRes.skipped ? 0 : 1,
      truncated: false,
      fileResults: singleRes.skipped ? [] : [singleRes],
      artifacts: singleRes.skipped ? [] : singleRes.items,
      notices: singleRes.notices || [],
      incompleteIssues: singleRes.incompleteIssues || [],
    };
  } else if (targetStat.isDirectory()) {
    const tierCap = proLicense ? VALID_PLANS[proLicense.claims.plan].maxFiles : FREE_EVAL_MAX_FILES;
    const effectiveMaxFiles = Math.min(maxFiles, tierCap);
    scan = await scanFleetDirectory(targetReal, {
      glob,
      maxFiles: effectiveMaxFiles,
      nowDate,
    });
    if (!scan.ok) {
      pushErr(`::error::${escapeWorkflowData(scan.error)}`);
      return finalize(scan.exitCode || 2, { passed: 'false', 'exit-code': String(scan.exitCode || 2), mode: resolvedMode, tier: activeTier });
    }
    if (scan.truncatedByDepth) {
      pushErr(
        `::error::${escapeWorkflowData('Directory exceeds maximum safe scan depth (32); refusing incomplete certificate fleet scan.')}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (!proLicense && (scan.truncatedByFiles || scan.scannedFiles > FREE_EVAL_MAX_FILES)) {
      pushErr(
        `::error::${escapeWorkflowData(`Free evaluation mode is capped at <= ${FREE_EVAL_MAX_FILES} certificate files (directory exceeds cap). Upgrade at https://certclave-cli.revclamp.com/#pricing for up to 5,000 files.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    if (proLicense && scan.truncatedByFiles && !(maxFilesExplicit && maxFiles < tierCap)) {
      const hint =
        effectiveMaxFiles < tierCap
          ? `increase max-files up to ${tierCap}, narrow path/glob, or pass an explicit partial max-files < ${tierCap}`
          : `narrow path/glob or pass an explicit partial max-files < ${tierCap}`;
      pushErr(
        `::error::${escapeWorkflowData(`Pro ${proLicense.claims.plan} scan hit ${effectiveMaxFiles}-file cap (tier limit ${tierCap}); refusing incomplete certificate fleet scan. ${hint}.`)}`
      );
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  } else {
    pushErr(`::error::${escapeWorkflowData(`Path "${rawPath}" is neither a regular file nor a directory.`)}`);
    return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
  }

  // Fail closed when zero parseable certificates or keystores were found.
  if (scan.scannedFiles === 0 || !Array.isArray(scan.artifacts) || scan.artifacts.length === 0) {
    if (Array.isArray(scan.notices) && scan.notices.length > 0) {
      for (const notice of scan.notices.slice(0, MAX_ANNOTATIONS)) {
        pushOut(`::warning title=CertClave ScanNotice::${escapeWorkflowData(scrub(notice))}`);
      }
    }
    pushErr(
      `::error::${escapeWorkflowData(`Zero parseable certificate or keystore artifacts found for "${rawPath}" (empty directory, unmatched glob, encrypted PKCS#12 SafeContents without -certpbe NONE, or 0-byte/skipped file). Refusing vacuous pass.`)}`
    );
    return finalize(2, {
      passed: 'false',
      'exit-code': '2',
      mode: resolvedMode,
      tier: activeTier,
      'scanned-files': String(scan.scannedFiles),
      'artifact-count': '0',
    });
  }

  // Baseline generation mode
  if (resolvedMode === 'baseline') {
    const rawManifest = buildBaselineManifest(scan, { nowDate });
    const manifest = deepSanitizeStrings(rawManifest, (val) => scrub(scrubSarifText(val)));
    const serialized = JSON.stringify(manifest, null, 2) + '\n';
    if (baselineOutRaw) {
      const safeOut = resolveSafeWritePath(baselineOutRaw, cwd, env);
      if (!safeOut.ok) {
        pushErr(`::error::${escapeWorkflowData(safeOut.error)}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
      }
      try {
        writeSafeOutputFile(safeOut.resolved, serialized, scrub);
      } catch (err) {
        pushErr(`::error::${escapeWorkflowData(`Failed to write baseline "${baselineOutRaw}": ${err?.code || err?.message}`)}`);
        return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
      }
      const safeBaselineOutLog = String(baselineOutRaw ?? '')
        .replace(/[\r\n\u2028\u2029\x00-\x1f\x7f-\x9f]+/g, ' ')
        .trim();
      pushOut(`Wrote SPKI pin baseline (${manifest.entryCount} entries) to ${safeBaselineOutLog}`);
    } else {
      pushOut(serialized.trimEnd());
    }
    return finalize(0, {
      passed: 'true',
      'exit-code': '0',
      mode: resolvedMode,
      tier: activeTier,
      'scanned-files': String(scan.scannedFiles),
      'artifact-count': String(manifest.entryCount),
      'violation-count': '0',
      'warning-count': '0',
      'primary-pin': manifest.pins[0]?.pin || '',
    });
  }

  // Load SPKI manifest if pin-check mode
  let manifestObj = null;
  if (resolvedMode === 'pin-check') {
    if (!manifestInput) {
      pushErr('::error::Mode "pin-check" requires input "manifest".');
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    const safeMan = resolveContainedReadPath(manifestInput, cwd, env, { allowTempRoots: true });
    if (!safeMan.ok) {
      pushErr(`::error::${escapeWorkflowData(`Failed to load manifest "${manifestInput}": ${safeMan.error}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      const rawManifest = readBoundedUtf8File(safeMan.resolved, 5 * 1024 * 1024, { refuseSymlink: true });
      manifestObj = JSON.parse(rawManifest);
      if (!manifestObj || typeof manifestObj !== 'object' || Array.isArray(manifestObj) || !Array.isArray(manifestObj.pins)) {
        throw new Error('Manifest must contain a "pins" array');
      }
      const seenManifestIds = new Set();
      for (let i = 0; i < manifestObj.pins.length; i += 1) {
        const entry = manifestObj.pins[i];
        if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
          throw new Error(`Manifest pins[${i}] must be a JSON object`);
        }
        const entryId = typeof entry.id === 'string' ? entry.id.trim() : '';
        const rawB64 = typeof entry.spkiSha256Base64 === 'string' ? entry.spkiSha256Base64.trim() : '';
        const rawPinField = typeof entry.pin === 'string' ? entry.pin.trim() : '';
        const normalizedFromPin = rawPinField.replace(/^sha256\/+/, '').trim();
        const entryPin = rawB64 || normalizedFromPin;
        if (!entryId || !entryPin || (rawPinField && !normalizedFromPin) || /[\s\x00-\x1f\x7f]/.test(entryPin)) {
          throw new Error(`Manifest pins[${i}] must define non-empty string "id" and valid "spkiSha256Base64" or "pin"`);
        }
        if (rawB64 && normalizedFromPin && rawB64 !== normalizedFromPin) {
          throw new Error(`Manifest pins[${i}] ("${entryId}") has disagreeing "spkiSha256Base64" and "pin" digests`);
        }
        if (seenManifestIds.has(entryId)) {
          throw new Error(`Manifest contains duplicate pin id "${entryId}"`);
        }
        seenManifestIds.add(entryId);
      }
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to load manifest "${manifestInput}": ${err?.message || err}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }

  // Evaluate policy & SPKI pin-drift gate
  const report = evaluateFleetGate(scan, {
    targetDays,
    minDays,
    nowDate,
    manifest: manifestObj,
    strictManifest,
  });
  report.licenseBanner = proLicense
    ? `${proLicense.claims.plan.toUpperCase()} (${proLicense.claims.org}, ${proLicense.claims.seats} seats)`
    : activeTier === 'free'
      ? 'Free Core (Single-File Inspect & SC-081v3 Gate)'
      : `Free Eval (<= ${FREE_EVAL_MAX_FILES} files; optional offline Ed25519 .lic unlocks up to 5,000 files air-gapped)`;

  const safeReport = deepSanitizeStrings(report, (val) => scrub(scrubSarifText(val)));

  pushOut(formatTerminal(safeReport).trimEnd());

  // Emit bounded, escaped GitHub Actions annotations (<= 10)
  let emittedAnnotations = 0;
  for (const v of safeReport.violations) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const fileProp = escapeWorkflowProperty(scrub(v.file || v.artifactId));
    const titleProp = escapeWorkflowProperty(`CertClave ${v.ruleId}`);
    const msg = escapeWorkflowData(scrub(`[${v.artifactId}] (${v.subjectCn}): ${v.message}`));
    pushOut(`::error file=${fileProp},title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }
  for (const w of safeReport.warnings) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    const fileProp = escapeWorkflowProperty(scrub(w.file || w.artifactId));
    const titleProp = escapeWorkflowProperty(`CertClave ${w.ruleId}`);
    const msg = escapeWorkflowData(scrub(`[${w.artifactId}] (${w.subjectCn}): ${w.message}`));
    pushOut(`::warning file=${fileProp},title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }
  for (const notice of safeReport.notices || []) {
    if (emittedAnnotations >= MAX_ANNOTATIONS) break;
    if (!ACTIONABLE_NOTICE_RE.test(notice)) continue;
    const titleProp = escapeWorkflowProperty('CertClave ScanNotice');
    const msg = escapeWorkflowData(scrub(notice));
    pushOut(`::warning title=${titleProp}::${msg}`);
    emittedAnnotations += 1;
  }

  // Optional artifact file exports (SARIF v2.1.0, JUnit XML 1.0, JSON) - all wrapped in try/catch + O_NOFOLLOW
  const writtenFiles = { sarif: '', junit: '', json: '' };
  if (sarifOutRaw) {
    const p = resolveSafeWritePath(sarifOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatSarif(safeReport, ACTION_VERSION), (t) => scrub(scrubSarifText(t)));
      writtenFiles.sarif = sarifOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write SARIF file "${sarifOutRaw}": ${err?.code || err?.message}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }
  if (junitOutRaw) {
    const p = resolveSafeWritePath(junitOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatJunitXml(safeReport), scrub);
      writtenFiles.junit = junitOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JUnit file "${junitOutRaw}": ${err?.code || err?.message}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }
  if (jsonOutRaw) {
    const p = resolveSafeWritePath(jsonOutRaw, cwd, env);
    if (!p.ok) {
      pushErr(`::error::${escapeWorkflowData(p.error)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    try {
      writeSafeOutputFile(p.resolved, formatJson(safeReport), scrub);
      writtenFiles.json = jsonOutRaw;
    } catch (err) {
      pushErr(`::error::${escapeWorkflowData(`Failed to write JSON file "${jsonOutRaw}": ${err?.code || err?.message}`)}`);
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
  }

  // Write HTML-escaped, scrubbed, 1 MiB-capped GITHUB_STEP_SUMMARY (scrub runs BEFORE escape & truncate!)
  let summaryMarkdown = '';
  if (writeSummary) {
    summaryMarkdown = buildSafeMarkdownReport(safeReport, {
      maxBytes: MAX_STEP_SUMMARY_BYTES,
      includeMarker: false,
      tier: activeTier,
      scrub,
    });
    if (env.GITHUB_STEP_SUMMARY) {
      let sumFd = -1;
      try {
        fs.mkdirSync(path.dirname(env.GITHUB_STEP_SUMMARY), { recursive: true });
        const appendFlags =
          fs.constants.O_WRONLY |
          fs.constants.O_APPEND |
          fs.constants.O_CREAT |
          (fs.constants.O_NOFOLLOW || 0);
        sumFd = fs.openSync(env.GITHUB_STEP_SUMMARY, appendFlags, 0o600);
        if (!fs.fstatSync(sumFd).isFile()) {
          throw new Error('Target must be a regular file');
        }
        fs.writeFileSync(sumFd, summaryMarkdown, 'utf8');
      } catch (err) {
        pushOut(`::warning::${escapeWorkflowData(`Could not write GITHUB_STEP_SUMMARY: ${err?.message || err}`)}`);
      } finally {
        if (sumFd !== -1) {
          try {
            fs.closeSync(sumFd);
          } catch (closeErr) {
            void closeErr;
          }
        }
      }
    }
  }

  // Optional PR Comment (strictly opt-in; default post-pr-comment=false performs ZERO network calls)
  let prCommentBody = null;
  if (postPrComment) {
    if (!githubToken) {
      pushErr('::error::Input "post-pr-comment" is true, but "github-token" was not provided.');
      return finalize(2, { passed: 'false', 'exit-code': '2', mode: resolvedMode, tier: activeTier });
    }
    prCommentBody = buildSafeMarkdownReport(safeReport, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: activeTier,
      scrub,
    });
    const prRes = await upsertPrComment({ env, token: githubToken, body: prCommentBody, fetchImpl });
    if (!prRes.ok && !prRes.skipped) {
      pushOut(`::warning::${escapeWorkflowData(`PR comment upsert failed: ${prRes.reason}`)}`);
    }
  }

  const finalExitCode = safeReport.passed ? 0 : failOnViolation ? 1 : 0;
  return finalize(
    finalExitCode,
    {
      passed: safeReport.passed ? 'true' : 'false',
      'exit-code': String(finalExitCode),
      mode: resolvedMode,
      tier: activeTier,
      'scanned-files': String(safeReport.scannedFiles),
      'artifact-count': String(safeReport.artifactCount),
      'violation-count': String(safeReport.violations.length),
      'warning-count': String(safeReport.warnings.length),
      'primary-pin': safeReport.inventory[0]?.pin || '',
      'sarif-file': writtenFiles.sarif,
      'junit-file': writtenFiles.junit,
      'json-file': writtenFiles.json,
    },
    { summaryMarkdown, prCommentBody, report: safeReport }
  );
}
