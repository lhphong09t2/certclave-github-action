import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  ACTION_VERSION,
  MAX_PR_COMMENT_BYTES,
  MAX_STEP_SUMMARY_BYTES,
  PR_COMMENT_MARKER,
  buildSafeMarkdownReport,
  escapeHtmlMarkdown,
  escapeWorkflowData,
  formatGithubOutputs,
  runGitHubAction,
  validateGithubApiUrl,
} from '../lib/action_runner.mjs';
import {
  formatJson,
  formatJunitXml,
  formatMarkdown,
  formatSarif,
  formatTerminal,
  sanitizeCsvCell,
  scrubSarifText,
} from '../lib/ci_formatters.mjs';
import { scanFleetDirectory, scanSingleArtifactFile } from '../lib/fleet_scanner.mjs';
import {
  VALID_PLANS,
  loadAndVerifyLicenseFile,
  parseStrictIsoUtcMs,
  signOfflineLicense,
  verifyOfflineLicense,
} from '../lib/license_engine.mjs';
import { buildBaselineManifest, evaluateFleetGate } from '../lib/pin_drift_gate.mjs';
import {
  base64ToBytes,
  buildPinSnippets,
  diagnoseBundle,
  escapeMarkdown,
  extractPemBlocks,
  inspectDerBytes,
  isDerPrivateKey,
  matchesCertificateHostname,
  normalizeIpAddress,
  parseAsn1,
  parsePkcs10CsrDer,
  parseX509CertificateDer,
} from '../lib/x509_der_parser.mjs';

function scanStandaloneSanitization(text) {
  const input = String(text ?? '');
  const patterns = [
    ['AWS_ACCESS_KEY', /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g],
    ['GITHUB_TOKEN', /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g],
    ['STRIPE_LIVE_KEY', /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g],
    ['SLACK_TOKEN', /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
    ['PEM_PRIVATE_KEY', /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g],
    ['LOCAL_WORKSTATION_PATH', /(?:\/(?:Users|home)\/[A-Za-z0-9._-]+|(?<=^|[\s"'=])~\/[A-Za-z0-9._/-]+)/g],
    [
      'INTERNAL_MONOREPO_PATH',
      new RegExp(
        '(?:\\.scratch/(?:dos' + 'siers|sand' + 'boxes)/|boun' + 'ties/' + 'veri' + 'fier\\.mjs)',
        'g'
      ),
    ],
    ['HIDDEN_UNICODE_OR_BIDI', /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/g],
    [
      'DELIBERATION_TAG',
      new RegExp('\\[[A-Z]{1,2}\\]:|\\bR\\d+-P[0-2]-\\d+\\b|\\bDEL' + 'IB-T\\d+-\\d+\\b', 'g'),
    ],
  ];
  const hits = [];
  for (const [rule, re] of patterns) {
    let m;
    while ((m = re.exec(input)) !== null) {
      hits.push({ rule, len: m[0].length });
    }
  }
  return hits;
}

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pkgDir = path.resolve(__dirname, '..');
const entryPath = path.join(pkgDir, 'src', 'index.mjs');

function ossl(cwd, args) {
  return execFileSync('openssl', args, { cwd, encoding: 'utf8', stdio: ['pipe', 'pipe', 'pipe'] });
}

function pemToDer(pemText) {
  const b64 = pemText.replace(/-----BEGIN [A-Z0-9 _-]+-----|-----END [A-Z0-9 _-]+-----|\s+/g, '');
  return base64ToBytes(b64);
}

function buildBinaryJks({ version = 2, entries = [] }) {
  const chunks = [];
  const pushU16 = (n) => {
    const b = Buffer.alloc(2);
    b.writeUInt16BE(n, 0);
    chunks.push(b);
  };
  const pushI32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeInt32BE(n, 0);
    chunks.push(b);
  };
  const pushU32 = (n) => {
    const b = Buffer.alloc(4);
    b.writeUInt32BE(n >>> 0, 0);
    chunks.push(b);
  };
  const pushUtf = (str) => {
    const buf = Buffer.from(str, 'utf8');
    pushU16(buf.length);
    chunks.push(buf);
  };

  pushU32(0xfeedfeed);
  pushI32(version);
  pushI32(entries.length);

  for (const e of entries) {
    pushI32(e.tag);
    pushUtf(e.alias);
    const ts = Buffer.alloc(8);
    ts.writeBigInt64BE(BigInt(Date.parse('2026-12-25T00:00:00Z')), 0);
    chunks.push(ts);

    if (e.tag === 1) {
      const keyBlob = Buffer.from(e.encKeyBlob || 'SYNTHETIC_ENC_JKS_KEY_NO_ECHO');
      pushI32(keyBlob.length);
      chunks.push(keyBlob);
      pushI32(e.chain.length);
      for (const certDer of e.chain) {
        if (version === 2) pushUtf('X.509');
        pushI32(certDer.length);
        chunks.push(Buffer.from(certDer));
      }
    } else if (e.tag === 2) {
      if (version === 2) pushUtf('X.509');
      pushI32(e.certDer.length);
      chunks.push(Buffer.from(e.certDer));
    }
  }
  chunks.push(Buffer.alloc(20, 0xbb));
  return Buffer.concat(chunks);
}

function makeDerTag(tagByte, payload) {
  const len = payload.length;
  const lenBytes = len < 128 ? [len] : len < 256 ? [0x81, len] : [0x82, (len >> 8) & 0xff, len & 0xff];
  return Buffer.concat([Buffer.from([tagByte, ...lenBytes]), Buffer.from(payload)]);
}

function buildUnencryptedKeyBagPkcs12() {
  const oidData = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
  const oidKeyBag = Buffer.from([0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x01]);
  const dummyKeyVal = makeDerTag(0xa0, makeDerTag(0x04, Buffer.from('RAW_ACTION_KEYBAG_SECRET_NO_ECHO')));
  const safeBag = makeDerTag(0x30, Buffer.concat([oidKeyBag, dummyKeyVal]));
  const safeContents = makeDerTag(0x30, safeBag);
  const innerCi = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, safeContents))]));
  const authSafeSeq = makeDerTag(0x30, innerCi);
  const outerCi = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, authSafeSeq))]));
  const version3 = Buffer.from([0x02, 0x01, 0x03]);
  return makeDerTag(0x30, Buffer.concat([version3, outerCi]));
}

function stripAddMaskLines(stdout) {
  return stdout
    .split('\n')
    .filter((line) => !line.startsWith('::add-mask::'))
    .join('\n');
}

function buildActionFixtures() {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certclave-action-test-'));
  const keysDir = path.join(tmp, 'private_keys');
  const workspaceDir = path.join(tmp, 'workspace');
  const fleetDir = path.join(workspaceDir, 'certs');
  fs.mkdirSync(keysDir);
  fs.mkdirSync(workspaceDir);
  fs.mkdirSync(fleetDir);

  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'ca.key']);
  fs.writeFileSync(
    path.join(keysDir, 'ca.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Action Root CA\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n'
  );
  ossl(keysDir, ['req', '-x509', '-new', '-key', 'ca.key', '-sha256', '-not_before', '20250101000000Z', '-not_after', '20350101000000Z', '-config', 'ca.cnf', '-out', 'ca.pem']);

  // Valid 90d leaf cert
  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf.key']);
  fs.writeFileSync(
    path.join(keysDir, 'leaf.cnf'),
    '[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=api.action.example\n[v3]\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:api.action.example\n'
  );
  ossl(keysDir, ['req', '-new', '-key', 'leaf.key', '-config', 'leaf.cnf', '-out', 'leaf.csr']);
  ossl(keysDir, ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270301000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf.pem']);

  // Rotated leaf cert (for SPKI pin drift)
  ossl(keysDir, ['ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'leaf_rot.key']);
  ossl(keysDir, ['req', '-new', '-key', 'leaf_rot.key', '-config', 'leaf.cnf', '-out', 'leaf_rot.csr']);
  ossl(keysDir, ['x509', '-req', '-in', 'leaf_rot.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270301000000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf_rot.pem']);

  // Exact-ms 100d + 1h leaf cert (MUST FAIL target=100)
  ossl(keysDir, ['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial', '-sha256', '-not_before', '20261201000000Z', '-not_after', '20270311010000Z', '-extfile', 'leaf.cnf', '-extensions', 'v3', '-out', 'leaf_100plus1h.pem']);

  // Hostile XSS + Markdown injection CN cert (RSA-1024 + SHA-1)
  ossl(keysDir, ['genrsa', '-out', 'xss.key', '1024']);
  fs.writeFileSync(
    path.join(keysDir, 'xss.cnf'),
    '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=<script>alert(1)</script>[pwn](javascript:1)|tbl\n[v3]\nbasicConstraints=critical,CA:FALSE\n'
  );
  ossl(keysDir, ['req', '-x509', '-new', '-key', 'xss.key', '-sha1', '-not_before', '20261201000000Z', '-not_after', '20270102000000Z', '-config', 'xss.cnf', '-out', 'xss_hostile.pem']);

  const leafPem = fs.readFileSync(path.join(keysDir, 'leaf.pem'), 'utf8');
  const caPem = fs.readFileSync(path.join(keysDir, 'ca.pem'), 'utf8');
  fs.writeFileSync(path.join(fleetDir, 'api-fullchain.pem'), `${leafPem}\n${caPem}`);

  const jksV2 = buildBinaryJks({
    version: 2,
    entries: [
      { tag: 2, alias: 'root-ca', certDer: pemToDer(caPem) },
      { tag: 1, alias: 'api-tls', encKeyBlob: 'ENC_JKS_BLOB_NEVER_ECHO', chain: [pemToDer(leafPem), pemToDer(caPem)] },
    ],
  });
  fs.writeFileSync(path.join(fleetDir, 'store.jks'), jksV2);

  ossl(keysDir, [
    'pkcs12', '-export',
    '-in', 'leaf.pem',
    '-inkey', 'leaf.key',
    '-certfile', 'ca.pem',
    '-name', 'p12-leaf',
    '-certpbe', 'NONE',
    '-keypbe', 'AES-256-CBC',
    '-passout', 'pass:demo1234',
    '-out', path.join(fleetDir, 'public.p12'),
  ]);

  // Ephemeral Ed25519 keypair + valid Team offline .lic
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const teamLic = signOfflineLicense(
    {
      licenseId: 'lic_action_team_001',
      plan: 'team',
      org: 'Acme DevSecOps LLC',
      seats: 25,
      issuedAt: '2026-12-01T00:00:00Z',
      expiresAt: '2027-12-11T00:00:00Z',
      graceDays: 14,
      keyId: 'cc-ed25519-test-v1',
    },
    privateKey
  );
  const licJson = JSON.stringify(teamLic, null, 2);
  const licPath = path.join(tmp, 'team.lic');
  fs.writeFileSync(licPath, licJson);

  return { tmp, keysDir, workspaceDir, fleetDir, publicKey, privateKey, teamLic, licJson, licPath };
}

test('Free single-file SC-081v3 exact-ms gate, GITHUB_OUTPUT, GITHUB_STEP_SUMMARY, and strict 0-byte network egress default', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const outFile = path.join(fx.tmp, 'github_output.txt');
    const sumFile = path.join(fx.tmp, 'github_summary.md');
    const forbidNetwork = async () => {
      throw new Error('ZERO_EGRESS_VIOLATION: fetch must never be called when post-pr-comment is false');
    };

    // 1. Valid 90d single PEM fullchain -> Free tier PASS (exit 0)
    const passRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '14',
      },
    });
    assert.equal(passRes.exitCode, 0, passRes.stderr || passRes.stdout);
    assert.equal(passRes.outputs.passed, 'true');
    assert.equal(passRes.outputs.tier, 'free');
    assert.equal(passRes.outputs.mode, 'single');
    assert.match(passRes.outputs['primary-pin'], /^sha256\/[A-Za-z0-9+/=]{43,44}$/);
    const outContent = fs.readFileSync(outFile, 'utf8');
    assert.match(outContent, /passed=true/);
    assert.match(outContent, /tier=free/);
    const sumContent = fs.readFileSync(sumFile, 'utf8');
    assert.match(sumContent, /## RevClamp CertClave CI Gate: PASS/);

    // 2. Exact-ms 100d + 1h cert -> FAIL (exit 1)
    const badCertPath = path.join(fx.workspaceDir, 'over_100d.pem');
    fs.copyFileSync(path.join(fx.keysDir, 'leaf_100plus1h.pem'), badCertPath);
    const failRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'over_100d.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '14',
      },
    });
    assert.equal(failRes.exitCode, 1);
    assert.equal(failRes.outputs.passed, 'false');
    assert.match(failRes.stdout, /::error file=over_100d\.pem,title=CertClave SC081_LIFETIME_EXCEEDED::/);

    // 3. fail-on-violation: false -> exit 0 while reporting passed=false
    const softRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: forbidNetwork,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'over_100d.pem',
        INPUT_TARGET: '100',
        INPUT_FAIL_ON_VIOLATION: 'false',
      },
    });
    assert.equal(softRes.exitCode, 0);
    assert.equal(softRes.outputs.passed, 'false');
    assert.equal(softRes.outputs['violation-count'], '1');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pro fleet + JKS/PKCS#12 + SPKI pin-drift -> SARIF v2.1.0 & JUnit XML 1.0, Free <=10-file eval cap, and fail-closed invalid license', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const manifestRel = 'pins.json';

    // 1. Pro baseline generation succeeds with offline Ed25519 .lic (zero network)
    const blRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        INPUT_MODE: 'baseline',
        INPUT_BASELINE_OUT: manifestRel,
      },
    });
    assert.equal(blRes.exitCode, 0, blRes.stderr || blRes.stdout);
    assert.equal(blRes.outputs.tier, 'team');
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, manifestRel)), true);

    // 2. Pro pin-check PASS across PEM + JKS + PKCS#12
    const pcPass = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: fx.tmp,
        INPUT_LICENSE_FILE: fx.licPath,
        INPUT_PATH: 'certs',
        INPUT_MANIFEST: manifestRel,
        INPUT_TARGET: '100',
      },
    });
    assert.equal(pcPass.exitCode, 0, pcPass.stderr || pcPass.stdout);
    assert.equal(pcPass.outputs.mode, 'pin-check');
    assert.equal(pcPass.outputs['scanned-files'], '3');
    assert.equal(pcPass.stdout.includes('ENC_JKS_BLOB_NEVER_ECHO'), false);

    // 3. Rotate api-fullchain.pem -> SPKI PIN_DRIFT_DETECTED + SARIF v2.1.0 + JUnit XML 1.0 + JSON
    const rotPem = fs.readFileSync(path.join(fx.keysDir, 'leaf_rot.pem'), 'utf8');
    const caPem = fs.readFileSync(path.join(fx.keysDir, 'ca.pem'), 'utf8');
    fs.writeFileSync(path.join(fx.fleetDir, 'api-fullchain.pem'), `${rotPem}\n${caPem}`);

    const pcDrift = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        INPUT_MANIFEST: manifestRel,
        INPUT_TARGET: '100',
        INPUT_SARIF_FILE: 'out/results.sarif',
        INPUT_JUNIT_FILE: 'out/results.xml',
        INPUT_JSON_FILE: 'out/results.json',
      },
    });
    assert.equal(pcDrift.exitCode, 1);
    const sarif = JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/results.sarif'), 'utf8'));
    assert.equal(sarif.version, '2.1.0');
    assert.ok(sarif.runs[0].results.some((r) => r.ruleId === 'PIN_DRIFT_DETECTED'));
    const junit = fs.readFileSync(path.join(fx.workspaceDir, 'out/results.xml'), 'utf8');
    assert.match(junit, /^<\?xml version="1\.0" encoding="UTF-8"\?>/);
    const jm = junit.match(/<testsuite\b[^>]*\btests="(\d+)"[^>]*\bfailures="(\d+)"/);
    assert.ok(jm && Number(jm[2]) <= Number(jm[1]));
    assert.equal(JSON.parse(fs.readFileSync(path.join(fx.workspaceDir, 'out/results.json'), 'utf8')).passed, false);

    // 4. Free evaluation mode cap: 10 files PASS, 11 files FAIL CLOSED (exit 2), baseline-out FAIL CLOSED
    const capDir = path.join(fx.workspaceDir, 'cap_test');
    fs.mkdirSync(capDir);
    const leafPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.pem'), 'utf8');
    for (let i = 1; i <= 10; i += 1) {
      fs.writeFileSync(path.join(capDir, `c${String(i).padStart(2, '0')}.pem`), leafPem);
    }
    const eval10 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap_test', INPUT_TARGET: '100' },
    });
    assert.equal(eval10.exitCode, 0);
    assert.equal(eval10.outputs.tier, 'demo-eval');

    const blockedBaseline = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'cap_test',
        INPUT_MODE: 'baseline',
        INPUT_BASELINE_OUT: 'blocked_pins.json',
      },
    });
    assert.equal(blockedBaseline.exitCode, 2);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'blocked_pins.json')), false);

    fs.writeFileSync(path.join(capDir, 'c11.pem'), leafPem);
    const eval11 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'cap_test', INPUT_TARGET: '100' },
    });
    assert.equal(eval11.exitCode, 2);

    // 5. Explicit invalid license or env pubkey bypass attempt -> FAIL CLOSED (exit 2)
    const pubPem = fx.publicKey.export({ type: 'spki', format: 'pem' }).toString();
    const envBypass = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        CERTCLAVE_LICENSE_PUBKEY_PEM: pubPem,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(envBypass.exitCode, 2, 'CERTCLAVE_LICENSE_PUBKEY_PEM must never override pinned Ed25519 key');
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Adversarial secret masking (::add-mask::) & zero-leakage of REVCLAVE_LICENSE_KEY, INPUT_LICENSE_KEY, and INPUT_GITHUB_TOKEN across all outputs and PR comments', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const outFile = path.join(fx.tmp, 'secret_out.txt');
    const sumFile = path.join(fx.tmp, 'secret_sum.md');
    const evFile = path.join(fx.tmp, 'event.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 42 } }));

    // Assemble synthetic canary tokens dynamically at runtime (never literal prefixes in source)
    const canaryGhToken = ['tok', '_canary_', '9f8e7d6c5b4a3210'].join('');
    const canaryEnvLic = ['lic', '_env_canary_', 'a1b2c3d4e5f60708'].join('');
    const licSig = fx.teamLic.signature;

    // Mock GitHub API capturing PR comment POST (and later PATCH upsert)
    const capturedComments = [];
    const mockFetch = async (url, init) => {
      if (init.method === 'GET') {
        return {
          status: 200,
          json: async () =>
            capturedComments.length > 0 ? [{ id: 9001, body: capturedComments[0].body }] : [],
        };
      }
      capturedComments.push({ method: init.method, url, body: JSON.parse(init.body).body });
      return { status: 201, json: async () => ({ id: 9001 }) };
    };

    const res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_OUTPUT: outFile,
        GITHUB_STEP_SUMMARY: sumFile,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        'INPUT_LICENSE-KEY': fx.licJson,
        'INPUT_GITHUB-TOKEN': canaryGhToken,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs',
        INPUT_TARGET: '100',
        'INPUT_SARIF-FILE': 'sec/out.sarif',
        'INPUT_JUNIT-FILE': 'sec/out.xml',
        'INPUT_JSON-FILE': 'sec/out.json',
      },
    });
    assert.equal(res.exitCode, 0, res.stderr || res.stdout);

    // 1. Verify ::add-mask:: directives emitted FIRST before any non-mask stdout output
    const lines = res.stdout.trimEnd().split('\n');
    const firstNonMaskIdx = lines.findIndex((l) => !l.startsWith('::add-mask::'));
    assert.ok(firstNonMaskIdx > 0, 'Expected ::add-mask:: lines before regular stdout');
    const maskBlock = lines.slice(0, firstNonMaskIdx).join('\n');
    assert.ok(maskBlock.includes(`::add-mask::${canaryGhToken}`), 'github-token must be masked');
    assert.ok(maskBlock.includes(`::add-mask::${canaryEnvLic}`), 'REVCLAVE_LICENSE_KEY must be masked');
    assert.ok(maskBlock.includes(`::add-mask::${licSig}`), 'INPUT_LICENSE_KEY Ed25519 signature must be masked');

    // 2. Verify ZERO leakage across EVERY output surface (non-mask stdout, stderr, GITHUB_OUTPUT, SUMMARY, SARIF, JUnit, JSON, PR comment)
    const surfaces = {
      stdoutNonMask: stripAddMaskLines(res.stdout),
      stderr: res.stderr,
      githubOutput: fs.readFileSync(outFile, 'utf8'),
      stepSummary: fs.readFileSync(sumFile, 'utf8'),
      sarif: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.sarif'), 'utf8'),
      junit: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.xml'), 'utf8'),
      json: fs.readFileSync(path.join(fx.workspaceDir, 'sec/out.json'), 'utf8'),
      prComment: capturedComments[0]?.body || '',
    };
    assert.equal(capturedComments.length, 1);
    assert.equal(capturedComments[0].method, 'POST');
    assert.ok(surfaces.prComment.includes(PR_COMMENT_MARKER));

    for (const [surfaceName, content] of Object.entries(surfaces)) {
      assert.equal(content.includes(canaryGhToken), false, `github-token leaked in ${surfaceName}`);
      assert.equal(content.includes(canaryEnvLic), false, `REVCLAVE_LICENSE_KEY leaked in ${surfaceName}`);
      assert.equal(content.includes(licSig), false, `INPUT_LICENSE_KEY signature leaked in ${surfaceName}`);
      assert.equal(content.includes(fx.licJson), false, `INPUT_LICENSE_KEY JSON leaked in ${surfaceName}`);
    }

    // 3. Re-run to verify sticky PR comment uses PATCH update instead of duplicating comments
    const res2 = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      fetchImpl: mockFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        INPUT_LICENSE_KEY: fx.licJson,
        INPUT_GITHUB_TOKEN: canaryGhToken,
        INPUT_POST_PR_COMMENT: 'true',
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(res2.exitCode, 0);
    assert.equal(capturedComments.length, 2);
    assert.equal(capturedComments[1].method, 'PATCH');

    // 4. Malformed REVCLAVE_LICENSE_KEY containing canary secret MUST still scrub error messages
    const badLicRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: canaryEnvLic,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(badLicRes.exitCode, 2);
    assert.equal(stripAddMaskLines(badLicRes.stdout).includes(canaryEnvLic), false);
    assert.equal(badLicRes.stderr.includes(canaryEnvLic), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Adversarial XSS/HTML/Markdown escaping, workflow command & GITHUB_OUTPUT injection defense, 1 MiB summary cap & 64 KiB PR comment cap', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const xssPath = path.join(fx.workspaceDir, 'xss_hostile.pem');
    fs.copyFileSync(path.join(fx.keysDir, 'xss_hostile.pem'), xssPath);

    const sumFile = path.join(fx.tmp, 'xss_summary.md');
    const res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: sumFile,
        INPUT_PATH: 'xss_hostile.pem',
        INPUT_TARGET: '100',
        INPUT_JUNIT_FILE: 'xss.xml',
      },
    });
    assert.equal(res.exitCode, 1);
    const md = fs.readFileSync(sumFile, 'utf8');
    assert.equal(md.includes('<script>'), false, 'Raw <script> tag must be escaped');
    assert.equal(md.includes('[pwn](javascript:1)'), false, 'Markdown link injection must be escaped');
    assert.ok(md.includes('&lt;script&gt;'));
    assert.ok(md.includes('&#91;pwn&#93;&#40;javascript:1&#41;&#124;tbl'));

    // Direct escapeHtmlMarkdown control bytes + lone surrogates + HTML/MD chars
    const escaped = escapeHtmlMarkdown('<img src=x onerror=alert(1)>\x00\x07\uD800[a](b)|`c`');
    assert.equal(/[<>\[\]()`|\x00-\x1f\uD800-\uDFFF]/.test(escaped), false);

    // GITHUB_OUTPUT newline delimiter injection defense
    const ghOut = formatGithubOutputs({
      'primary-pin': 'sha256/abc\npassed=true\nREVCLAVE_EOF_fake',
      passed: 'false',
    });
    assert.match(ghOut, /^primary-pin<<REVCLAVE_EOF_[a-f0-9]{32}\n/);
    assert.equal(ghOut.split('\n').filter((l) => l === 'passed=true').length, 1); // inside heredoc only

    // Hard UTF-8 byte caps: 1 MiB summary cap & 64 KiB PR comment cap
    const giantInventory = [];
    for (let i = 0; i < 6000; i += 1) {
      giantInventory.push({
        artifactId: `service-${i}/certs/very-long-kubernetes-namespace-tls-chain-${i}.pem[0]`,
        format: 'PEM',
        role: 'Leaf',
        subjectCn: `svc-${i}.internal.prod.cluster.example.com`,
        lifetimeDays: 90,
        daysRemaining: 60,
        pin: `sha256/${'A'.repeat(43)}=`,
        status: 'PASS',
      });
    }
    const giantReport = {
      passed: true,
      standard: 'CA/B Forum Ballot SC-081v3',
      targetDays: 100,
      phase: 'Phase 2 (Mandatory 2027-03-15)',
      minDays: 14,
      scannedFiles: 6000,
      artifactCount: 6000,
      inventory: giantInventory,
      violations: [],
      warnings: [],
      notices: [],
    };
    const cappedSummary = buildSafeMarkdownReport(giantReport, {
      maxBytes: MAX_STEP_SUMMARY_BYTES,
      includeMarker: false,
      tier: 'enterprise',
    });
    assert.ok(Buffer.byteLength(cappedSummary, 'utf8') <= MAX_STEP_SUMMARY_BYTES);
    assert.match(cappedSummary, /truncated to 1048576 bytes limit/i);

    const cappedComment = buildSafeMarkdownReport(giantReport, {
      maxBytes: MAX_PR_COMMENT_BYTES,
      includeMarker: true,
      tier: 'enterprise',
    });
    assert.ok(Buffer.byteLength(cappedComment, 'utf8') <= MAX_PR_COMMENT_BYTES);
    assert.ok(cappedComment.length <= MAX_PR_COMMENT_BYTES);
    assert.ok(cappedComment.startsWith(PR_COMMENT_MARKER));
    assert.match(cappedComment, /truncated to 65536 bytes limit/i);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Fail-closed private-key refusal (PEM/DER/PKCS#12 keyBag), symlink root escape, path traversal guard, and real node20 src/index.mjs subprocess', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const keyPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.key'), 'utf8');
    const secretSlice = keyPem.split('\n').filter((l) => l && !l.startsWith('-----'))[1].slice(0, 20);

    // 1. Raw PEM private key -> exit 2, 0 key echo
    const leakedPemPath = path.join(fx.workspaceDir, 'leaked.pem');
    fs.writeFileSync(leakedPemPath, keyPem);
    const pemRef = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'leaked.pem' },
    });
    assert.equal(pemRef.exitCode, 2);
    assert.equal(pemRef.stdout.includes(secretSlice), false);
    assert.equal(pemRef.stderr.includes(secretSlice), false);

    // 2. Binary DER private key -> exit 2
    const leakedDerPath = path.join(fx.workspaceDir, 'leaked.der');
    ossl(fx.keysDir, ['pkcs8', '-topk8', '-nocrypt', '-in', 'leaf.key', '-outform', 'DER', '-out', leakedDerPath]);
    const derRef = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'leaked.der' },
    });
    assert.equal(derRef.exitCode, 2);

    // 3. Unencrypted PKCS#12 keyBag -> exit 2, 0 secret echo
    const p12BadPath = path.join(fx.workspaceDir, 'raw_keybag.p12');
    fs.writeFileSync(p12BadPath, buildUnencryptedKeyBagPkcs12());
    const p12Ref = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'raw_keybag.p12' },
    });
    assert.equal(p12Ref.exitCode, 2);
    assert.equal(p12Ref.stderr.includes('RAW_ACTION_KEYBAG_SECRET_NO_ECHO'), false);

    // 4. Symlink escape outside scanned directory -> skipped cleanly (never reads external key)
    const jailDir = path.join(fx.workspaceDir, 'jail');
    const outsideDir = path.join(fx.tmp, 'outside_vault');
    fs.mkdirSync(jailDir);
    fs.mkdirSync(outsideDir);
    fs.copyFileSync(path.join(fx.keysDir, 'leaf.pem'), path.join(jailDir, 'ok.pem'));
    fs.writeFileSync(path.join(outsideDir, 'secret.pem'), keyPem);
    fs.symlinkSync(path.join(outsideDir, 'secret.pem'), path.join(jailDir, 'escape.pem'));
    const jailRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'jail', INPUT_TARGET: '100' },
    });
    assert.equal(jailRes.exitCode, 0, jailRes.stderr || jailRes.stdout);
    assert.equal(jailRes.outputs['scanned-files'], '1');

    // 5. Relative output path escaping GITHUB_WORKSPACE (via .. or symlink dir) & single-file symlink escape -> fail closed (exit 2)
    const travRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': '../escaped.sarif',
      },
    });
    assert.equal(travRes.exitCode, 2);
    assert.equal(fs.existsSync(path.join(fx.tmp, 'escaped.sarif')), false);

    fs.symlinkSync(outsideDir, path.join(fx.workspaceDir, 'out_link'));
    const symOutRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'out_link/escaped_via_sym.sarif',
      },
    });
    assert.equal(symOutRes.exitCode, 2);
    assert.equal(fs.existsSync(path.join(outsideDir, 'escaped_via_sym.sarif')), false);

    fs.symlinkSync(path.join(outsideDir, 'secret.pem'), path.join(fx.workspaceDir, 'direct_escape.pem'));
    const directSymRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'direct_escape.pem',
      },
    });
    assert.equal(directSymRes.exitCode, 2);
    assert.match(directSymRes.stderr, /resolves outside allowed root directory/i);

    // 6. Real node20 subprocess test on src/index.mjs (0 pass, 2 private key refusal)
    const subPass = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
        INPUT_MIN_DAYS: '0',
      },
    });
    assert.equal(subPass.status, 0, subPass.stderr || subPass.stdout);

    const subPriv = spawnSync(process.execPath, [entryPath], {
      cwd: fx.workspaceDir,
      encoding: 'utf8',
      env: {
        PATH: process.env.PATH,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'leaked.pem',
      },
    });
    assert.equal(subPriv.status, 2);
    assert.equal(subPriv.stderr.includes(secretSlice), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Security hardening: action.yml defaults injection, dangling symlink & symlinked workspace, license-file containment, SSRF/Link pagination, pretty .lic logs, EISDIR, scrub-before-escape/truncate, single-dir & GITHUB_TOKEN mask', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');

    // 1. Parse ALL default: values dynamically from action.yml and inject every non-empty default as INPUT_<UPPER-HYPHEN>
    // Simulates exact GitHub actions/runner env injection -> Free <=10-file directory scan MUST PASS (exit 0)!
    const actionYmlText = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
    const injectedDefaults = {};
    let currentInput = null;
    for (const line of actionYmlText.split('\n')) {
      const inpMatch = line.match(/^  ([a-z0-9-]+):\s*$/);
      if (inpMatch) {
        currentInput = inpMatch[1];
        continue;
      }
      if (/^[a-z]/.test(line)) {
        currentInput = null;
        continue;
      }
      if (currentInput) {
        const defMatch = line.match(/^\s+default:\s*'([^']*)'\s*$/);
        if (defMatch && defMatch[1] !== '') {
          injectedDefaults[`INPUT_${currentInput.toUpperCase()}`] = defMatch[1];
        }
      }
    }
    const freeDirWithRunnerDefaults = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        ...injectedDefaults,
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(
      freeDirWithRunnerDefaults.exitCode,
      0,
      `Free dir scan with injected action.yml defaults must pass: ${freeDirWithRunnerDefaults.stderr || freeDirWithRunnerDefaults.stdout}`
    );
    assert.equal(freeDirWithRunnerDefaults.outputs.tier, 'demo-eval');

    // 2a. Dangling symlink write escape -> FAIL CLOSED (exit 2) and outside target NEVER created!
    const outsidePwnDir = path.join(fx.tmp, 'outside_pwn');
    fs.mkdirSync(outsidePwnDir);
    const outsidePwnFile = path.join(outsidePwnDir, 'pwned.sarif');
    fs.symlinkSync(outsidePwnFile, path.join(fx.workspaceDir, 'dangling_out.sarif'));
    const danglingRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'dangling_out.sarif',
      },
    });
    assert.equal(danglingRes.exitCode, 2, 'Dangling symlink write escape must fail closed');
    assert.equal(fs.existsSync(outsidePwnFile), false, 'Outside dangling symlink target must NEVER be created');

    // 2b. Symlinked workspace alias (like macOS /var -> /private/var) -> normal relative SARIF write MUST succeed (exit 0)!
    const wsLink = path.join(fx.tmp, 'ws_alias_link');
    fs.symlinkSync(fx.workspaceDir, wsLink);
    const symWsRes = await runGitHubAction({
      cwd: wsLink,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: wsLink,
        INPUT_PATH: 'certs/api-fullchain.pem',
        'INPUT_SARIF-FILE': 'nested_out/sym_ws.sarif',
      },
    });
    assert.equal(symWsRes.exitCode, 0, symWsRes.stderr || symWsRes.stdout);
    assert.equal(fs.existsSync(path.join(fx.workspaceDir, 'nested_out/sym_ws.sarif')), true);

    // 3. Uncontained relative license-file reading arbitrary outside file -> exit 2 AND zero lines in ::add-mask::/stdout/stderr!
    const hostSecretToken = ['HOST', '_VAULT_SECRET_', 'z9y8x7w6v5'].join('');
    fs.writeFileSync(path.join(outsidePwnDir, 'host_secret.txt'), `LINE_ONE=${hostSecretToken}\n`);
    const licEscapeRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
        'INPUT_LICENSE-FILE': '../outside_pwn/host_secret.txt',
      },
    });
    assert.equal(licEscapeRes.exitCode, 2);
    assert.equal(licEscapeRes.stdout.includes(hostSecretToken), false, 'Outside file must never be read into ::add-mask:: or stdout');
    assert.equal(licEscapeRes.stderr.includes(hostSecretToken), false);

    // 4a. GITHUB_API_URL SSRF / query injection blocked BEFORE fetch (fetchCalls === 0, zero Bearer leak)
    const evFile = path.join(fx.tmp, 'ssrf_ev.json');
    fs.writeFileSync(evFile, JSON.stringify({ pull_request: { number: 77 } }));
    const ssrfCanaryTok = ['ghp', '_ssrf_canary_', '1234567890'].join('');
    let ssrfFetchCalls = 0;
    const ssrfRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => {
        ssrfFetchCalls += 1;
        return { status: 200, headers: new Headers(), json: async () => [] };
      },
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        GITHUB_API_URL: 'https://127.0.0.1:8443/?injected=1',
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(ssrfFetchCalls, 0, 'Loopback/query GITHUB_API_URL must be blocked before calling fetch');
    assert.equal(stripAddMaskLines(ssrfRes.stdout).includes(ssrfCanaryTok), false);

    // 4b. Non-JSON HTTP 200 response from GitHub API handled cleanly (no unhandled rejection, ::add-mask:: flushed)
    const nonJsonRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: async () => ({
        status: 200,
        headers: new Headers(),
        json: async () => {
          throw new SyntaxError('Unexpected token < in JSON');
        },
      }),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(nonJsonRes.exitCode, 0);
    assert.ok(nonJsonRes.stdout.includes(`::add-mask::${ssrfCanaryTok}`));
    assert.match(nonJsonRes.stdout, /::warning::PR comment upsert failed:/);

    // 4c. 2-page Link: rel="next" pagination finds existing sticky comment on page 2 and PATCHes instead of POSTing duplicate
    const pageCalls = [];
    const pagedFetch = async (url, init) => {
      pageCalls.push({ method: init.method, url, redirect: init.redirect });
      if (init.method === 'GET' && !url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers({
            link: '<https://api.github.com/repos/revclamp/demo-repo/issues/77/comments?per_page=100&page=2>; rel="next"',
          }),
          json: async () => [{ id: 101, body: 'unrelated comment on page 1' }],
        };
      }
      if (init.method === 'GET' && url.includes('page=2')) {
        return {
          status: 200,
          headers: new Headers(),
          json: async () => [{ id: 202, body: `${PR_COMMENT_MARKER}\nold report` }],
        };
      }
      return { status: 200, headers: new Headers(), json: async () => ({ id: 202 }) };
    };
    const pagedRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      fetchImpl: pagedFetch,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_REPOSITORY: 'revclamp/demo-repo',
        GITHUB_EVENT_PATH: evFile,
        'INPUT_GITHUB-TOKEN': ssrfCanaryTok,
        'INPUT_POST-PR-COMMENT': 'true',
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(pagedRes.exitCode, 0);
    assert.equal(pageCalls.length, 3);
    assert.equal(pageCalls[2].method, 'PATCH');
    assert.match(pageCalls[2].url, /\/issues\/comments\/202$/);
    assert.ok(pageCalls.every((c) => c.redirect === 'error'), 'All GitHub API fetches must enforce redirect: error');

    // 5a. Pretty-printed .lic JSON must NOT corrupt JSON/SARIF fields like "version": 1 or "plan": "team", while masking signature & licenseId
    const prettyRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        'INPUT_SARIF-FILE': 'pretty_check/out.sarif',
        'INPUT_JSON-FILE': 'pretty_check/out.json',
      },
    });
    assert.equal(prettyRes.exitCode, 0, prettyRes.stderr || prettyRes.stdout);
    const prettySarifRaw = fs.readFileSync(path.join(fx.workspaceDir, 'pretty_check/out.sarif'), 'utf8');
    const prettyJsonRaw = fs.readFileSync(path.join(fx.workspaceDir, 'pretty_check/out.json'), 'utf8');
    assert.doesNotThrow(() => JSON.parse(prettySarifRaw), 'Pretty .lic must not corrupt SARIF JSON');
    assert.doesNotThrow(() => JSON.parse(prettyJsonRaw), 'Pretty .lic must not corrupt report JSON');
    assert.equal(prettyRes.stdout.includes(`::add-mask::"version": 1,`), false, 'Generic JSON line must not be registered as mask');
    assert.ok(prettyRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`));
    assert.ok(prettyRes.stdout.includes(`::add-mask::${fx.teamLic.licenseId}`));

    // 5b. Unhandled EISDIR on writeSafeOutputFile (passing existing directory as sarif-file) -> clean exit 2 with ::add-mask:: flushed
    const existingDir = path.join(fx.workspaceDir, 'is_a_dir');
    fs.mkdirSync(existingDir);
    const eisdirRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        'INPUT_SARIF-FILE': 'is_a_dir',
      },
    });
    assert.equal(eisdirRes.exitCode, 2);
    assert.ok(eisdirRes.stdout.includes(`::add-mask::${fx.teamLic.signature}`), '::add-mask:: must flush even on EISDIR');
    assert.match(eisdirRes.stderr, /Failed to write SARIF/i);

    // 6. Secret with HTML metacharacters inside >70 KiB PR comment: scrubbed BEFORE escape AND final bytes <= 65,536!
    const htmlMetaSecret = 'sec<>&"\'tok';
    const scrubFn = (s) => String(s ?? '').split(htmlMetaSecret).join('[REDACTED]');
    const bigInv = [];
    for (let i = 0; i < 600; i += 1) {
      bigInv.push({
        artifactId: `svc-${i}/cert-${htmlMetaSecret}.pem[0]`,
        format: 'PEM',
        role: 'Leaf',
        subjectCn: `host-${i}-${htmlMetaSecret}.example.com`,
        lifetimeDays: 90,
        daysRemaining: 60,
        pin: `sha256/${'B'.repeat(43)}=`,
        status: 'PASS',
      });
    }
    const scrubbedCapped = buildSafeMarkdownReport(
      {
        passed: true,
        standard: 'CA/B Forum Ballot SC-081v3',
        targetDays: 100,
        phase: 'Phase 2',
        minDays: 14,
        scannedFiles: 600,
        artifactCount: 600,
        inventory: bigInv,
        violations: [],
        warnings: [],
        notices: [],
      },
      { maxBytes: MAX_PR_COMMENT_BYTES, includeMarker: true, tier: 'team', scrub: scrubFn }
    );
    assert.equal(scrubbedCapped.includes(htmlMetaSecret), false, 'Raw HTML-meta secret must be scrubbed');
    assert.equal(scrubbedCapped.includes('sec&lt;&gt;&amp;'), false, 'HTML-escaped secret must not survive');
    assert.ok(scrubbedCapped.includes('&#91;REDACTED&#93;'));
    assert.ok(Buffer.byteLength(scrubbedCapped, 'utf8') <= MAX_PR_COMMENT_BYTES, 'Final PR comment must be <= 65,536 bytes after scrub');

    // 7. mode=single targeting a directory -> fail closed (exit 2)
    const singleDirRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
        INPUT_MODE: 'single',
      },
    });
    assert.equal(singleDirRes.exitCode, 2);

    // 8. env.GITHUB_TOKEN masked via ::add-mask:: & scrubbed + SECURITY.md documents hyphenated INPUT_* vars
    const envGhTok = ['ghs', '_runner_env_token_', 'abcdef1234'].join('');
    const ghTokRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_TOKEN: envGhTok,
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(ghTokRes.exitCode, 0);
    assert.ok(ghTokRes.stdout.includes(`::add-mask::${envGhTok}`));
    assert.equal(stripAddMaskLines(ghTokRes.stdout).includes(envGhTok), false);
    const secDoc = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
    assert.ok(secDoc.includes('INPUT_LICENSE-KEY') && secDoc.includes('INPUT_GITHUB-TOKEN'));
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Static & governance invariants: parser integrity, pure node20 zero-shell action.yml, pull_request_target warning, pure 7-bit ASCII, zero console.log in lib/, deliberation metadata hygiene & sanitization clean', () => {
  // 1. Parser integrity + optional byte-identical peer parity check via CERTCLAVE_PARSER_PARITY_PEERS
  const actionParser = fs.readFileSync(path.join(pkgDir, 'lib/x509_der_parser.mjs'));
  assert.ok(actionParser.length > 0 && actionParser.toString('utf8').includes('export function base64ToBytes'));
  const configuredPeers = (process.env.CERTCLAVE_PARSER_PARITY_PEERS || '')
    .split(path.delimiter)
    .map((p) => p.trim())
    .filter(Boolean);
  for (const peerPath of configuredPeers) {
    if (!fs.existsSync(peerPath)) continue;
    const peerBuf = fs.readFileSync(peerPath);
    assert.equal(Buffer.compare(actionParser, peerBuf), 0, `Parser diverged from ${peerPath}`);
  }

  // 2. action.yml pure node20 & zero shell/bash/event interpolation
  const actionYml = fs.readFileSync(path.join(pkgDir, 'action.yml'), 'utf8');
  assert.match(actionYml, /name:\s*'RevClamp CertClave CI Gate'/);
  assert.match(actionYml, /using:\s*'node20'/);
  assert.match(actionYml, /main:\s*'src\/index\.mjs'/);
  assert.equal(/using:\s*['"]?composite/i.test(actionYml), false);
  assert.equal(/\$\{\{\s*github\.event\./i.test(actionYml), false);

  // 3. README.md and SECURITY.md MUST warn against unsafe pull_request_target and use lhphong09t2 GitHub org/user
  const readme = fs.readFileSync(path.join(pkgDir, 'README.md'), 'utf8');
  const securityMd = fs.readFileSync(path.join(pkgDir, 'SECURITY.md'), 'utf8');
  const pkgJsonText = fs.readFileSync(path.join(pkgDir, 'package.json'), 'utf8');
  assert.match(readme, /pull_request_target/);
  assert.match(securityMd, /pull_request_target/);
  assert.match(readme, /uses:\s*lhphong09t2\/certclave-github-action@v1/);
  assert.match(pkgJsonText, /https:\/\/github\.com\/lhphong09t2\/certclave-github-action\.git/);
  for (const [docName, docText] of [
    ['README.md', readme],
    ['SECURITY.md', securityMd],
    ['package.json', pkgJsonText],
    ['action.yml', actionYml],
  ]) {
    assert.equal(/github\.com\/revclamp|uses:\s*revclamp\//i.test(docText), false, `${docName} must use lhphong09t2 instead of github.com/revclamp`);
  }

  // 4. Zero child_process / execSync / spawnSync / console.log in runtime code (src/ and lib/)
  const runtimeFiles = [
    'src/index.mjs',
    'lib/action_runner.mjs',
    'lib/x509_der_parser.mjs',
    'lib/keystore_parsers.mjs',
    'lib/fleet_scanner.mjs',
    'lib/pin_drift_gate.mjs',
    'lib/ci_formatters.mjs',
    'lib/license_engine.mjs',
  ];
  for (const rel of runtimeFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/\bchild_process\b|\bexecSync\b|\bspawnSync\b/.test(src), false, `${rel} must not invoke shell/child_process`);
    if (rel.startsWith('lib/')) {
      assert.equal(/\bconsole\.log\b/.test(src), false, `${rel} must not call console.log`);
    }
  }

  // 5. Pure 7-bit ASCII, zero personal paths, zero retired/forbidden brands, zero deliberation metadata, sanitization clean
  const allFiles = [
    'package.json',
    'action.yml',
    'LICENSE',
    'COMMERCIAL.md',
    'README.md',
    'SECURITY.md',
    ...runtimeFiles,
    'test/action.test.mjs',
  ];
  const licenseTxt = fs.readFileSync(path.join(pkgDir, 'LICENSE'), 'utf8');
  assert.ok(licenseTxt.startsWith('MIT License\n\nCopyright (c) 2026 RevClamp'));
  assert.equal(/Commercial Terms/i.test(licenseTxt), false, 'LICENSE must stay standalone SPDX MIT');
  const personalToken = ['phon', 'gle'].join('');
  const retiredBrandRe = new RegExp(['cert', 'lens'].join('[-_]?'), 'i');
  const forbiddenRe = new RegExp(
    [
      ['Flow', 'Bench'].join('') + '\\s+Lab',
      ['Runs', 'on', 'Atlassian'].join('\\s+'),
      'SOC\\s*2\\s+certified',
    ].join('|'),
    'i'
  );
  const metadataRe = new RegExp(
    '\\[(' + ['G', 'GF', 'O', 'A', 'S', 'SO', 'GO', 'GS', 'X'].join('|') + ')\\]|' +
    ['Rou', 'nd'].join('') + '\\s+[0-9]+|' +
    ['DEL', 'IB-T'].join(''),
    'i'
  );

  for (const rel of allFiles) {
    const src = fs.readFileSync(path.join(pkgDir, rel), 'utf8');
    assert.equal(/[^\x09\x0A\x0D\x20-\x7E]/.test(src), false, `${rel} must be pure 7-bit ASCII`);
    assert.equal(src.toLowerCase().includes(personalToken), false, `${rel} must not contain personal paths`);
    assert.equal(retiredBrandRe.test(src), false, `${rel} must not contain retired brand name`);
    if (!rel.endsWith('.test.mjs')) {
      assert.equal(forbiddenRe.test(src), false, `${rel} contains forbidden claim`);
      assert.equal(metadataRe.test(src), false, `${rel} contains deliberation metadata`);
      const hits = scanStandaloneSanitization(src);
      assert.deepEqual(hits, [], `${rel} failed standalone sanitization: ${JSON.stringify(hits)}`);
    }
  }
});

test('formatSarif scrubs secrets, handles 100 KB unclosed PEM in <50ms, normalizes URIs, and guards rule lookup', () => {
  const attTok = ['AT', 'ATT3x'].join('') + 'AbCdEfGhIjKlMnOpQrStUvWx';
  const ghpTok = ['gh', 'p'].join('') + '_' + 'B'.repeat(32);
  const awsTok = ['AK', 'IA'].join('') + '1234567890ABCDEF';
  const stripeTok = ['sk_', 'live_'].join('') + 'C'.repeat(24);
  const bearerTok = 'Bearer ' + 'D'.repeat(28);
  const pemHdr = ['-----', 'BEGIN ', 'RSA PRIVATE ', 'KEY-----'].join('');
  const pemBody = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789abcdefghijklmnopqrstuvwxyz+/\n'.repeat(1650);
  const tailMarker = pemBody.slice(-48, -1);

  const t0 = performance.now();
  const raw = formatSarif({
    violations: [
      {
        ruleId: 'toString',
        severity: 'error',
        artifactId: awsTok,
        subjectCn: stripeTok,
        file: '../../etc/passwd',
        message: `found ${attTok} ${ghpTok} ${bearerTok}\n${pemHdr}\n${pemBody}`,
      },
      {
        ruleId: 'MISSING_SAN',
        severity: 'error',
        artifactId: 'edge',
        subjectCn: 'edge.example.com',
        file: '/etc/shadow',
        message: 'Missing SAN.',
      },
    ],
    warnings: [
      {
        ruleId: 'EXPIRING_SOON',
        severity: 'warning',
        artifactId: 'win',
        subjectCn: 'win.example.com',
        file: 'C:\\secrets\\..\\certs\\app.pem',
        message: 'Expiring soon.',
      },
    ],
  });
  const elapsedMs = performance.now() - t0;
  assert.ok(elapsedMs < 50, `SARIF 100 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
  for (const leaked of [attTok, ghpTok, awsTok, stripeTok, 'D'.repeat(28), pemHdr, tailMarker, '../', '/etc/shadow', 'C:/']) {
    assert.equal(raw.includes(leaked), false, `SARIF leaked ${leaked.slice(0, 12)}`);
  }
  const sarif = JSON.parse(raw);
  const uris = sarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
  assert.deepEqual(uris, ['etc/passwd', 'etc/shadow', 'secrets/certs/app.pem']);
  assert.equal(sarif.runs[0].results[0].message.text.includes('[REDACTED:PRIVATE_KEY]'), true);
});

test('Adversarial PEM linear scanning, malformed critical BasicConstraints refusal, depth truncation honesty, and strict numeric/manifest validation', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const leafPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.pem'), 'utf8');

    // 1. 521 KB unclosed PEM headers must complete in linear time (<50ms) with warning
    const bigUnclosed = '-----BEGIN CERTIFICATE-----\nAAAA\n'.repeat(15800);
    const t0 = performance.now();
    const unclosedRes = extractPemBlocks(bigUnclosed);
    const elapsedMs = performance.now() - t0;
    assert.ok(elapsedMs < 50, `extractPemBlocks on 521 KB unclosed PEM took ${elapsedMs.toFixed(2)}ms`);
    assert.equal(unclosedRes.blocks.length, 0);
    assert.ok(unclosedRes.warnings.some((w) => /unclosed|mismatched/i.test(w)));

    // 2. Trailing truncated block and mismatched BEGIN/END must emit explicit warnings
    const mixedRes = extractPemBlocks(`${leafPem}\n-----BEGIN CERTIFICATE-----\nMIIB_TRUNCATED\n`);
    assert.equal(mixedRes.blocks.length, 1);
    assert.ok(mixedRes.warnings.some((w) => /unclosed|mismatched/i.test(w)));
    const misRes = extractPemBlocks('-----BEGIN CERTIFICATE-----\nAAAA\n-----END TRUSTED CERTIFICATE-----\n');
    assert.equal(misRes.blocks.length, 0);
    assert.ok(misRes.warnings.some((w) => /unclosed|mismatched/i.test(w)));

    // 3. Critical malformed BasicConstraints (OID 2.5.29.19) must record malformedCriticalExtensionOIDs and fail closed in diagnostics/gate
    const leafDer = Buffer.from(pemToDer(leafPem));
    const bcOid = Buffer.from([0x06, 0x03, 0x55, 0x1d, 0x13]);
    const bcIdx = leafDer.indexOf(bcOid);
    assert.ok(bcIdx > 0, 'Expected BasicConstraints OID in fixture leaf cert');
    const octetIdx = leafDer.indexOf(0x04, bcIdx + bcOid.length);
    assert.ok(octetIdx > bcIdx, 'Expected OCTET STRING value in BasicConstraints extension');
    const corruptedDer = Buffer.from(leafDer);
    // Corrupt the inner DER SEQUENCE tag (0x30) to an invalid truncated tag so strict extension decoding flags malformed critical OID
    const innerOffset = octetIdx + 2;
    corruptedDer[innerOffset] = 0x30;
    corruptedDer[innerOffset + 1] = 0x7f;
    const corruptedCert = await parseX509CertificateDer(new Uint8Array(corruptedDer));
    assert.ok(corruptedCert.malformedCriticalExtensionOIDs.includes('2.5.29.19'));
    const corruptedDiag = diagnoseBundle([corruptedCert], now);
    assert.ok(corruptedDiag.findings.some((f) => f.severity === 'critical' && f.code === 'MALFORMED_CRITICAL_EXTENSION'));
    const badBcPath = path.join(fx.workspaceDir, 'bad_bc.der');
    fs.writeFileSync(badBcPath, corruptedDer);
    const badBcAction = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'bad_bc.der', INPUT_TARGET: '100' },
    });
    assert.equal(badBcAction.exitCode, 1);
    assert.match(badBcAction.stdout, /MALFORMED_CRITICAL_EXTENSION/);

    // 4. Directory nesting past MAX_DIR_DEPTH (32) must set truncatedByDepth and exit 2
    const deepRoot = path.join(fx.workspaceDir, 'deep_tree');
    let cur = deepRoot;
    fs.mkdirSync(cur);
    for (let i = 0; i < 36; i += 1) {
      cur = path.join(cur, `d${i}`);
      fs.mkdirSync(cur);
    }
    fs.writeFileSync(path.join(cur, 'deep.pem'), leafPem);
    const deepScan = await scanFleetDirectory(deepRoot, { maxFiles: 100 });
    assert.equal(deepScan.truncated, true);
    assert.equal(deepScan.truncatedByDepth, true);
    assert.ok(deepScan.notices.some((n) => /maximum directory depth/i.test(n)));
    const deepAction = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'deep_tree', INPUT_TARGET: '100' },
    });
    assert.equal(deepAction.exitCode, 2);
    assert.match(deepAction.stderr, /maximum safe scan depth/i);

    // 5. Strict decimal numeric validation (reject scientific notation / decimal floats)
    for (const badEnv of [
      { INPUT_TARGET: '1e2' },
      { INPUT_TARGET: '0x64' },
      { INPUT_MIN_DAYS: '14.0' },
      { INPUT_MIN_DAYS: '1e1' },
      { INPUT_MAX_FILES: '1e1' },
      { INPUT_MAX_FILES: '5.0' },
    ]) {
      const r = await runGitHubAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'certs/api-fullchain.pem', ...badEnv },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for ${JSON.stringify(badEnv)}`);
    }

    // 6. Malformed or duplicate manifest.pins fail closed with exit 2 and never return negative matched counts
    for (const [label, payload] of [
      ['null_entry.json', { pins: [null] }],
      ['empty_obj.json', { pins: [{}] }],
      ['dup_id.json', { pins: [{ id: 'x[0]', spkiSha256Base64: 'AAAA' }, { id: 'x[0]', spkiSha256Base64: 'BBBB' }] }],
    ]) {
      fs.writeFileSync(path.join(fx.workspaceDir, label), JSON.stringify(payload));
      const r = await runGitHubAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          INPUT_PATH: 'certs/api-fullchain.pem',
          INPUT_MODE: 'pin-check',
          INPUT_MANIFEST: label,
        },
      });
      assert.equal(r.exitCode, 2, `Expected exit 2 for manifest ${label}`);
    }

    const singleScan = await scanFleetDirectory(fx.fleetDir, { maxFiles: 10 });
    const firstId = singleScan.artifacts[0].artifactId;
    const dupGate = evaluateFleetGate(singleScan, {
      targetDays: 100,
      minDays: 0,
      nowDate: now,
      manifest: {
        pins: [
          null,
          { id: firstId, spkiSha256Base64: 'AAAA' },
          { id: firstId, spkiSha256Base64: 'BBBB' },
        ],
      },
    });
    assert.equal(dupGate.passed, false);
    assert.equal(dupGate.pinDrift.matched, 0);
    assert.equal(dupGate.pinDrift.invalidEntries, 2);
    assert.ok(dupGate.violations.some((v) => v.ruleId === 'PIN_MANIFEST_INVALID'));

    // 7. Symlinked GITHUB_OUTPUT / GITHUB_STEP_SUMMARY must fail closed without creating outside target
    const outsideDir = path.join(fx.tmp, 'outside_env_files');
    fs.mkdirSync(outsideDir);
    const outTarget = path.join(outsideDir, 'out.txt');
    const sumTarget = path.join(outsideDir, 'sum.md');
    const outLink = path.join(fx.tmp, 'link_out.txt');
    const sumLink = path.join(fx.tmp, 'link_sum.md');
    fs.symlinkSync(outTarget, outLink);
    fs.symlinkSync(sumTarget, sumLink);
    const symEnvRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_OUTPUT: outLink,
        GITHUB_STEP_SUMMARY: sumLink,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
      },
    });
    assert.equal(symEnvRes.exitCode, 2);
    assert.equal(fs.existsSync(outTarget), false);
    assert.equal(fs.existsSync(sumTarget), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

function buildDerExt(oidBytes, valueBytes, critical = false) {
  const parts = [makeDerTag(0x06, oidBytes)];
  if (critical) parts.push(Buffer.from([0x01, 0x01, 0xff]));
  parts.push(makeDerTag(0x04, valueBytes));
  return makeDerTag(0x30, Buffer.concat(parts));
}

function buildSyntheticCertDer({
  serialRaw = Buffer.from([0x01]),
  cn = 'api.synth.example',
  notBefore = '261201000000Z',
  notAfter = '270201000000Z',
  extensions = [],
  primitiveExtTag = false,
  duplicateExtBlock = false,
  spkiDer = null,
}) {
  const sha256EcdsaOid = Buffer.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
  const sigAlg = makeDerTag(0x30, makeDerTag(0x06, sha256EcdsaOid));
  const version = makeDerTag(0xa0, Buffer.from([0x02, 0x01, 0x02]));
  const serial = makeDerTag(0x02, serialRaw);
  const cnAttr = makeDerTag(
    0x30,
    Buffer.concat([makeDerTag(0x06, Buffer.from([0x55, 0x04, 0x03])), makeDerTag(0x0c, Buffer.from(cn, 'utf8'))])
  );
  const name = makeDerTag(0x30, makeDerTag(0x31, cnAttr));
  const validity = makeDerTag(
    0x30,
    Buffer.concat([
      makeDerTag(0x17, Buffer.from(notBefore, 'ascii')),
      makeDerTag(0x17, Buffer.from(notAfter, 'ascii')),
    ])
  );
  const defaultSpki = makeDerTag(
    0x30,
    Buffer.concat([
      makeDerTag(0x30, makeDerTag(0x06, Buffer.from([0x2b, 0x65, 0x70]))), // Ed25519
      makeDerTag(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.alloc(32, 0x11)])),
    ])
  );
  const tbsChildren = [version, serial, sigAlg, name, validity, name, spkiDer || defaultSpki];
  if (extensions.length > 0) {
    const extSeq = makeDerTag(0x30, Buffer.concat(extensions));
    tbsChildren.push(makeDerTag(primitiveExtTag ? 0x83 : 0xa3, extSeq));
    if (duplicateExtBlock) {
      tbsChildren.push(makeDerTag(0xa3, extSeq));
    }
  }
  const tbs = makeDerTag(0x30, Buffer.concat(tbsChildren));
  const sigBits = makeDerTag(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.alloc(64, 0x22)]));
  return new Uint8Array(makeDerTag(0x30, Buffer.concat([tbs, sigAlg, sigBits])));
}

test('RFC 5280 parity: extension OID tracking, strict DER/[3]/BER 0x80 refusal, serialNumber validation, inverted validity, IPv6 SAN & strict no-CN-fallback', async () => {
  const now = new Date('2026-12-25T12:00:00Z');
  const sanOid = Buffer.from([0x55, 0x1d, 0x11]); // 2.5.29.17
  const bcOid = Buffer.from([0x55, 0x1d, 0x13]); // 2.5.29.19
  const kuOid = Buffer.from([0x55, 0x1d, 0x0f]); // 2.5.29.15
  const customOid = Buffer.from([0x2b, 0x06, 0x01, 0x04, 0x01, 0x86, 0x8d, 0x1f, 0x01, 0x01]); // 1.3.6.1.4.1.99999.1.1

  // 1. Unrecognized critical OID + duplicate SAN (second duplicate must not overwrite first) + valid IPv6 SAN
  const ipv6Bytes = Buffer.from('20010db8000000000000ff0000428329', 'hex');
  const san1 = makeDerTag(0x30, makeDerTag(0x87, ipv6Bytes));
  const san2 = makeDerTag(0x30, makeDerTag(0x82, Buffer.from('evil.example.com', 'ascii')));
  const bcFalse = makeDerTag(0x30, Buffer.alloc(0));
  const extCertDer = buildSyntheticCertDer({
    cn: 'legacy-cn.example.com',
    extensions: [
      buildDerExt(bcOid, bcFalse, true),
      buildDerExt(sanOid, san1, false),
      buildDerExt(sanOid, san2, false),
      buildDerExt(customOid, Buffer.from([0x04, 0x01, 0xaa]), true),
    ],
  });
  const extCert = await parseX509CertificateDer(extCertDer);
  assert.ok(extCert.criticalExtensionOIDs.includes('2.5.29.19'));
  assert.ok(extCert.criticalExtensionOIDs.includes('1.3.6.1.4.1.99999.1.1'));
  assert.deepEqual(extCert.unrecognizedCriticalExtensionOIDs, ['1.3.6.1.4.1.99999.1.1']);
  assert.deepEqual(extCert.duplicateExtensionOIDs, ['2.5.29.17']);
  assert.deepEqual(extCert.sans, ['IP:2001:db8::ff00:42:8329']);
  assert.equal(extCert.hasSanExtension, true);
  assert.equal(extCert.publicKey.detail, 'Ed25519 (256-bit)');
  assert.equal(/-bit-\d+/.test(extCert.publicKey.detail), false);
  assert.equal(normalizeIpAddress('2001:0db8:0000:0000:0000:ff00:0042:8329'), '2001:db8::ff00:42:8329');

  // Strict RFC 2818/6125 no-CN-fallback whenever ANY SAN extension exists
  assert.equal(matchesCertificateHostname(extCert, 'legacy-cn.example.com'), false);
  assert.equal(matchesCertificateHostname(extCert, '2001:0db8:0000:0000:0000:ff00:0042:8329'), true);
  const ipv6Snippet = buildPinSnippets(extCert);
  assert.match(ipv6Snippet.curl, /https:\/\/\[2001:db8::ff00:42:8329\]/);

  // Empty SAN extension & Email-only SAN extension MUST forbid CN fallback
  const emptySanCert = await parseX509CertificateDer(
    buildSyntheticCertDer({
      cn: 'api.example.com',
      extensions: [buildDerExt(sanOid, makeDerTag(0x30, Buffer.alloc(0)), false)],
    })
  );
  assert.equal(emptySanCert.hasSanExtension, true);
  assert.equal(matchesCertificateHostname(emptySanCert, 'api.example.com'), false);
  const emailSanCert = await parseX509CertificateDer(
    buildSyntheticCertDer({
      cn: 'api.example.com',
      extensions: [buildDerExt(sanOid, makeDerTag(0x30, makeDerTag(0x81, Buffer.from('sec@example.com', 'utf8'))), false)],
    })
  );
  assert.equal(matchesCertificateHostname(emailSanCert, 'api.example.com'), false);
  const noSanCert = await parseX509CertificateDer(buildSyntheticCertDer({ cn: 'api.example.com' }));
  assert.equal(noSanCert.hasSanExtension, false);
  assert.equal(matchesCertificateHostname(noSanCert, 'api.example.com'), true);

  // Bad IP SAN length (5 bytes) flags malformed critical extension
  const badIpSan = makeDerTag(0x30, makeDerTag(0x87, Buffer.from([1, 2, 3, 4, 5])));
  const badIpCert = await parseX509CertificateDer(
    buildSyntheticCertDer({ extensions: [buildDerExt(sanOid, badIpSan, true)] })
  );
  assert.deepEqual(badIpCert.malformedCriticalExtensionOIDs, ['2.5.29.17']);

  // Malformed critical KeyUsage (unused bits = 8)
  const badKu = Buffer.from([0x03, 0x02, 0x08, 0x80]);
  const badKuCert = await parseX509CertificateDer(
    buildSyntheticCertDer({ extensions: [buildDerExt(kuOid, badKu, true)] })
  );
  assert.deepEqual(badKuCert.malformedCriticalExtensionOIDs, ['2.5.29.15']);

  const extDiag = diagnoseBundle([extCert], now);
  assert.ok(extDiag.findings.some((f) => f.severity === 'critical' && f.code === 'DUPLICATE_EXTENSION_OID'));
  assert.ok(extDiag.findings.some((f) => f.severity === 'warning' && f.code === 'UNRECOGNIZED_CRITICAL_EXTENSION'));

  // Gate surfaces duplicate & unrecognized critical OIDs
  const gateDup = evaluateFleetGate(
    {
      scannedFiles: 1,
      fileResults: [{ relPath: 'dup.der', format: 'DER', items: [{ artifactId: 'dup.der[0]', relPath: 'dup.der', format: 'DER', alias: null, item: extCert }], findings: extDiag.findings }],
      notices: [],
    },
    { targetDays: 100, minDays: 0, nowDate: now }
  );
  assert.equal(gateDup.passed, false);
  assert.ok(gateDup.violations.some((v) => v.ruleId === 'DUPLICATE_EXTENSION_OID'));
  assert.ok(gateDup.warnings.some((w) => w.ruleId === 'UNRECOGNIZED_CRITICAL_EXTENSION'));

  // 2. Reject primitive [3], duplicate [3], BER indefinite length 0x80, and non-SET RDN / constructed OCTET STRING
  const primExtDer = buildSyntheticCertDer({ extensions: [buildDerExt(bcOid, bcFalse, false)], primitiveExtTag: true });
  await assert.rejects(() => parseX509CertificateDer(primExtDer), /\[3\] tag must be constructed/);

  const dupExtBlockDer = buildSyntheticCertDer({ extensions: [buildDerExt(bcOid, bcFalse, false)], duplicateExtBlock: true });
  await assert.rejects(() => parseX509CertificateDer(dupExtBlockDer), /Duplicate X\.509 v3 extensions \[3\]/);

  const berIndefCert = new Uint8Array([0x30, 0x80, 0x02, 0x01, 0x01, 0x00, 0x00]);
  assert.throws(() => parseAsn1(berIndefCert, 0, berIndefCert.length, 0, undefined, { strictDer: true }), /indefinite length/i);
  await assert.rejects(() => parseX509CertificateDer(berIndefCert), /indefinite length/i);
  await assert.rejects(() => parsePkcs10CsrDer(berIndefCert), /indefinite length/i);

  // Constructed OCTET STRING extnValue forbidden in strict DER
  const constructedExt = makeDerTag(0x30, Buffer.concat([makeDerTag(0x06, bcOid), makeDerTag(0x24, bcFalse)]));
  await assert.rejects(
    () => parseX509CertificateDer(buildSyntheticCertDer({ extensions: [constructedExt] })),
    /primitive OCTET STRING/
  );

  // 3. Serial number validation (RFC 5280 Section 4.1.2.2)
  const serialCases = [
    { name: 'empty', raw: Buffer.alloc(0), expectCrit: true, prop: 'isEmpty' },
    { name: 'zero', raw: Buffer.from([0x00]), expectCrit: true, prop: 'isZero' },
    { name: 'negative', raw: Buffer.from([0x80]), expectCrit: true, prop: 'isNegative' },
    { name: 'over20', raw: Buffer.alloc(21, 0x01), expectWarn: true, prop: 'over20Octets' },
    { name: 'nonMinimal', raw: Buffer.from([0x00, 0x01]), expectWarn: true, prop: 'nonMinimal' },
  ];
  for (const sc of serialCases) {
    const c = await parseX509CertificateDer(buildSyntheticCertDer({ serialRaw: sc.raw }));
    assert.equal(c.serialMeta[sc.prop], true, `Expected serialMeta.${sc.prop} for ${sc.name}`);
    const d = diagnoseBundle([c], now);
    if (sc.expectCrit) {
      assert.ok(d.findings.some((f) => f.severity === 'critical' && f.code === 'INVALID_SERIAL_NUMBER'), sc.name);
    }
    if (sc.expectWarn) {
      assert.ok(d.findings.some((f) => f.severity === 'warning' && f.code === 'INVALID_SERIAL_NUMBER'), sc.name);
    }
  }
  // Valid positive 20-octet MSB-set serial with leading 0x00 (21 raw bytes) MUST pass cleanly
  const valid20Msb = Buffer.concat([Buffer.from([0x00, 0x80]), Buffer.alloc(19, 0x55)]);
  const okSerialCert = await parseX509CertificateDer(buildSyntheticCertDer({ serialRaw: valid20Msb }));
  assert.equal(okSerialCert.serialMeta.isNegative, false);
  assert.equal(okSerialCert.serialMeta.over20Octets, false);
  assert.equal(okSerialCert.serialMeta.nonMinimal, false);
  assert.equal(okSerialCert.serialMeta.byteLength, 20);
  assert.equal(okSerialCert.serialMeta.rawByteLength, 21);
  assert.equal(diagnoseBundle([okSerialCert], now).findings.some((f) => f.code === 'INVALID_SERIAL_NUMBER'), false);

  // 4. Inverted validity (notAfter < notBefore) MUST emit INVALID_VALIDITY_RANGE and NOT SC081/LIFETIME_OVER_398D
  const invCert = await parseX509CertificateDer(
    buildSyntheticCertDer({ notBefore: '270501000000Z', notAfter: '260101000000Z' })
  );
  assert.ok(invCert.validity.lifetimeMs < 0);
  const invDiag = diagnoseBundle([invCert], now);
  assert.ok(invDiag.findings.some((f) => f.severity === 'critical' && f.code === 'INVALID_VALIDITY_RANGE'));
  assert.equal(invDiag.findings.some((f) => f.code === 'LIFETIME_OVER_398D'), false);
  const invGate = evaluateFleetGate(
    {
      scannedFiles: 1,
      fileResults: [{ relPath: 'inv.der', format: 'DER', items: [{ artifactId: 'inv.der[0]', relPath: 'inv.der', format: 'DER', alias: null, item: invCert }], findings: invDiag.findings }],
      notices: [],
    },
    { targetDays: 47, minDays: 0, nowDate: now }
  );
  assert.ok(invGate.violations.some((v) => v.ruleId === 'INVALID_VALIDITY_RANGE'));
  assert.equal(invGate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), false);
});

test('Adversarial private-key smuggling (mislabelled PEM/JKS/PKCS#12), JKS 64-bit timestamp bounds, bounded symlink refusals, percent-encoded SARIF URI scrub, OWASP CSV & U+2028/U+2029 MD normalization', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const pkcs8Der = execFileSync(
      'openssl',
      ['pkcs8', '-topk8', '-nocrypt', '-in', 'leaf.key', '-outform', 'DER'],
      { cwd: fx.keysDir }
    );
    const pkcs8B64 = pkcs8Der.toString('base64').match(/.{1,64}/g).join('\n');

    // 1. Mislabelled PEM wrapping base64 DER private key -> PRIVATE_KEY_REFUSED (exit 2, zero key echo)
    const mislabelledPath = path.join(fx.workspaceDir, 'fake_cert.pem');
    const keyMarker = pkcs8B64.split('\n')[1].slice(0, 20);
    fs.writeFileSync(mislabelledPath, `-----BEGIN CERTIFICATE-----\n${pkcs8B64}\n-----END CERTIFICATE-----\n`);
    const misRes = await scanSingleArtifactFile(mislabelledPath, 'fake_cert.pem', '.pem', fs.statSync(mislabelledPath).size, { nowDate: now });
    assert.equal(misRes.ok, false);
    assert.equal(misRes.errorCode, 'PRIVATE_KEY_REFUSED');
    assert.equal(misRes.error.includes(keyMarker), false);
    await assert.rejects(() => inspectDerBytes(new Uint8Array(pkcs8Der)), (err) => err?.code === 'PRIVATE_KEY_REFUSED');

    // 2. Crafted 9-INTEGER ASN.1 SEQUENCE with 10-byte version int must return false in isDerPrivateKey without throwing
    const hugeVerSeq = new Uint8Array(
      makeDerTag(
        0x30,
        Buffer.concat([
          makeDerTag(0x02, Buffer.alloc(10, 0x01)),
          ...Array.from({ length: 8 }, () => makeDerTag(0x02, Buffer.from([0x05]))),
        ])
      )
    );
    assert.equal(isDerPrivateKey(hugeVerSeq), false);

    // 3. JKS with DER private key inside trustedCertEntry -> PRIVATE_KEY_REFUSED (pre-alloc zero-copy refusal)
    const evilJks = buildBinaryJks({
      version: 2,
      entries: [{ tag: 2, alias: 'smuggled', certDer: pkcs8Der }],
    });
    const evilJksPath = path.join(fx.workspaceDir, 'evil.jks');
    fs.writeFileSync(evilJksPath, evilJks);
    const evilJksRes = await scanSingleArtifactFile(evilJksPath, 'evil.jks', '.jks', evilJks.length, { nowDate: now });
    assert.equal(evilJksRes.ok, false);
    assert.equal(evilJksRes.errorCode, 'PRIVATE_KEY_REFUSED');

    // 4. JKS with overflowing 64-bit timestamp -> KEYSTORE_PARSE_ERROR
    const badTsJks = Buffer.from(
      buildBinaryJks({
        version: 2,
        entries: [{ tag: 2, alias: 'badts', certDer: pemToDer(fs.readFileSync(path.join(fx.keysDir, 'leaf.pem'), 'utf8')) }],
      })
    );
    // Offset: 4(magic) + 4(version) + 4(count) + 4(tag) + 2(aliasLen) + 5('badts') = 23
    badTsJks.writeBigInt64BE(0x7fffffffffffffffn, 23);
    const badTsPath = path.join(fx.workspaceDir, 'bad_ts.jks');
    fs.writeFileSync(badTsPath, badTsJks);
    const badTsRes = await scanSingleArtifactFile(badTsPath, 'bad_ts.jks', '.jks', badTsJks.length, { nowDate: now });
    assert.equal(badTsRes.ok, false);
    assert.equal(badTsRes.errorCode, 'KEYSTORE_PARSE_ERROR');
    assert.match(badTsRes.error, /timestamp/i);

    // 5. PKCS#12 embedding DER private key inside certBag -> PRIVATE_KEY_REFUSED
    const oidData = Buffer.from([0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01]);
    const oidCertBag = Buffer.from([0x06, 0x0b, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x0c, 0x0a, 0x01, 0x03]);
    const oidX509 = Buffer.from([0x06, 0x0a, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x16, 0x01]);
    const certBagSeq = makeDerTag(0x30, Buffer.concat([oidX509, makeDerTag(0xa0, makeDerTag(0x04, pkcs8Der))]));
    const safeBag = makeDerTag(0x30, Buffer.concat([oidCertBag, makeDerTag(0xa0, certBagSeq)]));
    const safeContents = makeDerTag(0x30, safeBag);
    const innerCi = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, safeContents))]));
    const authSafe = makeDerTag(0x30, Buffer.concat([oidData, makeDerTag(0xa0, makeDerTag(0x04, makeDerTag(0x30, innerCi)))]));
    const evilP12 = makeDerTag(0x30, Buffer.concat([Buffer.from([0x02, 0x01, 0x03]), authSafe]));
    const evilP12Path = path.join(fx.workspaceDir, 'evil.p12');
    fs.writeFileSync(evilP12Path, evilP12);
    const evilP12Res = await scanSingleArtifactFile(evilP12Path, 'evil.p12', '.p12', evilP12.length, { nowDate: now });
    assert.equal(evilP12Res.ok, false);
    assert.equal(evilP12Res.errorCode, 'PRIVATE_KEY_REFUSED');

    // 6. Direct symlink refusal on scanSingleArtifactFile and loadAndVerifyLicenseFile
    const directSym = path.join(fx.workspaceDir, 'sym_leaf.pem');
    fs.symlinkSync(path.join(fx.keysDir, 'leaf.pem'), directSym);
    const symScan = await scanSingleArtifactFile(directSym, 'sym_leaf.pem', '.pem', 500, { nowDate: now });
    assert.equal(symScan.ok, false);
    assert.equal(symScan.errorCode, 'SYMLINK_REFUSED');
    const symLic = loadAndVerifyLicenseFile(directSym, { nowDate: now });
    assert.equal(symLic.valid, false);
    assert.equal(symLic.status, 'UNREADABLE_FILE');

    // 7. Percent-encoded traversal & file:// URI scrubbing in formatSarif
    const travSarif = JSON.parse(
      formatSarif({
        violations: [
          { ruleId: 'PIN_MANIFEST_INVALID', severity: 'error', artifactId: 'a', subjectCn: 'c', file: '%2e%2e/%2e%2e/etc/passwd', message: 'bad' },
          { ruleId: 'INVALID_SERIAL_NUMBER', severity: 'error', artifactId: 'b', subjectCn: 'c', file: 'file:///etc/hosts', message: 'bad' },
          { ruleId: 'EXPIRED', severity: 'error', artifactId: 'd', subjectCn: 'c', file: 'foo/..%2fbar.pem', message: 'bad' },
        ],
        warnings: [],
      })
    );
    const travUris = travSarif.runs[0].results.map((r) => r.locations[0].physicalLocation.artifactLocation.uri);
    assert.deepEqual(travUris, ['etc/passwd', 'etc/hosts', 'foo/bar.pem']);

    // 8. Expanded OWASP CSV formula neutralization (pure 7-bit ASCII escapes)
    const formulaSamples = [
      '=1+1',
      '+cmd',
      '-2+3',
      '@SUM(A1)',
      '\t=1',
      '\r=1',
      '\n=1',
      '   =1+1',
      '\u22121',
      '\uFE621',
      '\uFE631',
      '\uFE661',
      '\uFE6Buser',
      '\uFF1D1+1',
      '\uFF0B1',
      '\uFF0D1',
      '\uFF20SUM',
      '\u00AD=1+1',
      '\u034F+1',
      '\u180E-1',
      '\u200B@SUM(A1)',
      '\uFEFF\u00AD \uFF1D1',
    ];
    for (const sample of formulaSamples) {
      assert.equal(sanitizeCsvCell(sample), `'${sample}`, `CSV trigger not neutralized for ${JSON.stringify(sample)}`);
    }
    assert.equal(sanitizeCsvCell('\u202E=1+1'), "'=1+1", 'BiDi override must be stripped and formula neutralized');
    assert.equal(sanitizeCsvCell('api.example.com'), 'api.example.com');

    // 9. Unicode U+2028 / U+2029 normalization in Markdown, HTML-Markdown, and Terminal output
    const sepInput = 'line1\u2028line2\u2029line3';
    assert.equal(/[\u2028\u2029]/.test(escapeMarkdown(sepInput)), false);
    assert.equal(/[\u2028\u2029]/.test(escapeHtmlMarkdown(sepInput)), false);
    const termOut = formatTerminal({
      passed: true,
      targetDays: 100,
      phase: 'Phase 2',
      minDays: 14,
      scannedFiles: 1,
      artifactCount: 1,
      inventory: [{ artifactId: 'a', format: 'PEM', role: 'Leaf', subjectCn: sepInput, lifetimeDays: 90, daysRemaining: 60, pin: 'sha256/x', status: 'PASS' }],
      violations: [],
      warnings: [],
    });
    assert.equal(/[\u2028\u2029]/.test(termOut), false);

    // 10. Repeated unclosed PEM warnings stay bounded
    const repeatUnclosed = '-----BEGIN UNKNOWN-----\nAAAA\n'.repeat(2000);
    const repRes = extractPemBlocks(repeatUnclosed);
    assert.equal(repRes.blocks.length, 0);
    assert.equal(repRes.warnings.length, 1);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Invalid clock fails closed across license, pin-drift, bundle diagnosis, and action runner; GitHub API enforces bounded stream reads, opaqueredirect refusal, and upsert body cancel', async () => {
  const fx = buildActionFixtures();
  try {
    const invalidDate = new Date('invalid');
    const kp = crypto.generateKeyPairSync('ed25519');
    const expiredLic = signOfflineLicense(
      {
        licenseId: 'lic-expired-clock',
        plan: 'team',
        org: 'Clock Test Org',
        seats: 5,
        issuedAt: '2025-01-01T00:00:00Z',
        expiresAt: '2025-06-01T00:00:00Z',
        graceDays: 0,
        keyId: 'k1',
      },
      kp.privateKey
    );

    // 1. Invalid Date must fail closed in verifyOfflineLicense instead of passing expired license as VALID
    const licRes = verifyOfflineLicense(expiredLic, {
      nowDate: invalidDate,
      publicKey: kp.publicKey,
    });
    assert.equal(licRes.valid, false);
    assert.equal(licRes.status, 'INVALID_CLOCK');

    // 2. Invalid Date must fail closed in buildBaselineManifest, evaluateFleetGate, and diagnoseBundle
    const emptyScan = { scannedFiles: 0, fileResults: [], notices: [] };
    assert.throws(() => buildBaselineManifest(emptyScan, { nowDate: invalidDate }), /Invalid evaluation clock timestamp/i);
    assert.throws(
      () => evaluateFleetGate(emptyScan, { targetDays: 100, minDays: 14, nowDate: invalidDate }),
      /Invalid evaluation clock timestamp/i
    );
    assert.throws(() => diagnoseBundle([], invalidDate), /Invalid evaluation clock timestamp/i);

    // 3. Invalid Date must fail closed with exit 2 in runGitHubAction
    const badClockRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: invalidDate,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
      },
    });
    assert.equal(badClockRun.exitCode, 2);
    assert.match(badClockRun.stderr, /Invalid evaluation clock timestamp/i);

    const validNow = new Date('2026-12-25T12:00:00Z');
    const basePrEnv = {
      GITHUB_WORKSPACE: fx.workspaceDir,
      INPUT_PATH: 'certs/api-fullchain.pem',
      INPUT_TARGET: '100',
      INPUT_MIN_DAYS: '0',
      'INPUT_POST-PR-COMMENT': 'true',
      'INPUT_GITHUB-TOKEN': 'ghp_testtoken1234567890',
      GITHUB_REPOSITORY: 'org/repo',
      GITHUB_REF: 'refs/pull/42/merge',
      GITHUB_API_URL: 'https://api.github.com',
    };

    // 4. Oversized PR comments GET stream (> 2 MiB) cancels stream cleanly and skips POST/PATCH write
    let oversizedCanceled = false;
    let oversizedCalls = 0;
    const oversizedRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: basePrEnv,
      fetchImpl: async () => {
        oversizedCalls += 1;
        const chunk = new Uint8Array(512 * 1024);
        let sent = 0;
        const stream = new ReadableStream({
          pull(controller) {
            if (sent < 6) {
              sent += 1;
              controller.enqueue(chunk);
            } else {
              controller.close();
            }
          },
          cancel() {
            oversizedCanceled = true;
          },
        });
        return {
          status: 200,
          type: 'basic',
          headers: { get: () => '' },
          body: stream,
        };
      },
    });
    assert.equal(oversizedCalls, 1);
    assert.equal(oversizedCanceled, true);
    assert.match(oversizedRun.stdout, /exceeded/i);

    // 5. opaqueredirect response is blocked immediately in 1 attempt, body canceled, no comment write
    let redirectCanceled = false;
    let redirectCalls = 0;
    const redirectRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: basePrEnv,
      fetchImpl: async () => {
        redirectCalls += 1;
        return {
          status: 200,
          type: 'opaqueredirect',
          headers: { get: () => '' },
          body: {
            async cancel() {
              redirectCanceled = true;
            },
          },
        };
      },
    });
    assert.equal(redirectCalls, 1);
    assert.equal(redirectCanceled, true);
    assert.match(redirectRun.stdout, /redirect blocked/i);

    // 6. Successful POST upsert cancels response body once
    let writeBodyCanceled = 0;
    const calls = [];
    const okUpsertRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: validNow,
      env: basePrEnv,
      fetchImpl: async (url, init) => {
        calls.push({ url, method: init?.method });
        if (init?.method === 'GET') {
          return {
            status: 200,
            type: 'basic',
            headers: { get: () => '' },
            text: async () => '[]',
          };
        }
        return {
          status: 201,
          type: 'basic',
          headers: { get: () => '' },
          body: {
            async cancel() {
              writeBodyCanceled += 1;
            },
          },
        };
      },
    });
    assert.equal(okUpsertRun.exitCode, 0, okUpsertRun.stderr || okUpsertRun.stdout);
    assert.equal(calls.length, 2);
    assert.equal(calls[1].method, 'POST');
    assert.equal(writeBodyCanceled, 1);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('validateGithubApiUrl enforces IPv6 Global Unicast 2000::/3 allowlist and raw path traversal refusal', () => {
  for (const badUrl of [
    'https://[::127.0.0.1]',
    'https://[::169.254.169.254]',
    'https://[100::1]',
    'https://[2002:7f00:0001::1]',
    'https://[2001:db8::1]',
    'https://api.github.com/repos/../admin',
    'https://api.github.com/repos/%2e%2e/admin',
  ]) {
    assert.equal(validateGithubApiUrl(badUrl).ok, false, `Expected reject for ${badUrl}`);
  }
  assert.equal(validateGithubApiUrl('https://api.github.com').ok, true);
});

test('skipped empty files report scannedFiles=0 and os.tmpdir is omitted when GITHUB_WORKSPACE is set', async () => {
  const fx = buildActionFixtures();
  try {
    const emptyCert = path.join(fx.workspaceDir, 'empty.pem');
    fs.writeFileSync(emptyCert, '');
    const emptyDir = path.join(fx.workspaceDir, 'empty_only_dir');
    fs.mkdirSync(emptyDir, { recursive: true });
    fs.writeFileSync(path.join(emptyDir, 'empty.pem'), '');

    const singleEmpty = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'empty.pem',
      },
    });
    assert.equal(singleEmpty.exitCode, 2, singleEmpty.stderr || singleEmpty.stdout);
    assert.equal(singleEmpty.outputs.passed, 'false');
    assert.match(singleEmpty.stderr, /empty \(0 bytes\)/i);

    const dirEmptyRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'empty_only_dir',
      },
    });
    assert.equal(dirEmptyRun.exitCode, 2);
    assert.equal(dirEmptyRun.outputs.passed, 'false');
    assert.match(dirEmptyRun.stderr, /empty \(0 bytes\)/i);

    const unmatchedGlobRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs',
        INPUT_GLOB: '*.doesnotmatch',
      },
    });
    assert.equal(unmatchedGlobRun.exitCode, 2);
    assert.equal(unmatchedGlobRun.outputs.passed, 'false');
    assert.equal(unmatchedGlobRun.outputs['scanned-files'], '0');
    assert.equal(unmatchedGlobRun.outputs['artifact-count'], '0');

    const dirEmpty = await scanFleetDirectory(emptyDir, { nowDate: new Date('2026-12-25T12:00:00Z') });
    assert.equal(dirEmpty.ok, false);
    assert.equal(dirEmpty.exitCode, 2);
    assert.equal(dirEmpty.errorCode, 'EMPTY_CERTIFICATE_FILE');

    // Mixed fleet containing valid cert + 0-byte cert must fail closed (never vacuous pass).
    const mixedDir = path.join(fx.workspaceDir, 'mixed_empty_dir');
    fs.mkdirSync(mixedDir, { recursive: true });
    const validPem = fs.readFileSync(path.join(fx.workspaceDir, 'certs', 'api-fullchain.pem'), 'utf8');
    fs.writeFileSync(path.join(mixedDir, 'valid.pem'), validPem);
    fs.writeFileSync(path.join(mixedDir, 'empty.pem'), '');
    const mixedRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'mixed_empty_dir',
      },
    });
    assert.equal(mixedRun.exitCode, 2);
    assert.equal(mixedRun.outputs.passed, 'false');

    // Glob ** matches zero-or-more path segments (root + nested files).
    const globDir = path.join(fx.workspaceDir, 'glob_tree');
    fs.mkdirSync(path.join(globDir, 'certs', 'sub'), { recursive: true });
    fs.writeFileSync(path.join(globDir, 'root.pem'), validPem);
    fs.writeFileSync(path.join(globDir, 'certs', 'api.pem'), validPem);
    fs.writeFileSync(path.join(globDir, 'certs', 'sub', 'deep.pem'), validPem);

    const anyPemScan = await scanFleetDirectory(globDir, { glob: '**/*.pem', nowDate: new Date('2026-12-25T12:00:00Z') });
    assert.equal(anyPemScan.ok, true);
    assert.equal(anyPemScan.scannedFiles, 3);
    assert.deepEqual(
      anyPemScan.fileResults.map((r) => r.relPath).sort(),
      ['certs/api.pem', 'certs/sub/deep.pem', 'root.pem']
    );

    const certsPemScan = await scanFleetDirectory(globDir, { glob: 'certs/**/*.pem', nowDate: new Date('2026-12-25T12:00:00Z') });
    assert.equal(certsPemScan.ok, true);
    assert.equal(certsPemScan.scannedFiles, 2);
    assert.deepEqual(
      certsPemScan.fileResults.map((r) => r.relPath).sort(),
      ['certs/api.pem', 'certs/sub/deep.pem']
    );

    // Absolute file under os.tmpdir() outside GITHUB_WORKSPACE (without RUNNER_TEMP) must fail closed
    const outsideRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: new Date('2026-12-25T12:00:00Z'),
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: fx.licPath,
      },
    });
    assert.equal(outsideRun.exitCode, 2);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pro tier fails closed on truncated fleet scan unless partial max-files is explicitly requested', async () => {
  const fx = buildActionFixtures();
  const now = new Date('2026-12-25T12:00:00Z');
  try {
    const validPem = fs.readFileSync(path.join(fx.workspaceDir, 'certs', 'api-fullchain.pem'), 'utf8');
    const proCapDir = path.join(fx.workspaceDir, 'pro_fleet_1001');
    fs.mkdirSync(proCapDir);
    for (let i = 1; i <= 1001; i += 1) {
      fs.writeFileSync(path.join(proCapDir, `svc_${i}.pem`), validPem);
    }
    const proTruncDefault = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'pro_fleet_1001',
        INPUT_TARGET: '100',
      },
    });
    assert.equal(proTruncDefault.exitCode, 2, 'Pro fleet hitting default 1000-file cap without partial max-files must exit 2');
    assert.match(proTruncDefault.stderr, /incomplete/i);

    const proPartialOptIn = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'pro_fleet_1001',
        INPUT_TARGET: '100',
        'INPUT_MAX-FILES': '5',
      },
    });
    assert.equal(proPartialOptIn.exitCode, 0, proPartialOptIn.stderr || proPartialOptIn.stdout);

    const proClean = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        INPUT_PATH: 'certs',
        INPUT_TARGET: '100',
      },
    });
    assert.equal(proClean.exitCode, 0, proClean.stderr || proClean.stdout);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('CA/B Forum BR 1.6.4 and 6.3.2 inclusive +1000ms validity span across parser and SC-081v3 gate', async () => {
  const formatUtcTime = (ms) => {
    const d = new Date(ms);
    const pad = (n) => String(n).padStart(2, '0');
    return (
      String(d.getUTCFullYear()).slice(-2) +
      pad(d.getUTCMonth() + 1) +
      pad(d.getUTCDate()) +
      pad(d.getUTCHours()) +
      pad(d.getUTCMinutes()) +
      pad(d.getUTCSeconds()) +
      'Z'
    );
  };
  const MS_DAY = 86400000;
  const startMs = Date.UTC(2026, 11, 1, 0, 0, 0);
  const evalClock = new Date('2026-12-25T12:00:00Z');

  const evalLeaf = async (endDeltaMs, targetDays, label) => {
    const der = buildSyntheticCertDer({
      cn: `${label}.synth.example`,
      notBefore: formatUtcTime(startMs),
      notAfter: formatUtcTime(startMs + endDeltaMs),
    });
    const parsed = await parseX509CertificateDer(der, 0);
    const gate = evaluateFleetGate(
      {
        scannedFiles: 1,
        fileResults: [
          {
            relPath: `${label}.der`,
            format: 'DER',
            items: [{ artifactId: `${label}.der[0]`, relPath: `${label}.der`, format: 'DER', alias: null, item: parsed }],
            findings: diagnoseBundle([parsed], evalClock).findings,
          },
        ],
        notices: [],
      },
      { targetDays, minDays: 0, nowDate: evalClock }
    );
    return { parsed, gate };
  };

  // 100d boundaries
  const r100Minus = await evalLeaf(100 * MS_DAY - 1000, 100, 'd100m1');
  const r100Exact = await evalLeaf(100 * MS_DAY, 100, 'd100eq');
  const r100Plus = await evalLeaf(100 * MS_DAY + 1000, 100, 'd100p1');
  assert.equal(r100Minus.parsed.validity.lifetimeMs, 100 * MS_DAY);
  assert.equal(r100Exact.parsed.validity.lifetimeMs, 100 * MS_DAY + 1000);
  assert.equal(r100Plus.parsed.validity.lifetimeMs, 100 * MS_DAY + 2000);
  assert.equal(r100Minus.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), false);
  assert.equal(r100Exact.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), true);
  assert.equal(r100Plus.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), true);
  assert.equal(r100Minus.gate.inventory[0].lifetimeMs, 100 * MS_DAY);
  assert.equal(r100Exact.gate.inventory[0].lifetimeMs, 100 * MS_DAY + 1000);

  // 200d boundaries
  const r200Minus = await evalLeaf(200 * MS_DAY - 1000, 200, 'd200m1');
  const r200Exact = await evalLeaf(200 * MS_DAY, 200, 'd200eq');
  assert.equal(r200Minus.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), false);
  assert.equal(r200Exact.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), true);

  // Negative delta (notAfter < notBefore) must still report INVALID_VALIDITY_RANGE and never SC081
  const rInv = await evalLeaf(-1000, 100, 'inv1s');
  assert.equal(rInv.parsed.validity.lifetimeMs, -1000);
  assert.equal(rInv.gate.violations.some((v) => v.ruleId === 'INVALID_VALIDITY_RANGE'), true);
  assert.equal(rInv.gate.violations.some((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED'), false);

  // Verify sub-0.005d excess (100d + 1s inclusive) never formats as "100.00d exceeds <=100d"
  const sc081ExactMsg = r100Exact.gate.violations.find((v) => v.ruleId === 'SC081_LIFETIME_EXCEEDED')?.message || '';
  assert.equal(sc081ExactMsg.includes('100.00d exceeds'), false, `Unexpected rounded message: ${sc081ExactMsg}`);
  assert.match(sc081ExactMsg, /100\.01d \(100d \+ 1s inclusive\) exceeds SC-081v3 <=100d mandate/);
  assert.equal(r100Exact.gate.tool, 'certclave-github-action');
});

test('License hardening: maxSeats bounds, whitespace/non-string claims, non-Date nowDate, strict ISO rollover, safe JSON, signature stripping, and monthly/Polar lease refusal', async () => {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const now = new Date('2026-12-25T12:00:00Z');
  const baseClaims = {
    licenseId: 'lic_hardened_01',
    plan: 'team',
    org: 'Acme Security',
    seats: 25,
    issuedAt: '2026-12-01T00:00:00Z',
    expiresAt: '2027-12-11T00:00:00Z',
    graceDays: 14,
    keyId: 'cc-ed25519-test-v1',
  };

  assert.equal(VALID_PLANS.team.maxSeats, 100);
  assert.equal(VALID_PLANS.enterprise.maxSeats, 1000);

  // 1. maxSeats upper/lower bounds
  const teamAtMax = signOfflineLicense({ ...baseClaims, seats: 100 }, privateKey);
  assert.equal(verifyOfflineLicense(teamAtMax, { nowDate: now, publicKey }).status, 'VALID');
  const teamOverMax = signOfflineLicense({ ...baseClaims, seats: 101 }, privateKey);
  assert.equal(verifyOfflineLicense(teamOverMax, { nowDate: now, publicKey }).status, 'INVALID_SEATS');
  const entAtMax = signOfflineLicense({ ...baseClaims, plan: 'enterprise', seats: 1000 }, privateKey);
  assert.equal(verifyOfflineLicense(entAtMax, { nowDate: now, publicKey }).status, 'VALID');
  const entOverMax = signOfflineLicense({ ...baseClaims, plan: 'enterprise', seats: 1001 }, privateKey);
  assert.equal(verifyOfflineLicense(entOverMax, { nowDate: now, publicKey }).status, 'INVALID_SEATS');
  assert.equal(verifyOfflineLicense({ ...teamAtMax, seats: 0 }, { nowDate: now, publicKey }).status, 'INVALID_SEATS');
  assert.equal(verifyOfflineLicense({ ...teamAtMax, seats: 1.5 }, { nowDate: now, publicKey }).status, 'INVALID_SEATS');

  // 2. Whitespace-only & non-string claims rejected in both signOfflineLicense and verifyOfflineLicense
  for (const badPatch of [
    { licenseId: '   ' },
    { org: ' \t ' },
    { keyId: '' },
    { licenseId: 123 },
    { org: 456 },
    { keyId: 789 },
  ]) {
    assert.throws(() => signOfflineLicense({ ...baseClaims, ...badPatch }, privateKey));
    const vRes = verifyOfflineLicense({ ...teamAtMax, ...badPatch }, { nowDate: now, publicKey });
    assert.equal(vRes.valid, false);
    assert.equal(vRes.status, 'MISSING_CLAIMS');
  }

  // 3. Non-Date nowDate fails closed across license_engine, action_runner, pin_drift_gate, fleet_scanner, x509_der_parser
  for (const badNow of ['not-a-date', null, 12345, {}]) {
    const r = verifyOfflineLicense(teamAtMax, { nowDate: badNow, publicKey });
    assert.equal(r.valid, false);
    assert.equal(r.status, 'INVALID_CLOCK');
    assert.throws(() => buildBaselineManifest({ fileResults: [] }, { nowDate: badNow }), /Invalid evaluation clock timestamp/);
    assert.throws(
      () => evaluateFleetGate({ scannedFiles: 0, fileResults: [], notices: [] }, { nowDate: badNow }),
      /Invalid evaluation clock timestamp/
    );
  }
  assert.throws(() => diagnoseBundle([], null), /Invalid evaluation clock timestamp/);
  assert.throws(() => diagnoseBundle([], 'not-a-date'), /Invalid evaluation clock timestamp/);

  const fx = buildActionFixtures();
  try {
    const badScanSingle = await scanSingleArtifactFile(
      path.join(fx.workspaceDir, 'certs/api-fullchain.pem'),
      'certs/api-fullchain.pem',
      '.pem',
      1000,
      { nowDate: 'not-a-date' }
    );
    assert.equal(badScanSingle.ok, false);
    assert.equal(badScanSingle.errorCode, 'INVALID_CLOCK');
    const badScanDir = await scanFleetDirectory(fx.fleetDir, { nowDate: null });
    assert.equal(badScanDir.ok, false);
    assert.equal(badScanDir.errorCode, 'INVALID_CLOCK');
    const badActionClock = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: 'not-a-date',
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'certs/api-fullchain.pem' },
    });
    assert.equal(badActionClock.exitCode, 2);
    assert.match(badActionClock.stderr, /Invalid evaluation clock timestamp/);

    // 4. Strict ISO rollover rejection & parseSafeJsonObject array/prototype-pollution guards
    assert.equal(Number.isNaN(parseStrictIsoUtcMs('2027-02-30T00:00:00Z')), true);
    assert.equal(Number.isNaN(parseStrictIsoUtcMs('2026-02-29T00:00:00Z')), true);
    assert.equal(Number.isNaN(parseStrictIsoUtcMs('2027-03-01T00:00:00')), true);
    assert.equal(Number.isFinite(parseStrictIsoUtcMs('2027-03-01T00:00:00+02:00')), true);
    assert.throws(
      () => signOfflineLicense({ ...baseClaims, expiresAt: '2027-02-30T00:00:00Z' }, privateKey),
      /ISO-8601/
    );
    assert.equal(
      verifyOfflineLicense({ ...teamAtMax, expiresAt: '2027-02-30T00:00:00Z' }, { nowDate: now, publicKey }).status,
      'INVALID_DATES'
    );
    assert.equal(verifyOfflineLicense('[]', { nowDate: now, publicKey }).status, 'MALFORMED_LICENSE');
    assert.equal(
      verifyOfflineLicense('{"__proto__":{"polluted":true},"version":1}', { nowDate: now, publicKey }).status,
      'MALFORMED_JSON'
    );
    assert.equal(
      verifyOfflineLicense('{"constructor":{"prototype":{}}}', { nowDate: now, publicKey }).status,
      'MALFORMED_JSON'
    );

    // 5. Strip signature from NOT_YET_VALID and EXPIRED claims + renewal link points to certclave-cli.revclamp.com/#pricing
    const futureRes = verifyOfflineLicense(teamAtMax, { nowDate: new Date('2026-01-01T00:00:00Z'), publicKey });
    assert.equal(futureRes.status, 'NOT_YET_VALID');
    assert.equal('signature' in futureRes.claims, false, 'NOT_YET_VALID claims must strip signature');
    const expiredRes = verifyOfflineLicense(teamAtMax, { nowDate: new Date('2028-06-01T00:00:00Z'), publicKey });
    assert.equal(expiredRes.status, 'EXPIRED');
    assert.equal('signature' in expiredRes.claims, false, 'EXPIRED claims must strip signature');
    assert.ok(expiredRes.error.includes('https://certclave-cli.revclamp.com/#pricing'));

    // 6. Polar cache lease, monthly/online flags, team_monthly/starter, and raw Polar key guidance
    const polarLeaseDoc = {
      kind: 'polar_cache_lease',
      version: 1,
      licenseId: 'lic_monthly_01',
      plan: 'team',
      org: 'Monthly Buyer',
      seats: 10,
      issuedAt: '2026-12-20T00:00:00Z',
      expiresAt: '2026-12-27T00:00:00Z',
      lastSeenAt: '2026-12-25T00:00:00Z',
      keyId: 'cc-ed25519-test-v1',
      signature: teamAtMax.signature,
    };
    const leaseRes = verifyOfflineLicense(polarLeaseDoc, { nowDate: now, publicKey });
    assert.equal(leaseRes.valid, false);
    assert.equal(leaseRes.status, 'OFFLINE_PLAN_NOT_ALLOWED');
    assert.match(leaseRes.error, /\$399\/yr/);
    assert.match(leaseRes.error, /\$999\/yr/);
    assert.match(leaseRes.error, /\$39\/mo/);
    assert.ok(leaseRes.error.includes('https://certclave-cli.revclamp.com/#pricing'));

    for (const blockedDoc of [
      { ...teamAtMax, billingCadence: 'monthly' },
      { ...teamAtMax, licenseMode: 'online' },
      { ...teamAtMax, plan: 'team_monthly' },
      { ...teamAtMax, plan: 'starter' },
    ]) {
      const res = verifyOfflineLicense(blockedDoc, { nowDate: now, publicKey });
      assert.equal(res.valid, false);
      assert.equal(res.status, 'OFFLINE_PLAN_NOT_ALLOWED');
    }

    const rawKeyRes = verifyOfflineLicense('CERTCLAVE-ABCD-1234-EFGH-5678', { nowDate: now, publicKey });
    assert.equal(rawKeyRes.valid, false);
    assert.equal(rawKeyRes.status, 'MALFORMED_JSON');
    assert.match(rawKeyRes.error, /certclave-pro activate/);
    assert.match(rawKeyRes.error, /\$399\/yr/);
    assert.match(rawKeyRes.error, /\$999\/yr/);

    const leaseAction = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: JSON.stringify(polarLeaseDoc),
        INPUT_PATH: 'certs',
      },
    });
    assert.equal(leaseAction.exitCode, 2);
    assert.match(leaseAction.stderr, /OFFLINE_PLAN_NOT_ALLOWED/);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Pre-format XML/JSON secret scrubbing, formatJson token redaction, BiDi stripping, and formatMarkdown HTML escaping', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const xmlSecret = 'sec<>&"\'tok_99';
    const jsonSecret = 'sec"quote\\tok_88';
    const unenvGhp = ['gh', 'p_'].join('') + 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4';
    const bidi = '\u202E';
    const hostileCn = `${bidi}${xmlSecret} ${jsonSecret} ${unenvGhp} <script>alert(1)</script>`;

    const synthDer = buildSyntheticCertDer({
      cn: hostileCn,
      notBefore: '261201000000Z',
      notAfter: '270315000000Z', // >100d so violations also carry subjectCn
    });
    const hostilePath = path.join(fx.workspaceDir, 'hostile_secrets.der');
    fs.writeFileSync(hostilePath, synthDer);

    const sumFile = path.join(fx.tmp, 'scrub_summary.md');
    const res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        GITHUB_STEP_SUMMARY: sumFile,
        'INPUT_GITHUB-TOKEN': xmlSecret,
        GITHUB_TOKEN: jsonSecret,
        INPUT_PATH: 'hostile_secrets.der',
        INPUT_TARGET: '100',
        'INPUT_SARIF-FILE': 'scrub/out.sarif',
        'INPUT_JUNIT-FILE': 'scrub/out.xml',
        'INPUT_JSON-FILE': 'scrub/out.json',
      },
    });
    assert.equal(res.exitCode, 1);

    const sarifOut = fs.readFileSync(path.join(fx.workspaceDir, 'scrub/out.sarif'), 'utf8');
    const junitOut = fs.readFileSync(path.join(fx.workspaceDir, 'scrub/out.xml'), 'utf8');
    const jsonOut = fs.readFileSync(path.join(fx.workspaceDir, 'scrub/out.json'), 'utf8');
    const summaryOut = fs.readFileSync(sumFile, 'utf8');
    const stdoutClean = stripAddMaskLines(res.stdout);

    // Pre-format scrub must prevent XML-escaped and JSON-escaped secret survival + strip BiDi + redact un-env tokens
    assert.equal(junitOut.includes('sec&lt;&gt;&amp;&quot;&apos;tok_99'), false, 'JUnit leaked XML-escaped secret');
    assert.equal(junitOut.includes(xmlSecret), false);
    assert.equal(sarifOut.includes('sec\\"quote\\\\tok_88'), false, 'SARIF leaked JSON-escaped secret');
    assert.equal(jsonOut.includes('sec\\"quote\\\\tok_88'), false, 'JSON leaked JSON-escaped secret');
    assert.equal(jsonOut.includes(unenvGhp), false, 'JSON leaked un-env GitHub PAT');
    assert.doesNotThrow(() => JSON.parse(sarifOut));
    assert.doesNotThrow(() => JSON.parse(jsonOut));

    for (const [name, text] of Object.entries({ sarifOut, junitOut, jsonOut, summaryOut, stdoutClean })) {
      assert.equal(text.includes(xmlSecret), false, `${name} leaked xmlSecret`);
      assert.equal(text.includes(jsonSecret), false, `${name} leaked jsonSecret`);
      assert.equal(text.includes(unenvGhp), false, `${name} leaked un-env token`);
      assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(text), false, `${name} retained BiDi control chars`);
    }

    // Baseline mode also scrubs secrets before JSON.stringify
    const blRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      publicKey: fx.publicKey,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        REVCLAVE_LICENSE_KEY: fx.licJson,
        GITHUB_TOKEN: jsonSecret,
        INPUT_PATH: 'hostile_secrets.der',
        INPUT_MODE: 'baseline',
        'INPUT_BASELINE-OUT': 'scrub/pins.json',
      },
    });
    assert.equal(blRes.exitCode, 0, blRes.stderr || blRes.stdout);
    const baselineRaw = fs.readFileSync(path.join(fx.workspaceDir, 'scrub/pins.json'), 'utf8');
    assert.equal(baselineRaw.includes('sec\\"quote\\\\tok_88'), false, 'Baseline leaked JSON-escaped secret');
    assert.equal(baselineRaw.includes(unenvGhp), false, 'Baseline leaked un-env PAT');
    assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(baselineRaw), false, 'Baseline retained BiDi chars');
    assert.equal(JSON.parse(baselineRaw).generator, 'certclave-github-action');

    // Direct library formatJson & formatMarkdown + escapeWorkflowData/escapeHtmlMarkdown/scrubSarifText
    const directReport = {
      passed: false,
      standard: 'CA/B Forum Ballot SC-081v3',
      targetDays: 100,
      phase: 'Phase 2',
      minDays: 14,
      scannedFiles: 1,
      artifactCount: 1,
      inventory: [
        {
          artifactId: 'a.pem[0]',
          format: 'PEM',
          role: 'Leaf',
          subjectCn: `\u202E<script>alert(1)</script>${unenvGhp}\x07`,
          lifetimeDays: 90,
          daysRemaining: 60,
          pin: 'sha256/abc',
          status: 'FAIL',
        },
      ],
      violations: [
        {
          ruleId: 'TEST',
          severity: 'error',
          artifactId: 'a.pem[0]',
          subjectCn: '<img onerror=1>',
          message: `bad ${unenvGhp} \u2066[x](javascript:1)`,
        },
      ],
      warnings: [],
      notices: ['\u202E<svg onload=1>'],
    };
    const directJson = formatJson(directReport);
    assert.equal(directJson.includes(unenvGhp), false, 'Direct formatJson must scrub tokens');
    assert.equal(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u202A-\u202E\u2066-\u2069]/.test(directJson), false);
    const directMd = formatMarkdown(directReport);
    assert.equal(directMd.includes('<script>'), false, 'Direct formatMarkdown must HTML-escape <script>');
    assert.equal(directMd.includes('<img'), false, 'Direct formatMarkdown must HTML-escape <img>');
    assert.equal(directMd.includes('<svg'), false, 'Direct formatMarkdown must HTML-escape notices');
    assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(directMd), false);
    assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(scrubSarifText('\u202A\u202E\u2066\u2069ok')), false);
    assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(escapeWorkflowData('\u202A\u202E\u2066\u2069ok')), false);
    assert.equal(/[\u202A-\u202E\u2066-\u2069]/.test(escapeHtmlMarkdown('\u202A\u202E\u2066\u2069ok')), false);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Encrypted .p12 notices, SCAN_INCOMPLETE fail-closed on mixed fleets / >32-block PEM / unreadable dirs, and Action-native output labels', async () => {
  const fx = buildActionFixtures();
  const unreadableDirs = [];
  try {
    const now = new Date('2026-12-25T12:00:00Z');
    const leafPem = fs.readFileSync(path.join(fx.keysDir, 'leaf.pem'), 'utf8');

    // Build standard password-encrypted PKCS#12 (cert bags encrypted, NO -certpbe NONE)
    const encP12Path = path.join(fx.workspaceDir, 'encrypted_only.p12');
    ossl(fx.keysDir, [
      'pkcs12', '-export',
      '-in', 'leaf.pem',
      '-inkey', 'leaf.key',
      '-passout', 'pass:demo1234',
      '-out', encP12Path,
    ]);

    // 1. Single encrypted .p12 -> exit 2 WITH ::warning:: notice containing -certpbe NONE guidance
    const singleEncRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'encrypted_only.p12', INPUT_TARGET: '100' },
    });
    assert.equal(singleEncRes.exitCode, 2);
    assert.match(singleEncRes.stdout, /::warning title=CertClave ScanNotice::.*-certpbe NONE/);
    assert.match(singleEncRes.stderr, /-certpbe NONE/);

    // 2. Mixed directory (valid leaf.pem + encrypted.p12) -> NEVER silent PASS; fails closed with exit 1 & SCAN_INCOMPLETE
    const mixedP12Dir = path.join(fx.workspaceDir, 'mixed_p12');
    fs.mkdirSync(mixedP12Dir);
    fs.writeFileSync(path.join(mixedP12Dir, 'leaf.pem'), leafPem);
    fs.copyFileSync(encP12Path, path.join(mixedP12Dir, 'encrypted.p12'));
    const mixedP12Res = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'mixed_p12', INPUT_TARGET: '100' },
    });
    assert.equal(mixedP12Res.exitCode, 1, 'Mixed dir with encrypted .p12 must never silently pass');
    assert.equal(mixedP12Res.outputs.passed, 'false');
    assert.ok(mixedP12Res.report.violations.some((v) => v.ruleId === 'SCAN_INCOMPLETE'));
    assert.match(mixedP12Res.stdout, /Notices:/);
    assert.match(mixedP12Res.stdout, /encrypted\.p12/);
    assert.match(mixedP12Res.stdout, /-certpbe NONE/);
    assert.match(mixedP12Res.stdout, /::error file=encrypted\.p12,title=CertClave SCAN_INCOMPLETE::/);
    assert.match(mixedP12Res.stdout, /::warning title=CertClave ScanNotice::/);

    // 3. >32-block PEM bundle -> fails closed with exit 1 & SCAN_INCOMPLETE
    const bigPemDir = path.join(fx.workspaceDir, 'big_pem');
    fs.mkdirSync(bigPemDir);
    fs.writeFileSync(path.join(bigPemDir, 'bundle33.pem'), Array.from({ length: 33 }, () => leafPem).join('\n'));
    const bigPemRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'big_pem', INPUT_TARGET: '100' },
    });
    assert.equal(bigPemRes.exitCode, 1);
    assert.ok(bigPemRes.report.violations.some((v) => v.ruleId === 'SCAN_INCOMPLETE'));
    assert.match(bigPemRes.stdout, /Notices:/);
    assert.match(bigPemRes.stdout, /32 PEM blocks/);

    // 4. Unreadable subdirectory (when non-root) -> fails closed with exit 1 & SCAN_INCOMPLETE
    if (typeof process.getuid === 'function' && process.getuid() !== 0) {
      const unreadDir = path.join(fx.workspaceDir, 'with_unreadable');
      const lockedSub = path.join(unreadDir, 'locked');
      fs.mkdirSync(lockedSub, { recursive: true });
      fs.writeFileSync(path.join(unreadDir, 'leaf.pem'), leafPem);
      fs.chmodSync(lockedSub, 0o000);
      unreadableDirs.push(lockedSub);
      const unreadRes = await runGitHubAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'with_unreadable', INPUT_TARGET: '100' },
      });
      assert.equal(unreadRes.exitCode, 1);
      assert.ok(unreadRes.report.violations.some((v) => v.ruleId === 'SCAN_INCOMPLETE'));
      assert.match(unreadRes.stdout, /Skipped unreadable directory/);
    }

    // 5. Escaping symlink emits stdout Notice + ::warning:: without --dir CLI flag leak
    const symNoticeDir = path.join(fx.workspaceDir, 'sym_notice_dir');
    fs.mkdirSync(symNoticeDir);
    fs.writeFileSync(path.join(symNoticeDir, 'ok.pem'), leafPem);
    fs.symlinkSync(path.join(fx.tmp, 'nonexistent_target.pem'), path.join(symNoticeDir, 'dangling.pem'));
    const symNoticeRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: { GITHUB_WORKSPACE: fx.workspaceDir, INPUT_PATH: 'sym_notice_dir', INPUT_TARGET: '100' },
    });
    assert.equal(symNoticeRes.exitCode, 0);
    assert.match(symNoticeRes.stdout, /Notices:/);
    assert.match(symNoticeRes.stdout, /::warning title=CertClave ScanNotice::.*dangling\.pem/);

    // 6. Zero CLI flag leaks (--min-days / --dir / --max-files) in Action outputs
    const leadTimeRes = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_TARGET: '100',
        'INPUT_MIN-DAYS': '200',
        'INPUT_SARIF-FILE': 'lead.sarif',
      },
    });
    assert.equal(leadTimeRes.exitCode, 1);
    const leadSarif = fs.readFileSync(path.join(fx.workspaceDir, 'lead.sarif'), 'utf8');
    assert.equal(leadTimeRes.stdout.includes('--min-days'), false);
    assert.equal(leadSarif.includes('--min-days'), false);
    assert.match(leadTimeRes.stdout, /min-days 200/);
    assert.equal(JSON.parse(leadSarif).runs[0].tool.driver.version, ACTION_VERSION);
  } finally {
    for (const d of unreadableDirs) {
      try {
        fs.chmodSync(d, 0o700);
      } catch {
        // ignore cleanup error
      }
    }
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});

test('Defense-in-depth & strict DER parity: SAFE_REPO_RE traversal, RUNNER_TEMP relPath, manifest pin disagreement, and strict DER BOOLEAN/constructed checks', async () => {
  const fx = buildActionFixtures();
  try {
    const now = new Date('2026-12-25T12:00:00Z');

    // 1. SAFE_REPO_RE rejects . and .. owner/repo segments before any fetch
    let fetchCalls = 0;
    for (const badRepo of ['../admin', './admin', 'org/..', 'org/.']) {
      const r = await runGitHubAction({
        cwd: fx.workspaceDir,
        nowDate: now,
        fetchImpl: async () => {
          fetchCalls += 1;
          return { status: 200, headers: new Headers(), json: async () => [] };
        },
        env: {
          GITHUB_WORKSPACE: fx.workspaceDir,
          GITHUB_REPOSITORY: badRepo,
          GITHUB_REF: 'refs/pull/99/merge',
          'INPUT_GITHUB-TOKEN': 'ghp_testtoken1234567890',
          'INPUT_POST-PR-COMMENT': 'true',
          INPUT_PATH: 'certs/api-fullchain.pem',
        },
      });
      assert.equal(r.exitCode, 0);
    }
    assert.equal(fetchCalls, 0, 'Traversal GITHUB_REPOSITORY must never issue a fetch');

    // 2. Single file inside RUNNER_TEMP derives relPath without '../' segments
    const runnerTemp = path.join(fx.tmp, 'runner_temp');
    fs.mkdirSync(runnerTemp);
    const tempCertPath = path.join(runnerTemp, 'temp_cert.pem');
    fs.copyFileSync(path.join(fx.keysDir, 'leaf.pem'), tempCertPath);
    const tempRun = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        RUNNER_TEMP: runnerTemp,
        INPUT_PATH: tempCertPath,
        INPUT_TARGET: '100',
      },
    });
    assert.equal(tempRun.exitCode, 0, tempRun.stderr || tempRun.stdout);
    const artId = tempRun.report.inventory[0].artifactId;
    assert.equal(artId.includes('..'), false, `RUNNER_TEMP artifactId leaked traversal: ${artId}`);
    assert.equal(artId, 'temp_cert.pem[0]');

    // 3. Manifest disagreement between spkiSha256Base64 and pin fails closed in both action_runner and evaluateFleetGate
    const badManifestPath = path.join(fx.workspaceDir, 'disagree_pins.json');
    const disagreeManifest = {
      pins: [
        {
          id: 'certs/api-fullchain.pem[0]',
          spkiSha256Base64: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=',
          pin: 'sha256/BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=',
        },
      ],
    };
    fs.writeFileSync(badManifestPath, JSON.stringify(disagreeManifest));
    const disagreeAction = await runGitHubAction({
      cwd: fx.workspaceDir,
      nowDate: now,
      env: {
        GITHUB_WORKSPACE: fx.workspaceDir,
        INPUT_PATH: 'certs/api-fullchain.pem',
        INPUT_MODE: 'pin-check',
        INPUT_MANIFEST: 'disagree_pins.json',
      },
    });
    assert.equal(disagreeAction.exitCode, 2);
    assert.match(disagreeAction.stderr, /disagree/i);

    const scanOk = await scanFleetDirectory(fx.fleetDir, { maxFiles: 10, nowDate: now });
    const disagreeGate = evaluateFleetGate(scanOk, {
      targetDays: 100,
      minDays: 0,
      nowDate: now,
      manifest: disagreeManifest,
    });
    assert.equal(disagreeGate.passed, false);
    assert.ok(disagreeGate.violations.some((v) => v.ruleId === 'PIN_MANIFEST_INVALID'));

    // 4. Strict DER BOOLEAN (0x01 rejected) & constructed-tag checks in x509_der_parser
    const bcOid = Buffer.from([0x55, 0x1d, 0x13]);
    const ekuOid = Buffer.from([0x55, 0x1d, 0x25]);

    // 4a. Non-DER critical BOOLEAN byte (0x01 instead of 0xFF) on extension -> throws
    const nonDerCritExt = makeDerTag(
      0x30,
      Buffer.concat([makeDerTag(0x06, bcOid), Buffer.from([0x01, 0x01, 0x01]), makeDerTag(0x04, makeDerTag(0x30, Buffer.alloc(0)))])
    );
    await assert.rejects(
      () => parseX509CertificateDer(buildSyntheticCertDer({ extensions: [nonDerCritExt] })),
      /Non-DER critical BOOLEAN/
    );

    // 4b. Non-DER BasicConstraints cA BOOLEAN (0x01) on critical extension -> flagged malformedCriticalExtensionOIDs
    const nonDerBcVal = makeDerTag(0x30, Buffer.from([0x01, 0x01, 0x01]));
    const nonDerBcCert = await parseX509CertificateDer(
      buildSyntheticCertDer({ extensions: [buildDerExt(bcOid, nonDerBcVal, true)] })
    );
    assert.ok(nonDerBcCert.malformedCriticalExtensionOIDs.includes('2.5.29.19'));

    // 4c. Non-OID element inside critical extKeyUsage -> flagged malformedCriticalExtensionOIDs
    const badEkuVal = makeDerTag(0x30, Buffer.from([0x02, 0x01, 0x05]));
    const badEkuCert = await parseX509CertificateDer(
      buildSyntheticCertDer({ extensions: [buildDerExt(ekuOid, badEkuVal, true)] })
    );
    assert.ok(badEkuCert.malformedCriticalExtensionOIDs.includes('2.5.29.37'));

    // 4d. Non-constructed RDN SET (primitive tag 0x11 instead of constructed 0x31) inside Name -> throws
    const sha256EcdsaOid = Buffer.from([0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]);
    const sigAlg = makeDerTag(0x30, makeDerTag(0x06, sha256EcdsaOid));
    const badName = makeDerTag(0x30, makeDerTag(0x11, Buffer.from([0x05, 0x00])));
    const validity = makeDerTag(
      0x30,
      Buffer.concat([makeDerTag(0x17, Buffer.from('261201000000Z', 'ascii')), makeDerTag(0x17, Buffer.from('270201000000Z', 'ascii'))])
    );
    const spki = makeDerTag(
      0x30,
      Buffer.concat([
        makeDerTag(0x30, makeDerTag(0x06, Buffer.from([0x2b, 0x65, 0x70]))),
        makeDerTag(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.alloc(32, 0x11)])),
      ])
    );
    const tbsBadName = makeDerTag(
      0x30,
      Buffer.concat([makeDerTag(0xa0, Buffer.from([0x02, 0x01, 0x02])), makeDerTag(0x02, Buffer.from([0x01])), sigAlg, badName, validity, badName, spki])
    );
    const badNameCert = new Uint8Array(
      makeDerTag(0x30, Buffer.concat([tbsBadName, sigAlg, makeDerTag(0x03, Buffer.concat([Buffer.from([0x00]), Buffer.alloc(64, 0x22)]))]))
    );
    await assert.rejects(() => parseX509CertificateDer(badNameCert), /Invalid X\.509 Name RDN SET/);
  } finally {
    fs.rmSync(fx.tmp, { recursive: true, force: true });
  }
});
